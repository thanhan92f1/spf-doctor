# spf-doctor

[![CI](https://github.com/thanhan92f1/spf-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/thanhan92f1/spf-doctor/actions/workflows/ci.yml)

Check a domain's SPF record the way receivers evaluate it: follow every
`include:` and `redirect=`, count DNS lookups and void lookups against the
limits of [RFC 7208, section 4.6.4][rfc-limits], find syntax errors and risky
terms, and print the whole tree. Optionally build a flattened candidate record.

```console
$ spf-doctor --zone tests/zones/example.zone toomany.example
toomany.example: PermError
  DNS lookups: 11/10   void lookups: 0/2

toomany.example  "v=spf1 include:p1.provider.example include:p2.provider.example include:p3.provider.example mx include:p4.provider.example -all"
├─ [1] include:p1.provider.example
│  └─ p1.provider.example  "v=spf1 include:p1a.provider.example include:p1b.provider.example"
│     ├─ [2] include:p1a.provider.example
...
├─ [10] mx  (1 network)
│    · 1 MX host(s): mx.toomany.example
├─ [11] include:p4.provider.example
│  └─ p4.provider.example  "v=spf1 ip4:203.0.113.0/26"
│     └─ ip4:203.0.113.0/26
└─ -all

error[too-many-lookups] toomany.example `include:p4.provider.example`: this is DNS-querying term number 11; more than 10 cause PermError (RFC 7208, section 4.6.4)
```

## Why

"SPF PermError: too many DNS lookups" is one of the most common email
deliverability problems. Every `include:`, `a`, `mx`, `ptr`, `exists` and
`redirect=` costs one of only **10** DNS lookups, nested includes count too,
and adding one more provider (a CRM, a ticketing system, a newsletter tool)
silently breaks SPF for *all* mail ([example thread][ms-thread],
[RIPE anti-abuse discussion][ripe], [UK government guidance][ukgov]).
RFC 7208 also limits *void lookups* (NXDOMAIN or empty answers, typically
from includes of retired services) to 2.

Most checkers are web forms. spf-doctor is a small CLI that

* shows exactly which term uses which lookup, so you know what to remove;
* runs offline against a zone file, so you can test a record **before**
  publishing it;
* has JSON output and meaningful exit codes for CI and monitoring.

## Install

Download a binary for Linux (x86_64 and aarch64, statically linked), macOS
(x86_64 and arm64) or Windows from the
[releases page](https://github.com/thanhan92f1/spf-doctor/releases) and
verify it with `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

Or build from source with Rust 1.80 or newer:

```sh
cargo install --git https://github.com/thanhan92f1/spf-doctor --tag v0.1.0
```

## Usage

```sh
spf-doctor example.com                    # tree, lookup count and findings
spf-doctor --json example.com             # machine-readable report
spf-doctor --flatten example.com          # plus a flattened candidate record
spf-doctor --server 192.0.2.53 example.com   # ask a specific DNS server
spf-doctor --zone planned.zone example.com   # offline, from a zone file
spf-doctor --strict example.com           # warnings fail the run (exit 4)
```

### Offline zone files

`--zone` answers every query from a small zone file instead of the network.
Copy the records you plan to publish and test them first:

```zone
; name               [ttl] type data
example.com.         300   TXT  "v=spf1 include:_spf.mail.example mx -all"
example.com.               MX   10 mx.example.com.
mx.example.com.            A    192.0.2.25
mx.example.com.            AAAA 2001:db8::25
_spf.mail.example.         TXT  "v=spf1 ip4:198.51.100.0/24" " ~all"
broken.example.            SERVFAIL
```

Supported types are `TXT` (one or more quoted strings), `A`, `AAAA`, `MX` and
the pseudo-type `SERVFAIL`. A name that is not in the file is NXDOMAIN.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | no errors (warnings may be printed) |
| 1 | errors: PermError conditions, no SPF record, `+all`, ... |
| 2 | invalid command line or zone file |
| 3 | DNS failure; the check is incomplete (TempError) |
| 4 | warnings, with `--strict` |

### What is checked

| Code | Severity | Meaning |
| --- | --- | --- |
| `too-many-lookups` | error | more than 10 DNS-querying terms (PermError) |
| `too-many-void-lookups` | error | more than 2 lookups returned NXDOMAIN/no data (PermError) |
| `void-lookup` | warning | one void lookup, often a stale include |
| `no-spf` | error | the domain has no SPF record |
| `multiple-records` | error | more than one `v=spf1` record (PermError) |
| `syntax` | error | RFC 7208 grammar violation, incl. bad macros and CIDR lengths (PermError) |
| `include-no-spf`, `redirect-no-spf` | error | include/redirect target without SPF record (PermError) |
| `loop` | error | include/redirect loop |
| `too-many-mx` | error | an `mx` mechanism with more than 10 hosts (PermError) |
| `pass-all` | error | `+all` authorises the whole Internet |
| `broad-network` | warning/error | `ip4` shorter than /16, `ip6` shorter than /32, `/0`, or broad `a`/`mx` CIDR lengths |
| `neutral-all` | warning | `?all` on the top-level record |
| `no-all` | warning | neither `all` nor `redirect=` on the top-level record |
| `ptr` | warning | deprecated `ptr` mechanism (RFC 7208, section 5.5) |
| `after-all`, `redirect-ignored` | warning | terms that are never evaluated |
| `long-record` | warning | record longer than 450 bytes (RFC 7208, section 3.4) |
| `dns-error` | error | DNS failure (TempError) |
| `macro`, `host-bits`, `unknown-modifier`, `near-limit` | info | worth knowing |

The check is static: without a connecting IP address every mechanism is
evaluated as if none matched. That is the worst case, the one that decides
whether receivers hit the limits.

### Flattening

`--flatten` replaces `include:`, `a`, `mx` and `redirect=` with the networks
they resolve to right now, merges adjacent networks, keeps qualifiers and
terms that cannot be flattened (`exists`, `ptr`, macros), splits the result
into 255-byte strings and, if it is longer than 450 bytes, into
`_spf1.<domain>`, `_spf2.<domain>`, ... records included by the main record.

```console
$ spf-doctor --zone tests/zones/example.zone --flatten toomany.example
...
; Flattened SPF candidate for toomany.example
; DNS lookups: 11 -> 0
; WARNING: flattening freezes the providers' current addresses; regenerate the record regularly or mail from new provider IPs will fail SPF
toomany.example. IN TXT "v=spf1 ip4:192.0.2.50 ip4:198.51.100.0/24 ip4:203.0.113.0/25 ip6:2001:db8:200::/48 -all"
```

**Flattening is a maintenance commitment.** Providers change their
networks without notice; a flattened record silently goes stale. Prefer
removing unused includes or moving senders to subdomains, and if you flatten,
regenerate the record automatically and review the diff.

## Library

```rust
use spf_doctor::check::{check, Status};
use spf_doctor::dns::ZoneResolver;

let zone = ZoneResolver::parse(r#"example.com. TXT "v=spf1 ip4:192.0.2.0/24 -all""#)?;
let report = check("example.com", &zone);
assert_eq!(report.status, Status::Ok);
assert_eq!(report.lookups, 0);
```

Implement `spf_doctor::dns::Resolver` (four methods: TXT, A, AAAA, MX) to use
your own DNS client. The default `hickory` feature provides
`SystemResolver` based on [hickory-resolver]; disable default features to
build without network support. The crate is not published on crates.io yet;
depend on it via git.

## Limitations

* Macros are parsed and validated, but only `%{d}` and `%{o}` can be
  expanded without an SMTP session; terms with other macros are counted but
  not followed.
* `ptr` cannot be evaluated without a connecting IP; it is counted only.
* For `a` and `mx` both A and AAAA records are queried; a term is reported as
  void only if neither exists (receivers query one family, depending on the
  sender).
* spf-doctor does not evaluate a specific sender IP (`check_host()` with an
  address); it analyses the record.

## Minimum supported Rust version

Rust 1.80. Raising it is considered a minor (not patch) change.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.

Unless you explicitly state otherwise, any contribution intentionally
submitted for inclusion in the work by you, as defined in the Apache-2.0
license, shall be dual licensed as above, without any additional terms or
conditions.

[rfc-limits]: https://www.rfc-editor.org/rfc/rfc7208#section-4.6.4
[ms-thread]: https://techcommunity.microsoft.com/t5/exchange/record-contains-too-many-lookups-spf-records/m-p/430566
[ripe]: https://www.ripe.net/ripe/mail/archives/anti-abuse-wg/2016-September/003688.html
[ukgov]: https://www.security.gov.uk/services-resources/cyber-and-domains-protection/domain-and-vulnerability-knowledge-base/spf-dns-lookups-over-limit/
[hickory-resolver]: https://crates.io/crates/hickory-resolver
