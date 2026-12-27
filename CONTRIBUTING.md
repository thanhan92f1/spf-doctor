# Contributing

Thanks for your interest in improving spf-doctor!

## Ground rules

* Open an issue first for larger changes so the approach can be discussed.
* Keep the public library API small and the CLI output stable; diagnostics
  have stable `code` values that scripts may depend on.
* Every behaviour change needs a test. Unit tests use the offline
  `ZoneResolver`; they must never touch the network.
* Cite the relevant RFC 7208 section when a check is based on the standard.

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
cargo test --no-default-features   # without the DNS client
```

The CLI integration tests run the binary against `tests/zones/example.zone`
with `--zone`, so they are offline as well. Use only documentation names
(`*.example`, `example.com`) and documentation address ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24, 2001:db8::/32) in tests.

## Commit and PR style

* Write descriptive commit messages in the imperative mood.
* Update `CHANGELOG.md` under "Unreleased".
* CI (fmt, clippy, tests on Linux/macOS/Windows, MSRV) must be green.

By contributing you agree that your contributions are dual licensed under
MIT OR Apache-2.0, without any additional terms or conditions.
