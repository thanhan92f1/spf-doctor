# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-27

### Added

- SPF record parser following the RFC 7208 grammar: qualifiers, all
  mechanisms, dual CIDR lengths, modifiers, macro validation and expansion of
  `%{d}`/`%{o}`.
- `Resolver` trait with an offline zone-file resolver and a `hickory-resolver`
  based system resolver (default `hickory` feature).
- Recursive checker: follows `include:` and `redirect=`, counts DNS-querying
  terms (limit 10) and void lookups (limit 2) per RFC 7208 section 4.6.4,
  and reports missing or multiple records, syntax errors, loops, more than 10
  MX hosts, `+all`, `?all`, missing `all`, `ptr`, overly broad networks,
  unreachable terms, long records and DNS failures.
- `spf-doctor` CLI with a tree view, `--json`, `--zone` (offline checks),
  `--server`, `--strict` and exit codes for CI.
- `--flatten`: builds a flattened candidate record (networks merged, split
  into 255-byte strings and, above 450 bytes, into `_spfN` include records)
  with maintenance and TTL warnings; also available in the JSON output.
- Release workflow publishing binaries for Linux (x86_64/aarch64 musl),
  macOS (x86_64/arm64) and Windows (x86_64) with `SHA256SUMS`.
- CI: rustfmt, clippy (with and without default features), tests on
  Linux/macOS/Windows, MSRV 1.80, gitleaks and a live DNS smoke test.

[Unreleased]: https://github.com/thanhan92f1/spf-doctor/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/thanhan92f1/spf-doctor/releases/tag/v0.1.0
