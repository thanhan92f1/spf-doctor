# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- SPF record parser following the RFC 7208 grammar: qualifiers, all
  mechanisms, dual CIDR lengths, modifiers, macro validation and expansion of
  `%{d}`/`%{o}`.
- `Resolver` trait with an offline zone-file resolver and a `hickory-resolver`
  based system resolver (default `hickory` feature).
- CI: rustfmt, clippy (with and without default features), tests on
  Linux/macOS/Windows, MSRV 1.80 and gitleaks.
