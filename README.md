# spf-doctor

Check a domain's SPF record the way receivers evaluate it.

> Status: early development. The first release (v0.1.0) is being prepared.

## Why

"SPF PermError: too many DNS lookups" is one of the most common email
deliverability problems. RFC 7208 (section 4.6.4) allows at most 10
DNS-querying terms (`include`, `a`, `mx`, `ptr`, `exists`, `redirect`),
counted across all nested includes, and at most 2 void lookups. Adding one
more provider silently breaks SPF for all mail.

spf-doctor resolves the record recursively, counts lookups and void lookups,
finds syntax errors and risky terms, and prints the whole tree, with JSON
output and exit codes for CI.

## License

Licensed under either of

* Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
* MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
