//! Check SPF records the way receivers evaluate them.
//!
//! * [`record`] parses SPF records (RFC 7208 grammar, including macros);
//! * [`dns`] defines the small [`dns::Resolver`] trait, an offline
//!   [`dns::ZoneResolver`] and, with the default `hickory` feature, a
//!   resolver for real DNS servers;
//! * [`check`](mod@check) follows `include:` and `redirect=` recursively, counts
//!   DNS-querying terms and void lookups (RFC 7208, section 4.6.4) and reports
//!   problems;
//! * [`flatten`] builds a flattened candidate record from a report;
//! * [`render`] formats reports and flattened candidates for humans.
//!
//! ```
//! use spf_doctor::check::{check, Status};
//! use spf_doctor::dns::ZoneResolver;
//!
//! let zone = ZoneResolver::parse(r#"
//!     example.com. TXT "v=spf1 include:a.example.net include:a.example.net ptr -all"
//!     a.example.net. TXT "v=spf1 ip4:192.0.2.0/24"
//! "#).unwrap();
//! let report = check("example.com", &zone);
//! assert_eq!(report.status, Status::Ok);
//! assert_eq!(report.lookups, 3);
//! assert!(report.diagnostics.iter().any(|d| d.code == "ptr"));
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod check;
pub mod dns;
pub mod flatten;
pub mod record;
pub mod render;
