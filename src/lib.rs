//! Check SPF records the way receivers evaluate them.
//!
//! * [`record`] parses SPF records (RFC 7208 grammar, including macros);
//! * [`dns`] defines the small [`dns::Resolver`] trait, an offline
//!   [`dns::ZoneResolver`] and, with the default `hickory` feature, a
//!   resolver for real DNS servers.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod dns;
pub mod record;
