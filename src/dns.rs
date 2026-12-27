//! DNS access behind a small trait, plus an offline zone-file resolver.
//!
//! The checker only needs four record types. Implement [`Resolver`] to plug
//! in any DNS library; [`ZoneResolver`] answers from a simple zone file and
//! is used by the tests and by `spf-doctor --zone`.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Answer to one DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<T> {
    /// The records; empty for a NOERROR/NODATA answer.
    pub records: Vec<T>,
    /// Smallest TTL among the records, if known.
    pub ttl: Option<u32>,
}

impl<T> Answer<T> {
    /// An answer without records (NODATA).
    pub fn empty() -> Self {
        Answer {
            records: Vec::new(),
            ttl: None,
        }
    }
}

/// An MX record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mx {
    /// Preference (lower is preferred).
    pub preference: u16,
    /// Mail exchanger host name, without trailing dot (`.` for a null MX).
    pub exchange: String,
}

/// A failed DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    /// The name does not exist (RCODE 3, NXDOMAIN).
    NxDomain,
    /// Any other failure (SERVFAIL, timeout, network error, ...).
    Other(String),
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DnsError::NxDomain => f.write_str("NXDOMAIN"),
            DnsError::Other(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for DnsError {}

/// Result of a DNS query.
pub type DnsResult<T> = Result<Answer<T>, DnsError>;

/// The DNS queries an SPF check needs. Names are passed without a trailing dot.
pub trait Resolver {
    /// TXT records; each record is the list of its character-strings.
    fn txt(&self, name: &str) -> DnsResult<Vec<String>>;
    /// A records.
    fn a(&self, name: &str) -> DnsResult<Ipv4Addr>;
    /// AAAA records.
    fn aaaa(&self, name: &str) -> DnsResult<Ipv6Addr>;
    /// MX records.
    fn mx(&self, name: &str) -> DnsResult<Mx>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Data {
    Txt(Vec<String>),
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Mx(Mx),
    ServFail,
}

/// A resolver that answers from an in-memory zone.
///
/// The zone file format is line based: `name [ttl] type data`, where type is
/// `TXT` (one or more quoted strings), `A`, `AAAA`, `MX` (`preference
/// exchange`) or the pseudo-type `SERVFAIL` (every query for the name fails).
/// Names are case-insensitive and a trailing dot is optional; `;` starts a
/// comment. A name without records of the requested type gets an empty
/// answer; an unknown name gets NXDOMAIN.
///
/// ```
/// use spf_doctor::dns::{Resolver, ZoneResolver};
///
/// let zone = ZoneResolver::parse(r#"
///     example.com.  300 TXT "v=spf1 mx -all"
///     example.com.      MX  10 mail.example.com.
///     mail.example.com. A   192.0.2.25
/// "#).unwrap();
/// assert_eq!(zone.txt("example.com").unwrap().records, [vec!["v=spf1 mx -all".to_string()]]);
/// assert_eq!(zone.mx("EXAMPLE.COM.").unwrap().records[0].exchange, "mail.example.com");
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZoneResolver {
    records: HashMap<String, Vec<(Option<u32>, Data)>>,
}

/// A problem in a zone file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneError {
    /// 1-based line number.
    pub line: usize,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for ZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for ZoneError {}

fn normalize_name(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl ZoneResolver {
    /// Parses a zone file.
    ///
    /// # Errors
    ///
    /// Returns the first invalid line.
    pub fn parse(text: &str) -> Result<Self, ZoneError> {
        let mut zone = ZoneResolver::default();
        for (index, raw) in text.lines().enumerate() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            let error = |message: String| ZoneError {
                line: index + 1,
                message,
            };
            let (name, rest) = split_word(line);
            let (mut word, mut rest) = split_word(rest);
            let mut ttl = None;
            if !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit()) {
                ttl = Some(
                    word.parse::<u32>()
                        .map_err(|_| error(format!("invalid TTL `{word}`")))?,
                );
                (word, rest) = split_word(rest);
            }
            if word.eq_ignore_ascii_case("IN") {
                (word, rest) = split_word(rest);
            }
            let data = match word.to_ascii_uppercase().as_str() {
                "TXT" => Data::Txt(parse_txt_strings(rest).map_err(error)?),
                "A" => Data::A(
                    rest.parse()
                        .map_err(|_| error(format!("invalid IPv4 address `{rest}`")))?,
                ),
                "AAAA" => Data::Aaaa(
                    rest.parse()
                        .map_err(|_| error(format!("invalid IPv6 address `{rest}`")))?,
                ),
                "MX" => {
                    let (preference, exchange) = split_word(rest);
                    let preference = preference
                        .parse()
                        .map_err(|_| error(format!("invalid MX preference `{preference}`")))?;
                    if exchange.is_empty() || exchange.contains(char::is_whitespace) {
                        return Err(error(format!("invalid MX exchange `{exchange}`")));
                    }
                    let exchange = match exchange {
                        "." => ".".to_string(),
                        other => normalize_name(other),
                    };
                    Data::Mx(Mx {
                        preference,
                        exchange,
                    })
                }
                "SERVFAIL" => Data::ServFail,
                "" => return Err(error("missing record type".to_string())),
                other => return Err(error(format!("unsupported record type `{other}`"))),
            };
            zone.records
                .entry(normalize_name(name))
                .or_default()
                .push((ttl, data));
        }
        Ok(zone)
    }

    fn query<T>(&self, name: &str, pick: impl Fn(&Data) -> Option<T>) -> DnsResult<T> {
        let entries = self
            .records
            .get(&normalize_name(name))
            .ok_or(DnsError::NxDomain)?;
        if entries.iter().any(|(_, data)| *data == Data::ServFail) {
            return Err(DnsError::Other(format!("SERVFAIL for {name}")));
        }
        let mut answer = Answer::empty();
        for (ttl, data) in entries {
            if let Some(record) = pick(data) {
                answer.records.push(record);
                if let Some(ttl) = ttl {
                    answer.ttl = Some(answer.ttl.map_or(*ttl, |t| t.min(*ttl)));
                }
            }
        }
        Ok(answer)
    }
}

impl Resolver for ZoneResolver {
    fn txt(&self, name: &str) -> DnsResult<Vec<String>> {
        self.query(name, |data| match data {
            Data::Txt(strings) => Some(strings.clone()),
            _ => None,
        })
    }

    fn a(&self, name: &str) -> DnsResult<Ipv4Addr> {
        self.query(name, |data| match data {
            Data::A(addr) => Some(*addr),
            _ => None,
        })
    }

    fn aaaa(&self, name: &str) -> DnsResult<Ipv6Addr> {
        self.query(name, |data| match data {
            Data::Aaaa(addr) => Some(*addr),
            _ => None,
        })
    }

    fn mx(&self, name: &str) -> DnsResult<Mx> {
        self.query(name, |data| match data {
            Data::Mx(mx) => Some(mx.clone()),
            _ => None,
        })
    }
}

/// Removes a `;` comment that is not inside a quoted string.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (index, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '"' => in_quotes = !in_quotes,
            ';' if !in_quotes => return &line[..index],
            _ => {}
        }
    }
    line
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    match text.find(char::is_whitespace) {
        Some(end) => (&text[..end], text[end..].trim_start()),
        None => (text, ""),
    }
}

/// Parses `"string" "string" ...` with `\"` and `\\` escapes.
fn parse_txt_strings(text: &str) -> Result<Vec<String>, String> {
    let mut strings = Vec::new();
    let mut chars = text.trim().chars();
    loop {
        match chars.next() {
            None => break,
            Some(c) if c.is_whitespace() => continue,
            Some('"') => {
                let mut current = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => match chars.next() {
                            Some(escaped) => current.push(escaped),
                            None => break,
                        },
                        '"' => {
                            closed = true;
                            break;
                        }
                        _ => current.push(c),
                    }
                }
                if !closed {
                    return Err("unterminated TXT string".to_string());
                }
                if current.len() > 255 {
                    return Err("TXT character-strings are limited to 255 bytes".to_string());
                }
                strings.push(current);
            }
            Some(other) => return Err(format!("TXT data must be quoted strings, found `{other}`")),
        }
    }
    if strings.is_empty() {
        return Err("TXT record without data".to_string());
    }
    Ok(strings)
}

#[cfg(feature = "hickory")]
mod system {
    use super::{Answer, DnsError, DnsResult, Mx, Resolver};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use hickory_resolver::config::{NameServerConfigGroup, ResolverConfig, ResolverOpts};
    use hickory_resolver::name_server::TokioConnectionProvider;
    use hickory_resolver::proto::rr::RData;
    use hickory_resolver::{ResolveError, TokioResolver};
    use tokio::runtime::Runtime;

    /// A resolver that queries real DNS servers using `hickory-resolver`.
    pub struct SystemResolver {
        runtime: Runtime,
        resolver: TokioResolver,
    }

    impl SystemResolver {
        /// Uses the system configuration (`/etc/resolv.conf` on Unix), or
        /// the given name servers when `servers` is not empty.
        ///
        /// # Errors
        ///
        /// Fails when the system configuration cannot be read or the async
        /// runtime cannot be created.
        pub fn new(servers: &[IpAddr]) -> Result<Self, String> {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start DNS runtime: {e}"))?;
            let mut builder = if servers.is_empty() {
                TokioResolver::builder_tokio()
                    .map_err(|e| format!("cannot read the system DNS configuration: {e}"))?
            } else {
                let group = NameServerConfigGroup::from_ips_clear(servers, 53, true);
                TokioResolver::builder_with_config(
                    ResolverConfig::from_parts(None, Vec::new(), group),
                    TokioConnectionProvider::default(),
                )
            };
            let mut options = ResolverOpts::default();
            // SPF evaluation must see what receivers see: no search domains.
            options.ndots = 0;
            options.cache_size = 1024;
            *builder.options_mut() = options;
            let resolver = builder.build();
            Ok(SystemResolver { runtime, resolver })
        }

        fn fqdn(name: &str) -> String {
            format!("{}.", name.trim_end_matches('.'))
        }

        fn lookup<T>(
            &self,
            name: &str,
            record_type: hickory_resolver::proto::rr::RecordType,
            pick: impl Fn(&RData) -> Option<T>,
        ) -> DnsResult<T> {
            let result = self
                .runtime
                .block_on(self.resolver.lookup(Self::fqdn(name), record_type));
            match result {
                Ok(lookup) => {
                    let mut answer = Answer::empty();
                    for record in lookup.records() {
                        if let Some(value) = pick(record.data()) {
                            answer.records.push(value);
                            let ttl = record.ttl();
                            answer.ttl = Some(answer.ttl.map_or(ttl, |t| t.min(ttl)));
                        }
                    }
                    Ok(answer)
                }
                Err(error) => convert_error(&error),
            }
        }
    }

    fn convert_error<T>(error: &ResolveError) -> DnsResult<T> {
        if error.is_nx_domain() {
            Err(DnsError::NxDomain)
        } else if error.is_no_records_found() {
            Ok(Answer::empty())
        } else {
            Err(DnsError::Other(error.to_string()))
        }
    }

    impl Resolver for SystemResolver {
        fn txt(&self, name: &str) -> DnsResult<Vec<String>> {
            use hickory_resolver::proto::rr::RecordType;
            self.lookup(name, RecordType::TXT, |data| match data {
                RData::TXT(txt) => Some(
                    txt.txt_data()
                        .iter()
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect(),
                ),
                _ => None,
            })
        }

        fn a(&self, name: &str) -> DnsResult<Ipv4Addr> {
            use hickory_resolver::proto::rr::RecordType;
            self.lookup(name, RecordType::A, |data| match data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
        }

        fn aaaa(&self, name: &str) -> DnsResult<Ipv6Addr> {
            use hickory_resolver::proto::rr::RecordType;
            self.lookup(name, RecordType::AAAA, |data| match data {
                RData::AAAA(aaaa) => Some(aaaa.0),
                _ => None,
            })
        }

        fn mx(&self, name: &str) -> DnsResult<Mx> {
            use hickory_resolver::proto::rr::RecordType;
            self.lookup(name, RecordType::MX, |data| match data {
                RData::MX(mx) => {
                    let exchange = mx.exchange().to_ascii();
                    let exchange = match exchange.trim_end_matches('.') {
                        "" => ".".to_string(),
                        host => host.to_ascii_lowercase(),
                    };
                    Some(Mx {
                        preference: mx.preference(),
                        exchange,
                    })
                }
                _ => None,
            })
        }
    }
}

#[cfg(feature = "hickory")]
pub use system::SystemResolver;

#[cfg(test)]
mod tests {
    use super::*;

    const ZONE: &str = r#"
; test zone
example.com.      300 IN TXT "v=spf1 include:_spf.example.net" " ~all" ; split string
example.com.      600 TXT "google-site-verification=abc"
Example.COM          MX 10 mx1.example.com.
example.com.         MX 20 mx2.example.com
mx1.example.com.  60  A    192.0.2.1
mx1.example.com.  120 AAAA 2001:db8::1
nullmx.example.        MX 0 .
broken.example.        SERVFAIL
quoted.example.        TXT "a \"quoted\" \\ string; not a comment"
"#;

    fn zone() -> ZoneResolver {
        ZoneResolver::parse(ZONE).expect("valid zone")
    }

    #[test]
    fn answers_queries() {
        let zone = zone();
        let txt = zone.txt("example.com").unwrap();
        assert_eq!(
            txt.records,
            vec![
                vec![
                    "v=spf1 include:_spf.example.net".to_string(),
                    " ~all".to_string()
                ],
                vec!["google-site-verification=abc".to_string()],
            ]
        );
        assert_eq!(txt.ttl, Some(300));
        let mx = zone.mx("EXAMPLE.com.").unwrap();
        assert_eq!(mx.records.len(), 2);
        assert_eq!(mx.records[1].exchange, "mx2.example.com");
        assert_eq!(mx.ttl, None);
        assert_eq!(
            zone.a("mx1.example.com").unwrap().records,
            [Ipv4Addr::new(192, 0, 2, 1)]
        );
        assert_eq!(zone.aaaa("mx1.example.com").unwrap().ttl, Some(120));
        assert_eq!(zone.mx("nullmx.example").unwrap().records[0].exchange, ".");
        assert_eq!(
            zone.txt("quoted.example").unwrap().records,
            [vec!["a \"quoted\" \\ string; not a comment".to_string()]]
        );
    }

    #[test]
    fn distinguishes_nodata_nxdomain_and_failures() {
        let zone = zone();
        assert_eq!(zone.a("example.com").unwrap(), Answer::empty());
        assert_eq!(zone.a("missing.example.com"), Err(DnsError::NxDomain));
        assert!(matches!(
            zone.txt("broken.example"),
            Err(DnsError::Other(_))
        ));
    }

    #[test]
    fn rejects_invalid_zone_lines() {
        let cases = [
            ("example.com TXT v=spf1", "must be quoted"),
            ("example.com TXT \"open", "unterminated"),
            ("example.com TXT", "without data"),
            ("example.com A 300.1.1.1", "invalid IPv4"),
            ("example.com AAAA 192.0.2.1", "invalid IPv6"),
            ("example.com MX ten mx.example.com", "invalid MX preference"),
            ("example.com MX 10", "invalid MX exchange"),
            (
                "example.com CNAME other.example.com",
                "unsupported record type `CNAME`",
            ),
            ("example.com", "missing record type"),
            ("example.com 99999999999 A 192.0.2.1", "invalid TTL"),
        ];
        for (line, needle) in cases {
            let error = ZoneResolver::parse(&format!("; header\n{line}\n")).expect_err(line);
            assert_eq!(error.line, 2, "{line}");
            assert!(error.message.contains(needle), "{line}: {}", error.message);
        }
        let long = format!("example.com TXT \"{}\"", "x".repeat(256));
        assert!(ZoneResolver::parse(&long).is_err());
    }
}
