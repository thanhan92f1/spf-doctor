//! Parser for SPF records (RFC 7208, sections 4.6, 5, 6, 7 and 12).
//!
//! Macros are validated but only `%{d}` and `%{o}` (the current and the
//! original domain), `%%`, `%_` and `%-` can be expanded without a real
//! SMTP transaction; see [`DomainSpec::expand`].

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::Serialize;

/// Result a matching directive produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Qualifier {
    /// `+` (the default): the host is authorised.
    Pass,
    /// `-`: the host is explicitly not authorised.
    Fail,
    /// `~`: probably not authorised.
    SoftFail,
    /// `?`: no assertion.
    Neutral,
}

impl Qualifier {
    /// The qualifier character.
    pub fn symbol(self) -> char {
        match self {
            Qualifier::Pass => '+',
            Qualifier::Fail => '-',
            Qualifier::SoftFail => '~',
            Qualifier::Neutral => '?',
        }
    }
}

/// A `domain-spec`: a domain name that may contain macros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainSpec {
    text: String,
    has_macros: bool,
}

impl DomainSpec {
    /// The domain-spec as written in the record.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether the domain-spec contains `%` macros.
    pub fn has_macros(&self) -> bool {
        self.has_macros
    }

    /// Expands the domain-spec for a static check.
    ///
    /// `domain` is the domain whose record contains the term (`%{d}`) and
    /// `original` the domain the check started with (`%{o}`, normally the
    /// sender domain). Returns `None` when the spec uses macros that need
    /// data from an SMTP transaction (`%{s}`, `%{l}`, `%{i}`, `%{p}`,
    /// `%{h}`, `%{v}`, ...).
    pub fn expand(&self, domain: &str, original: &str) -> Option<String> {
        if !self.has_macros {
            return Some(self.text.trim_end_matches('.').to_string());
        }
        let mut out = String::new();
        let mut chars = self.text.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '%' {
                out.push(c);
                continue;
            }
            match chars.next()? {
                '%' => out.push('%'),
                '_' => out.push(' '),
                '-' => out.push_str("%20"),
                '{' => {
                    let mut body = String::new();
                    for c in chars.by_ref() {
                        if c == '}' {
                            break;
                        }
                        body.push(c);
                    }
                    out.push_str(&expand_macro(&body, domain, original)?);
                }
                _ => return None,
            }
        }
        Some(out.trim_end_matches('.').to_string())
    }
}

impl fmt::Display for DomainSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Expands the body of `%{...}` for the letters `d` and `o`.
fn expand_macro(body: &str, domain: &str, original: &str) -> Option<String> {
    let mut chars = body.chars();
    let value = match chars.next()?.to_ascii_lowercase() {
        'd' => domain,
        'o' => original,
        _ => return None,
    };
    let rest: String = chars.collect();
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let rest = &rest[digits.len()..];
    let (reverse, delimiters) = match rest.strip_prefix(['r', 'R']) {
        Some(delimiters) => (true, delimiters),
        None => (false, rest),
    };
    let delimiters: Vec<char> = if delimiters.is_empty() {
        vec!['.']
    } else {
        delimiters.chars().collect()
    };
    let mut parts: Vec<&str> = value
        .trim_end_matches('.')
        .split(|c| delimiters.contains(&c))
        .collect();
    if reverse {
        parts.reverse();
    }
    if !digits.is_empty() {
        let keep: usize = digits.parse().ok()?;
        if keep == 0 {
            return None;
        }
        if parts.len() > keep {
            parts.drain(..parts.len() - keep);
        }
    }
    Some(parts.join("."))
}

/// Optional CIDR prefix lengths of the `a` and `mx` mechanisms (`/24//64`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DualCidr {
    /// IPv4 prefix length (0-32).
    pub v4: Option<u8>,
    /// IPv6 prefix length (0-128).
    pub v6: Option<u8>,
}

/// An SPF mechanism.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mechanism {
    /// `all`
    All,
    /// `include:<domain-spec>`
    Include(DomainSpec),
    /// `a[:<domain-spec>][<dual-cidr>]`
    A {
        /// Target domain; the current domain when absent.
        domain: Option<DomainSpec>,
        /// Prefix lengths applied to the addresses.
        cidr: DualCidr,
    },
    /// `mx[:<domain-spec>][<dual-cidr>]`
    Mx {
        /// Target domain; the current domain when absent.
        domain: Option<DomainSpec>,
        /// Prefix lengths applied to the addresses.
        cidr: DualCidr,
    },
    /// `ptr[:<domain-spec>]` (deprecated)
    Ptr(Option<DomainSpec>),
    /// `ip4:<address>[/<prefix>]`
    Ip4 {
        /// Network address as written.
        addr: Ipv4Addr,
        /// Prefix length (32 when absent).
        prefix: u8,
    },
    /// `ip6:<address>[/<prefix>]`
    Ip6 {
        /// Network address as written.
        addr: Ipv6Addr,
        /// Prefix length (128 when absent).
        prefix: u8,
    },
    /// `exists:<domain-spec>`
    Exists(DomainSpec),
}

impl Mechanism {
    /// Whether evaluating the mechanism needs a DNS query, i.e. whether it
    /// counts towards the limit of 10 (RFC 7208, section 4.6.4).
    pub fn queries_dns(&self) -> bool {
        matches!(
            self,
            Mechanism::Include(_)
                | Mechanism::A { .. }
                | Mechanism::Mx { .. }
                | Mechanism::Ptr(_)
                | Mechanism::Exists(_)
        )
    }
}

/// An SPF modifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modifier {
    /// `redirect=<domain-spec>`
    Redirect(DomainSpec),
    /// `exp=<domain-spec>`
    Exp(DomainSpec),
    /// Any other `name=value` modifier; ignored by SPF verifiers.
    Unknown {
        /// Modifier name.
        name: String,
        /// Raw value.
        value: String,
    },
}

/// One term of a record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Term {
    /// A qualifier and a mechanism.
    Directive {
        /// The qualifier (`+` when omitted).
        qualifier: Qualifier,
        /// The mechanism.
        mechanism: Mechanism,
    },
    /// A modifier.
    Modifier(Modifier),
}

/// A term together with its original text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTerm {
    /// The term exactly as written.
    pub text: String,
    /// The parsed term.
    pub term: Term,
}

/// A parsed SPF record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Terms in record order.
    pub terms: Vec<ParsedTerm>,
}

impl Record {
    /// The `redirect=` modifier, if any.
    pub fn redirect(&self) -> Option<&DomainSpec> {
        self.terms.iter().find_map(|t| match &t.term {
            Term::Modifier(Modifier::Redirect(spec)) => Some(spec),
            _ => None,
        })
    }

    /// Index of the first `all` mechanism, if any.
    pub fn all_index(&self) -> Option<usize> {
        self.terms.iter().position(|t| {
            matches!(
                t.term,
                Term::Directive {
                    mechanism: Mechanism::All,
                    ..
                }
            )
        })
    }
}

/// A syntax error in one term of a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyntaxError {
    /// The offending term (or the whole record for version errors).
    pub term: String,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for SyntaxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "`{}`: {}", self.term, self.message)
    }
}

impl std::error::Error for SyntaxError {}

/// Returns whether a TXT record is an SPF record: `v=spf1` (case-insensitive)
/// followed by a space or the end of the text.
pub fn is_spf_record(txt: &str) -> bool {
    let bytes = txt.as_bytes();
    bytes.len() >= 6
        && bytes[..6].eq_ignore_ascii_case(b"v=spf1")
        && (bytes.len() == 6 || bytes[6] == b' ')
}

/// Parses an SPF record.
///
/// # Errors
///
/// Returns every syntax error found; any of them makes the record a
/// PermError for receivers.
///
/// ```
/// use spf_doctor::record::{parse, Mechanism, Term};
///
/// let record = parse("v=spf1 ip4:192.0.2.0/24 include:_spf.example.com -all").unwrap();
/// assert_eq!(record.terms.len(), 3);
/// assert!(matches!(
///     record.terms[1].term,
///     Term::Directive { mechanism: Mechanism::Include(_), .. }
/// ));
/// ```
pub fn parse(text: &str) -> Result<Record, Vec<SyntaxError>> {
    if !is_spf_record(text) {
        return Err(vec![SyntaxError {
            term: text.to_string(),
            message: "an SPF record must start with `v=spf1`".to_string(),
        }]);
    }
    let mut terms = Vec::new();
    let mut errors = Vec::new();
    let mut seen_redirect = false;
    let mut seen_exp = false;
    for word in text[6..].split(' ').filter(|w| !w.is_empty()) {
        match parse_term(word) {
            Ok(term) => {
                let duplicate = match &term {
                    Term::Modifier(Modifier::Redirect(_)) => {
                        std::mem::replace(&mut seen_redirect, true)
                    }
                    Term::Modifier(Modifier::Exp(_)) => std::mem::replace(&mut seen_exp, true),
                    _ => false,
                };
                if duplicate {
                    errors.push(SyntaxError {
                        term: word.to_string(),
                        message: "`redirect` and `exp` may each appear only once".to_string(),
                    });
                }
                terms.push(ParsedTerm {
                    text: word.to_string(),
                    term,
                });
            }
            Err(message) => errors.push(SyntaxError {
                term: word.to_string(),
                message,
            }),
        }
    }
    if errors.is_empty() {
        Ok(Record { terms })
    } else {
        Err(errors)
    }
}

fn parse_term(word: &str) -> Result<Term, String> {
    if let Some(bad) = word.chars().find(|c| !c.is_ascii_graphic()) {
        return Err(format!("invalid character {bad:?}"));
    }
    if let Some((name, value)) = modifier_parts(word) {
        let modifier = match name.to_ascii_lowercase().as_str() {
            "redirect" => Modifier::Redirect(parse_domain_spec(value, false)?),
            "exp" => Modifier::Exp(parse_domain_spec(value, false)?),
            _ => {
                validate_macro_string(value, true)?;
                Modifier::Unknown {
                    name: name.to_string(),
                    value: value.to_string(),
                }
            }
        };
        return Ok(Term::Modifier(modifier));
    }

    let (qualifier, rest) = match word.as_bytes()[0] {
        b'+' => (Qualifier::Pass, &word[1..]),
        b'-' => (Qualifier::Fail, &word[1..]),
        b'~' => (Qualifier::SoftFail, &word[1..]),
        b'?' => (Qualifier::Neutral, &word[1..]),
        _ => (Qualifier::Pass, word),
    };
    let name_end = rest.find([':', '/']).unwrap_or(rest.len());
    let name = rest[..name_end].to_ascii_lowercase();
    let args = &rest[name_end..];
    let mechanism = match name.as_str() {
        "all" => {
            if !args.is_empty() {
                return Err("`all` takes no arguments".to_string());
            }
            Mechanism::All
        }
        "include" => Mechanism::Include(required_domain(&name, args)?),
        "exists" => Mechanism::Exists(required_domain(&name, args)?),
        "a" | "mx" => {
            let (spec, cidr) = split_dual_cidr(args)?;
            let domain = match spec {
                "" => None,
                _ => Some(required_domain(&name, spec)?),
            };
            if name == "a" {
                Mechanism::A { domain, cidr }
            } else {
                Mechanism::Mx { domain, cidr }
            }
        }
        "ptr" => match args {
            "" => Mechanism::Ptr(None),
            _ => Mechanism::Ptr(Some(required_domain(&name, args)?)),
        },
        "ip4" => {
            let value = args
                .strip_prefix(':')
                .ok_or("`ip4` requires an address, e.g. ip4:192.0.2.0/24")?;
            let (addr, prefix) = split_prefix(value, 32)?;
            let addr = addr
                .parse::<Ipv4Addr>()
                .map_err(|_| format!("`{addr}` is not a valid IPv4 address"))?;
            Mechanism::Ip4 { addr, prefix }
        }
        "ip6" => {
            let value = args
                .strip_prefix(':')
                .ok_or("`ip6` requires an address, e.g. ip6:2001:db8::/32")?;
            let (addr, prefix) = split_prefix(value, 128)?;
            let addr = addr
                .parse::<Ipv6Addr>()
                .map_err(|_| format!("`{addr}` is not a valid IPv6 address"))?;
            Mechanism::Ip6 { addr, prefix }
        }
        "" => return Err("missing mechanism".to_string()),
        other => return Err(format!("unknown mechanism `{other}`")),
    };
    Ok(Term::Directive {
        qualifier,
        mechanism,
    })
}

/// Splits `name=value` if the word is a modifier (RFC 7208, section 12:
/// `name = ALPHA *( ALPHA / DIGIT / "-" / "_" / "." )`).
fn modifier_parts(word: &str) -> Option<(&str, &str)> {
    let (name, value) = word.split_once('=')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    let valid = first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
    valid.then_some((name, value))
}

fn required_domain(name: &str, args: &str) -> Result<DomainSpec, String> {
    let spec = args
        .strip_prefix(':')
        .filter(|spec| !spec.is_empty())
        .ok_or_else(|| format!("`{name}` requires a domain, e.g. {name}:example.com"))?;
    parse_domain_spec(spec, false)
}

/// Splits a trailing `/<v4>`, `//<v6>` or `/<v4>//<v6>` from `a`/`mx` arguments.
fn split_dual_cidr(args: &str) -> Result<(&str, DualCidr), String> {
    let mut rest = args;
    let mut cidr = DualCidr::default();
    // A `/` inside a macro such as `%{d/}` is a delimiter, not a CIDR length.
    if let Some(index) = rest.rfind("//").filter(|i| !rest[*i..].contains('}')) {
        cidr.v6 = Some(parse_prefix_len(&rest[index + 2..], 128)?);
        rest = &rest[..index];
    }
    if let Some(index) = rest.rfind('/').filter(|i| !rest[*i..].contains('}')) {
        cidr.v4 = Some(parse_prefix_len(&rest[index + 1..], 32)?);
        rest = &rest[..index];
    }
    Ok((rest, cidr))
}

fn split_prefix(value: &str, max: u8) -> Result<(&str, u8), String> {
    match value.split_once('/') {
        Some((addr, digits)) => Ok((addr, parse_prefix_len(digits, max)?)),
        None => Ok((value, max)),
    }
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// Parses a CIDR length; RFC 7208 forbids leading zeros.
fn parse_prefix_len(digits: &str, max: u8) -> Result<u8, String> {
    let valid = is_number(digits) && (digits == "0" || !digits.starts_with('0'));
    match digits.parse::<u8>() {
        Ok(value) if valid && value <= max => Ok(value),
        _ => Err(format!(
            "invalid CIDR length `/{digits}` (expected 0-{max})"
        )),
    }
}

/// Validates a `domain-spec` (RFC 7208, section 7.1).
fn parse_domain_spec(text: &str, allow_exp_letters: bool) -> Result<DomainSpec, String> {
    if text.is_empty() {
        return Err("empty domain".to_string());
    }
    let tokens = validate_macro_string(text, allow_exp_letters)?;
    let has_macros = tokens.iter().any(|t| matches!(t, Token::Macro));
    match tokens.last() {
        Some(Token::Macro) => {}
        _ => {
            // domain-end = "." toplabel [ "." ]
            let mut tail: Vec<char> = tokens
                .iter()
                .rev()
                .map_while(|t| match t {
                    Token::Literal(c) => Some(*c),
                    Token::Macro => None,
                })
                .collect();
            tail.reverse();
            let literal_tail: String = tail.into_iter().collect();
            let trimmed = literal_tail.strip_suffix('.').unwrap_or(&literal_tail);
            let (head, toplabel) = trimmed
                .rsplit_once('.')
                .ok_or_else(|| format!("`{text}` is not a fully qualified domain name"))?;
            if !is_toplabel(toplabel) {
                return Err(format!(
                    "`{text}` does not end in a valid top-level label (IP addresses need ip4:/ip6:)"
                ));
            }
            if !has_macros {
                let labels = head.split('.').chain(std::iter::once(toplabel));
                for label in labels {
                    if label.is_empty() || label.len() > 63 {
                        return Err(format!("`{text}` contains an empty or over-long label"));
                    }
                }
                if trimmed.len() > 253 {
                    return Err(format!("`{text}` is longer than 253 characters"));
                }
            }
        }
    }
    Ok(DomainSpec {
        text: text.to_string(),
        has_macros,
    })
}

fn is_toplabel(label: &str) -> bool {
    let bytes = label.as_bytes();
    !bytes.is_empty()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        && bytes[0] != b'-'
        && bytes[bytes.len() - 1] != b'-'
        && bytes.iter().any(|b| b.is_ascii_alphabetic() || *b == b'-')
}

enum Token {
    Literal(char),
    Macro,
}

/// Validates a `macro-string` and splits it into literal characters and macros.
fn validate_macro_string(text: &str, allow_exp_letters: bool) -> Result<Vec<Token>, String> {
    let mut tokens = Vec::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            tokens.push(Token::Literal(c));
            continue;
        }
        match chars.next() {
            Some('%') => tokens.push(Token::Literal('%')),
            Some('_') => tokens.push(Token::Literal(' ')),
            Some('-') => tokens.push(Token::Literal(' ')),
            Some('{') => {
                let mut body = String::new();
                let mut closed = false;
                for c in chars.by_ref() {
                    if c == '}' {
                        closed = true;
                        break;
                    }
                    body.push(c);
                }
                if !closed {
                    return Err(format!("unterminated macro in `{text}`"));
                }
                validate_macro_body(&body, allow_exp_letters)
                    .map_err(|e| format!("invalid macro `%{{{body}}}`: {e}"))?;
                tokens.push(Token::Macro);
            }
            _ => {
                return Err(format!(
                    "`%` must be followed by `{{`, `%`, `_` or `-` in `{text}` (write `%%` for a literal `%`)"
                ))
            }
        }
    }
    Ok(tokens)
}

fn validate_macro_body(body: &str, allow_exp_letters: bool) -> Result<(), String> {
    let mut chars = body.chars();
    let letter = chars.next().ok_or("missing macro letter")?;
    match letter.to_ascii_lowercase() {
        's' | 'l' | 'o' | 'd' | 'i' | 'p' | 'h' | 'v' => {}
        'c' | 'r' | 't' if allow_exp_letters => {}
        'c' | 'r' | 't' => return Err(format!("`{letter}` is only allowed in `exp` text")),
        _ => return Err(format!("unknown macro letter `{letter}`")),
    }
    let rest: String = chars.collect();
    let digits_len = rest.chars().take_while(char::is_ascii_digit).count();
    let after_digits = &rest[digits_len..];
    let delimiters = after_digits
        .strip_prefix(['r', 'R'])
        .unwrap_or(after_digits);
    if let Some(bad) = delimiters
        .chars()
        .find(|c| !matches!(c, '.' | '-' | '+' | ',' | '/' | '_' | '='))
    {
        return Err(format!("invalid delimiter `{bad}`"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directive(text: &str) -> (Qualifier, Mechanism) {
        match parse_term(text).unwrap_or_else(|e| panic!("`{text}`: {e}")) {
            Term::Directive {
                qualifier,
                mechanism,
            } => (qualifier, mechanism),
            other => panic!("`{text}` parsed as {other:?}"),
        }
    }

    fn spec(text: &str) -> DomainSpec {
        parse_domain_spec(text, false).unwrap_or_else(|e| panic!("`{text}`: {e}"))
    }

    #[test]
    fn recognises_spf_records() {
        assert!(is_spf_record("v=spf1"));
        assert!(is_spf_record("v=spf1 -all"));
        assert!(is_spf_record("V=SPF1 -all"));
        assert!(!is_spf_record("v=spf10 -all"));
        assert!(!is_spf_record("v=spf1\t-all"));
        assert!(!is_spf_record("spf1 -all"));
        assert!(!is_spf_record("v=DMARC1; p=none"));
        assert!(!is_spf_record(""));
    }

    #[test]
    fn parses_qualifiers_and_mechanisms() {
        assert_eq!(directive("all"), (Qualifier::Pass, Mechanism::All));
        assert_eq!(directive("-all"), (Qualifier::Fail, Mechanism::All));
        assert_eq!(directive("~ALL"), (Qualifier::SoftFail, Mechanism::All));
        assert_eq!(directive("?all"), (Qualifier::Neutral, Mechanism::All));
        assert_eq!(
            directive("+include:_spf.example.com"),
            (
                Qualifier::Pass,
                Mechanism::Include(spec("_spf.example.com"))
            )
        );
        assert_eq!(
            directive("a"),
            (
                Qualifier::Pass,
                Mechanism::A {
                    domain: None,
                    cidr: DualCidr::default()
                }
            )
        );
        assert_eq!(
            directive("a/24"),
            (
                Qualifier::Pass,
                Mechanism::A {
                    domain: None,
                    cidr: DualCidr {
                        v4: Some(24),
                        v6: None
                    }
                }
            )
        );
        assert_eq!(
            directive("mx:mail.example.com/28//64"),
            (
                Qualifier::Pass,
                Mechanism::Mx {
                    domain: Some(spec("mail.example.com")),
                    cidr: DualCidr {
                        v4: Some(28),
                        v6: Some(64)
                    }
                }
            )
        );
        assert_eq!(
            directive("mx//48"),
            (
                Qualifier::Pass,
                Mechanism::Mx {
                    domain: None,
                    cidr: DualCidr {
                        v4: None,
                        v6: Some(48)
                    }
                }
            )
        );
        assert_eq!(directive("ptr"), (Qualifier::Pass, Mechanism::Ptr(None)));
        assert_eq!(
            directive("?ptr:example.org"),
            (
                Qualifier::Neutral,
                Mechanism::Ptr(Some(spec("example.org")))
            )
        );
        assert_eq!(
            directive("ip4:192.0.2.0/24"),
            (
                Qualifier::Pass,
                Mechanism::Ip4 {
                    addr: Ipv4Addr::new(192, 0, 2, 0),
                    prefix: 24
                }
            )
        );
        assert_eq!(
            directive("-ip4:198.51.100.7"),
            (
                Qualifier::Fail,
                Mechanism::Ip4 {
                    addr: Ipv4Addr::new(198, 51, 100, 7),
                    prefix: 32
                }
            )
        );
        assert_eq!(
            directive("ip6:2001:db8::/32"),
            (
                Qualifier::Pass,
                Mechanism::Ip6 {
                    addr: "2001:db8::".parse().unwrap(),
                    prefix: 32
                }
            )
        );
        assert_eq!(
            directive("ip6:2001:db8::1"),
            (
                Qualifier::Pass,
                Mechanism::Ip6 {
                    addr: "2001:db8::1".parse().unwrap(),
                    prefix: 128
                }
            )
        );
        assert_eq!(
            directive("exists:%{i}._spf.example.com"),
            (
                Qualifier::Pass,
                Mechanism::Exists(spec("%{i}._spf.example.com"))
            )
        );
    }

    #[test]
    fn parses_modifiers() {
        let record = parse("v=spf1 redirect=_spf.example.com exp=explain.%{d} foo=bar").unwrap();
        assert_eq!(
            record.terms[0].term,
            Term::Modifier(Modifier::Redirect(spec("_spf.example.com")))
        );
        assert!(matches!(
            &record.terms[1].term,
            Term::Modifier(Modifier::Exp(s)) if s.has_macros()
        ));
        assert_eq!(
            record.terms[2].term,
            Term::Modifier(Modifier::Unknown {
                name: "foo".to_string(),
                value: "bar".to_string()
            })
        );
        assert_eq!(
            record.redirect().map(DomainSpec::as_str),
            Some("_spf.example.com")
        );
    }

    #[test]
    fn parses_whole_records() {
        let record = parse("v=spf1  mx a:mail.example.com   ip4:192.0.2.1 ~all ").unwrap();
        let texts: Vec<&str> = record.terms.iter().map(|t| t.text.as_str()).collect();
        assert_eq!(texts, ["mx", "a:mail.example.com", "ip4:192.0.2.1", "~all"]);
        assert_eq!(record.all_index(), Some(3));
        assert_eq!(parse("v=spf1").unwrap().terms.len(), 0);
    }

    #[test]
    fn rejects_syntax_errors() {
        let cases = [
            ("foo:example.com", "unknown mechanism `foo`"),
            ("include", "`include` requires a domain"),
            ("include:", "`include` requires a domain"),
            ("exists", "`exists` requires a domain"),
            ("all:example.com", "`all` takes no arguments"),
            ("all/24", "`all` takes no arguments"),
            ("ip4", "`ip4` requires an address"),
            ("ip4:192.0.2.300", "not a valid IPv4 address"),
            ("ip4:2001:db8::1", "not a valid IPv4 address"),
            ("ip4:192.0.2.0/33", "invalid CIDR length `/33`"),
            ("ip4:192.0.2.0/024", "invalid CIDR length `/024`"),
            ("ip4:192.0.2.0/", "invalid CIDR length `/`"),
            ("ip6:192.0.2.1", "not a valid IPv6 address"),
            ("ip6:2001:db8::/129", "invalid CIDR length `/129`"),
            ("a/33", "invalid CIDR length `/33`"),
            ("mx//129", "invalid CIDR length `/129`"),
            ("a:192.0.2.1", "valid top-level label"),
            ("include:localhost", "not a fully qualified domain name"),
            ("include:example..com", "empty or over-long label"),
            ("include:example.com-", "valid top-level label"),
            ("include:%{x}.example.com", "unknown macro letter `x`"),
            ("include:%{c}.example.com", "only allowed in `exp`"),
            ("include:%{d.example.com", "unterminated macro"),
            ("include:50%.example.com", "`%` must be followed by"),
            ("include:%{d2r;}.example.com", "invalid delimiter `;`"),
            ("redirect=", "empty domain"),
            ("-", "missing mechanism"),
            ("a:exa\u{e9}mple.com", "invalid character"),
        ];
        for (term, needle) in cases {
            let errors = parse(&format!("v=spf1 {term}")).expect_err(term);
            assert_eq!(errors.len(), 1, "{term}: {errors:?}");
            assert!(
                errors[0].message.contains(needle),
                "`{term}`: got `{}`, expected `{needle}`",
                errors[0].message
            );
            assert_eq!(errors[0].term, term);
        }
    }

    #[test]
    fn reports_every_error_and_duplicate_modifiers() {
        let errors =
            parse("v=spf1 bogus redirect=a.example.com redirect=b.example.com ip4:x").unwrap_err();
        let messages: Vec<&str> = errors.iter().map(|e| e.message.as_str()).collect();
        assert_eq!(errors.len(), 3, "{messages:?}");
        assert!(messages[0].contains("unknown mechanism"));
        assert!(messages[1].contains("only once"));
        assert!(messages[2].contains("IPv4"));
        assert!(parse("v=spf2.0/pra -all").is_err());
        assert!(parse("v=spf1 exp=a.example.com exp=b.example.com").is_err());
    }

    #[test]
    fn macros_parse_but_only_domain_macros_expand() {
        let cases = [
            ("example.com", Some("example.com")),
            ("example.com.", Some("example.com")),
            ("%{d}", Some("mail.example.com")),
            ("_spf.%{d}", Some("_spf.mail.example.com")),
            ("%{d2}", Some("example.com")),
            ("%{dr}", Some("com.example.mail")),
            ("%{d1r}", Some("mail")),
            ("%{o}", Some("example.org")),
            ("%{D}.x.example", Some("mail.example.com.x.example")),
            ("%{d-}", Some("mail.example.com")),
            ("%{i}._spf.example.com", None),
            ("%{ir}.%{v}._spf.%{d}", None),
            ("%{l}.example.com", None),
            ("%{h}.example.com", None),
        ];
        for (text, expected) in cases {
            let spec = spec(text);
            assert_eq!(spec.has_macros(), text.contains('%'), "{text}");
            assert_eq!(
                spec.expand("mail.example.com", "example.org").as_deref(),
                expected,
                "{text}"
            );
        }
    }

    #[test]
    fn exp_text_may_use_exp_only_letters() {
        assert!(validate_macro_string("%{c} is not allowed to send for %{d}", true).is_ok());
        assert!(validate_macro_string("%{c}", false).is_err());
    }

    #[test]
    fn queries_dns_matches_rfc_list() {
        let counted = [
            "include:example.com",
            "a",
            "mx",
            "ptr",
            "exists:example.com",
        ];
        let free = ["all", "ip4:192.0.2.1", "ip6:2001:db8::1"];
        for term in counted {
            assert!(directive(term).1.queries_dns(), "{term}");
        }
        for term in free {
            assert!(!directive(term).1.queries_dns(), "{term}");
        }
    }

    #[test]
    fn qualifier_symbols() {
        let symbols: String = [
            Qualifier::Pass,
            Qualifier::Fail,
            Qualifier::SoftFail,
            Qualifier::Neutral,
        ]
        .iter()
        .map(|q| q.symbol())
        .collect();
        assert_eq!(symbols, "+-~?");
    }
}
