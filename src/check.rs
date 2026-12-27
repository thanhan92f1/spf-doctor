//! Recursive SPF evaluation with lookup counting and diagnostics.
//!
//! The check is static: no connecting IP address is known, so every
//! mechanism is evaluated as if nothing matched. That is the worst case a
//! receiver can hit and the one that decides whether the record stays within
//! the limits of RFC 7208, section 4.6.4.

use std::fmt;
use std::net::IpAddr;

use serde::Serialize;

use crate::dns::{DnsError, Resolver};
use crate::record::{self, DomainSpec, DualCidr, Mechanism, Modifier, Qualifier, Record, Term};

/// Maximum number of DNS-querying terms (RFC 7208, section 4.6.4).
pub const LOOKUP_LIMIT: usize = 10;
/// Maximum number of void lookups (RFC 7208, section 4.6.4).
pub const VOID_LOOKUP_LIMIT: usize = 2;
/// Maximum number of MX hosts one `mx` mechanism may use (RFC 7208, section 4.6.4).
pub const MX_LIMIT: usize = 10;
/// Records longer than this may not fit a 512-byte UDP answer (RFC 7208, section 3.4).
pub const RECOMMENDED_RECORD_LENGTH: usize = 450;
/// Stop following terms after this many lookups (protects against hostile records).
const HARD_LOOKUP_CAP: usize = 100;

/// How serious a diagnostic is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Worth knowing, nothing to fix.
    Info,
    /// Works, but is risky or discouraged.
    Warning,
    /// Broken or dangerous.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// One finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Diagnostic {
    /// Severity.
    pub severity: Severity,
    /// Stable machine-readable code, e.g. `too-many-lookups`.
    pub code: &'static str,
    /// Domain whose record the finding is about.
    pub domain: String,
    /// The term concerned, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub term: Option<String>,
    /// Human-readable explanation.
    pub message: String,
}

/// Overall outcome, named after the SPF results a receiver would see.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// The record can be evaluated without errors.
    Ok,
    /// The domain has no SPF record.
    None,
    /// Receivers return PermError for every message.
    PermError,
    /// A DNS failure prevented a complete check.
    TempError,
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Status::Ok => "ok",
            Status::None => "none",
            Status::PermError => "PermError",
            Status::TempError => "TempError",
        })
    }
}

/// How a record was reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Via {
    /// The domain being checked.
    Root,
    /// An `include:` mechanism.
    Include,
    /// A `redirect=` modifier.
    Redirect,
}

/// The kind of a term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TermKind {
    /// `all`
    All,
    /// `include:`
    Include,
    /// `a`
    A,
    /// `mx`
    Mx,
    /// `ptr`
    Ptr,
    /// `ip4:`
    Ip4,
    /// `ip6:`
    Ip6,
    /// `exists:`
    Exists,
    /// `redirect=`
    Redirect,
    /// `exp=`
    Exp,
    /// Any other modifier.
    Unknown,
}

/// An IP network authorised by a term.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Network {
    /// Network address with host bits cleared.
    pub address: IpAddr,
    /// Prefix length.
    pub prefix: u8,
}

impl Network {
    /// Creates a network, clearing host bits.
    pub fn new(address: IpAddr, prefix: u8) -> Self {
        let address = match address {
            IpAddr::V4(v4) => {
                let prefix = prefix.min(32);
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                IpAddr::V4((u32::from(v4) & mask).into())
            }
            IpAddr::V6(v6) => {
                let prefix = prefix.min(128);
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                IpAddr::V6((u128::from(v6) & mask).into())
            }
        };
        Network { address, prefix }
    }

    /// Whether the network is IPv4.
    pub fn is_ipv4(&self) -> bool {
        self.address.is_ipv4()
    }
}

impl fmt::Display for Network {
    /// Formats the network as an SPF mechanism (`ip4:192.0.2.0/24`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.address {
            IpAddr::V4(addr) if self.prefix == 32 => write!(f, "ip4:{addr}"),
            IpAddr::V4(addr) => write!(f, "ip4:{addr}/{}", self.prefix),
            IpAddr::V6(addr) if self.prefix == 128 => write!(f, "ip6:{addr}"),
            IpAddr::V6(addr) => write!(f, "ip6:{addr}/{}", self.prefix),
        }
    }
}

/// A checked record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Node {
    /// Domain the record was fetched from.
    pub domain: String,
    /// How the record was reached.
    pub via: Via,
    /// The SPF record, if exactly one valid-looking record was found.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// TTL of the TXT answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u32>,
    /// The record's terms (empty when the record is missing or invalid).
    pub terms: Vec<TermNode>,
}

/// A term of a checked record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TermNode {
    /// The term as written.
    pub term: String,
    /// Mechanism or modifier kind.
    pub kind: TermKind,
    /// Qualifier of a mechanism.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub qualifier: Option<Qualifier>,
    /// Running number among DNS-querying terms, if the term queries DNS.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup: Option<usize>,
    /// Whether the term's DNS query was void (NXDOMAIN or no records).
    pub void: bool,
    /// Whether receivers evaluate the term at all (terms after `all`,
    /// ignored redirects and modifiers are not evaluated).
    pub evaluated: bool,
    /// Networks the term authorises (`ip4`, `ip6`, resolved `a` and `mx`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<Network>,
    /// Free-form remarks.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    /// Record reached through `include:` or `redirect=`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child: Option<Box<Node>>,
}

impl TermNode {
    fn new(text: &str, term: &Term) -> Self {
        let (kind, qualifier) = match term {
            Term::Directive {
                qualifier,
                mechanism,
            } => {
                let kind = match mechanism {
                    Mechanism::All => TermKind::All,
                    Mechanism::Include(_) => TermKind::Include,
                    Mechanism::A { .. } => TermKind::A,
                    Mechanism::Mx { .. } => TermKind::Mx,
                    Mechanism::Ptr(_) => TermKind::Ptr,
                    Mechanism::Ip4 { .. } => TermKind::Ip4,
                    Mechanism::Ip6 { .. } => TermKind::Ip6,
                    Mechanism::Exists(_) => TermKind::Exists,
                };
                (kind, Some(*qualifier))
            }
            Term::Modifier(Modifier::Redirect(_)) => (TermKind::Redirect, None),
            Term::Modifier(Modifier::Exp(_)) => (TermKind::Exp, None),
            Term::Modifier(Modifier::Unknown { .. }) => (TermKind::Unknown, None),
        };
        TermNode {
            term: text.to_string(),
            kind,
            qualifier,
            lookup: None,
            void: false,
            evaluated: true,
            networks: Vec::new(),
            notes: Vec::new(),
            child: None,
        }
    }
}

/// The result of [`check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// The checked domain.
    pub domain: String,
    /// Overall outcome.
    pub status: Status,
    /// DNS-querying terms in the worst case.
    pub lookups: usize,
    /// The limit for [`Report::lookups`] (10).
    pub lookup_limit: usize,
    /// Void lookups in the worst case.
    pub void_lookups: usize,
    /// The limit for [`Report::void_lookups`] (2).
    pub void_lookup_limit: usize,
    /// Lowest TTL among the answers used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_ttl: Option<u32>,
    /// Findings in discovery order.
    pub diagnostics: Vec<Diagnostic>,
    /// The record tree.
    pub tree: Node,
}

impl Report {
    /// The most severe diagnostic, if any.
    pub fn max_severity(&self) -> Option<Severity> {
        self.diagnostics.iter().map(|d| d.severity).max()
    }

    /// Diagnostics of exactly the given severity.
    pub fn diagnostics_with(&self, severity: Severity) -> impl Iterator<Item = &Diagnostic> {
        self.diagnostics
            .iter()
            .filter(move |d| d.severity == severity)
    }
}

/// Checks the SPF record of `domain`.
///
/// ```
/// use spf_doctor::check::{check, Status};
/// use spf_doctor::dns::ZoneResolver;
///
/// let zone = ZoneResolver::parse(r#"
///     example.com.     TXT "v=spf1 include:_spf.example.net -all"
///     _spf.example.net TXT "v=spf1 ip4:192.0.2.0/24 ~all"
/// "#).unwrap();
/// let report = check("example.com", &zone);
/// assert_eq!(report.status, Status::Ok);
/// assert_eq!(report.lookups, 1);
/// ```
pub fn check(domain: &str, resolver: &dyn Resolver) -> Report {
    let domain = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut checker = Checker {
        resolver,
        original: domain.clone(),
        lookups: 0,
        voids: 0,
        diagnostics: Vec::new(),
        no_record: false,
        permerror: false,
        temperror: false,
        stack: Vec::new(),
        capped: false,
        min_ttl: None,
    };
    let (tree, _) = checker.check_domain(&domain, Via::Root, true, None);
    let status = if checker.temperror {
        Status::TempError
    } else if checker.no_record {
        Status::None
    } else if checker.permerror {
        Status::PermError
    } else {
        Status::Ok
    };
    if status == Status::Ok && checker.lookups >= LOOKUP_LIMIT - 2 {
        checker.diagnostics.push(Diagnostic {
            severity: Severity::Info,
            code: "near-limit",
            domain: domain.clone(),
            term: None,
            message: format!(
                "{} of {LOOKUP_LIMIT} DNS lookups used; there is little room for another include",
                checker.lookups
            ),
        });
    }
    Report {
        domain,
        status,
        lookups: checker.lookups,
        lookup_limit: LOOKUP_LIMIT,
        void_lookups: checker.voids,
        void_lookup_limit: VOID_LOOKUP_LIMIT,
        min_ttl: checker.min_ttl,
        diagnostics: checker.diagnostics,
        tree,
    }
}

struct Checker<'r> {
    resolver: &'r dyn Resolver,
    original: String,
    lookups: usize,
    voids: usize,
    diagnostics: Vec<Diagnostic>,
    no_record: bool,
    permerror: bool,
    temperror: bool,
    /// Domains on the current include/redirect path (loop detection).
    stack: Vec<String>,
    /// Whether the safety cap was hit.
    capped: bool,
    min_ttl: Option<u32>,
}

impl Checker<'_> {
    fn report(
        &mut self,
        severity: Severity,
        code: &'static str,
        domain: &str,
        term: Option<&str>,
        message: String,
    ) {
        self.diagnostics.push(Diagnostic {
            severity,
            code,
            domain: domain.to_string(),
            term: term.map(str::to_string),
            message,
        });
    }

    fn note_ttl(&mut self, ttl: Option<u32>) {
        if let Some(ttl) = ttl {
            self.min_ttl = Some(self.min_ttl.map_or(ttl, |t| t.min(ttl)));
        }
    }

    /// Fetches and evaluates the record of `domain`. Returns the node and
    /// whether the TXT query was void.
    fn check_domain(
        &mut self,
        domain: &str,
        via: Via,
        top: bool,
        term: Option<&str>,
    ) -> (Node, bool) {
        let mut node = Node {
            domain: domain.to_string(),
            via,
            record: None,
            ttl: None,
            terms: Vec::new(),
        };
        let answer = match self.resolver.txt(domain) {
            Ok(answer) => answer,
            Err(DnsError::NxDomain) => {
                self.missing_record(domain, via, term, "the domain does not exist (NXDOMAIN)");
                return (node, via != Via::Root);
            }
            Err(DnsError::Other(error)) => {
                self.temperror = true;
                self.report(
                    Severity::Error,
                    "dns-error",
                    domain,
                    term,
                    format!("TXT lookup for {domain} failed: {error} (TempError)"),
                );
                return (node, false);
            }
        };
        let void = answer.records.is_empty() && via != Via::Root;
        let records: Vec<String> = answer
            .records
            .iter()
            .map(|strings| strings.concat())
            .filter(|text| record::is_spf_record(text))
            .collect();
        let text = match records.as_slice() {
            [] => {
                self.missing_record(domain, via, term, "no SPF record found");
                return (node, void);
            }
            [single] => single.clone(),
            several => {
                self.permerror = true;
                self.report(
                    Severity::Error,
                    "multiple-records",
                    domain,
                    term,
                    format!(
                        "{domain} publishes {} SPF records; receivers return PermError (RFC 7208, section 4.5): {}",
                        several.len(),
                        several.iter().map(|r| format!("\"{r}\"")).collect::<Vec<_>>().join(", ")
                    ),
                );
                return (node, false);
            }
        };
        node.ttl = answer.ttl;
        self.note_ttl(answer.ttl);
        node.record = Some(text.clone());
        if text.len() > RECOMMENDED_RECORD_LENGTH {
            self.report(
                Severity::Warning,
                "long-record",
                domain,
                None,
                format!(
                    "the record is {} bytes long; keep SPF answers under {RECOMMENDED_RECORD_LENGTH} bytes so they fit in a 512-byte UDP response (RFC 7208, section 3.4)",
                    text.len()
                ),
            );
        }
        let record = match record::parse(&text) {
            Ok(record) => record,
            Err(errors) => {
                self.permerror = true;
                for error in errors {
                    self.report(
                        Severity::Error,
                        "syntax",
                        domain,
                        Some(&error.term),
                        format!("{} (PermError)", error.message),
                    );
                }
                return (node, false);
            }
        };
        self.static_checks(domain, &record, top);

        self.stack.push(domain.to_string());
        let all_index = record.all_index();
        let mut redirect = None;
        for (index, parsed) in record.terms.iter().enumerate() {
            let mut term = TermNode::new(&parsed.text, &parsed.term);
            match &parsed.term {
                Term::Directive { mechanism, .. } => {
                    if all_index.is_some_and(|all| index > all) {
                        term.evaluated = false;
                        term.notes
                            .push("never evaluated: it follows `all`".to_string());
                    } else {
                        self.evaluate(domain, mechanism, &mut term);
                    }
                }
                Term::Modifier(Modifier::Redirect(spec)) => {
                    if all_index.is_some() {
                        term.evaluated = false;
                        term.notes
                            .push("ignored because the record contains `all`".to_string());
                    } else {
                        redirect = Some((node.terms.len(), spec.clone()));
                    }
                }
                Term::Modifier(Modifier::Exp(_)) => {
                    term.evaluated = false;
                    term.notes.push(
                        "explanation text, fetched only after a fail result (not counted)"
                            .to_string(),
                    );
                }
                Term::Modifier(Modifier::Unknown { .. }) => {
                    term.evaluated = false;
                    term.notes
                        .push("unknown modifier, ignored by receivers".to_string());
                }
            }
            node.terms.push(term);
        }
        // `redirect=` is evaluated after all mechanisms (RFC 7208, section 6.1).
        if let Some((index, spec)) = redirect {
            let term = &mut node.terms[index];
            if self.count_lookup(domain, term) {
                if let Some(target) = self.expand(domain, &spec, term) {
                    if !self.is_loop(domain, &target, term) {
                        let (child, void) =
                            self.check_domain(&target, Via::Redirect, top, Some(&term.term));
                        term.void = void;
                        if void {
                            self.void_lookup(domain, &term.term, &target);
                        }
                        term.child = Some(Box::new(child));
                    }
                }
            }
        }
        self.stack.pop();
        (node, false)
    }

    fn missing_record(&mut self, domain: &str, via: Via, term: Option<&str>, detail: &str) {
        match via {
            Via::Root => {
                self.no_record = true;
                self.report(
                    Severity::Error,
                    "no-spf",
                    domain,
                    None,
                    format!("{detail}: {domain} has no SPF record (result `none`)"),
                );
            }
            Via::Include => {
                self.permerror = true;
                self.report(
                    Severity::Error,
                    "include-no-spf",
                    domain,
                    term,
                    format!(
                        "include target {domain}: {detail}; receivers return PermError (RFC 7208, section 5.2)"
                    ),
                );
            }
            Via::Redirect => {
                self.permerror = true;
                self.report(
                    Severity::Error,
                    "redirect-no-spf",
                    domain,
                    term,
                    format!(
                        "redirect target {domain}: {detail}; receivers return PermError (RFC 7208, section 6.1)"
                    ),
                );
            }
        }
    }

    /// Counts a DNS-querying term. Returns `false` when the safety cap stops evaluation.
    fn count_lookup(&mut self, domain: &str, term: &mut TermNode) -> bool {
        if self.lookups >= HARD_LOOKUP_CAP {
            if !self.capped {
                self.capped = true;
                self.report(
                    Severity::Error,
                    "lookup-cap",
                    domain,
                    Some(&term.term),
                    format!("stopped following terms after {HARD_LOOKUP_CAP} lookups"),
                );
            }
            term.notes
                .push("not followed: safety cap reached".to_string());
            return false;
        }
        self.lookups += 1;
        term.lookup = Some(self.lookups);
        if self.lookups == LOOKUP_LIMIT + 1 {
            self.permerror = true;
            self.report(
                Severity::Error,
                "too-many-lookups",
                domain,
                Some(&term.term),
                format!(
                    "this is DNS-querying term number {}; more than {LOOKUP_LIMIT} cause PermError (RFC 7208, section 4.6.4)",
                    self.lookups
                ),
            );
        }
        true
    }

    fn void_lookup(&mut self, domain: &str, term: &str, target: &str) {
        self.voids += 1;
        if self.voids == VOID_LOOKUP_LIMIT + 1 {
            self.permerror = true;
            self.report(
                Severity::Error,
                "too-many-void-lookups",
                domain,
                Some(term),
                format!(
                    "{target} returned no records; more than {VOID_LOOKUP_LIMIT} void lookups cause PermError (RFC 7208, section 4.6.4)"
                ),
            );
        } else {
            self.report(
                Severity::Warning,
                "void-lookup",
                domain,
                Some(term),
                format!(
                    "{target} returned no records (void lookup {} of {VOID_LOOKUP_LIMIT} allowed)",
                    self.voids
                ),
            );
        }
    }

    fn temp_error(&mut self, domain: &str, term: &str, what: &str, error: &str) {
        self.temperror = true;
        self.report(
            Severity::Error,
            "dns-error",
            domain,
            Some(term),
            format!("{what} failed: {error} (TempError)"),
        );
    }

    fn expand(&mut self, domain: &str, spec: &DomainSpec, term: &mut TermNode) -> Option<String> {
        let expanded = spec
            .expand(domain, &self.original)
            .map(|target| target.to_ascii_lowercase());
        if expanded.is_none() {
            term.notes
                .push("uses macros that need the SMTP session; not followed".to_string());
            self.report(
                Severity::Info,
                "macro",
                domain,
                Some(&term.term),
                format!(
                    "`{spec}` depends on the sender or connecting IP and cannot be checked statically"
                ),
            );
        }
        expanded
    }

    fn is_loop(&mut self, domain: &str, target: &str, term: &mut TermNode) -> bool {
        let target = target.to_ascii_lowercase();
        if !self.stack.contains(&target) {
            return false;
        }
        self.permerror = true;
        term.notes
            .push("loop: target is already being evaluated".to_string());
        self.report(
            Severity::Error,
            "loop",
            domain,
            Some(&term.term),
            format!(
                "{target} is already being evaluated ({} -> {target}); receivers end with PermError",
                self.stack.join(" -> ")
            ),
        );
        true
    }

    fn evaluate(&mut self, domain: &str, mechanism: &Mechanism, term: &mut TermNode) {
        match mechanism {
            Mechanism::All => {}
            Mechanism::Ip4 { addr, prefix } => {
                term.networks.push(Network::new(IpAddr::V4(*addr), *prefix));
            }
            Mechanism::Ip6 { addr, prefix } => {
                term.networks.push(Network::new(IpAddr::V6(*addr), *prefix));
            }
            Mechanism::Include(spec) => {
                if !self.count_lookup(domain, term) {
                    return;
                }
                let Some(target) = self.expand(domain, spec, term) else {
                    return;
                };
                if self.is_loop(domain, &target, term) {
                    return;
                }
                let (child, void) =
                    self.check_domain(&target, Via::Include, false, Some(&term.term));
                if void {
                    term.void = true;
                    self.void_lookup(domain, &term.term, &target);
                }
                term.child = Some(Box::new(child));
            }
            Mechanism::A { domain: spec, cidr } => {
                if !self.count_lookup(domain, term) {
                    return;
                }
                let target = match spec {
                    Some(spec) => match self.expand(domain, spec, term) {
                        Some(target) => target,
                        None => return,
                    },
                    None => domain.to_string(),
                };
                if let Some(0) = self.resolve_host(domain, &target, *cidr, term) {
                    term.void = true;
                    self.void_lookup(domain, &term.term, &target);
                }
            }
            Mechanism::Mx { domain: spec, cidr } => {
                if !self.count_lookup(domain, term) {
                    return;
                }
                let target = match spec {
                    Some(spec) => match self.expand(domain, spec, term) {
                        Some(target) => target,
                        None => return,
                    },
                    None => domain.to_string(),
                };
                self.evaluate_mx(domain, &target, *cidr, term);
            }
            Mechanism::Ptr(_) => {
                self.count_lookup(domain, term);
                term.notes
                    .push("needs the connecting IP address; not evaluated statically".to_string());
            }
            Mechanism::Exists(spec) => {
                if !self.count_lookup(domain, term) {
                    return;
                }
                let Some(target) = self.expand(domain, spec, term) else {
                    return;
                };
                match self.resolver.a(&target) {
                    Ok(answer) if !answer.records.is_empty() => {
                        term.notes.push(format!(
                            "{target} exists, so this term matches every sender"
                        ));
                    }
                    Ok(_) | Err(DnsError::NxDomain) => {
                        term.void = true;
                        term.notes.push(format!(
                            "{target} does not exist, so this term never matches"
                        ));
                        self.void_lookup(domain, &term.term, &target);
                    }
                    Err(DnsError::Other(error)) => {
                        self.temp_error(
                            domain,
                            &term.term,
                            &format!("A lookup for {target}"),
                            &error,
                        );
                    }
                }
            }
        }
    }

    fn evaluate_mx(&mut self, domain: &str, target: &str, cidr: DualCidr, term: &mut TermNode) {
        let answer = match self.resolver.mx(target) {
            Ok(answer) => answer,
            Err(DnsError::NxDomain) => {
                term.void = true;
                self.void_lookup(domain, &term.term, target);
                return;
            }
            Err(DnsError::Other(error)) => {
                self.temp_error(
                    domain,
                    &term.term,
                    &format!("MX lookup for {target}"),
                    &error,
                );
                return;
            }
        };
        self.note_ttl(answer.ttl);
        if answer.records.is_empty() {
            term.void = true;
            self.void_lookup(domain, &term.term, target);
            return;
        }
        let mut hosts = answer.records;
        hosts.sort_by(|a, b| (a.preference, &a.exchange).cmp(&(b.preference, &b.exchange)));
        hosts.retain(|mx| mx.exchange != ".");
        if hosts.is_empty() {
            term.notes.push(format!(
                "{target} has a null MX (RFC 7505); matches nothing"
            ));
            return;
        }
        if hosts.len() > MX_LIMIT {
            self.permerror = true;
            self.report(
                Severity::Error,
                "too-many-mx",
                domain,
                Some(&term.term),
                format!(
                    "{target} has {} MX hosts; more than {MX_LIMIT} cause PermError (RFC 7208, section 4.6.4)",
                    hosts.len()
                ),
            );
        }
        let names: Vec<&str> = hosts.iter().map(|mx| mx.exchange.as_str()).collect();
        term.notes
            .push(format!("{} MX host(s): {}", hosts.len(), names.join(", ")));
        for host in &hosts {
            if let Some(0) = self.resolve_host(domain, &host.exchange, cidr, term) {
                term.notes
                    .push(format!("MX host {} has no address", host.exchange));
            }
        }
    }

    /// Resolves A and AAAA records of `host` into networks. Returns the number
    /// of addresses, or `None` after a DNS failure.
    fn resolve_host(
        &mut self,
        domain: &str,
        host: &str,
        cidr: DualCidr,
        term: &mut TermNode,
    ) -> Option<usize> {
        let mut count = 0;
        match self.resolver.a(host) {
            Ok(answer) => {
                self.note_ttl(answer.ttl);
                for addr in &answer.records {
                    term.networks
                        .push(Network::new(IpAddr::V4(*addr), cidr.v4.unwrap_or(32)));
                }
                count += answer.records.len();
            }
            // AAAA cannot exist either.
            Err(DnsError::NxDomain) => return Some(0),
            Err(DnsError::Other(error)) => {
                self.temp_error(domain, &term.term, &format!("A lookup for {host}"), &error);
                return None;
            }
        }
        match self.resolver.aaaa(host) {
            Ok(answer) => {
                self.note_ttl(answer.ttl);
                for addr in &answer.records {
                    term.networks
                        .push(Network::new(IpAddr::V6(*addr), cidr.v6.unwrap_or(128)));
                }
                count += answer.records.len();
            }
            Err(DnsError::NxDomain) => {}
            Err(DnsError::Other(error)) => {
                self.temp_error(
                    domain,
                    &term.term,
                    &format!("AAAA lookup for {host}"),
                    &error,
                );
                return None;
            }
        }
        Some(count)
    }

    /// Checks that do not need DNS.
    fn static_checks(&mut self, domain: &str, record: &Record, top: bool) {
        for parsed in &record.terms {
            let text = parsed.text.as_str();
            let Term::Directive {
                qualifier,
                mechanism,
            } = &parsed.term
            else {
                if let Term::Modifier(Modifier::Unknown { name, .. }) = &parsed.term {
                    self.report(
                        Severity::Info,
                        "unknown-modifier",
                        domain,
                        Some(text),
                        format!("unknown modifier `{name}` is ignored by receivers"),
                    );
                }
                continue;
            };
            let pass = *qualifier == Qualifier::Pass;
            match mechanism {
                Mechanism::Ptr(_) => self.report(
                    Severity::Warning,
                    "ptr",
                    domain,
                    Some(text),
                    "`ptr` is deprecated, slow and unreliable; receivers may skip it (RFC 7208, section 5.5)"
                        .to_string(),
                ),
                Mechanism::All if pass => self.report(
                    Severity::Error,
                    "pass-all",
                    domain,
                    Some(text),
                    "`+all` authorises every host on the Internet to send mail for this domain"
                        .to_string(),
                ),
                Mechanism::All if top && *qualifier == Qualifier::Neutral => self.report(
                    Severity::Warning,
                    "neutral-all",
                    domain,
                    Some(text),
                    "`?all` gives no protection against spoofing; use `~all` or `-all`".to_string(),
                ),
                Mechanism::Ip4 { addr, prefix } => {
                    self.check_network(domain, text, pass, IpAddr::V4(*addr), *prefix);
                }
                Mechanism::Ip6 { addr, prefix } => {
                    self.check_network(domain, text, pass, IpAddr::V6(*addr), *prefix);
                }
                Mechanism::A { cidr, .. } | Mechanism::Mx { cidr, .. } if pass => {
                    let broad_v4 = cidr.v4.is_some_and(|p| p < 16);
                    let broad_v6 = cidr.v6.is_some_and(|p| p < 32);
                    if broad_v4 || broad_v6 {
                        self.report(
                            Severity::Warning,
                            "broad-network",
                            domain,
                            Some(text),
                            "the CIDR length widens every resolved address to a very large network"
                                .to_string(),
                        );
                    }
                }
                _ => {}
            }
        }

        let all_index = record.all_index();
        if let Some(all) = all_index {
            let unreachable: Vec<&str> = record.terms[all + 1..]
                .iter()
                .filter(|t| matches!(t.term, Term::Directive { .. }))
                .map(|t| t.text.as_str())
                .collect();
            if !unreachable.is_empty() {
                self.report(
                    Severity::Warning,
                    "after-all",
                    domain,
                    None,
                    format!(
                        "terms after `all` are never evaluated: {}",
                        unreachable.join(" ")
                    ),
                );
            }
            if let Some(redirect) = record.redirect() {
                self.report(
                    Severity::Warning,
                    "redirect-ignored",
                    domain,
                    Some(&format!("redirect={redirect}")),
                    "`redirect=` is ignored because the record contains `all` (RFC 7208, section 6.1)"
                        .to_string(),
                );
            }
        } else if top && record.redirect().is_none() {
            self.report(
                Severity::Warning,
                "no-all",
                domain,
                None,
                "no `all` mechanism and no `redirect=`: unlisted hosts get `neutral`, as with `?all`"
                    .to_string(),
            );
        }
    }

    fn check_network(&mut self, domain: &str, text: &str, pass: bool, addr: IpAddr, prefix: u8) {
        let network = Network::new(addr, prefix);
        if network.address != addr {
            self.report(
                Severity::Info,
                "host-bits",
                domain,
                Some(text),
                format!("the address has host bits set; receivers treat it as {network}",),
            );
        }
        if !pass {
            return;
        }
        let (bits, threshold) = if addr.is_ipv4() { (32, 16) } else { (128, 32) };
        if prefix == 0 {
            self.report(
                Severity::Error,
                "broad-network",
                domain,
                Some(text),
                "a /0 network authorises every address of its family".to_string(),
            );
        } else if prefix < threshold {
            self.report(
                Severity::Warning,
                "broad-network",
                domain,
                Some(text),
                format!(
                    "a /{prefix} network is very broad (2^{} addresses); list only your senders",
                    bits - u32::from(prefix)
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::ZoneResolver;

    fn run(zone: &str, domain: &str) -> Report {
        let zone = ZoneResolver::parse(zone).expect("valid test zone");
        check(domain, &zone)
    }

    fn codes(report: &Report) -> Vec<&'static str> {
        report.diagnostics.iter().map(|d| d.code).collect()
    }

    #[test]
    fn simple_valid_record() {
        let report = run(
            r#"
            example.com. 300 TXT "v=spf1 ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"
            "#,
            "Example.COM.",
        );
        assert_eq!(report.domain, "example.com");
        assert_eq!(report.status, Status::Ok);
        assert_eq!(report.lookups, 0);
        assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
        assert_eq!(report.min_ttl, Some(300));
        let terms = &report.tree.terms;
        assert_eq!(terms.len(), 3);
        assert_eq!(terms[0].networks[0].to_string(), "ip4:192.0.2.0/24");
        assert_eq!(terms[1].kind, TermKind::Ip6);
        assert_eq!(terms[2].qualifier, Some(Qualifier::Fail));
    }

    #[test]
    fn counts_nested_lookups() {
        let report = run(
            r#"
            example.com.       TXT "v=spf1 include:_spf.example.net a mx ~all"
            example.com.       A   192.0.2.10
            example.com.       MX  10 mx1.example.com.
            example.com.       MX  20 mx2.example.com.
            mx1.example.com.   A   192.0.2.20
            mx2.example.com.   AAAA 2001:db8::25
            _spf.example.net.  TXT "v=spf1 include:a.example.net include:b.example.net -all"
            a.example.net.     TXT "v=spf1 ip4:198.51.100.0/24 -all"
            b.example.net.     TXT "v=spf1 exists:example.net ?all"
            example.net.       A   192.0.2.99
            "#,
            "example.com",
        );
        assert_eq!(report.status, Status::Ok, "{:?}", report.diagnostics);
        assert_eq!(report.lookups, 6);
        let root = &report.tree.terms;
        assert_eq!(root[0].lookup, Some(1));
        let spf = root[0].child.as_ref().expect("include followed");
        assert_eq!(spf.terms[0].lookup, Some(2));
        assert_eq!(spf.terms[1].lookup, Some(3));
        let b = spf.terms[1].child.as_ref().expect("nested include");
        assert_eq!(b.terms[0].lookup, Some(4));
        assert!(b.terms[0].notes[0].contains("matches every sender"));
        assert_eq!(root[1].lookup, Some(5));
        assert_eq!(root[1].networks[0].to_string(), "ip4:192.0.2.10");
        assert_eq!(root[2].lookup, Some(6));
        let mx: Vec<String> = root[2].networks.iter().map(Network::to_string).collect();
        assert_eq!(mx, ["ip4:192.0.2.20", "ip6:2001:db8::25"]);
        // `?all` inside an include is not a problem.
        assert!(!codes(&report).contains(&"neutral-all"));
    }

    #[test]
    fn too_many_lookups() {
        let mut zone = String::from("example.com. TXT \"v=spf1");
        for i in 1..=11 {
            zone.push_str(&format!(" include:s{i}.example"));
        }
        zone.push_str(" -all\"\n");
        for i in 1..=11 {
            zone.push_str(&format!(
                "s{i}.example. TXT \"v=spf1 ip4:192.0.2.{i} -all\"\n"
            ));
        }
        let report = run(&zone, "example.com");
        assert_eq!(report.status, Status::PermError);
        assert_eq!(report.lookups, 11);
        let limit: Vec<&Diagnostic> = report
            .diagnostics
            .iter()
            .filter(|d| d.code == "too-many-lookups")
            .collect();
        assert_eq!(limit.len(), 1);
        assert_eq!(limit[0].term.as_deref(), Some("include:s11.example"));
        assert_eq!(report.max_severity(), Some(Severity::Error));
    }

    #[test]
    fn ten_lookups_is_still_ok() {
        let mut zone = String::from("example.com. TXT \"v=spf1");
        for i in 1..=10 {
            zone.push_str(&format!(" include:s{i}.example.net"));
        }
        zone.push_str(" -all\"\n");
        for i in 1..=10 {
            zone.push_str(&format!(
                "s{i}.example.net. TXT \"v=spf1 ip4:192.0.2.{i} -all\"\n"
            ));
        }
        let report = run(&zone, "example.com");
        assert_eq!(report.status, Status::Ok);
        assert_eq!(report.lookups, 10);
        assert_eq!(codes(&report), ["near-limit"]);
    }

    #[test]
    fn void_lookups() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 a:gone1.example.com mx:gone2.example.com a:empty.example.com -all"
            empty.example.com. TXT "not an address"
            "#,
            "example.com",
        );
        assert_eq!(report.void_lookups, 3);
        assert_eq!(report.status, Status::PermError);
        assert_eq!(
            codes(&report),
            ["void-lookup", "void-lookup", "too-many-void-lookups"]
        );
        assert!(report.tree.terms[0].void);
    }

    #[test]
    fn include_without_spf_record() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 include:retired.example.net include:nospf.example.net -all"
            nospf.example.net. TXT "some other text"
            "#,
            "example.com",
        );
        assert_eq!(report.status, Status::PermError);
        assert_eq!(
            codes(&report),
            ["include-no-spf", "void-lookup", "include-no-spf"]
        );
        assert!(report.tree.terms[0].void);
        assert!(!report.tree.terms[1].void, "TXT records exist, just no SPF");
    }

    #[test]
    fn detects_loops() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 include:a.example.net -all"
            a.example.net. TXT "v=spf1 include:b.example.net -all"
            b.example.net. TXT "v=spf1 include:A.example.net -all"
            "#,
            "example.com",
        );
        assert_eq!(report.status, Status::PermError);
        assert_eq!(codes(&report), ["loop"]);
        assert_eq!(report.lookups, 3);
        assert!(report.diagnostics[0]
            .message
            .contains("example.com -> a.example.net -> b.example.net -> a.example.net"));
    }

    #[test]
    fn self_redirect_is_a_loop() {
        let report = run(
            r#"example.com. TXT "v=spf1 redirect=example.com""#,
            "example.com",
        );
        assert_eq!(codes(&report), ["loop"]);
        assert_eq!(report.status, Status::PermError);
    }

    #[test]
    fn redirect_semantics() {
        let report = run(
            r#"
            example.com.      TXT "v=spf1 mx redirect=_spf.example.com"
            example.com.      MX  10 mail.example.com.
            mail.example.com. A   192.0.2.1
            _spf.example.com. TXT "v=spf1 ip4:198.51.100.0/24 ?all"
            "#,
            "example.com",
        );
        assert_eq!(report.lookups, 2);
        let redirect = &report.tree.terms[1];
        assert_eq!(redirect.kind, TermKind::Redirect);
        assert_eq!(redirect.lookup, Some(2));
        let target = redirect.child.as_ref().expect("redirect followed");
        assert_eq!(target.via, Via::Redirect);
        // The redirect target decides the result, so its `?all` matters.
        assert_eq!(codes(&report), ["neutral-all"]);
        assert_eq!(report.status, Status::Ok);
    }

    #[test]
    fn redirect_is_ignored_with_all() {
        let report = run(
            r#"example.com. TXT "v=spf1 -all redirect=other.example.com ip4:192.0.2.1""#,
            "example.com",
        );
        assert_eq!(report.lookups, 0);
        assert_eq!(codes(&report), ["after-all", "redirect-ignored"]);
        assert!(!report.tree.terms[1].evaluated);
        assert!(!report.tree.terms[2].evaluated);
        assert!(report.tree.terms[1].child.is_none());
    }

    #[test]
    fn redirect_target_without_record() {
        let report = run(
            r#"example.com. TXT "v=spf1 redirect=missing.example.com""#,
            "example.com",
        );
        assert_eq!(report.status, Status::PermError);
        assert_eq!(codes(&report), ["redirect-no-spf", "void-lookup"]);
    }

    #[test]
    fn missing_and_multiple_records() {
        let none = run(r#"example.com. TXT "hello""#, "example.com");
        assert_eq!(none.status, Status::None);
        assert_eq!(codes(&none), ["no-spf"]);
        let nx = run(r#"other.example. TXT "v=spf1 -all""#, "example.com");
        assert_eq!(nx.status, Status::None);
        assert_eq!(nx.void_lookups, 0, "the root query is not a void lookup");

        let multiple = run(
            r#"
            example.com. TXT "v=spf1 -all"
            example.com. TXT "v=spf1 mx -all"
            "#,
            "example.com",
        );
        assert_eq!(multiple.status, Status::PermError);
        assert_eq!(codes(&multiple), ["multiple-records"]);
        assert!(multiple.tree.record.is_none());
    }

    #[test]
    fn concatenates_txt_strings() {
        let report = run(
            r#"example.com. TXT "v=spf1 ip4:192.0.2.1" " -all""#,
            "example.com",
        );
        assert_eq!(
            report.tree.record.as_deref(),
            Some("v=spf1 ip4:192.0.2.1 -all")
        );
        assert_eq!(report.tree.terms.len(), 2);
    }

    #[test]
    fn syntax_errors_are_permerrors() {
        let report = run(
            r#"example.com. TXT "v=spf1 ip4:192.0.2.300 includes:example.net -all""#,
            "example.com",
        );
        assert_eq!(report.status, Status::PermError);
        assert_eq!(codes(&report), ["syntax", "syntax"]);
        assert_eq!(
            report.diagnostics[1].term.as_deref(),
            Some("includes:example.net")
        );
    }

    #[test]
    fn risky_records() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 ptr ip4:10.0.0.0/8 ip4:192.0.2.1/24 ip6:2001:db8::/31 ?ip4:0.0.0.0/0 a/8 foo=bar +all"
            example.com. A 192.0.2.1
            "#,
            "example.com",
        );
        assert_eq!(
            codes(&report),
            [
                "ptr",
                "broad-network",
                "host-bits",
                "broad-network",
                "broad-network",
                "unknown-modifier",
                "pass-all",
            ]
        );
        assert_eq!(report.lookups, 2);
        assert_eq!(report.status, Status::Ok, "risky but not a PermError");
    }

    #[test]
    fn neutral_and_missing_all_only_matter_at_top_level() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 include:_spf.example.net"
            _spf.example.net. TXT "v=spf1 ip4:192.0.2.0/24"
            "#,
            "example.com",
        );
        assert_eq!(codes(&report), ["no-all"]);
        assert_eq!(report.diagnostics[0].domain, "example.com");
    }

    #[test]
    fn macros_are_counted_but_not_followed() {
        let report = run(
            r#"example.com. TXT "v=spf1 exists:%{i}._spf.%{d} include:_%{d2}.example.net -all"
            _example.com.example.net. TXT "v=spf1 -all""#,
            "mail.example.com",
        );
        // Only the root has a record; check from example.com instead.
        assert_eq!(report.status, Status::None);
        let report = run(
            r#"
            example.com. TXT "v=spf1 exists:%{i}._spf.%{d} include:_%{d2}.example.net -all"
            _example.com.example.net. TXT "v=spf1 -all"
            "#,
            "example.com",
        );
        assert_eq!(report.lookups, 2);
        assert_eq!(codes(&report), ["macro"]);
        assert!(
            report.tree.terms[1].child.is_some(),
            "%{{d2}} can be expanded"
        );
    }

    #[test]
    fn mx_limits_and_null_mx() {
        let mut zone = String::from("example.com. TXT \"v=spf1 mx -all\"\n");
        for i in 0..11 {
            zone.push_str(&format!("example.com. MX {i} mx{i}.example.com.\n"));
            zone.push_str(&format!("mx{i}.example.com. A 192.0.2.{i}\n"));
        }
        let report = run(&zone, "example.com");
        assert_eq!(codes(&report), ["too-many-mx"]);
        assert_eq!(report.status, Status::PermError);
        assert_eq!(report.tree.terms[0].networks.len(), 11);

        let null = run(
            r#"
            example.com. TXT "v=spf1 mx -all"
            example.com. MX 0 .
            "#,
            "example.com",
        );
        assert!(null.diagnostics.is_empty(), "{:?}", null.diagnostics);
        assert!(null.tree.terms[0].notes[0].contains("null MX"));
    }

    #[test]
    fn dns_failures_are_temperrors() {
        let report = run(
            r#"
            example.com. TXT "v=spf1 include:broken.example.net -all"
            broken.example.net. SERVFAIL
            "#,
            "example.com",
        );
        assert_eq!(report.status, Status::TempError);
        assert_eq!(codes(&report), ["dns-error"]);
    }

    #[test]
    fn long_records_are_flagged() {
        let ips: Vec<String> = (0..40).map(|i| format!("ip4:198.51.100.{i}")).collect();
        let text = format!("v=spf1 {} -all", ips.join(" "));
        let strings: Vec<String> = text
            .as_bytes()
            .chunks(200)
            .map(|c| format!("\"{}\"", String::from_utf8_lossy(c)))
            .collect();
        let report = run(
            &format!("example.com. TXT {}", strings.join(" ")),
            "example.com",
        );
        assert_eq!(codes(&report), ["long-record"]);
    }

    #[test]
    fn hard_cap_stops_runaway_records() {
        // Every include points to a record that includes two more names.
        let mut zone = String::new();
        for i in 0..400 {
            zone.push_str(&format!(
                "n{i}.example. TXT \"v=spf1 include:n{}.example include:n{}.example -all\"\n",
                2 * i + 1,
                2 * i + 2
            ));
        }
        let report = run(&zone, "n0.example");
        assert!(codes(&report).contains(&"lookup-cap"));
        assert_eq!(report.lookups, HARD_LOOKUP_CAP);
    }

    #[test]
    fn network_normalisation_and_display() {
        let v4 = Network::new("192.0.2.77".parse().unwrap(), 24);
        assert_eq!(v4.to_string(), "ip4:192.0.2.0/24");
        assert_eq!(
            Network::new("192.0.2.77".parse().unwrap(), 32).to_string(),
            "ip4:192.0.2.77"
        );
        assert_eq!(
            Network::new("10.1.2.3".parse().unwrap(), 0).to_string(),
            "ip4:0.0.0.0/0"
        );
        let v6 = Network::new("2001:db8::1".parse().unwrap(), 64);
        assert_eq!(v6.to_string(), "ip6:2001:db8::/64");
        assert_eq!(
            Network::new("2001:db8::1".parse().unwrap(), 128).to_string(),
            "ip6:2001:db8::1"
        );
    }
}
