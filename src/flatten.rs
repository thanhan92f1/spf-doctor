//! Builds a flattened candidate record from a [`Report`].
//!
//! Flattening replaces `include`, `a`, `mx` and `redirect` with the IP
//! networks they currently resolve to, which brings the DNS lookup count
//! down. It also freezes the providers' addresses: the result has to be
//! regenerated whenever a provider changes its networks.

use std::net::IpAddr;

use serde::Serialize;

use crate::check::{Network, Node, Report, Status, TermKind, TermNode};
use crate::record::Qualifier;

/// Longest TXT character-string (RFC 1035, section 3.3).
pub const MAX_STRING_LENGTH: usize = 255;
/// Longest record to publish in one answer
/// (RFC 7208, section 3.4 recommends staying below 450 bytes).
pub const MAX_RECORD_LENGTH: usize = 450;

/// One TXT record to publish.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TxtRecord {
    /// Owner name.
    pub name: String,
    /// Full record text.
    pub text: String,
    /// The text split into character-strings of at most 255 bytes.
    pub strings: Vec<String>,
}

impl TxtRecord {
    fn new(name: String, text: String) -> Self {
        let strings = split_strings(&text);
        TxtRecord {
            name,
            text,
            strings,
        }
    }

    /// The record in zone-file syntax.
    pub fn to_zone_line(&self) -> String {
        let strings: Vec<String> = self
            .strings
            .iter()
            .map(|s| format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
            .collect();
        format!("{}. IN TXT {}", self.name, strings.join(" "))
    }
}

/// A flattened candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Flattened {
    /// The domain the candidate is for.
    pub domain: String,
    /// Records to publish: the main record first, then `_spfN` parts if the
    /// networks do not fit into one record.
    pub records: Vec<TxtRecord>,
    /// DNS lookups of the original record.
    pub lookups_before: usize,
    /// DNS lookups of the candidate.
    pub lookups_after: usize,
    /// Lowest TTL seen while resolving; regenerate well within this interval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_ttl: Option<u32>,
    /// Caveats that need a human decision.
    pub warnings: Vec<String>,
}

enum Item {
    /// Networks with a pass qualifier; order among them does not matter.
    Pass(Vec<Network>),
    /// A term copied verbatim.
    Raw(String),
}

/// Flattens the checked record.
///
/// # Errors
///
/// Fails when the report has no evaluable root record (no record, multiple
/// records, syntax errors or DNS failures).
pub fn flatten(report: &Report) -> Result<Flattened, String> {
    match report.status {
        Status::None => return Err(format!("{} has no SPF record to flatten", report.domain)),
        Status::TempError => {
            return Err("DNS failures prevented a complete check; cannot flatten".to_string())
        }
        Status::Ok | Status::PermError => {}
    }
    let broken = report
        .diagnostics
        .iter()
        .any(|d| matches!(d.code, "syntax" | "multiple-records"));
    if report.tree.record.is_none() || broken {
        return Err(format!(
            "the SPF record of {} cannot be evaluated (see the errors above)",
            report.domain
        ));
    }

    let mut flattener = Flattener::default();
    flattener.collect(&report.tree, true);
    let mut warnings = flattener.warnings;

    // Aggregate consecutive pass networks; keep everything else in place.
    let mut items: Vec<Item> = Vec::new();
    for item in flattener.items {
        match (items.last_mut(), item) {
            (Some(Item::Pass(current)), Item::Pass(more)) => current.extend(more),
            (_, item) => items.push(item),
        }
    }
    for item in &mut items {
        if let Item::Pass(networks) = item {
            *networks = aggregate(std::mem::take(networks));
        }
    }

    let all = flattener.all.map(|qualifier| match qualifier {
        Qualifier::Pass => "+all".to_string(),
        other => format!("{}all", other.symbol()),
    });
    let raw_lookups = flattener.raw_lookups;

    let mut terms: Vec<String> = Vec::new();
    for item in &items {
        match item {
            Item::Pass(networks) => terms.extend(networks.iter().map(Network::to_string)),
            Item::Raw(text) => terms.push(text.clone()),
        }
    }
    let mut single = String::from("v=spf1");
    for term in terms.iter().chain(all.iter()) {
        single.push(' ');
        single.push_str(term);
    }

    let mut records = Vec::new();
    let mut lookups_after = raw_lookups;
    if single.len() <= MAX_RECORD_LENGTH {
        records.push(TxtRecord::new(report.domain.clone(), single));
    } else {
        // Move the pass networks into `_spfN` records that the main record includes.
        let networks: Vec<String> = items
            .iter()
            .filter_map(|item| match item {
                Item::Pass(networks) => Some(networks.iter().map(Network::to_string)),
                Item::Raw(_) => None,
            })
            .flatten()
            .collect();
        let mut parts: Vec<String> = Vec::new();
        let mut current = String::from("v=spf1");
        for network in networks {
            if current.len() + 1 + network.len() > MAX_RECORD_LENGTH {
                parts.push(std::mem::replace(&mut current, String::from("v=spf1")));
            }
            current.push(' ');
            current.push_str(&network);
        }
        if current != "v=spf1" {
            parts.push(current);
        }
        let part_names: Vec<String> = (1..=parts.len())
            .map(|i| format!("_spf{i}.{}", report.domain))
            .collect();
        let mut main = String::from("v=spf1");
        let mut includes_placed = false;
        for item in &items {
            match item {
                Item::Pass(_) if !includes_placed => {
                    for name in &part_names {
                        main.push_str(" include:");
                        main.push_str(name);
                    }
                    includes_placed = true;
                }
                Item::Pass(_) => {}
                Item::Raw(text) => {
                    main.push(' ');
                    main.push_str(text);
                }
            }
        }
        if let Some(all) = &all {
            main.push(' ');
            main.push_str(all);
        }
        lookups_after += parts.len();
        if items.iter().filter(|i| matches!(i, Item::Pass(_))).count() > 1 {
            warnings.push(
                "networks from several positions were moved into the _spfN records; check that the order of the remaining terms still expresses your policy"
                    .to_string(),
            );
        }
        if main.len() > MAX_RECORD_LENGTH {
            warnings.push(format!(
                "the main record is still {} bytes long; shorten it by hand",
                main.len()
            ));
        }
        records.push(TxtRecord::new(report.domain.clone(), main));
        for (name, text) in part_names.into_iter().zip(parts) {
            records.push(TxtRecord::new(name, text));
        }
    }

    if lookups_after > crate::check::LOOKUP_LIMIT {
        warnings.push(format!(
            "the candidate still needs {lookups_after} DNS lookups; remove or replace terms that cannot be flattened"
        ));
    }
    warnings.push(match report.min_ttl {
        Some(ttl) => format!(
            "flattening freezes the providers' current addresses; regenerate the record regularly (the lowest TTL seen was {ttl} s) or mail from new provider IPs will fail SPF"
        ),
        None => "flattening freezes the providers' current addresses; regenerate the record regularly or mail from new provider IPs will fail SPF".to_string(),
    });

    Ok(Flattened {
        domain: report.domain.clone(),
        records,
        lookups_before: report.lookups,
        lookups_after,
        min_ttl: report.min_ttl,
        warnings,
    })
}

#[derive(Default)]
struct Flattener {
    items: Vec<Item>,
    all: Option<Qualifier>,
    raw_lookups: usize,
    warnings: Vec<String>,
}

impl Flattener {
    /// Collects the terms of `node`. `top` is true for the checked record and
    /// its redirect targets, false inside includes (where only pass terms
    /// can make the include match).
    fn collect(&mut self, node: &Node, top: bool) {
        for term in node.terms.iter().filter(|t| t.evaluated) {
            let qualifier = term.qualifier.unwrap_or(Qualifier::Pass);
            match term.kind {
                TermKind::Ip4 | TermKind::Ip6 | TermKind::A | TermKind::Mx => {
                    if term.notes.iter().any(|n| n.contains("macros")) {
                        self.keep(term, top);
                    } else if term.networks.is_empty() {
                        self.warnings.push(format!(
                            "`{}` currently resolves to no address and was dropped",
                            term.term
                        ));
                    } else if qualifier == Qualifier::Pass {
                        self.items.push(Item::Pass(term.networks.clone()));
                    } else if top {
                        for network in &term.networks {
                            self.items
                                .push(Item::Raw(format!("{}{network}", qualifier.symbol())));
                        }
                    } else {
                        self.warn_non_pass(node, term);
                    }
                }
                TermKind::Include => match &term.child {
                    Some(child) if child.record.is_some() && qualifier == Qualifier::Pass => {
                        self.collect(child, false);
                    }
                    _ => self.keep(term, top),
                },
                TermKind::Redirect => match &term.child {
                    Some(child) if child.record.is_some() && top => self.collect(child, true),
                    _ => self.keep(term, top),
                },
                TermKind::All => {
                    if top {
                        self.all = Some(qualifier);
                    }
                }
                TermKind::Ptr | TermKind::Exists => self.keep(term, top),
                TermKind::Exp | TermKind::Unknown => {}
            }
        }
    }

    /// Copies a term that cannot be flattened.
    fn keep(&mut self, term: &TermNode, top: bool) {
        if !top && term.qualifier != Some(Qualifier::Pass) {
            self.warnings.push(format!(
                "`{}` inside an include cannot be flattened and was dropped",
                term.term
            ));
            return;
        }
        if term.lookup.is_some() {
            self.raw_lookups += 1;
        }
        self.warnings.push(format!(
            "`{}` cannot be flattened and was kept as is",
            term.term
        ));
        self.items.push(Item::Raw(term.term.clone()));
    }

    fn warn_non_pass(&mut self, node: &Node, term: &TermNode) {
        self.warnings.push(format!(
            "`{}` in {} uses a non-pass qualifier inside an include; it was left out, so the flattened record may authorise slightly more than the original",
            term.term, node.domain
        ));
    }
}

/// Removes duplicates and networks covered by others, then merges sibling
/// networks (two adjacent /25s become one /24).
pub fn aggregate(mut networks: Vec<Network>) -> Vec<Network> {
    loop {
        networks.sort_by_key(|n| (!n.is_ipv4(), sort_key(n), n.prefix));
        let mut result: Vec<Network> = Vec::with_capacity(networks.len());
        for network in networks.drain(..) {
            if result.iter().any(|kept| covers(kept, &network)) {
                continue;
            }
            result.push(network);
        }
        let mut merged = false;
        let mut output: Vec<Network> = Vec::with_capacity(result.len());
        let mut index = 0;
        while index < result.len() {
            if index + 1 < result.len() {
                if let Some(parent) = merge(&result[index], &result[index + 1]) {
                    output.push(parent);
                    index += 2;
                    merged = true;
                    continue;
                }
            }
            output.push(result[index]);
            index += 1;
        }
        networks = output;
        if !merged {
            return networks;
        }
    }
}

fn sort_key(network: &Network) -> u128 {
    match network.address {
        IpAddr::V4(v4) => u128::from(u32::from(v4)),
        IpAddr::V6(v6) => u128::from(v6),
    }
}

fn bits(network: &Network) -> u8 {
    if network.is_ipv4() {
        32
    } else {
        128
    }
}

/// Whether `outer` contains `inner`.
fn covers(outer: &Network, inner: &Network) -> bool {
    if outer.is_ipv4() != inner.is_ipv4() || outer.prefix > inner.prefix {
        return false;
    }
    let shift = u32::from(bits(outer) - outer.prefix);
    let outer_key = sort_key(outer);
    let inner_key = sort_key(inner);
    if shift >= 128 {
        return true;
    }
    outer_key >> shift == inner_key >> shift
}

/// Merges two sibling networks of the same size into their parent.
fn merge(a: &Network, b: &Network) -> Option<Network> {
    if a.is_ipv4() != b.is_ipv4() || a.prefix != b.prefix || a.prefix == 0 {
        return None;
    }
    let parent = Network::new(a.address, a.prefix - 1);
    (parent == Network::new(b.address, a.prefix - 1) && a != b).then_some(parent)
}

/// Splits text into TXT character-strings of at most 255 bytes, preferring
/// to break after a space so each string stays readable.
fn split_strings(text: &str) -> Vec<String> {
    let mut strings = Vec::new();
    let mut rest = text;
    while rest.len() > MAX_STRING_LENGTH {
        let window = &rest[..MAX_STRING_LENGTH];
        let cut = window.rfind(' ').map_or(MAX_STRING_LENGTH, |i| i + 1);
        strings.push(rest[..cut].to_string());
        rest = &rest[cut..];
    }
    strings.push(rest.to_string());
    strings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::dns::ZoneResolver;

    fn net(text: &str) -> Network {
        let (addr, prefix) = text.split_once('/').unwrap();
        Network::new(addr.parse().unwrap(), prefix.parse().unwrap())
    }

    fn strings(networks: &[Network]) -> Vec<String> {
        networks.iter().map(Network::to_string).collect()
    }

    fn flatten_zone(zone: &str, domain: &str) -> Flattened {
        let zone = ZoneResolver::parse(zone).expect("valid zone");
        flatten(&check(domain, &zone)).expect("flattenable")
    }

    #[test]
    fn aggregates_networks() {
        let input = vec![
            net("192.0.2.0/25"),
            net("192.0.2.128/25"),
            net("192.0.2.10/32"),
            net("198.51.100.0/24"),
            net("198.51.100.0/24"),
            net("2001:db8::/33"),
            net("2001:db8:8000::/33"),
            net("2001:db8::1/128"),
            net("203.0.113.0/24"),
            net("203.0.113.4/30"),
        ];
        assert_eq!(
            strings(&aggregate(input)),
            [
                "ip4:192.0.2.0/24",
                "ip4:198.51.100.0/24",
                "ip4:203.0.113.0/24",
                "ip6:2001:db8::/32"
            ]
        );
        // Non-siblings stay separate; merging cascades.
        let input = vec![
            net("192.0.2.64/26"),
            net("192.0.2.128/26"),
            net("10.0.0.0/26"),
            net("10.0.0.64/26"),
            net("10.0.0.128/25"),
        ];
        assert_eq!(
            strings(&aggregate(input)),
            ["ip4:10.0.0.0/24", "ip4:192.0.2.64/26", "ip4:192.0.2.128/26"]
        );
        assert!(aggregate(Vec::new()).is_empty());
        assert_eq!(
            strings(&aggregate(vec![net("0.0.0.0/0"), net("192.0.2.0/24")])),
            ["ip4:0.0.0.0/0"]
        );
    }

    #[test]
    fn splits_long_text_into_strings() {
        assert_eq!(split_strings("v=spf1 -all"), ["v=spf1 -all"]);
        let terms: Vec<String> = (0..30).map(|i| format!("ip4:198.51.100.{i}")).collect();
        let text = format!("v=spf1 {}", terms.join(" "));
        let parts = split_strings(&text);
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|p| p.len() <= MAX_STRING_LENGTH));
        assert_eq!(parts.concat(), text);
        assert!(parts[0].ends_with(' '));
        let unbroken = "x".repeat(600);
        let parts = split_strings(&unbroken);
        assert_eq!(
            parts.iter().map(String::len).collect::<Vec<_>>(),
            [255, 255, 90]
        );
    }

    #[test]
    fn flattens_includes_a_and_mx() {
        let flat = flatten_zone(
            r#"
            example.com.      300 TXT "v=spf1 include:_spf.example.net a mx -ip4:192.0.2.66 ~all"
            example.com.      300 A   192.0.2.10
            example.com.      300 MX  10 mail.example.com.
            mail.example.com. 120 A   192.0.2.25
            _spf.example.net. 600 TXT "v=spf1 ip4:198.51.100.0/25 ip4:198.51.100.128/25 ip6:2001:db8::/32 -ip4:203.0.113.9 ?all"
            "#,
            "example.com",
        );
        assert_eq!(flat.lookups_before, 3);
        assert_eq!(flat.lookups_after, 0);
        assert_eq!(flat.min_ttl, Some(120));
        assert_eq!(flat.records.len(), 1);
        assert_eq!(
            flat.records[0].text,
            "v=spf1 ip4:192.0.2.10 ip4:192.0.2.25 ip4:198.51.100.0/24 ip6:2001:db8::/32 -ip4:192.0.2.66 ~all"
        );
        assert_eq!(
            flat.records[0].to_zone_line(),
            format!("example.com. IN TXT \"{}\"", flat.records[0].text)
        );
        assert!(flat.warnings.iter().any(|w| w.contains("-ip4:203.0.113.9")));
        assert!(flat
            .warnings
            .last()
            .unwrap()
            .contains("lowest TTL seen was 120 s"));
    }

    #[test]
    fn keeps_terms_that_cannot_be_flattened() {
        let flat = flatten_zone(
            r#"
            example.com. TXT "v=spf1 exists:%{i}.rbl.example.net ptr include:_spf.example.net redirect=_r.example.com"
            _spf.example.net. TXT "v=spf1 ip4:198.51.100.1"
            _r.example.com. TXT "v=spf1 ip4:192.0.2.0/24 -all"
            "#,
            "example.com",
        );
        assert_eq!(flat.lookups_before, 4);
        assert_eq!(flat.lookups_after, 2);
        assert_eq!(
            flat.records[0].text,
            "v=spf1 exists:%{i}.rbl.example.net ptr ip4:192.0.2.0/24 ip4:198.51.100.1 -all"
        );
        let kept: Vec<&String> = flat
            .warnings
            .iter()
            .filter(|w| w.contains("kept as is"))
            .collect();
        assert_eq!(kept.len(), 2);
    }

    #[test]
    fn splits_into_include_records_when_too_long() {
        let mut zone = String::from(
            "example.com. TXT \"v=spf1 include:a.example.net include:b.example.net -all\"\n",
        );
        for (name, base) in [("a", 1), ("b", 2)] {
            let ips: Vec<String> = (0..20)
                .map(|i| format!("ip4:198.{base}.{}.1", i * 2))
                .collect();
            let text = format!("v=spf1 {} -all", ips.join(" "));
            let strings: Vec<String> = split_strings(&text)
                .iter()
                .map(|s| format!("\"{s}\""))
                .collect();
            zone.push_str(&format!("{name}.example.net. TXT {}\n", strings.join(" ")));
        }
        let flat = flatten_zone(&zone, "example.com");
        assert_eq!(flat.records.len(), 3, "{:#?}", flat.records);
        assert_eq!(
            flat.records[0].text,
            "v=spf1 include:_spf1.example.com include:_spf2.example.com -all"
        );
        assert_eq!(flat.records[1].name, "_spf1.example.com");
        assert!(flat
            .records
            .iter()
            .all(|r| r.text.len() <= MAX_RECORD_LENGTH));
        assert_eq!(flat.lookups_after, 2);
        let networks: usize = flat.records[1..]
            .iter()
            .map(|r| r.text.matches("ip4:").count())
            .sum();
        assert_eq!(networks, 40);
    }

    #[test]
    fn refuses_unusable_reports() {
        let zone = ZoneResolver::parse(
            r#"
            none.example. TXT "hello"
            bad.example. TXT "v=spf1 bogus"
            fail.example. SERVFAIL
            "#,
        )
        .unwrap();
        assert!(flatten(&check("none.example", &zone)).is_err());
        assert!(flatten(&check("bad.example", &zone)).is_err());
        assert!(flatten(&check("fail.example", &zone)).is_err());
    }
}
