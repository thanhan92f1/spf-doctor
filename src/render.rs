//! Human-readable output.

use std::fmt::Write as _;

use crate::check::{Node, Report, Severity, Status, TermNode};
use crate::flatten::Flattened;

/// Renders the report as a summary, the record tree and the diagnostics.
pub fn report(report: &Report) -> String {
    let mut out = String::new();
    let verdict = match report.status {
        Status::Ok => "ok",
        Status::None => "no SPF record",
        Status::PermError => "PermError",
        Status::TempError => "TempError (DNS failure, check incomplete)",
    };
    let _ = writeln!(out, "{}: {verdict}", report.domain);
    let _ = write!(
        out,
        "  DNS lookups: {}/{}   void lookups: {}/{}",
        report.lookups, report.lookup_limit, report.void_lookups, report.void_lookup_limit
    );
    if let Some(ttl) = report.min_ttl {
        let _ = write!(out, "   lowest TTL: {ttl}s");
    }
    out.push_str("\n\n");
    write_node(&mut out, &report.tree, "");

    for severity in [Severity::Error, Severity::Warning, Severity::Info] {
        let mut diagnostics = report.diagnostics_with(severity).peekable();
        if diagnostics.peek().is_none() {
            continue;
        }
        out.push('\n');
        for d in diagnostics {
            let _ = write!(out, "{severity}[{}] {}", d.code, d.domain);
            if let Some(term) = &d.term {
                let _ = write!(out, " `{term}`");
            }
            let _ = writeln!(out, ": {}", d.message);
        }
    }
    out
}

fn write_node(out: &mut String, node: &Node, indent: &str) {
    match &node.record {
        Some(record) => {
            let _ = writeln!(out, "{}  \"{record}\"", node.domain);
        }
        None => {
            let _ = writeln!(out, "{}  (no usable SPF record)", node.domain);
        }
    }
    let count = node.terms.len();
    for (index, term) in node.terms.iter().enumerate() {
        let last = index + 1 == count;
        let (branch, child_indent) = if last {
            ("└─ ", "   ")
        } else {
            ("├─ ", "│  ")
        };
        let _ = write!(out, "{indent}{branch}");
        term_line(out, term);
        let deeper = format!("{indent}{child_indent}");
        for note in &term.notes {
            let _ = writeln!(out, "{deeper}  · {note}");
        }
        if let Some(child) = &term.child {
            let _ = write!(out, "{deeper}└─ ");
            write_node(out, child, &format!("{deeper}   "));
        }
    }
}

fn term_line(out: &mut String, term: &TermNode) {
    if let Some(number) = term.lookup {
        let _ = write!(out, "[{number}] ");
    }
    out.push_str(&term.term);
    let mut flags = Vec::new();
    if term.void {
        flags.push("void".to_string());
    }
    if !term.evaluated {
        flags.push("not evaluated".to_string());
    }
    let addresses = term.networks.len();
    if addresses > 0 && term.child.is_none() && term.lookup.is_some() {
        flags.push(format!(
            "{addresses} network{}",
            if addresses == 1 { "" } else { "s" }
        ));
    }
    if !flags.is_empty() {
        let _ = write!(out, "  ({})", flags.join(", "));
    }
    out.push('\n');
}

/// Renders a flattened candidate as commented zone-file lines.
pub fn flattened(flat: &Flattened) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "; Flattened SPF candidate for {}", flat.domain);
    let _ = writeln!(
        out,
        "; DNS lookups: {} -> {}",
        flat.lookups_before, flat.lookups_after
    );
    for warning in &flat.warnings {
        let _ = writeln!(out, "; WARNING: {warning}");
    }
    for record in &flat.records {
        let _ = writeln!(out, "{}", record.to_zone_line());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::check;
    use crate::dns::ZoneResolver;
    use crate::flatten::flatten;

    const ZONE: &str = r#"
        example.com.      300 TXT "v=spf1 include:_spf.example.net mx a:gone.example.com ~all"
        example.com.      300 MX  10 mail.example.com.
        mail.example.com. 300 A   192.0.2.25
        _spf.example.net. 600 TXT "v=spf1 ip4:198.51.100.0/24 -all"
    "#;

    #[test]
    fn renders_tree_and_diagnostics() {
        let zone = ZoneResolver::parse(ZONE).unwrap();
        let text = report(&check("example.com", &zone));
        let expected = "\
example.com: ok
  DNS lookups: 3/10   void lookups: 1/2   lowest TTL: 300s

example.com  \"v=spf1 include:_spf.example.net mx a:gone.example.com ~all\"
├─ [1] include:_spf.example.net
│  └─ _spf.example.net  \"v=spf1 ip4:198.51.100.0/24 -all\"
│     ├─ ip4:198.51.100.0/24
│     └─ -all
├─ [2] mx  (1 network)
│    · 1 MX host(s): mail.example.com
├─ [3] a:gone.example.com  (void)
└─ ~all

warning[void-lookup] example.com `a:gone.example.com`: gone.example.com returned no records (void lookup 1 of 2 allowed)
";
        assert_eq!(text, expected);
    }

    #[test]
    fn renders_flattened_candidate() {
        let zone = ZoneResolver::parse(ZONE).unwrap();
        let flat = flatten(&check("example.com", &zone)).unwrap();
        let text = flattened(&flat);
        assert!(
            text.starts_with("; Flattened SPF candidate for example.com\n; DNS lookups: 3 -> 0\n")
        );
        assert!(text
            .contains("example.com. IN TXT \"v=spf1 ip4:192.0.2.25 ip4:198.51.100.0/24 ~all\"\n"));
    }
}
