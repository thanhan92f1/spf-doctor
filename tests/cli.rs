//! End-to-end tests of the `spf-doctor` binary against an offline zone file.

use std::path::Path;
use std::process::{Command, Output};

use serde_json::Value;

const ZONE: &str = "tests/zones/example.zone";

fn spf_doctor(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_spf-doctor"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .expect("failed to run spf-doctor")
}

fn check(domain: &str, extra: &[&str]) -> Output {
    let mut args = vec!["--zone", ZONE, domain];
    args.extend_from_slice(extra);
    spf_doctor(&args)
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("UTF-8 stdout")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("UTF-8 stderr")
}

fn json(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).expect("valid JSON on stdout")
}

#[test]
fn healthy_record_matches_expected_output() {
    let output = check("good.example", &[]);
    assert_eq!(output.status.code(), Some(0), "{}", stderr(&output));
    let expected_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/expected/good.txt");
    let expected = std::fs::read_to_string(expected_path)
        .expect("expected output")
        .replace("\r\n", "\n");
    assert_eq!(stdout(&output), expected);
}

#[test]
fn json_report() {
    let output = check("good.example", &["--json"]);
    assert_eq!(output.status.code(), Some(0));
    let report = json(&output);
    assert_eq!(report["domain"], "good.example");
    assert_eq!(report["status"], "ok");
    assert_eq!(report["lookups"], 2);
    assert_eq!(report["lookup_limit"], 10);
    assert_eq!(report["void_lookups"], 0);
    assert_eq!(report["min_ttl"], 300);
    assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(0));
    let include = &report["tree"]["terms"][0];
    assert_eq!(include["kind"], "include");
    assert_eq!(include["lookup"], 1);
    assert_eq!(include["child"]["domain"], "_spf.provider.example");
    assert_eq!(include["child"]["via"], "include");
    assert_eq!(
        report["tree"]["terms"][1]["networks"][0]["address"],
        "192.0.2.25"
    );
    assert!(report.get("flattened").is_none());
}

#[test]
fn too_many_lookups_fails() {
    let output = check("toomany.example", &[]);
    assert_eq!(output.status.code(), Some(1));
    let text = stdout(&output);
    assert!(
        text.starts_with("toomany.example: PermError\n  DNS lookups: 11/10"),
        "{text}"
    );
    assert!(text.contains("error[too-many-lookups] toomany.example `include:p4.provider.example`"));
    assert!(text.contains("[9] include:p3a.provider.example"));
}

#[test]
fn flatten_candidate() {
    let output = check("toomany.example", &["--flatten"]);
    assert_eq!(
        output.status.code(),
        Some(1),
        "the report itself still has errors"
    );
    let text = stdout(&output);
    assert!(
        text.contains("; Flattened SPF candidate for toomany.example\n; DNS lookups: 11 -> 0\n")
    );
    assert!(text.contains(
        "toomany.example. IN TXT \"v=spf1 ip4:192.0.2.50 ip4:198.51.100.0/24 ip4:203.0.113.0/25 ip6:2001:db8:200::/48 -all\"\n"
    ), "{text}");
    assert!(text.contains("; WARNING: flattening freezes"));

    let output = check("toomany.example", &["--flatten", "--json"]);
    let value = json(&output);
    assert_eq!(value["flattened"]["lookups_before"], 11);
    assert_eq!(value["flattened"]["lookups_after"], 0);
    assert_eq!(value["flattened"]["records"][0]["name"], "toomany.example");

    let output = check("none.example", &["--flatten", "--json"]);
    let value = json(&output);
    assert!(value["flattened"]["error"]
        .as_str()
        .unwrap()
        .contains("no SPF record"));
}

#[test]
fn warnings_and_strict_mode() {
    let output = check("warn.example", &[]);
    assert_eq!(output.status.code(), Some(0));
    let text = stdout(&output);
    assert!(text.contains("warning[ptr]"));
    assert!(text.contains("warning[neutral-all]"));
    let strict = check("warn.example", &["--strict"]);
    assert_eq!(strict.status.code(), Some(4));
}

#[test]
fn error_cases_exit_with_one() {
    let cases = [
        ("void.example", "error[too-many-void-lookups]"),
        ("loop.example", "error[loop]"),
        ("multi.example", "error[multiple-records]"),
        ("none.example", "error[no-spf]"),
    ];
    for (domain, needle) in cases {
        let output = check(domain, &[]);
        assert_eq!(output.status.code(), Some(1), "{domain}");
        assert!(
            stdout(&output).contains(needle),
            "{domain}: {}",
            stdout(&output)
        );
    }
    let report = json(&check("none.example", &["--json"]));
    assert_eq!(report["status"], "none");
}

#[test]
fn dns_failure_exits_with_three() {
    let output = check("broken.example", &[]);
    assert_eq!(output.status.code(), Some(3));
    assert!(stdout(&output).contains("TempError"));
}

#[test]
fn usage_errors() {
    let missing = spf_doctor(&["--zone", "tests/zones/missing.zone", "good.example"]);
    assert_eq!(missing.status.code(), Some(2));
    assert!(stderr(&missing).contains("cannot read tests/zones/missing.zone"));

    let conflict = spf_doctor(&["--zone", ZONE, "--server", "192.0.2.53", "good.example"]);
    assert_eq!(conflict.status.code(), Some(2));

    let bad_domain = spf_doctor(&["--zone", ZONE, "bad domain"]);
    assert_eq!(bad_domain.status.code(), Some(2));

    let no_domain = spf_doctor(&[]);
    assert_eq!(no_domain.status.code(), Some(2));
}

#[test]
fn invalid_zone_file_reports_line() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let path = dir.join("invalid.zone");
    std::fs::write(
        &path,
        "ok.example. TXT \"v=spf1 -all\"\nbad.example. CNAME x.example.\n",
    )
    .expect("write zone");
    let output = spf_doctor(&["--zone", path.to_str().unwrap(), "ok.example"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("line 2: unsupported record type `CNAME`"));
}
