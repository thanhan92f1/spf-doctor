use std::fs;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use spf_doctor::check::{check, Report, Severity, Status};
use spf_doctor::dns::{Resolver, ZoneResolver};
use spf_doctor::{flatten, render};

/// Errors were found (PermError conditions, missing record, `+all`, ...).
const EXIT_PROBLEMS: u8 = 1;
/// Invalid command line or unreadable zone file.
const EXIT_USAGE: u8 = 2;
/// A DNS failure prevented a complete check (TempError).
const EXIT_DNS: u8 = 3;
/// Warnings were found and --strict was given.
const EXIT_WARNINGS: u8 = 4;

/// Check SPF records: DNS lookup limits, void lookups, syntax and risky terms.
#[derive(Parser)]
#[command(name = "spf-doctor", version, about, long_about = None)]
struct Cli {
    /// Domain whose SPF record to check.
    domain: String,

    /// Print the report as JSON.
    #[arg(long)]
    json: bool,

    /// Also print a flattened candidate record.
    #[arg(long)]
    flatten: bool,

    /// Answer DNS queries from this zone file instead of the network
    /// (offline mode, e.g. to test a record before publishing it).
    #[arg(long, value_name = "FILE")]
    zone: Option<PathBuf>,

    /// Query this DNS server instead of the system resolver (repeatable).
    #[arg(long = "server", value_name = "IP", conflicts_with = "zone")]
    servers: Vec<IpAddr>,

    /// Exit with status 4 when there are warnings but no errors.
    #[arg(long)]
    strict: bool,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(&cli) {
        Ok(code) => code,
        Err((code, message)) => {
            eprintln!("error: {message}");
            ExitCode::from(code)
        }
    }
}

fn run(cli: &Cli) -> Result<ExitCode, (u8, String)> {
    let domain = cli.domain.trim();
    if domain.is_empty() || domain.contains(char::is_whitespace) {
        return Err((EXIT_USAGE, format!("invalid domain `{}`", cli.domain)));
    }
    let resolver: Box<dyn Resolver> = match &cli.zone {
        Some(path) => {
            let text = fs::read_to_string(path)
                .map_err(|e| (EXIT_USAGE, format!("cannot read {}: {e}", path.display())))?;
            let zone = ZoneResolver::parse(&text)
                .map_err(|e| (EXIT_USAGE, format!("{}: {e}", path.display())))?;
            Box::new(zone)
        }
        None => system_resolver(&cli.servers)?,
    };

    let report = check(domain, resolver.as_ref());
    let flattened = cli.flatten.then(|| flatten::flatten(&report));

    if cli.json {
        let json_error = |e: serde_json::Error| (EXIT_PROBLEMS, format!("cannot encode JSON: {e}"));
        let mut value = serde_json::to_value(&report).map_err(json_error)?;
        if let Some(result) = &flattened {
            value["flattened"] = match result {
                Ok(flat) => serde_json::to_value(flat).map_err(json_error)?,
                Err(message) => serde_json::json!({ "error": message }),
            };
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&value).map_err(json_error)?
        );
    } else {
        print!("{}", render::report(&report));
        match &flattened {
            Some(Ok(flat)) => print!("\n{}", render::flattened(flat)),
            Some(Err(message)) => eprintln!("error: cannot flatten: {message}"),
            None => {}
        }
    }
    Ok(exit_code(&report, cli.strict))
}

fn exit_code(report: &Report, strict: bool) -> ExitCode {
    if report.status == Status::TempError {
        return ExitCode::from(EXIT_DNS);
    }
    match report.max_severity() {
        Some(Severity::Error) => ExitCode::from(EXIT_PROBLEMS),
        Some(Severity::Warning) if strict => ExitCode::from(EXIT_WARNINGS),
        _ => ExitCode::SUCCESS,
    }
}

#[cfg(feature = "hickory")]
fn system_resolver(servers: &[IpAddr]) -> Result<Box<dyn Resolver>, (u8, String)> {
    match spf_doctor::dns::SystemResolver::new(servers) {
        Ok(resolver) => Ok(Box::new(resolver)),
        Err(message) => Err((EXIT_DNS, message)),
    }
}

#[cfg(not(feature = "hickory"))]
fn system_resolver(_servers: &[IpAddr]) -> Result<Box<dyn Resolver>, (u8, String)> {
    Err((
        EXIT_USAGE,
        "this build has no DNS support (feature `hickory`); use --zone".to_string(),
    ))
}
