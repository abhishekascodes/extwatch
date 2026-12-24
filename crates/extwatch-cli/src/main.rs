use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use extwatch_core::allowlist::Allowlist;
use extwatch_core::diff::{diff_against_baseline, Baseline};
use extwatch_core::model::{ScanReport, Severity};
use extwatch_core::report::{
    format_diff_text, format_scan_json, format_scan_markdown, format_scan_sarif, format_scan_text,
};
use extwatch_core::rules::{lookup_rule, RULES};
use extwatch_core::{inspect_path, scan_local_profiles};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "extwatch",
    version,
    about = "Offline, zero-network cross-browser extension security auditor, AST analyzer, and silent-update diff guard."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
    Markdown,
    Sarif,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Discover and audit installed browser extensions in read-only mode.
    Scan {
        /// Filter to one browser (chrome, edge, brave, chromium, vivaldi, firefox, or all).
        #[arg(long, default_value = "all")]
        browser: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        /// Optional JSON allowlist file suppressing known-legitimate extensions or rules.
        #[arg(long)]
        allowlist: Option<PathBuf>,
        /// Exit with code 1 if any finding meets or exceeds this severity.
        #[arg(long)]
        fail_on: Option<String>,
    },
    /// Inspect a single .crx, .xpi, .zip archive or unpacked extension directory.
    Inspect {
        path: PathBuf,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
        #[arg(long)]
        allowlist: Option<PathBuf>,
        #[arg(long)]
        fail_on: Option<String>,
    },
    /// Capture a cryptographic baseline JSON snapshot of installed extensions.
    Baseline {
        /// Output path for the baseline JSON file.
        #[arg(short, long, default_value = "extwatch-baseline.json")]
        output: PathBuf,
        #[arg(long, default_value = "all")]
        browser: String,
    },
    /// Compare installed extensions against a saved baseline to catch silent-update drift.
    Diff {
        baseline: PathBuf,
        #[arg(long, default_value = "all")]
        browser: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        format: OutputFormat,
    },
    /// Show detailed CWE, description, and remediation for one or all detection rules.
    Explain {
        /// Rule ID (e.g. EW201). Omit or pass --all to list every rule.
        rule_id: Option<String>,
        #[arg(long)]
        all: bool,
        #[arg(long)]
        json: bool,
    },
    /// Print an aggregate security posture summary across local browser extensions.
    Stats {
        #[arg(long, default_value = "all")]
        browser: String,
    },
}

fn load_allowlist(path: &Path) -> Result<Allowlist> {
    let raw = fs::read_to_string(path)
        .with_context(|| format!("Failed to read allowlist {}", path.display()))?;
    let al: Allowlist = serde_json::from_str(&raw)
        .with_context(|| format!("Invalid allowlist JSON {}", path.display()))?;
    Ok(al)
}

fn apply_allowlist(report: ScanReport, path: Option<PathBuf>) -> Result<ScanReport> {
    let Some(p) = path else {
        return Ok(report);
    };
    let al = load_allowlist(&p)?;
    let mut kept = Vec::with_capacity(report.extensions.len());
    for mut ext in report.extensions {
        if al.apply(&mut ext) {
            kept.push(ext);
        }
    }
    Ok(ScanReport::new(kept))
}

fn parse_severity(s: &str) -> Result<Severity> {
    match s.to_ascii_lowercase().as_str() {
        "info" => Ok(Severity::Info),
        "low" => Ok(Severity::Low),
        "medium" => Ok(Severity::Medium),
        "high" => Ok(Severity::High),
        "critical" => Ok(Severity::Critical),
        other => anyhow::bail!("Unknown severity '{other}' (use info|low|medium|high|critical)"),
    }
}

fn browser_filter(browser: &str) -> Option<&str> {
    if browser.eq_ignore_ascii_case("all") {
        None
    } else {
        Some(browser)
    }
}

fn emit_scan(
    report: &ScanReport,
    format: OutputFormat,
    fail_on: Option<String>,
) -> Result<ExitCode> {
    let rendered = match format {
        OutputFormat::Text => format_scan_text(report),
        OutputFormat::Json => format_scan_json(report),
        OutputFormat::Markdown => format_scan_markdown(report),
        OutputFormat::Sarif => format_scan_sarif(report),
    };
    println!("{rendered}");

    if let Some(threshold_str) = fail_on {
        let threshold = parse_severity(&threshold_str)?;
        if report.max_severity().is_some_and(|s| s >= threshold) {
            return Ok(ExitCode::from(1));
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> Result<ExitCode> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Scan {
            browser,
            format,
            allowlist,
            fail_on,
        } => {
            let report = apply_allowlist(scan_local_profiles(browser_filter(&browser)), allowlist)?;
            emit_scan(&report, format, fail_on)
        }
        Commands::Inspect {
            path,
            format,
            allowlist,
            fail_on,
        } => {
            let audit = inspect_path(&path, None, None, None)
                .with_context(|| format!("Failed to inspect {}", path.display()))?;
            let report = apply_allowlist(ScanReport::new(vec![audit]), allowlist)?;
            emit_scan(&report, format, fail_on)
        }
        Commands::Baseline { output, browser } => {
            let report = scan_local_profiles(browser_filter(&browser));
            let baseline = Baseline::from_report(&report);
            let json = serde_json::to_string_pretty(&baseline)?;
            fs::write(&output, json)
                .with_context(|| format!("Failed to write baseline to {}", output.display()))?;
            println!(
                "extwatch: wrote baseline with {} extension(s) to {}",
                baseline.entries.len(),
                output.display()
            );
            Ok(ExitCode::SUCCESS)
        }
        Commands::Diff {
            baseline,
            browser,
            format,
        } => {
            let raw = fs::read_to_string(&baseline)
                .with_context(|| format!("Failed to read baseline {}", baseline.display()))?;
            let old: Baseline = serde_json::from_str(&raw)
                .with_context(|| format!("Invalid baseline JSON {}", baseline.display()))?;
            let report = scan_local_profiles(browser_filter(&browser));
            let current = Baseline::from_report(&report);
            let diff = diff_against_baseline(&old, &current);

            match format {
                OutputFormat::Json => println!("{}", serde_json::to_string_pretty(&diff)?),
                _ => println!("{}", format_diff_text(&diff)),
            }

            if diff.has_high_risk() {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
        Commands::Explain { rule_id, all, json } => {
            if all || rule_id.is_none() {
                if json {
                    println!("{}", serde_json::to_string_pretty(RULES)?);
                } else {
                    println!("extwatch rules ({} total):\n", RULES.len());
                    for r in RULES {
                        println!(
                            "  {} [{:<8}] ({}) — {}",
                            r.id,
                            r.severity.as_str().to_uppercase(),
                            r.cwe,
                            r.title
                        );
                    }
                }
                return Ok(ExitCode::SUCCESS);
            }
            let id = rule_id.unwrap();
            let Some(rule) = lookup_rule(&id) else {
                anyhow::bail!(
                    "Unknown rule ID '{id}'. Run 'extwatch explain --all' to list rules."
                );
            };
            if json {
                println!("{}", serde_json::to_string_pretty(rule)?);
            } else {
                println!(
                    "{} — {} [{} | {}]",
                    rule.id,
                    rule.title,
                    rule.severity.as_str().to_uppercase(),
                    rule.cwe
                );
                println!("\nDescription:\n  {}", rule.description);
                println!("\nRemediation:\n  {}", rule.remediation);
            }
            Ok(ExitCode::SUCCESS)
        }
        Commands::Stats { browser } => {
            let report = scan_local_profiles(browser_filter(&browser));
            let total = report.extensions.len();
            let mut total_js = 0usize;
            let mut total_findings = 0usize;
            let mut high_risk_exts = 0usize;
            let mut by_rule: BTreeMap<String, usize> = BTreeMap::new();
            let mut by_browser: BTreeMap<String, usize> = BTreeMap::new();
            let mut by_domain: BTreeMap<String, usize> = BTreeMap::new();

            for ext in &report.extensions {
                total_js += ext.js_files_scanned;
                total_findings += ext.findings.len();
                if ext.risk_score >= 40 {
                    high_risk_exts += 1;
                }
                *by_browser
                    .entry(ext.browser.clone().unwrap_or_else(|| "local".into()))
                    .or_default() += 1;
                for f in &ext.findings {
                    *by_rule.entry(f.rule_id.clone()).or_default() += 1;
                }
                for d in &ext.outbound_domains {
                    *by_domain.entry(d.clone()).or_default() += 1;
                }
            }

            println!("extwatch stats");
            println!("  Extensions audited : {total}");
            println!("  JS files AST-parsed: {total_js}");
            println!("  Total findings     : {total_findings}");
            println!("  High-risk (>=40)   : {high_risk_exts}");
            println!("\nBy browser:");
            for (b, c) in &by_browser {
                println!("  {b:<10} : {c}");
            }
            let mut top_rules: Vec<_> = by_rule.into_iter().collect();
            top_rules.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            println!("\nTop rules:");
            for (r, c) in top_rules.into_iter().take(8) {
                let title = lookup_rule(&r).map(|i| i.title).unwrap_or("Rule");
                println!("  {r} : {c:>4}  ({title})");
            }
            let mut top_domains: Vec<_> = by_domain.into_iter().collect();
            top_domains.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            if !top_domains.is_empty() {
                println!("\nTop outbound domains:");
                for (d, c) in top_domains.into_iter().take(8) {
                    println!("  {d:<32} : {c}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}
