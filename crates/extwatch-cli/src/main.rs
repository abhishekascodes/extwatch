use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use extwatch_core::diff::{diff_against_baseline, Baseline};
use extwatch_core::model::{ScanReport, Severity};
use extwatch_core::report::{
    format_diff_text, format_scan_json, format_scan_markdown, format_scan_sarif, format_scan_text,
};
use extwatch_core::{inspect_path, scan_local_profiles};
use std::fs;
use std::path::PathBuf;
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

fn emit_scan(report: &ScanReport, format: OutputFormat, fail_on: Option<String>) -> Result<ExitCode> {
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
            fail_on,
        } => {
            let filter = if browser.eq_ignore_ascii_case("all") {
                None
            } else {
                Some(browser.as_str())
            };
            let report = scan_local_profiles(filter);
            emit_scan(&report, format, fail_on)
        }
        Commands::Inspect {
            path,
            format,
            fail_on,
        } => {
            let audit = inspect_path(&path, None, None, None)
                .with_context(|| format!("Failed to inspect {}", path.display()))?;
            let report = ScanReport::new(vec![audit]);
            emit_scan(&report, format, fail_on)
        }
        Commands::Baseline { output, browser } => {
            let filter = if browser.eq_ignore_ascii_case("all") {
                None
            } else {
                Some(browser.as_str())
            };
            let report = scan_local_profiles(filter);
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
            let filter = if browser.eq_ignore_ascii_case("all") {
                None
            } else {
                Some(browser.as_str())
            };
            let report = scan_local_profiles(filter);
            let current = Baseline::from_report(&report);
            let diff = diff_against_baseline(&old, &current);

            match format {
                OutputFormat::Json => {
                    println!("{}", serde_json::to_string_pretty(&diff)?);
                }
                _ => {
                    println!("{}", format_diff_text(&diff));
                }
            }

            if diff.has_high_risk() {
                Ok(ExitCode::from(1))
            } else {
                Ok(ExitCode::SUCCESS)
            }
        }
    }
}
