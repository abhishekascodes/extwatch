use serde_json::Value;
use std::path::Path;
use std::process::{Command, Output};

fn inspect(fixture: &str, options: &[&str]) -> Output {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(fixture);
    Command::new(env!("CARGO_BIN_EXE_extwatch"))
        .arg("inspect")
        .args(options)
        .arg("--")
        .arg(path)
        .output()
        .expect("run extwatch")
}

#[test]
fn clean_fixture_passes_the_low_threshold_with_a_json_report() {
    let out = inspect("benign_ext", &["--format", "json", "--fail-on", "low"]);
    assert!(out.status.success(), "{:?}", out.stderr);
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["version"], env!("CARGO_PKG_VERSION"));
    let extensions = report["extensions"].as_array().unwrap();
    assert_eq!(extensions.len(), 1);
    assert_eq!(extensions[0]["risk_score"], 0);
    assert!(extensions[0]["findings"].as_array().unwrap().is_empty());
}

#[test]
fn threshold_failure_still_emits_a_complete_sarif_report() {
    let out = inspect(
        "suspicious_ext",
        &["--format", "sarif", "--fail-on", "high"],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stderr.is_empty());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(report["version"], "2.1.0");
    let results = report["runs"][0]["results"].as_array().unwrap();
    assert!(results.iter().any(|r| r["ruleId"] == "EW201"));
}

#[test]
fn findings_are_informational_without_a_threshold() {
    let out = inspect("suspicious_ext", &["--format", "json"]);
    assert!(out.status.success());
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["extensions"][0]["risk_score"].as_u64().unwrap() > 0);
}

#[test]
fn missing_input_fails_without_reporting_a_clean_scan() {
    let out = inspect("missing-extension.zip", &["--format", "json"]);
    assert!(!out.status.success());
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("Failed to inspect"));
}
