use extwatch_core::ast::analyze_js;
use extwatch_core::crx::{strip_crx_header, validate_entry_path};
use extwatch_core::diff::{diff_against_baseline, Baseline};
use extwatch_core::inspect_path;
use extwatch_core::model::{ScanReport, Severity};
use extwatch_core::report::format_scan_sarif;
use std::collections::BTreeSet;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures")
        .join(name)
}

#[test]
fn benign_fixture_ignores_comments_and_stays_clean() {
    let audit = inspect_path(&fixture("benign_ext"), None, None, None).expect("inspect benign");
    assert_eq!(audit.name, "Benign Helper");
    assert_eq!(audit.js_files_scanned, 1);
    assert!(
        audit.findings.is_empty(),
        "Expected 0 findings, got {:?}",
        audit.findings
    );
    assert!(
        audit.outbound_domains.is_empty(),
        "Comments must not yield outbound domains: {:?}",
        audit.outbound_domains
    );
    assert_eq!(audit.risk_score, 0);
}

#[test]
fn suspicious_fixture_detects_manifest_ast_and_exfil() {
    let audit =
        inspect_path(&fixture("suspicious_ext"), None, None, None).expect("inspect suspicious");
    let rules: BTreeSet<&str> = audit.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(
        rules.contains("EW010"),
        "expected cookies permission finding"
    );
    assert!(rules.contains("EW020"), "expected <all_urls> finding");
    assert!(rules.contains("EW030"), "expected unsafe-eval CSP finding");
    assert!(rules.contains("EW201"), "expected eval AST sink");
    assert!(
        rules.contains("EW220"),
        "expected exfiltration correlation finding"
    );
    assert!(audit.outbound_domains.contains("collector.example.net"));
    assert_eq!(audit.risk_score, 100);
}

#[test]
fn zip_slip_paths_are_rejected() {
    assert!(validate_entry_path("../evil.js").is_err());
    assert!(validate_entry_path("sub/../../evil.js").is_err());
    assert!(validate_entry_path("/etc/passwd").is_err());
    assert!(validate_entry_path("a\\..\\b.js").is_err());
    assert!(validate_entry_path("bad\0name.js").is_err());
    assert_eq!(
        validate_entry_path("js/background.js").unwrap(),
        "js/background.js"
    );
}

#[test]
fn crx3_polyglot_header_is_flagged() {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"Cr24");
    bytes.extend_from_slice(&3u32.to_le_bytes());
    let fake_header = b"proto-bytes-PK\x06\x06-embedded";
    bytes.extend_from_slice(&(fake_header.len() as u32).to_le_bytes());
    bytes.extend_from_slice(fake_header);
    bytes.extend_from_slice(b"PK\x03\x04payload");

    let (offset, version, findings) = strip_crx_header(&bytes).expect("strip crx3");
    assert_eq!(version, Some(3));
    assert_eq!(offset, 12 + fake_header.len());
    assert!(findings
        .iter()
        .any(|f| f.rule_id == "EW101" && f.severity == Severity::Critical));
}

#[test]
fn baseline_diff_flags_silent_update_drift() {
    let benign = inspect_path(
        &fixture("benign_ext"),
        Some("chrome".into()),
        Some("Default".into()),
        Some("abc".into()),
    )
    .unwrap();
    let updated = inspect_path(
        &fixture("suspicious_ext"),
        Some("chrome".into()),
        Some("Default".into()),
        Some("abc".into()),
    )
    .unwrap();

    let b0 = Baseline::from_report(&ScanReport::new(vec![benign]));
    let b1 = Baseline::from_report(&ScanReport::new(vec![updated]));
    let diff = diff_against_baseline(&b0, &b1);

    assert!(diff.has_high_risk());
    assert!(diff.drift.iter().any(|d| d.kind == "permission_added"));
    assert!(diff.drift.iter().any(|d| d.kind == "domain_added"));
    assert!(diff.drift.iter().any(|d| d.kind == "ast_sink_added"));
}

#[test]
fn sarif_output_is_valid_2_1_0() {
    let suspicious = inspect_path(&fixture("suspicious_ext"), None, None, None).unwrap();
    let sarif_str = format_scan_sarif(&ScanReport::new(vec![suspicious]));
    let val: serde_json::Value = serde_json::from_str(&sarif_str).expect("valid sarif json");
    assert_eq!(val["version"], "2.1.0");
    assert!(!val["runs"][0]["results"].as_array().unwrap().is_empty());
}

#[test]
fn ast_detects_new_function_and_string_timeout() {
    let code = r#"const fn1 = new Function("return 1"); setTimeout("alert(1)", 10);"#;
    let res = analyze_js(code, "test.js");
    let rules: BTreeSet<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("EW202"));
    assert!(rules.contains("EW204"));
}

#[test]
fn ast_detects_dom_and_postmessage_and_proxy_sinks() {
    let code = r#"
        window.postMessage("secret", "*");
        document.write("<b>x</b>");
        el.innerHTML = data;
        chrome.proxy.settings.set({ value: {} });
    "#;
    let res = analyze_js(code, "sinks.js");
    let rules: BTreeSet<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(rules.contains("EW212"));
    assert!(rules.contains("EW213"));
    assert!(rules.contains("EW214"));
    assert!(rules.contains("EW215"));
}

#[test]
fn localized_manifest_name_resolves_from_locales() {
    let mut files = std::collections::BTreeMap::new();
    files.insert(
        "_locales/en/messages.json".to_string(),
        br#"{"appName":{"message":"My Localized Extension"}}"#.to_vec(),
    );
    let resolved =
        extwatch_core::manifest::resolve_localized_name("__MSG_appName__", Some("en"), &files);
    assert_eq!(resolved, "My Localized Extension");
}

#[test]
fn allowlist_suppresses_specific_rule_and_recomputes_score() {
    let mut audit = inspect_path(
        &fixture("suspicious_ext"),
        None,
        None,
        Some("ext123".into()),
    )
    .unwrap();
    let before_score = audit.risk_score;
    let al = extwatch_core::allowlist::Allowlist {
        suppressed_extensions: BTreeSet::new(),
        suppressed_rules: ["EW020".to_string()].into_iter().collect(),
        suppressed_extension_rules: vec![extwatch_core::allowlist::ExtensionRuleSuppression {
            extension_id: "ext123".into(),
            rule_id: "EW201".into(),
            reason: "fixture test".into(),
        }],
    };
    assert!(al.apply(&mut audit));
    assert!(audit
        .findings
        .iter()
        .all(|f| f.rule_id != "EW020" && f.rule_id != "EW201"));
    assert!(audit.risk_score <= before_score);
}

#[test]
fn rules_catalog_lookup_works() {
    let r = extwatch_core::rules::lookup_rule("ew201").expect("EW201 exists");
    assert_eq!(r.id, "EW201");
    assert_eq!(r.cwe, "CWE-95");
    assert!(extwatch_core::rules::RULES.len() >= 20);
}
