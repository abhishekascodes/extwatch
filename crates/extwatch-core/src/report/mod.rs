use crate::diff::DiffReport;
use crate::model::ScanReport;
use serde_json::{json, Value};

pub fn format_scan_text(report: &ScanReport) -> String {
    if report.extensions.is_empty() {
        return "extwatch: no browser extensions found.".to_string();
    }
    let mut out = format!(
        "extwatch: audited {} extension(s)\n\n",
        report.extensions.len()
    );
    for ext in &report.extensions {
        let loc = match (&ext.browser, &ext.profile) {
            (Some(b), Some(p)) => format!("{b}/{p}"),
            _ => "local".to_string(),
        };
        out.push_str(&format!(
            "[risk {:>3}/100] {} ({}) [{}] — {} JS file(s), {} finding(s)\n",
            ext.risk_score,
            ext.name,
            ext.version,
            loc,
            ext.js_files_scanned,
            ext.findings.len()
        ));
        for f in &ext.findings {
            let line_suffix = f.line.map(|l| format!(":{l}")).unwrap_or_default();
            out.push_str(&format!(
                "  [{}] {} {}{} — {}\n",
                f.severity.as_str().to_uppercase(),
                f.rule_id,
                f.file,
                line_suffix,
                f.title
            ));
        }
    }
    out
}

pub fn format_scan_markdown(report: &ScanReport) -> String {
    let mut out = String::from("### extwatch audit report\n\n");
    out.push_str("| Risk | Extension | Version | Browser/Profile | JS Files | Findings |\n");
    out.push_str("| :--- | :--- | :--- | :--- | :--- | :--- |\n");
    for ext in &report.extensions {
        let loc = match (&ext.browser, &ext.profile) {
            (Some(b), Some(p)) => format!("{b}/{p}"),
            _ => "local".to_string(),
        };
        out.push_str(&format!(
            "| `{}/100` | `{}` | `{}` | `{}` | {} | {} |\n",
            ext.risk_score,
            ext.name.replace('|', "\\|"),
            ext.version,
            loc,
            ext.js_files_scanned,
            ext.findings.len()
        ));
    }
    out
}

pub fn format_scan_json(report: &ScanReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".into())
}

pub fn format_scan_sarif(report: &ScanReport) -> String {
    let mut results: Vec<Value> = Vec::new();
    for ext in &report.extensions {
        for f in &ext.findings {
            let mut region = json!({});
            if let Some(line) = f.line {
                region = json!({ "startLine": line });
            }
            results.push(json!({
                "ruleId": f.rule_id,
                "level": f.severity.sarif_level(),
                "message": { "text": format!("[{}] {}: {}", ext.name, f.title, f.detail) },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": f.file },
                        "region": region
                    }
                }]
            }));
        }
    }
    let sarif = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "extwatch",
                    "version": report.version,
                    "informationUri": "https://github.com/abhishekascodes/extwatch"
                }
            },
            "results": results
        }]
    });
    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

pub fn format_diff_text(diff: &DiffReport) -> String {
    if diff.drift.is_empty() {
        return "extwatch diff: no changes detected against baseline.".to_string();
    }
    let mut out = format!("extwatch diff: {} drift event(s)\n\n", diff.drift.len());
    for d in &diff.drift {
        let tag = if d.high_risk {
            "HIGH-RISK"
        } else {
            "INFO     "
        };
        out.push_str(&format!(
            "  [{tag}] {} ({}) — {}\n",
            d.name, d.kind, d.detail
        ));
    }
    out
}
