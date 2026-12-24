use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn score(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 10,
            Severity::High => 22,
            Severity::Critical => 40,
        }
    }

    pub fn sarif_level(self) -> &'static str {
        match self {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            Severity::Low | Severity::Info => "note",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExtensionAudit {
    pub id: String,
    pub name: String,
    pub version: String,
    pub browser: Option<String>,
    pub profile: Option<String>,
    pub source_path: String,
    pub manifest_version: Option<u32>,
    pub content_sha256: String,
    pub permissions: BTreeSet<String>,
    pub host_permissions: BTreeSet<String>,
    pub outbound_domains: BTreeSet<String>,
    pub ast_sinks: BTreeSet<String>,
    pub js_files_scanned: usize,
    pub risk_score: u32,
    pub findings: Vec<Finding>,
}

impl ExtensionAudit {
    pub fn compute_risk_score(&mut self) {
        let total: u32 = self.findings.iter().map(|f| f.severity.score()).sum();
        self.risk_score = total.min(100);
    }

    pub fn sort_findings(&mut self) {
        self.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.rule_id.cmp(&b.rule_id))
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.line.cmp(&b.line))
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub tool: String,
    pub version: String,
    pub extensions: Vec<ExtensionAudit>,
}

impl ScanReport {
    pub fn new(mut extensions: Vec<ExtensionAudit>) -> Self {
        extensions.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| a.name.cmp(&b.name))
                .then_with(|| a.id.cmp(&b.id))
        });
        Self {
            tool: "extwatch".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            extensions,
        }
    }

    pub fn max_severity(&self) -> Option<Severity> {
        self.extensions
            .iter()
            .flat_map(|e| e.findings.iter().map(|f| f.severity))
            .max()
    }
}
