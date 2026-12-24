use crate::model::ExtensionAudit;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Declarative allowlist to suppress known-legitimate findings (e.g., password managers or adblockers).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Allowlist {
    #[serde(default)]
    pub suppressed_extensions: BTreeSet<String>,
    #[serde(default)]
    pub suppressed_rules: BTreeSet<String>,
    #[serde(default)]
    pub suppressed_extension_rules: Vec<ExtensionRuleSuppression>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtensionRuleSuppression {
    pub extension_id: String,
    pub rule_id: String,
    #[serde(default)]
    pub reason: String,
}

impl Allowlist {
    pub fn apply(&self, audit: &mut ExtensionAudit) -> bool {
        if self.suppressed_extensions.contains(&audit.id) {
            return false;
        }
        audit.findings.retain(|f| {
            if self.suppressed_rules.contains(&f.rule_id) {
                return false;
            }
            let suppressed_pair = self
                .suppressed_extension_rules
                .iter()
                .any(|s| s.extension_id == audit.id && s.rule_id.eq_ignore_ascii_case(&f.rule_id));
            !suppressed_pair
        });
        audit.compute_risk_score();
        true
    }
}
