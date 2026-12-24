use crate::model::ScanReport;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BaselineEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub content_sha256: String,
    pub permissions: BTreeSet<String>,
    pub host_permissions: BTreeSet<String>,
    pub outbound_domains: BTreeSet<String>,
    pub ast_sinks: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Baseline {
    pub schema_version: u32,
    pub entries: BTreeMap<String, BaselineEntry>,
}

impl Baseline {
    pub fn from_report(report: &ScanReport) -> Self {
        let mut entries = BTreeMap::new();
        for ext in &report.extensions {
            let key = format!(
                "{}:{}:{}",
                ext.browser.as_deref().unwrap_or("local"),
                ext.profile.as_deref().unwrap_or("default"),
                ext.id
            );
            entries.insert(
                key,
                BaselineEntry {
                    id: ext.id.clone(),
                    name: ext.name.clone(),
                    version: ext.version.clone(),
                    content_sha256: ext.content_sha256.clone(),
                    permissions: ext.permissions.clone(),
                    host_permissions: ext.host_permissions.clone(),
                    outbound_domains: ext.outbound_domains.clone(),
                    ast_sinks: ext.ast_sinks.clone(),
                },
            );
        }
        Self {
            schema_version: 1,
            entries,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriftItem {
    pub key: String,
    pub name: String,
    pub kind: String,
    pub detail: String,
    pub high_risk: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiffReport {
    pub drift: Vec<DriftItem>,
}

impl DiffReport {
    pub fn has_high_risk(&self) -> bool {
        self.drift.iter().any(|d| d.high_risk)
    }
}

/// Compares a baseline against a newer scan report to catch silent auto-update drift.
pub fn diff_against_baseline(baseline: &Baseline, current: &Baseline) -> DiffReport {
    let mut drift = Vec::new();

    for (key, cur) in &current.entries {
        match baseline.entries.get(key) {
            None => drift.push(DriftItem {
                key: key.clone(),
                name: cur.name.clone(),
                kind: "extension_added".into(),
                detail: format!("New extension '{}' ({}) appeared.", cur.name, cur.version),
                high_risk: false,
            }),
            Some(old) => {
                if old.content_sha256 != cur.content_sha256 {
                    drift.push(DriftItem {
                        key: key.clone(),
                        name: cur.name.clone(),
                        kind: "content_changed".into(),
                        detail: format!(
                            "Content hash changed ({} -> {}).",
                            old.version, cur.version
                        ),
                        high_risk: false,
                    });
                }
                for p in cur.permissions.difference(&old.permissions) {
                    drift.push(DriftItem {
                        key: key.clone(),
                        name: cur.name.clone(),
                        kind: "permission_added".into(),
                        detail: format!("New permission added: {p}"),
                        high_risk: true,
                    });
                }
                for h in cur.host_permissions.difference(&old.host_permissions) {
                    drift.push(DriftItem {
                        key: key.clone(),
                        name: cur.name.clone(),
                        kind: "host_permission_added".into(),
                        detail: format!("New host permission added: {h}"),
                        high_risk: true,
                    });
                }
                for d in cur.outbound_domains.difference(&old.outbound_domains) {
                    drift.push(DriftItem {
                        key: key.clone(),
                        name: cur.name.clone(),
                        kind: "domain_added".into(),
                        detail: format!("New outbound domain introduced: {d}"),
                        high_risk: true,
                    });
                }
                for s in cur.ast_sinks.difference(&old.ast_sinks) {
                    drift.push(DriftItem {
                        key: key.clone(),
                        name: cur.name.clone(),
                        kind: "ast_sink_added".into(),
                        detail: format!("New JS AST sink introduced: {s}"),
                        high_risk: true,
                    });
                }
            }
        }
    }

    for (key, old) in &baseline.entries {
        if !current.entries.contains_key(key) {
            drift.push(DriftItem {
                key: key.clone(),
                name: old.name.clone(),
                kind: "extension_removed".into(),
                detail: format!("Extension '{}' ({}) was removed.", old.name, old.version),
                high_risk: false,
            });
        }
    }

    DiffReport { drift }
}
