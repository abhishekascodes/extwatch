use crate::model::Finding;
use crate::model::Severity;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub struct ManifestAnalysis {
    pub name: String,
    pub version: String,
    pub manifest_version: Option<u32>,
    pub default_locale: Option<String>,
    pub permissions: BTreeSet<String>,
    pub host_permissions: BTreeSet<String>,
    pub csp: Option<String>,
    pub findings: Vec<Finding>,
}

const HIGH_RISK_PERMISSIONS: &[(&str, &str)] = &[
    (
        "cookies",
        "Full read/write access to browser cookies and session tokens.",
    ),
    (
        "debugger",
        "Chrome Debugger API access can inspect and modify any tab.",
    ),
    (
        "webRequestBlocking",
        "Can intercept, block, and alter all HTTP/HTTPS traffic.",
    ),
    (
        "proxy",
        "Can redirect all browser traffic through an arbitrary proxy.",
    ),
    (
        "nativeMessaging",
        "Can communicate with native executables on the host OS.",
    ),
    (
        "management",
        "Can inspect, enable, disable, or uninstall other extensions.",
    ),
    (
        "privacy",
        "Can weaken browser privacy and security settings.",
    ),
    (
        "downloads",
        "Can trigger and inspect arbitrary file downloads.",
    ),
    ("history", "Full read access to browsing history."),
    ("clipboardRead", "Can silently read clipboard contents."),
    (
        "browsingData",
        "Can wipe cookies, history, and cached site data.",
    ),
];

const MEDIUM_RISK_PERMISSIONS: &[(&str, &str)] = &[
    ("tabs", "Can read tab URLs and titles across open windows."),
    ("webRequest", "Can observe network requests and headers."),
    (
        "scripting",
        "Can inject scripts dynamically into matched pages.",
    ),
    (
        "declarativeNetRequest",
        "Can block or redirect matching network requests.",
    ),
    (
        "identity",
        "Can request OAuth tokens via browser identity APIs.",
    ),
    ("topSites", "Can read frequently visited websites."),
    ("bookmarks", "Can read and modify user bookmarks."),
];

pub fn analyze_manifest(raw: &[u8]) -> Result<ManifestAnalysis, serde_json::Error> {
    let val: Value = serde_json::from_slice(raw)?;
    let mut out = ManifestAnalysis {
        name: val
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("Unknown")
            .to_string(),
        version: val
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("0.0.0")
            .to_string(),
        manifest_version: val
            .get("manifest_version")
            .and_then(Value::as_u64)
            .map(|n| n as u32),
        default_locale: val
            .get("default_locale")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        ..Default::default()
    };

    if out.manifest_version == Some(2) {
        out.findings.push(Finding {
            rule_id: "EW001".into(),
            severity: Severity::Medium,
            title: "Manifest V2 extension".into(),
            detail: "MV2 extensions allow broader persistent background scripts and legacy webRequestBlocking rules.".into(),
            file: "manifest.json".into(),
            line: None,
        });
    }

    // Collect permissions (and MV2 host patterns inside permissions)
    if let Some(perms) = val.get("permissions").and_then(Value::as_array) {
        for p in perms.iter().filter_map(Value::as_str) {
            if is_host_pattern(p) {
                out.host_permissions.insert(p.to_string());
            } else {
                out.permissions.insert(p.to_string());
            }
        }
    }

    if let Some(hosts) = val.get("host_permissions").and_then(Value::as_array) {
        for h in hosts.iter().filter_map(Value::as_str) {
            out.host_permissions.insert(h.to_string());
        }
    }

    // Evaluate permissions
    for perm in &out.permissions {
        if let Some((_, desc)) = HIGH_RISK_PERMISSIONS.iter().find(|(k, _)| *k == perm) {
            out.findings.push(Finding {
                rule_id: "EW010".into(),
                severity: Severity::High,
                title: format!("High-risk permission: {perm}"),
                detail: (*desc).to_string(),
                file: "manifest.json".into(),
                line: None,
            });
        } else if let Some((_, desc)) = MEDIUM_RISK_PERMISSIONS.iter().find(|(k, _)| *k == perm) {
            out.findings.push(Finding {
                rule_id: "EW011".into(),
                severity: Severity::Medium,
                title: format!("Sensitive permission: {perm}"),
                detail: (*desc).to_string(),
                file: "manifest.json".into(),
                line: None,
            });
        }
    }

    // Evaluate broad host permissions
    for host in &out.host_permissions {
        if host == "<all_urls>"
            || host == "*://*/*"
            || host == "http://*/*"
            || host == "https://*/*"
        {
            out.findings.push(Finding {
                rule_id: "EW020".into(),
                severity: Severity::High,
                title: format!("Broad host permission: {host}"),
                detail: "Grants script or network access across all websites.".into(),
                file: "manifest.json".into(),
                line: None,
            });
        }
    }

    // Check externally_connectable
    if let Some(ext) = val.get("externally_connectable").and_then(Value::as_object) {
        if let Some(matches) = ext.get("matches").and_then(Value::as_array) {
            if matches
                .iter()
                .filter_map(Value::as_str)
                .any(|m| m.contains("*://*/*") || m == "<all_urls>")
            {
                out.findings.push(Finding {
                    rule_id: "EW021".into(),
                    severity: Severity::High,
                    title: "Broad externally_connectable match".into(),
                    detail: "Any website can send messages directly to this extension.".into(),
                    file: "manifest.json".into(),
                    line: None,
                });
            }
        }
    }

    // Check Content Security Policy
    let csp_str = match val.get("content_security_policy") {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Object(obj)) => obj
            .get("extension_pages")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        _ => None,
    };
    if let Some(csp) = csp_str {
        if csp.contains("unsafe-eval") {
            out.findings.push(Finding {
                rule_id: "EW030".into(),
                severity: Severity::Critical,
                title: "CSP permits 'unsafe-eval'".into(),
                detail: "Allows dynamic eval() / new Function() execution inside extension pages."
                    .into(),
                file: "manifest.json".into(),
                line: None,
            });
        }
        if csp.contains("unsafe-inline") {
            out.findings.push(Finding {
                rule_id: "EW031".into(),
                severity: Severity::Medium,
                title: "CSP permits 'unsafe-inline'".into(),
                detail: "Weakens XSS protections inside extension pages.".into(),
                file: "manifest.json".into(),
                line: None,
            });
        }
        out.csp = Some(csp);
    }

    // Check update_url pointing outside official Chrome/Edge/Firefox stores
    if let Some(update_url) = val.get("update_url").and_then(Value::as_str) {
        let lower = update_url.to_ascii_lowercase();
        let official = lower.contains("clients2.google.com")
            || lower.contains("edge.microsoft.com")
            || lower.contains("addons.mozilla.org");
        if !official {
            out.findings.push(Finding {
                rule_id: "EW040".into(),
                severity: Severity::High,
                title: "Self-hosted or third-party update_url".into(),
                detail: format!("Updates are fetched from non-store URL: {update_url}"),
                file: "manifest.json".into(),
                line: None,
            });
        }
    }

    Ok(out)
}

fn is_host_pattern(s: &str) -> bool {
    s == "<all_urls>" || s.contains("://")
}

/// Resolves `__MSG_key__` manifest names from `_locales/<locale>/messages.json`.
pub fn resolve_localized_name(
    raw_name: &str,
    default_locale: Option<&str>,
    files: &BTreeMap<String, Vec<u8>>,
) -> String {
    if !(raw_name.starts_with("__MSG_") && raw_name.ends_with("__") && raw_name.len() > 8) {
        return raw_name.to_string();
    }
    let key = &raw_name[6..raw_name.len() - 2];
    let mut candidates: Vec<String> = Vec::new();
    if let Some(loc) = default_locale {
        candidates.push(format!("_locales/{loc}/messages.json"));
    }
    for fallback in ["en", "en_US", "en_GB"] {
        candidates.push(format!("_locales/{fallback}/messages.json"));
    }

    for candidate in candidates {
        if let Some(bytes) = files.get(&candidate) {
            if let Ok(Value::Object(map)) = serde_json::from_slice::<Value>(bytes) {
                if let Some(msg) = map
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case(key))
                    .and_then(|(_, v)| v.get("message"))
                    .and_then(Value::as_str)
                {
                    if !msg.trim().is_empty() {
                        return msg.to_string();
                    }
                }
            }
        }
    }

    raw_name.to_string()
}
