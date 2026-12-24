pub mod allowlist;
pub mod ast;
pub mod crx;
pub mod diff;
pub mod error;
pub mod manifest;
pub mod model;
pub mod profiles;
pub mod report;
pub mod rules;

use crate::error::{ExtwatchError, Result};
use crate::model::{ExtensionAudit, Finding, ScanReport, Severity};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use walkdir::WalkDir;

const MAX_DIR_JS_FILES: usize = 500;
const MAX_SINGLE_JS_BYTES: usize = 4 * 1024 * 1024;

/// Audits a `.crx`, `.xpi`, `.zip` archive or unpacked extension directory.
pub fn inspect_path(
    path: &Path,
    browser: Option<String>,
    profile: Option<String>,
    id_override: Option<String>,
) -> Result<ExtensionAudit> {
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut extra_findings: Vec<Finding> = Vec::new();

    if path.is_file() {
        let bytes = fs::read(path).map_err(|source| ExtwatchError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let parsed = crx::read_extension_archive(&bytes)?;
        files = parsed.files;
        extra_findings.extend(parsed.findings);
    } else if path.is_dir() {
        let mut js_count = 0usize;
        for entry in WalkDir::new(path).follow_links(false).into_iter().flatten() {
            if entry.file_type().is_symlink() || !entry.file_type().is_file() {
                continue;
            }
            let rel = match entry.path().strip_prefix(path) {
                Ok(r) => r.to_string_lossy().replace('\\', "/"),
                Err(_) => continue,
            };
            let is_manifest = rel == "manifest.json";
            let is_locale = rel.starts_with("_locales/") && rel.ends_with("/messages.json");
            let is_js = is_script_file(&rel);
            if !is_manifest && !is_locale && !is_js {
                continue;
            }
            if is_js {
                if js_count >= MAX_DIR_JS_FILES {
                    continue;
                }
                js_count += 1;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            if meta.len() as usize > MAX_SINGLE_JS_BYTES {
                continue;
            }
            if let Ok(bytes) = fs::read(entry.path()) {
                files.insert(rel, bytes);
            }
        }
    } else {
        return Err(ExtwatchError::UnsupportedInput(path.display().to_string()));
    }

    let id = id_override.unwrap_or_else(|| {
        path.file_stem()
            .map(|s| s.to_string_lossy().to_string())
            .unwrap_or_else(|| "extension".to_string())
    });

    Ok(audit_file_map(
        id,
        path.display().to_string(),
        browser,
        profile,
        files,
        extra_findings,
    ))
}

fn is_script_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".js") || lower.ends_with(".mjs") || lower.ends_with(".cjs")
}

fn audit_file_map(
    id: String,
    source_path: String,
    browser: Option<String>,
    profile: Option<String>,
    files: BTreeMap<String, Vec<u8>>,
    mut findings: Vec<Finding>,
) -> ExtensionAudit {
    let mut hasher = Sha256::new();
    for (k, v) in &files {
        hasher.update(k.as_bytes());
        hasher.update(b"\0");
        hasher.update(v);
        hasher.update(b"\0");
    }
    let content_sha256 = format!("{:x}", hasher.finalize());

    let mut audit = ExtensionAudit {
        id,
        name: "Unknown".to_string(),
        version: "0.0.0".to_string(),
        browser,
        profile,
        source_path,
        content_sha256,
        ..Default::default()
    };

    if let Some(manifest_bytes) = files.get("manifest.json") {
        match manifest::analyze_manifest(manifest_bytes) {
            Ok(m) => {
                audit.name = manifest::resolve_localized_name(
                    &m.name,
                    m.default_locale.as_deref(),
                    &files,
                );
                audit.version = m.version;
                audit.manifest_version = m.manifest_version;
                audit.permissions = m.permissions;
                audit.host_permissions = m.host_permissions;
                findings.extend(m.findings);
            }
            Err(err) => {
                findings.push(Finding {
                    rule_id: "EW000".into(),
                    severity: Severity::Medium,
                    title: "Malformed manifest.json".into(),
                    detail: format!("Failed to parse manifest.json: {err}"),
                    file: "manifest.json".into(),
                    line: None,
                });
            }
        }
    } else {
        findings.push(Finding {
            rule_id: "EW000".into(),
            severity: Severity::Low,
            title: "Missing manifest.json".into(),
            detail: "Archive or directory does not contain a root manifest.json.".into(),
            file: "manifest.json".into(),
            line: None,
        });
    }

    for (name, content) in &files {
        if !is_script_file(name) || content.len() > MAX_SINGLE_JS_BYTES {
            continue;
        }
        let text = String::from_utf8_lossy(content);
        let ast_res = ast::analyze_js(&text, name);
        audit.js_files_scanned += 1;
        audit.outbound_domains.extend(ast_res.outbound_domains);
        audit.ast_sinks.extend(ast_res.ast_sinks);
        findings.extend(ast_res.findings);
    }

    audit.findings = findings;
    audit.sort_findings();
    audit.compute_risk_score();
    audit
}

/// Discovers and audits all locally installed browser extensions (read-only).
pub fn scan_local_profiles(browser_filter: Option<&str>) -> ScanReport {
    let discovered = profiles::discover_installed_extensions(browser_filter);
    let mut audits = Vec::with_capacity(discovered.len());
    for ext in discovered {
        if let Ok(audit) = inspect_path(&ext.path, Some(ext.browser), Some(ext.profile), Some(ext.id)) {
            audits.push(audit);
        }
    }
    ScanReport::new(audits)
}
