use crate::error::{ExtwatchError, Result};
use crate::model::{Finding, Severity};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Component, Path};
use zip::ZipArchive;

/// Maximum decompressed size per file entry (16 MiB) to mitigate zip bombs.
pub const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum total decompressed bytes across an archive (64 MiB).
pub const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum number of entries inspected inside an archive.
pub const MAX_ENTRIES: usize = 4_096;

const CRX_MAGIC: &[u8; 4] = b"Cr24";
const ZIP_EOCD_SIG: &[u8; 4] = b"PK\x05\x06";
const ZIP64_EOCD_SIG: &[u8; 4] = b"PK\x06\x06";

#[derive(Debug)]
pub struct ParsedArchive {
    pub files: BTreeMap<String, Vec<u8>>,
    pub crx_version: Option<u32>,
    pub findings: Vec<Finding>,
}

/// Validates a normalized archive entry path against Zip Slip attacks.
pub fn validate_entry_path(raw: &str) -> Result<String> {
    if raw.contains('\0') {
        return Err(ExtwatchError::UnsafeArchivePath(raw.to_string()));
    }
    let normalized = raw.replace('\\', "/");
    if normalized.starts_with('/') {
        return Err(ExtwatchError::UnsafeArchivePath(raw.to_string()));
    }
    let path = Path::new(&normalized);
    for comp in path.components() {
        match comp {
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(ExtwatchError::UnsafeArchivePath(raw.to_string()));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    Ok(normalized)
}

/// Parses a CRX3 header if present and returns `(zip_offset, crx_version, findings)`.
pub fn strip_crx_header(bytes: &[u8]) -> Result<(usize, Option<u32>, Vec<Finding>)> {
    let mut findings = Vec::new();
    if bytes.len() < 4 || &bytes[0..4] != CRX_MAGIC {
        return Ok((0, None, findings));
    }
    if bytes.len() < 12 {
        return Err(ExtwatchError::InvalidCrx(
            "Truncated CRX header (< 12 bytes)".to_string(),
        ));
    }

    let version = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
    match version {
        3 => {
            let header_len =
                u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let zip_offset = 12usize
                .checked_add(header_len)
                .ok_or_else(|| ExtwatchError::InvalidCrx("CRX3 header length overflow".into()))?;
            if zip_offset >= bytes.len() {
                return Err(ExtwatchError::InvalidCrx(
                    "CRX3 header length exceeds file size".to_string(),
                ));
            }
            let header_slice = &bytes[12..zip_offset];
            if contains_bytes(header_slice, ZIP64_EOCD_SIG)
                || contains_bytes(header_slice, ZIP_EOCD_SIG)
            {
                findings.push(Finding {
                    rule_id: "EW101".into(),
                    severity: Severity::Critical,
                    title: "Embedded ZIP/ZIP64 EOCD signature inside CRX3 header".into(),
                    detail: "CRX3 protobuf header contains a ZIP End-of-Central-Directory signature, indicating potential polyglot tampering (see Chromium issue 41485950).".into(),
                    file: "CRX3_HEADER".into(),
                    line: None,
                });
            }
            Ok((zip_offset, Some(3), findings))
        }
        2 => {
            if bytes.len() < 16 {
                return Err(ExtwatchError::InvalidCrx("Truncated CRX2 header".into()));
            }
            let pk_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]) as usize;
            let sig_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]) as usize;
            let zip_offset = 16usize
                .checked_add(pk_len)
                .and_then(|v| v.checked_add(sig_len))
                .ok_or_else(|| ExtwatchError::InvalidCrx("CRX2 header length overflow".into()))?;
            if zip_offset >= bytes.len() {
                return Err(ExtwatchError::InvalidCrx(
                    "CRX2 header length exceeds file size".to_string(),
                ));
            }
            findings.push(Finding {
                rule_id: "EW102".into(),
                severity: Severity::Medium,
                title: "Legacy CRX2 package format".into(),
                detail: "Extension uses deprecated CRX2 container format instead of CRX3.".into(),
                file: "CRX2_HEADER".into(),
                line: None,
            });
            Ok((zip_offset, Some(2), findings))
        }
        other => Err(ExtwatchError::InvalidCrx(format!(
            "Unsupported CRX version: {other}"
        ))),
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Safely reads a CRX/XPI/ZIP package completely in memory with Zip Slip and bomb defenses.
pub fn read_extension_archive(bytes: &[u8]) -> Result<ParsedArchive> {
    let (zip_offset, crx_version, mut findings) = strip_crx_header(bytes)?;
    let zip_slice = &bytes[zip_offset..];

    // Check for extra ZIP64 EOCD markers inside the payload indicative of polyglots
    if contains_bytes(zip_slice, ZIP64_EOCD_SIG) && zip_slice.len() < (u32::MAX as usize) {
        findings.push(Finding {
            rule_id: "EW103".into(),
            severity: Severity::High,
            title: "Unexpected ZIP64 EOCD marker in small archive".into(),
            detail: "Archive is smaller than 4 GiB but contains a ZIP64 End-of-Central-Directory signature; inspect for polyglot structure.".into(),
            file: "ARCHIVE".into(),
            line: None,
        });
    }

    let cursor = std::io::Cursor::new(zip_slice);
    let mut archive = ZipArchive::new(cursor)?;
    if archive.len() > MAX_ENTRIES {
        return Err(ExtwatchError::ArchiveLimitExceeded(format!(
            "Archive has {} entries (limit {MAX_ENTRIES})",
            archive.len()
        )));
    }

    let mut files = BTreeMap::new();
    let mut total_bytes: u64 = 0;

    for i in 0..archive.len() {
        let entry = archive.by_index(i)?;
        if entry.is_dir() {
            continue;
        }
        let safe_name = validate_entry_path(entry.name())?;
        if entry.size() > MAX_ENTRY_BYTES {
            return Err(ExtwatchError::ArchiveLimitExceeded(format!(
                "Entry '{safe_name}' declares {} bytes (limit {MAX_ENTRY_BYTES})",
                entry.size()
            )));
        }
        let mut buf = Vec::new();
        let mut limited = entry.take(MAX_ENTRY_BYTES + 1);
        limited
            .read_to_end(&mut buf)
            .map_err(|source| ExtwatchError::Io {
                path: safe_name.clone(),
                source,
            })?;
        if (buf.len() as u64) > MAX_ENTRY_BYTES {
            return Err(ExtwatchError::ArchiveLimitExceeded(format!(
                "Entry '{safe_name}' exceeded decompressed limit of {MAX_ENTRY_BYTES} bytes"
            )));
        }
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        if total_bytes > MAX_TOTAL_BYTES {
            return Err(ExtwatchError::ArchiveLimitExceeded(format!(
                "Total decompressed archive size exceeded {MAX_TOTAL_BYTES} bytes"
            )));
        }
        files.insert(safe_name, buf);
    }

    Ok(ParsedArchive {
        files,
        crx_version,
        findings,
    })
}
