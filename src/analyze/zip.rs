//! Read-only ZIP analyzer under `LIM-009` (ADR-0010, spec 002 §5.3.1).
//!
//! The archive is listed from its central directory and each eligible entry is
//! decompressed into a counting sink in memory to verify its declared size and
//! CRC. No entry is ever written to disk, and nothing in the archive is run.

use std::io::{self, Read, Seek, SeekFrom};

use ::zip::{CompressionMethod, ZipArchive};

use crate::config::ArchiveConfig;
use crate::domain::{
    Category, CheckStatus, Confidence, Evidence, Finding, Limitation, Severity, Source, SourceType,
    ZipEntry, ZipMetadata,
};
use crate::security::{sanitize_inline, truncate_bytes};

/// Entries smaller than this are exempt from the ratio guard (spec 007 §2):
/// they cannot exhaust resources, and small compressible files are common.
pub const RATIO_FLOOR_BYTES: u64 = 1024 * 1024;
/// Maximum bytes kept of an entry name (spec 002 §4.4).
pub const MAX_NAME_BYTES: usize = 1024;
/// Maximum entry names attached as evidence to one finding.
pub const MAX_EVIDENCE_NAMES: usize = 5;

const EOCD_SIGNATURE: &[u8; 4] = b"PK\x05\x06";
const EOCD_LEN: usize = 22;
const MAX_COMMENT_LEN: usize = 0xFFFF;
const ZIP64_LOCATOR_SIGNATURE: &[u8; 4] = b"PK\x06\x07";
const ZIP64_LOCATOR_LEN: u64 = 20;
const ZIP64_EOCD_SIGNATURE: &[u8; 4] = b"PK\x06\x06";
const ZIP64_EOCD_LEN: usize = 56;

pub struct ZipAnalysis {
    pub metadata: Option<ZipMetadata>,
    pub findings: Vec<Finding>,
    pub status: CheckStatus,
    pub detail: Option<String>,
    pub limitations: Vec<Limitation>,
}

fn source() -> Source {
    Source {
        kind: SourceType::Zip,
        name: "zip".to_string(),
        version: None,
        rule: None,
        rule_namespace: None,
    }
}

fn evidence(kind: &str, label: &str, value: &str) -> Evidence {
    let (value, truncated) = truncate_bytes(&sanitize_inline(value), MAX_NAME_BYTES);
    Evidence {
        kind: kind.to_string(),
        label: label.to_string(),
        value,
        offset: None,
        truncated,
    }
}

fn name_evidence(names: &[String]) -> Vec<Evidence> {
    names
        .iter()
        .take(MAX_EVIDENCE_NAMES)
        .map(|name| evidence("entry", "entry name", name))
        .collect()
}

fn finding(
    key: &str,
    category: Category,
    severity: Severity,
    title: &str,
    description: String,
    evidence: Vec<Evidence>,
) -> Finding {
    Finding {
        finding_key: format!("zip:{key}"),
        category,
        severity,
        confidence: Confidence::High,
        title: title.to_string(),
        description,
        source: source(),
        tags: vec!["archive".to_string()],
        evidence,
    }
}

fn malformed(error: &str) -> ZipAnalysis {
    let detail = sanitize_inline(error);
    ZipAnalysis {
        metadata: None,
        findings: vec![finding(
            "malformed_archive",
            Category::FormatAnomaly,
            Severity::Low,
            "Malformed ZIP archive",
            "The ZIP central directory could not be read; entries are unavailable.".to_string(),
            vec![evidence("header", "parse error", &detail)],
        )],
        status: CheckStatus::Error,
        detail: Some(detail.clone()),
        limitations: vec![Limitation::new(
            "FORMAT_MALFORMED",
            format!("FORMAT_MALFORMED: ZIP central directory could not be read: {detail}"),
        )],
    }
}

/// The archive could not be reopened from disk (LIM-002 truncation path).
pub fn unreadable(error: &str) -> ZipAnalysis {
    let detail = sanitize_inline(error);
    ZipAnalysis {
        metadata: None,
        findings: Vec::new(),
        status: CheckStatus::Error,
        detail: Some(detail.clone()),
        limitations: vec![Limitation::new(
            "ENGINE_ERROR",
            format!("ENGINE_ERROR: zip analyzer could not reopen the archive: {detail}"),
        )],
    }
}

fn le_u16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

fn le_u64(bytes: &[u8], at: usize) -> u64 {
    let mut raw = [0u8; 8];
    raw.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(raw)
}

/// Reads the entry count declared by the end of central directory record
/// (ZIP64 when present) without parsing the central directory itself.
/// `Ok(None)` means no complete record was found.
pub fn declared_entry_count<R: Read + Seek>(reader: &mut R) -> io::Result<Option<u64>> {
    let len = reader.seek(SeekFrom::End(0))?;
    if len < EOCD_LEN as u64 {
        return Ok(None);
    }
    let tail_len = len.min((EOCD_LEN + MAX_COMMENT_LEN) as u64);
    let tail_start = len - tail_len;
    reader.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len as usize];
    reader.read_exact(&mut tail)?;

    let Some(eocd) = (0..=tail.len() - EOCD_LEN)
        .rev()
        .find(|&at| &tail[at..at + 4] == EOCD_SIGNATURE)
    else {
        return Ok(None);
    };
    let count = le_u16(&tail, eocd + 10);
    if count != u16::MAX {
        return Ok(Some(u64::from(count)));
    }

    // ZIP64: the locator sits right before the classic record.
    let eocd_abs = tail_start + eocd as u64;
    if eocd_abs < ZIP64_LOCATOR_LEN {
        return Ok(Some(u64::from(count)));
    }
    let mut locator = [0u8; ZIP64_LOCATOR_LEN as usize];
    reader.seek(SeekFrom::Start(eocd_abs - ZIP64_LOCATOR_LEN))?;
    reader.read_exact(&mut locator)?;
    if &locator[..4] != ZIP64_LOCATOR_SIGNATURE {
        return Ok(Some(u64::from(count)));
    }
    let record_at = le_u64(&locator, 8);
    if record_at.saturating_add(ZIP64_EOCD_LEN as u64) > len {
        return Ok(Some(u64::from(count)));
    }
    let mut record = [0u8; ZIP64_EOCD_LEN];
    reader.seek(SeekFrom::Start(record_at))?;
    reader.read_exact(&mut record)?;
    if &record[..4] != ZIP64_EOCD_SIGNATURE {
        return Ok(Some(u64::from(count)));
    }
    Ok(Some(le_u64(&record, 32)))
}

/// True for names that would escape an extraction root: a `..` component, a
/// leading separator, or a drive prefix.
pub fn is_traversal_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    if bytes.first().is_some_and(|b| *b == b'/' || *b == b'\\') {
        return true;
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    name.split(['/', '\\']).any(|component| component == "..")
}

/// `uncompressed / compressed` rounded to two decimals; `None` when the
/// compressed size is 0.
pub fn ratio(compressed: u64, uncompressed: u64) -> Option<f64> {
    if compressed == 0 {
        return None;
    }
    Some((uncompressed as f64 / compressed as f64 * 100.0).round() / 100.0)
}

#[allow(deprecated)] // `to_u16` is the only public way to read an unknown method id.
fn compression_name(method: CompressionMethod) -> String {
    match method {
        CompressionMethod::Stored => "stored".to_string(),
        CompressionMethod::Deflated => "deflate".to_string(),
        other => format!("method_{}", other.to_u16()),
    }
}

fn is_verifiable(method: CompressionMethod) -> bool {
    matches!(
        method,
        CompressionMethod::Stored | CompressionMethod::Deflated
    )
}

fn limit_result(
    metadata: ZipMetadata,
    reasons: &[String],
    mut findings: Vec<Finding>,
) -> ZipAnalysis {
    let summary = reasons.join("; ");
    findings.push(finding(
        "archive_limit",
        Category::FormatAnomaly,
        Severity::Low,
        "ZIP archive exceeds archive limits",
        "The archive exceeds LIM-009 archive limits; entries were not decompressed.".to_string(),
        reasons
            .iter()
            .take(MAX_EVIDENCE_NAMES)
            .map(|reason| evidence("metric", "archive guard", reason))
            .collect(),
    ));
    ZipAnalysis {
        metadata: Some(metadata),
        findings,
        status: CheckStatus::Ok,
        detail: Some(sanitize_inline(&format!("archive limit: {summary}"))),
        limitations: vec![Limitation::new(
            "ARCHIVE_LIMIT",
            sanitize_inline(&format!(
                "ARCHIVE_LIMIT: {summary}; no entry was decompressed (LIM-009)"
            )),
        )],
    }
}

struct RawEntry {
    entry: ZipEntry,
    raw_name: String,
    method: CompressionMethod,
}

/// Lists and verifies a ZIP archive. `reader` covers the whole file.
pub fn analyze_zip<R: Read + Seek>(mut reader: R, config: &ArchiveConfig) -> ZipAnalysis {
    let max_entries = u64::try_from(config.max_entries).unwrap_or(u64::MAX);

    // Guard 1: declared entry count, before the crate parses the directory.
    let declared = match declared_entry_count(&mut reader) {
        Ok(Some(count)) => count,
        Ok(None) => return malformed("end of central directory record not found"),
        Err(err) => return malformed(&err.to_string()),
    };
    let unlisted = |declared: u64| ZipMetadata {
        declared_entries: declared,
        listed: false,
        entries: Vec::new(),
        total_compressed_bytes: 0,
        total_uncompressed_bytes: 0,
        encrypted_entries: 0,
    };
    if declared > max_entries {
        let reason = format!("declared entries {declared} > max_entries {max_entries}");
        return limit_result(unlisted(declared), &[reason], Vec::new());
    }

    if let Err(err) = reader.seek(SeekFrom::Start(0)) {
        return malformed(&err.to_string());
    }
    let mut archive = match ZipArchive::new(reader) {
        Ok(archive) => archive,
        Err(err) => return malformed(&err.to_string()),
    };
    let found = archive.len() as u64;
    if found > max_entries {
        let reason = format!("central directory entries {found} > max_entries {max_entries}");
        return limit_result(unlisted(found), &[reason], Vec::new());
    }

    // Listing and guards 2-3 on declared sizes.
    let mut raw_entries = Vec::with_capacity(archive.len());
    let mut reasons = Vec::new();
    for index in 0..archive.len() {
        let file = match archive.by_index_raw(index) {
            Ok(file) => file,
            Err(err) => return malformed(&err.to_string()),
        };
        let raw_name = String::from_utf8_lossy(file.name_raw()).into_owned();
        let (name, _) = truncate_bytes(&sanitize_inline(&raw_name), MAX_NAME_BYTES);
        let compressed = file.compressed_size();
        let uncompressed = file.size();
        let method = file.compression();
        if uncompressed > config.max_entry_bytes {
            reasons.push(format!(
                "entry '{name}' declares {uncompressed} bytes > max_entry_bytes {}",
                config.max_entry_bytes
            ));
        }
        if uncompressed >= RATIO_FLOOR_BYTES
            && (compressed == 0 || uncompressed > compressed.saturating_mul(config.max_ratio))
        {
            reasons.push(format!(
                "entry '{name}' ratio {uncompressed}:{compressed} > max_ratio {}:1",
                config.max_ratio
            ));
        }
        raw_entries.push(RawEntry {
            entry: ZipEntry {
                name,
                compressed_size: compressed,
                uncompressed_size: uncompressed,
                ratio: ratio(compressed, uncompressed),
                compression: compression_name(method),
                encrypted: file.encrypted(),
                is_dir: file.is_dir(),
                is_symlink: file.is_symlink(),
                verified: false,
            },
            raw_name,
            method,
        });
    }
    let total_compressed = raw_entries.iter().fold(0u64, |sum, raw| {
        sum.saturating_add(raw.entry.compressed_size)
    });
    let total_uncompressed = raw_entries.iter().fold(0u64, |sum, raw| {
        sum.saturating_add(raw.entry.uncompressed_size)
    });
    if total_uncompressed > config.max_total_bytes {
        reasons.push(format!(
            "declared total {total_uncompressed} bytes > max_total_bytes {}",
            config.max_total_bytes
        ));
    }

    // Guard 4: streaming verification into a counting sink, only when the
    // declared sizes passed.
    let mut integrity_failures = Vec::new();
    if reasons.is_empty() {
        let mut budget = config.max_total_bytes;
        for (index, raw) in raw_entries.iter_mut().enumerate() {
            let entry = &raw.entry;
            if entry.is_dir || entry.is_symlink || entry.encrypted || !is_verifiable(raw.method) {
                continue;
            }
            let cap = entry.uncompressed_size.min(budget);
            let outcome = archive.by_index(index).and_then(|file| {
                let mut limited = file.take(cap.saturating_add(1));
                Ok(io::copy(&mut limited, &mut io::sink())?)
            });
            match outcome {
                Ok(read) if read == entry.uncompressed_size && read <= cap => {
                    budget -= read;
                    raw.entry.verified = true;
                }
                Ok(read) => {
                    budget = budget.saturating_sub(read);
                    integrity_failures.push(raw.raw_name.clone());
                }
                Err(_) => integrity_failures.push(raw.raw_name.clone()),
            }
        }
    }

    let mut findings = Vec::new();
    let traversal: Vec<String> = raw_entries
        .iter()
        .filter(|raw| is_traversal_name(&raw.raw_name))
        .map(|raw| raw.raw_name.clone())
        .collect();
    if !traversal.is_empty() {
        findings.push(finding(
            "path_traversal",
            Category::Heuristic,
            Severity::Medium,
            "ZIP entry name escapes the extraction root",
            format!(
                "{} entr{} use a '..' component, an absolute path, or a drive prefix (zip slip).",
                traversal.len(),
                if traversal.len() == 1 { "y" } else { "ies" }
            ),
            name_evidence(&traversal),
        ));
    }
    let symlinks: Vec<String> = raw_entries
        .iter()
        .filter(|raw| raw.entry.is_symlink)
        .map(|raw| raw.raw_name.clone())
        .collect();
    if !symlinks.is_empty() {
        findings.push(finding(
            "symlink_entry",
            Category::Heuristic,
            Severity::Low,
            "ZIP archive contains symbolic links",
            format!(
                "{} entr{} marked as symbolic links.",
                symlinks.len(),
                if symlinks.len() == 1 {
                    "y is"
                } else {
                    "ies are"
                }
            ),
            name_evidence(&symlinks),
        ));
    }
    let encrypted: Vec<String> = raw_entries
        .iter()
        .filter(|raw| raw.entry.encrypted)
        .map(|raw| raw.raw_name.clone())
        .collect();
    if !encrypted.is_empty() {
        findings.push(finding(
            "encrypted_entries",
            Category::Metadata,
            Severity::Info,
            "ZIP archive contains encrypted entries",
            format!(
                "{} encrypted entr{}; their content cannot be inspected.",
                encrypted.len(),
                if encrypted.len() == 1 { "y" } else { "ies" }
            ),
            name_evidence(&encrypted),
        ));
    }
    if !integrity_failures.is_empty() {
        findings.push(finding(
            "entry_integrity",
            Category::FormatAnomaly,
            Severity::Low,
            "ZIP entry failed integrity verification",
            format!(
                "{} entr{} did not decompress to the declared size and CRC.",
                integrity_failures.len(),
                if integrity_failures.len() == 1 {
                    "y"
                } else {
                    "ies"
                }
            ),
            name_evidence(&integrity_failures),
        ));
    }

    let metadata = ZipMetadata {
        declared_entries: declared,
        listed: true,
        encrypted_entries: encrypted.len() as u64,
        entries: raw_entries.into_iter().map(|raw| raw.entry).collect(),
        total_compressed_bytes: total_compressed,
        total_uncompressed_bytes: total_uncompressed,
    };
    if !reasons.is_empty() {
        return limit_result(metadata, &reasons, findings);
    }
    ZipAnalysis {
        metadata: Some(metadata),
        findings,
        status: CheckStatus::Ok,
        detail: None,
        limitations: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn eocd(count: u16, comment: &[u8]) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend_from_slice(EOCD_SIGNATURE);
        record.extend_from_slice(&[0; 6]);
        record.extend_from_slice(&count.to_le_bytes());
        record.extend_from_slice(&[0; 8]);
        record.extend_from_slice(&(comment.len() as u16).to_le_bytes());
        record.extend_from_slice(comment);
        record
    }

    #[test]
    fn declared_count_reads_classic_record_with_comment() {
        let mut bytes = b"PK\x03\x04junk".to_vec();
        bytes.extend(eocd(7, b"a comment PK"));
        let count = declared_entry_count(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(count, Some(7));
    }

    #[test]
    fn declared_count_is_none_without_a_complete_record() {
        assert_eq!(
            declared_entry_count(&mut Cursor::new(b"PK\x05\x06".to_vec())).unwrap(),
            None
        );
        let mut cut = eocd(1, b"");
        cut.truncate(EOCD_LEN - 1);
        assert_eq!(declared_entry_count(&mut Cursor::new(cut)).unwrap(), None);
        assert_eq!(
            declared_entry_count(&mut Cursor::new(vec![0u8; 100])).unwrap(),
            None
        );
    }

    #[test]
    fn declared_count_follows_zip64_record() {
        let mut bytes = Vec::new();
        let record_at = bytes.len() as u64;
        bytes.extend_from_slice(ZIP64_EOCD_SIGNATURE);
        bytes.extend_from_slice(&[0; 28]);
        bytes.extend_from_slice(&5_000_000u64.to_le_bytes());
        bytes.extend_from_slice(&[0; 16]);
        assert_eq!(bytes.len(), ZIP64_EOCD_LEN);
        bytes.extend_from_slice(ZIP64_LOCATOR_SIGNATURE);
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend_from_slice(&record_at.to_le_bytes());
        bytes.extend_from_slice(&[0; 4]);
        bytes.extend(eocd(u16::MAX, b""));
        let count = declared_entry_count(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(count, Some(5_000_000));
    }

    #[test]
    fn zip64_marker_without_locator_keeps_the_saturated_count() {
        let mut bytes = vec![0u8; 40];
        bytes.extend(eocd(u16::MAX, b""));
        let count = declared_entry_count(&mut Cursor::new(bytes)).unwrap();
        assert_eq!(count, Some(u64::from(u16::MAX)));
    }

    #[test]
    fn traversal_names() {
        for name in [
            "../a",
            "a/../../b",
            "a\\..\\b",
            "/etc/x",
            "\\x",
            "C:/x",
            "c:x",
        ] {
            assert!(is_traversal_name(name), "{name}");
        }
        for name in ["a/b", "..a/b..", "a/.../b", "dir/", "1:x", ""] {
            assert!(!is_traversal_name(name), "{name}");
        }
    }

    #[test]
    fn ratio_rounds_and_handles_zero() {
        assert_eq!(ratio(0, 10), None);
        assert_eq!(ratio(3, 10), Some(3.33));
        assert_eq!(ratio(10, 10), Some(1.0));
    }

    #[test]
    fn garbage_input_is_malformed_not_a_panic() {
        let analysis = analyze_zip(
            Cursor::new(b"PK\x03\x04".to_vec()),
            &ArchiveConfig::default(),
        );
        assert_eq!(analysis.status, CheckStatus::Error);
        assert_eq!(analysis.limitations[0].code, "FORMAT_MALFORMED");
        assert_eq!(analysis.findings[0].finding_key, "zip:malformed_archive");
    }
}
