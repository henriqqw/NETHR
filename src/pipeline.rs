//! Synchronous analysis pipeline for a single file.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::analyze::document::DocumentAnalysis;
use crate::analyze::identify::{self, FORMAT_ELF, FORMAT_OLE, FORMAT_PDF, FORMAT_PE, FORMAT_ZIP};
use crate::analyze::{elf, indicators, ole, ooxml, pdf, pe, script, strings, zip};
use crate::config::{Config, EffectiveLimits, EngineId};
use crate::domain::{
    Analysis, AnalysisMetadata, CheckKind, CheckRun, CheckStatus, Coverage, EngineState, Evidence,
    Finding, Hashes, Limitation, Sample, TOOL_NAME, TOOL_VERSION, ToolInfo, Verdict, ZipMetadata,
};
use crate::engines::EngineRuntime;
use crate::engines::yara::YARA_X_VERSION;
use crate::error::{NethrError, Result};
use crate::security::validate_input_path;
use crate::verdict::compute_verdict;

const READ_CHUNK: usize = 64 * 1024;

/// Read + Seek source for the ZIP analyzers (buffer or reopened file).
trait ReadSeek: Read + Seek {}
impl<T: Read + Seek> ReadSeek for T {}

/// The central directory sits at the end of the archive, so a buffer
/// truncated by LIM-002 cannot hold it: reread the file (spec 007 §2).
fn open_zip<'a>(
    path: &Path,
    buffer: &'a [u8],
    truncated: bool,
) -> std::io::Result<Box<dyn ReadSeek + 'a>> {
    if truncated {
        Ok(Box::new(File::open(path)?))
    } else {
        Ok(Box::new(std::io::Cursor::new(buffer)))
    }
}

fn push_document(
    name: &str,
    result: DocumentAnalysis,
    duration_ms: u64,
    findings: &mut Vec<Finding>,
    limitations: &mut Vec<Limitation>,
    checks: &mut Vec<CheckRun>,
) {
    limitations.extend(result.limitations);
    let count = result.findings.len() as u32;
    findings.extend(result.findings);
    checks.push(CheckRun {
        kind: CheckKind::Analyzer,
        name: name.to_string(),
        status: result.status,
        version: None,
        detail: result.detail,
        duration_ms,
        ruleset_digest: None,
        rule_count: None,
        findings_count: count,
    });
}

/// Rewrites an entry finding per spec 002 §5.10.
fn entry_finding(mut finding: Finding, index: usize, name: &str) -> Finding {
    finding.finding_key = format!("{}#entry:{index}", finding.finding_key);
    let mut evidence = vec![Evidence {
        kind: "archive_entry".to_string(),
        label: "ZIP entry".to_string(),
        value: name.to_string(),
        offset: None,
        truncated: false,
    }];
    evidence.append(&mut finding.evidence);
    evidence.truncate(16);
    finding.evidence = evidence;
    finding
}

struct EntryScan {
    findings: Vec<Finding>,
    limitations: Vec<Limitation>,
    scanned: usize,
}

/// In-memory scanning of eligible ZIP entries (spec 002 §5.10).
fn scan_zip_entries(
    reader: Box<dyn ReadSeek + '_>,
    meta: &ZipMetadata,
    ctx: &PipelineContext<'_>,
) -> EntryScan {
    let mut scan = EntryScan {
        findings: Vec::new(),
        limitations: Vec::new(),
        scanned: 0,
    };
    let mut archive = match ::zip::ZipArchive::new(reader) {
        Ok(archive) => archive,
        Err(err) => {
            scan.limitations.push(Limitation::new(
                "ARCHIVE_ENTRY_ERROR",
                format!("ARCHIVE_ENTRY_ERROR: archive could not be reopened ({err})"),
            ));
            return scan;
        }
    };
    let budget = ctx.config.limits.max_analysis_bytes;
    let max_evidence = ctx.config.limits.max_evidence_bytes;
    let timeout = Duration::from_secs(ctx.config.limits.engine_timeout_seconds);
    let yara_rules = if ctx.engines.wants_yara() {
        ctx.engines.yara.rules.as_ref()
    } else {
        None
    };
    let hashdb = ctx.engines.wants_hashdb() && ctx.engines.hashdb.hashes.is_some();
    let mut spent = 0u64;
    let mut not_scanned = 0usize;
    let mut errors: Vec<String> = Vec::new();
    for (index, entry) in meta.entries.iter().enumerate() {
        let eligible = !entry.is_dir
            && !entry.is_symlink
            && !entry.encrypted
            && entry.verified
            && entry.uncompressed_size <= ctx.config.archive.max_entry_bytes;
        if !eligible {
            continue;
        }
        if spent.saturating_add(entry.uncompressed_size) > budget {
            not_scanned += 1;
            continue;
        }
        let mut bytes = Vec::new();
        let read = archive
            .by_index(index)
            .map_err(|err| err.to_string())
            .and_then(|file| {
                file.take(entry.uncompressed_size + 1)
                    .read_to_end(&mut bytes)
                    .map_err(|err| err.to_string())
            });
        if let Err(err) = read {
            errors.push(format!(
                "entry {index}: {}",
                crate::security::sanitize_inline(&err)
            ));
            continue;
        }
        spent += bytes.len() as u64;
        scan.scanned += 1;
        let format = identify::identify(&bytes, Path::new(&entry.name));
        let mut inner: Vec<Finding> = Vec::new();
        let mut document: Option<DocumentAnalysis> = None;
        if identify::is_script(&format.id) {
            inner.extend(script::analyze_script(&bytes, &format.id, max_evidence).findings);
        } else if format.id == FORMAT_PDF {
            document = Some(pdf::analyze_pdf(&bytes, budget as usize, max_evidence));
        } else if format.id == FORMAT_OLE {
            document = Some(ole::analyze_ole(&bytes, false, max_evidence));
        }
        if let Some(result) = document {
            inner.extend(result.findings);
            for limitation in result.limitations {
                scan.limitations.push(Limitation::new(
                    &limitation.code,
                    format!("{} (ZIP entry {index})", limitation.detail),
                ));
            }
        }
        if let Some(rules) = yara_rules {
            match crate::engines::yara::scan_bytes(rules, &bytes, timeout, max_evidence) {
                Ok(found) => inner.extend(found),
                Err(crate::engines::yara::YaraScanError::Timeout) => {
                    errors.push(format!("entry {index}: YARA-X timeout"));
                }
                Err(crate::engines::yara::YaraScanError::Error(err)) => {
                    errors.push(format!("entry {index}: YARA-X error {err}"));
                }
            }
        }
        if hashdb {
            let sha256 = hex::encode(Sha256::digest(&bytes));
            inner.extend(crate::engines::hashdb::match_finding(
                &ctx.engines.hashdb,
                &sha256,
            ));
        }
        scan.findings.extend(
            inner
                .into_iter()
                .map(|finding| entry_finding(finding, index, &entry.name)),
        );
    }
    if not_scanned > 0 {
        scan.limitations.push(Limitation::new(
            "ARCHIVE_ENTRIES_NOT_SCANNED",
            format!(
                "ARCHIVE_ENTRIES_NOT_SCANNED: {not_scanned} entry(ies) beyond the {budget}-byte in-memory scan budget (LIM-002)"
            ),
        ));
    }
    if !errors.is_empty() {
        let shown: Vec<&str> = errors.iter().take(5).map(String::as_str).collect();
        scan.limitations.push(Limitation::new(
            "ARCHIVE_ENTRY_ERROR",
            format!(
                "ARCHIVE_ENTRY_ERROR: {} ({})",
                errors.len(),
                shown.join("; ")
            ),
        ));
    }
    scan
}

pub struct PipelineContext<'a> {
    pub config: &'a Config,
    pub limits: EffectiveLimits,
    pub engines: &'a EngineRuntime,
}

fn read_hashes(path: &Path, max_file_bytes: u64) -> Result<(Hashes, u64)> {
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(path.display().to_string()));
        }
        Err(err) => {
            return Err(NethrError::io_path(
                "open",
                path.display().to_string(),
                &err,
            ));
        }
    };
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut buffer = vec![0u8; READ_CHUNK];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| NethrError::io_path("read", path.display().to_string(), &err))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_file_bytes {
            return Err(NethrError::max_file_bytes(
                path.display().to_string(),
                max_file_bytes,
                Some(total),
            ));
        }
        sha256.update(&buffer[..read]);
        sha1.update(&buffer[..read]);
        md5.update(&buffer[..read]);
    }
    Ok((
        Hashes {
            sha256: hex::encode(sha256.finalize()),
            sha1: hex::encode(sha1.finalize()),
            md5: hex::encode(md5.finalize()),
        },
        total,
    ))
}

fn read_analysis_bytes(
    path: &Path,
    size_bytes: u64,
    max_analysis_bytes: u64,
) -> Result<(Vec<u8>, bool)> {
    let limit = size_bytes.min(max_analysis_bytes);
    let truncated = size_bytes > max_analysis_bytes;
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(path.display().to_string()));
        }
        Err(err) => {
            return Err(NethrError::io_path(
                "open",
                path.display().to_string(),
                &err,
            ));
        }
    };
    file.seek(SeekFrom::Start(0))
        .map_err(|err| NethrError::io_path("seek", path.display().to_string(), &err))?;
    let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
    let mut buffer = Vec::with_capacity(limit_usize.min(1024 * 1024));
    let mut reader = file.take(limit);
    reader
        .read_to_end(&mut buffer)
        .map_err(|err| NethrError::io_path("read", path.display().to_string(), &err))?;
    Ok((buffer, truncated))
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis().try_into().unwrap_or(u64::MAX)
}

/// Analyzes one file. Never executes the sample.
pub fn analyze_file(path: &Path, ctx: &PipelineContext<'_>) -> Result<Analysis> {
    validate_input_path(path)?;
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(path.display().to_string()));
        }
        Err(err) => {
            return Err(NethrError::io_path(
                "stat",
                path.display().to_string(),
                &err,
            ));
        }
    };
    if !metadata.is_file() {
        return Err(NethrError::not_a_file(
            path.display().to_string(),
            "path is not a regular file",
        ));
    }
    if metadata.len() > ctx.limits.max_file_bytes {
        return Err(NethrError::max_file_bytes(
            path.display().to_string(),
            ctx.limits.max_file_bytes,
            Some(metadata.len()),
        ));
    }

    let (hashes, size_bytes) = read_hashes(path, ctx.limits.max_file_bytes)?;
    let (buffer, truncated) =
        read_analysis_bytes(path, size_bytes, ctx.config.limits.max_analysis_bytes)?;

    let mut limitations: Vec<Limitation> = Vec::new();
    let mut checks: Vec<CheckRun> = Vec::new();
    let mut findings: Vec<Finding> = Vec::new();
    if truncated {
        limitations.push(Limitation::new(
            "ANALYSIS_BYTES_TRUNCATED",
            format!(
                "ANALYSIS_BYTES_TRUNCATED: content analyzers read at most {} of {} bytes (LIM-002)",
                ctx.config.limits.max_analysis_bytes, size_bytes
            ),
        ));
    }

    let format = identify::identify(&buffer, path);

    // Strings analyzer.
    let strings_start = Instant::now();
    let extracted_strings =
        strings::extract_strings(&buffer, &ctx.config.strings, &mut limitations);
    let strings_duration = elapsed_ms(strings_start);
    checks.push(CheckRun::analyzer(
        "strings",
        CheckStatus::Ok,
        strings_duration,
        0,
    ));
    let mut metadata_out = AnalysisMetadata {
        strings: extracted_strings.clone(),
        pe: None,
        elf: None,
        zip: None,
    };
    let extracted_indicators = indicators::extract_indicators(
        &extracted_strings,
        ctx.config.limits.max_indicators,
        ctx.config.limits.max_evidence_bytes,
        &mut limitations,
    );

    // Format-specific analyzers.
    if format.id == FORMAT_PE {
        let start = Instant::now();
        let result = pe::analyze_pe(&buffer);
        let duration = elapsed_ms(start);
        limitations.extend(result.limitations);
        let count = result.findings.len() as u32;
        findings.extend(result.findings);
        metadata_out.pe = result.metadata;
        checks.push(CheckRun {
            kind: CheckKind::Analyzer,
            name: "pe".to_string(),
            status: result.status,
            version: None,
            detail: result.detail,
            duration_ms: duration,
            ruleset_digest: None,
            rule_count: None,
            findings_count: count,
        });
    } else if format.id == FORMAT_ELF {
        let start = Instant::now();
        let result = elf::analyze_elf(&buffer);
        let duration = elapsed_ms(start);
        limitations.extend(result.limitations);
        let count = result.findings.len() as u32;
        findings.extend(result.findings);
        metadata_out.elf = result.metadata;
        checks.push(CheckRun {
            kind: CheckKind::Analyzer,
            name: "elf".to_string(),
            status: result.status,
            version: None,
            detail: result.detail,
            duration_ms: duration,
            ruleset_digest: None,
            rule_count: None,
            findings_count: count,
        });
    } else if format.id == FORMAT_ZIP {
        let start = Instant::now();
        let result = match open_zip(path, &buffer, truncated) {
            Ok(reader) => zip::analyze_zip(reader, &ctx.config.archive),
            Err(err) => zip::unreadable(&err.to_string()),
        };
        let duration = elapsed_ms(start);
        let guard_tripped = result
            .limitations
            .iter()
            .any(|limitation| limitation.code == "ARCHIVE_LIMIT");
        let listing_ok = result.status == CheckStatus::Ok && !guard_tripped;
        limitations.extend(result.limitations);
        let count = result.findings.len() as u32;
        findings.extend(result.findings);
        metadata_out.zip = result.metadata;
        checks.push(CheckRun {
            kind: CheckKind::Analyzer,
            name: "zip".to_string(),
            status: result.status,
            version: None,
            detail: result.detail,
            duration_ms: duration,
            ruleset_digest: None,
            rule_count: None,
            findings_count: count,
        });
        if let (true, Some(meta)) = (listing_ok, metadata_out.zip.as_ref()) {
            let names: Vec<String> = meta
                .entries
                .iter()
                .map(|entry| entry.name.clone())
                .collect();
            if ooxml::is_ooxml(&names) {
                let start = Instant::now();
                let result = match open_zip(path, &buffer, truncated) {
                    Ok(reader) => ooxml::analyze_ooxml(
                        reader,
                        &ctx.config.archive,
                        ctx.config.limits.max_analysis_bytes,
                        ctx.config.limits.max_evidence_bytes,
                    ),
                    Err(err) => DocumentAnalysis {
                        findings: Vec::new(),
                        limitations: vec![Limitation::new(
                            "FORMAT_MALFORMED",
                            format!("FORMAT_MALFORMED: OOXML package unreadable ({err})"),
                        )],
                        status: CheckStatus::Error,
                        detail: Some("OOXML package unreadable".to_string()),
                    },
                };
                push_document(
                    "ooxml",
                    result,
                    elapsed_ms(start),
                    &mut findings,
                    &mut limitations,
                    &mut checks,
                );
            }
            let start = Instant::now();
            let entry_scan = match open_zip(path, &buffer, truncated) {
                Ok(reader) => scan_zip_entries(reader, meta, ctx),
                Err(err) => EntryScan {
                    findings: Vec::new(),
                    limitations: vec![Limitation::new(
                        "ARCHIVE_ENTRY_ERROR",
                        format!("ARCHIVE_ENTRY_ERROR: archive could not be reopened ({err})"),
                    )],
                    scanned: 0,
                },
            };
            let count = entry_scan.findings.len() as u32;
            let status = if entry_scan
                .limitations
                .iter()
                .any(|limitation| limitation.code == "ARCHIVE_ENTRY_ERROR")
            {
                CheckStatus::Error
            } else {
                CheckStatus::Ok
            };
            limitations.extend(entry_scan.limitations);
            findings.extend(entry_scan.findings);
            checks.push(CheckRun {
                kind: CheckKind::Analyzer,
                name: "zip-entries".to_string(),
                status,
                version: None,
                detail: Some(format!(
                    "{} entry(ies) scanned in memory",
                    entry_scan.scanned
                )),
                duration_ms: elapsed_ms(start),
                ruleset_digest: None,
                rule_count: None,
                findings_count: count,
            });
        }
    } else if format.id == FORMAT_PDF {
        let start = Instant::now();
        let result = pdf::analyze_pdf(
            &buffer,
            ctx.config.limits.max_analysis_bytes as usize,
            ctx.config.limits.max_evidence_bytes,
        );
        push_document(
            "pdf",
            result,
            elapsed_ms(start),
            &mut findings,
            &mut limitations,
            &mut checks,
        );
    } else if format.id == FORMAT_OLE {
        let start = Instant::now();
        let result = ole::analyze_ole(&buffer, truncated, ctx.config.limits.max_evidence_bytes);
        push_document(
            "ole",
            result,
            elapsed_ms(start),
            &mut findings,
            &mut limitations,
            &mut checks,
        );
    } else if identify::is_script(&format.id) {
        let start = Instant::now();
        let result =
            script::analyze_script(&buffer, &format.id, ctx.config.limits.max_evidence_bytes);
        let duration = elapsed_ms(start);
        let count = result.findings.len() as u32;
        findings.extend(result.findings);
        checks.push(CheckRun {
            kind: CheckKind::Analyzer,
            name: "script".to_string(),
            status: result.status,
            version: None,
            detail: None,
            duration_ms: duration,
            ruleset_digest: None,
            rule_count: None,
            findings_count: count,
        });
    } else if !identify::has_phase1_analyzer(&format.id) {
        let analyzer_name = format.id.as_str();
        limitations.push(Limitation::new(
            "FORMAT_ANALYZER_UNAVAILABLE",
            format!(
                "FORMAT_ANALYZER_UNAVAILABLE: format-specific analyzer '{}' for format '{}' is not available in this build (Phase 2/4)",
                analyzer_name, format.id
            ),
        ));
        checks.push(CheckRun {
            kind: CheckKind::Analyzer,
            name: analyzer_name.to_string(),
            status: CheckStatus::Unavailable,
            version: None,
            detail: Some(
                "format-specific analyzer is not available in this build (Phase 2/4)".to_string(),
            ),
            duration_ms: 0,
            ruleset_digest: None,
            rule_count: None,
            findings_count: 0,
        });
    }

    // YARA-X engine.
    if ctx.engines.wants_yara() {
        if let Some(rules) = &ctx.engines.yara.rules {
            limitations.extend(ctx.engines.yara.limitations.iter().cloned());
            let start = Instant::now();
            let timeout = Duration::from_secs(ctx.config.limits.engine_timeout_seconds);
            let result = crate::engines::yara::scan_file(
                rules,
                path,
                timeout,
                ctx.config.limits.max_evidence_bytes,
            );
            let duration = elapsed_ms(start);
            match result {
                Ok(engine_findings) => {
                    let count = engine_findings.len() as u32;
                    findings.extend(engine_findings);
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Ok,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: ctx.engines.yara.detail.clone(),
                        duration_ms: duration,
                        ruleset_digest: ctx.engines.yara.ruleset_digest.clone(),
                        rule_count: Some(ctx.engines.yara.rule_count),
                        findings_count: count,
                    });
                }
                Err(crate::engines::yara::YaraScanError::Timeout) => {
                    limitations.push(Limitation::new(
                        "ENGINE_TIMEOUT",
                        format!(
                            "ENGINE_TIMEOUT: YARA-X scan exceeded {} seconds (LIM-008)",
                            ctx.config.limits.engine_timeout_seconds
                        ),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Timeout,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: Some("scan timed out".to_string()),
                        duration_ms: duration,
                        ruleset_digest: ctx.engines.yara.ruleset_digest.clone(),
                        rule_count: Some(ctx.engines.yara.rule_count),
                        findings_count: 0,
                    });
                }
                Err(crate::engines::yara::YaraScanError::Error(message)) => {
                    limitations.push(Limitation::new(
                        "ENGINE_ERROR",
                        format!("ENGINE_ERROR: YARA-X failed: {message}"),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Error,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: Some(message),
                        duration_ms: duration,
                        ruleset_digest: ctx.engines.yara.ruleset_digest.clone(),
                        rule_count: Some(ctx.engines.yara.rule_count),
                        findings_count: 0,
                    });
                }
            }
        } else {
            let detail = ctx
                .engines
                .yara
                .detail
                .clone()
                .unwrap_or_else(|| "unavailable".to_string());
            match ctx.engines.yara.status {
                EngineState::Unavailable => {
                    limitations.push(Limitation::new(
                        "ENGINE_UNAVAILABLE",
                        format!("ENGINE_UNAVAILABLE: YARA-X unavailable: {detail}"),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Unavailable,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: Some(detail),
                        duration_ms: 0,
                        ruleset_digest: None,
                        rule_count: Some(0),
                        findings_count: 0,
                    });
                }
                EngineState::Error => {
                    let mut had_rule_limitation = false;
                    for limitation in &ctx.engines.yara.limitations {
                        if limitation.code.starts_with("RULES_") {
                            had_rule_limitation = true;
                        }
                        limitations.push(limitation.clone());
                    }
                    if !had_rule_limitation {
                        limitations.push(Limitation::new(
                            "ENGINE_ERROR",
                            format!("ENGINE_ERROR: YARA-X failed: {detail}"),
                        ));
                    }
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Error,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: Some(detail),
                        duration_ms: 0,
                        ruleset_digest: None,
                        rule_count: Some(0),
                        findings_count: 0,
                    });
                }
                _ => {
                    let mut had_rule_limitation = false;
                    for limitation in &ctx.engines.yara.limitations {
                        if limitation.code.starts_with("RULES_") {
                            had_rule_limitation = true;
                        }
                        limitations.push(limitation.clone());
                    }
                    if !had_rule_limitation {
                        limitations.push(Limitation::new(
                            "RULES_EMPTY",
                            "RULES_EMPTY: no YARA rules loaded",
                        ));
                    }
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "yara-x".to_string(),
                        status: CheckStatus::Skipped,
                        version: Some(YARA_X_VERSION.to_string()),
                        detail: Some(detail),
                        duration_ms: 0,
                        ruleset_digest: None,
                        rule_count: Some(0),
                        findings_count: 0,
                    });
                }
            }
        }
    } else if ctx.engines.is_auto() && ctx.engines.yara_enabled {
        // Enabled in auto without usable rules: skipped without limitation.
        checks.push(CheckRun {
            kind: CheckKind::Engine,
            name: "yara-x".to_string(),
            status: CheckStatus::Skipped,
            version: Some(YARA_X_VERSION.to_string()),
            detail: Some(
                ctx.engines
                    .yara
                    .detail
                    .clone()
                    .unwrap_or_else(|| "no rules loaded".to_string()),
            ),
            duration_ms: 0,
            ruleset_digest: None,
            rule_count: Some(0),
            findings_count: 0,
        });
    }

    // ClamAV external engine (clamd INSTREAM or clamscan on stdin).
    let explicit_clamav = ctx.engines.explicit_contains(EngineId::Clamav);
    let auto_clamav = ctx.engines.is_auto() && ctx.engines.clamav_enabled;
    if explicit_clamav || auto_clamav {
        let probe = ctx.engines.clamav_probe(ctx.config);
        match probe.state {
            EngineState::Ready => {
                if let Some(backend) = probe.backend {
                    let start = Instant::now();
                    let result = crate::engines::clamav::scan_file(
                        &ctx.config.engines.clamav,
                        path,
                        backend,
                    );
                    let duration = elapsed_ms(start);
                    match result {
                        Ok(result) => {
                            let matched = match result.outcome {
                                crate::engines::clamav::ClamOutcome::Clean => None,
                                crate::engines::clamav::ClamOutcome::Found(signature) => {
                                    Some(crate::engines::clamav::finding_from_detection(
                                        &signature,
                                        probe.version.as_deref(),
                                        ctx.config.limits.max_evidence_bytes,
                                    ))
                                }
                            };
                            let count = u32::from(matched.is_some());
                            findings.extend(matched);
                            checks.push(CheckRun {
                                kind: CheckKind::Engine,
                                name: "clamav".to_string(),
                                status: CheckStatus::Ok,
                                version: probe.version.clone(),
                                detail: Some(format!("{} scan completed", result.backend.as_str())),
                                duration_ms: duration,
                                ruleset_digest: None,
                                rule_count: None,
                                findings_count: count,
                            });
                        }
                        Err(crate::engines::clamav::ClamError::Timeout) => {
                            limitations.push(Limitation::new(
                                "ENGINE_TIMEOUT",
                                format!(
                                    "ENGINE_TIMEOUT: ClamAV scan exceeded {} seconds",
                                    ctx.config.engines.clamav.timeout_seconds
                                ),
                            ));
                            checks.push(CheckRun {
                                kind: CheckKind::Engine,
                                name: "clamav".to_string(),
                                status: CheckStatus::Timeout,
                                version: probe.version.clone(),
                                detail: Some("scan timed out".to_string()),
                                duration_ms: duration,
                                ruleset_digest: None,
                                rule_count: None,
                                findings_count: 0,
                            });
                        }
                        Err(crate::engines::clamav::ClamError::Unavailable(detail)) => {
                            if explicit_clamav {
                                limitations.push(Limitation::new(
                                    "ENGINE_UNAVAILABLE",
                                    format!("ENGINE_UNAVAILABLE: clamav unavailable: {detail}"),
                                ));
                            }
                            checks.push(CheckRun {
                                kind: CheckKind::Engine,
                                name: "clamav".to_string(),
                                status: CheckStatus::Unavailable,
                                version: probe.version.clone(),
                                detail: Some(detail),
                                duration_ms: duration,
                                ruleset_digest: None,
                                rule_count: None,
                                findings_count: 0,
                            });
                        }
                        Err(crate::engines::clamav::ClamError::Error(detail)) => {
                            limitations.push(Limitation::new(
                                "ENGINE_ERROR",
                                format!("ENGINE_ERROR: ClamAV: {detail}"),
                            ));
                            checks.push(CheckRun {
                                kind: CheckKind::Engine,
                                name: "clamav".to_string(),
                                status: CheckStatus::Error,
                                version: probe.version.clone(),
                                detail: Some(detail),
                                duration_ms: duration,
                                ruleset_digest: None,
                                rule_count: None,
                                findings_count: 0,
                            });
                        }
                    }
                } else {
                    let detail = "ClamAV probe did not select a backend".to_string();
                    limitations.push(Limitation::new(
                        "ENGINE_ERROR",
                        format!("ENGINE_ERROR: ClamAV: {detail}"),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "clamav".to_string(),
                        status: CheckStatus::Error,
                        version: probe.version.clone(),
                        detail: Some(detail),
                        duration_ms: 0,
                        ruleset_digest: None,
                        rule_count: None,
                        findings_count: 0,
                    });
                }
            }
            EngineState::Unavailable => {
                let detail = probe
                    .detail
                    .clone()
                    .unwrap_or_else(|| "unavailable".to_string());
                if explicit_clamav {
                    limitations.push(Limitation::new(
                        "ENGINE_UNAVAILABLE",
                        format!("ENGINE_UNAVAILABLE: clamav unavailable: {detail}"),
                    ));
                }
                checks.push(CheckRun {
                    kind: CheckKind::Engine,
                    name: "clamav".to_string(),
                    status: CheckStatus::Unavailable,
                    version: probe.version.clone(),
                    detail: Some(detail),
                    duration_ms: 0,
                    ruleset_digest: None,
                    rule_count: None,
                    findings_count: 0,
                });
            }
            EngineState::Error | EngineState::Degraded => {
                let detail = probe
                    .detail
                    .clone()
                    .unwrap_or_else(|| "clamav probe failed".to_string());
                let (status, limitation_code, message) = if probe.timed_out {
                    (
                        CheckStatus::Timeout,
                        "ENGINE_TIMEOUT",
                        "ENGINE_TIMEOUT: ClamAV probe timed out".to_string(),
                    )
                } else {
                    (
                        CheckStatus::Error,
                        "ENGINE_ERROR",
                        format!("ENGINE_ERROR: ClamAV: {detail}"),
                    )
                };
                limitations.push(Limitation::new(limitation_code, message));
                checks.push(CheckRun {
                    kind: CheckKind::Engine,
                    name: "clamav".to_string(),
                    status,
                    version: probe.version.clone(),
                    detail: Some(detail),
                    duration_ms: 0,
                    ruleset_digest: None,
                    rule_count: None,
                    findings_count: 0,
                });
            }
        }
    }

    // HashDB engine.
    if ctx.engines.wants_hashdb() {
        if ctx.engines.hashdb.hashes.is_some() {
            limitations.extend(ctx.engines.hashdb.limitations.iter().cloned());
            let matched =
                crate::engines::hashdb::match_finding(&ctx.engines.hashdb, &hashes.sha256);
            let count = u32::from(matched.is_some());
            findings.extend(matched);
            checks.push(CheckRun {
                kind: CheckKind::Engine,
                name: "hashdb".to_string(),
                status: CheckStatus::Ok,
                version: None,
                detail: ctx.engines.hashdb.detail.clone(),
                duration_ms: 0,
                ruleset_digest: ctx.engines.hashdb.ruleset_digest.clone(),
                rule_count: Some(ctx.engines.hashdb.rule_count),
                findings_count: count,
            });
        } else if ctx.engines.hashdb.status == EngineState::Unavailable {
            let detail = ctx
                .engines
                .hashdb
                .detail
                .clone()
                .unwrap_or_else(|| "unavailable".to_string());
            limitations.push(Limitation::new(
                "ENGINE_UNAVAILABLE",
                format!("ENGINE_UNAVAILABLE: hashdb unavailable: {detail}"),
            ));
            checks.push(CheckRun {
                kind: CheckKind::Engine,
                name: "hashdb".to_string(),
                status: CheckStatus::Unavailable,
                version: None,
                detail: Some(detail),
                duration_ms: 0,
                ruleset_digest: None,
                rule_count: None,
                findings_count: 0,
            });
        } else {
            let detail = ctx
                .engines
                .hashdb
                .detail
                .clone()
                .unwrap_or_else(|| "hash database error".to_string());
            let mut had_limitation = false;
            for limitation in &ctx.engines.hashdb.limitations {
                if limitation.code == "HASHDB_LIMIT" || limitation.code == "ENGINE_ERROR" {
                    had_limitation = true;
                }
                limitations.push(limitation.clone());
            }
            if !had_limitation {
                limitations.push(Limitation::new(
                    "ENGINE_ERROR",
                    format!("ENGINE_ERROR: hashdb: {detail}"),
                ));
            }
            checks.push(CheckRun {
                kind: CheckKind::Engine,
                name: "hashdb".to_string(),
                status: CheckStatus::Error,
                version: None,
                detail: Some(detail),
                duration_ms: 0,
                ruleset_digest: None,
                rule_count: None,
                findings_count: 0,
            });
        }
    }

    // VirusTotal engine (hash-only lookup; network is used only here).
    if ctx.engines.wants_virustotal() {
        let vt = &ctx.engines.virustotal;
        let explicit = ctx.engines.explicit_contains(EngineId::Virustotal);
        if vt.is_ready() {
            let start = Instant::now();
            let result = crate::engines::virustotal::lookup(vt, &hashes.sha256);
            let duration = elapsed_ms(start);
            match result {
                Ok(crate::engines::virustotal::LookupResult::NotFound) => {
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "virustotal".to_string(),
                        status: CheckStatus::Ok,
                        version: None,
                        detail: Some("no record for SHA-256".to_string()),
                        duration_ms: duration,
                        ruleset_digest: None,
                        rule_count: None,
                        findings_count: 0,
                    });
                }
                Ok(crate::engines::virustotal::LookupResult::Stats(stats)) => {
                    let matched = crate::engines::virustotal::finding_from_stats(
                        stats,
                        &hashes.sha256,
                        ctx.config.limits.max_evidence_bytes,
                    );
                    let count = u32::from(matched.is_some());
                    findings.extend(matched);
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "virustotal".to_string(),
                        status: CheckStatus::Ok,
                        version: None,
                        detail: None,
                        duration_ms: duration,
                        ruleset_digest: None,
                        rule_count: None,
                        findings_count: count,
                    });
                }
                Err(crate::engines::virustotal::VtError::Timeout) => {
                    limitations.push(Limitation::new(
                        "ENGINE_TIMEOUT",
                        format!(
                            "ENGINE_TIMEOUT: VirusTotal lookup exceeded {} seconds",
                            ctx.config.engines.virustotal.timeout_seconds
                        ),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "virustotal".to_string(),
                        status: CheckStatus::Timeout,
                        version: None,
                        detail: Some("lookup timed out".to_string()),
                        duration_ms: duration,
                        ruleset_digest: None,
                        rule_count: None,
                        findings_count: 0,
                    });
                }
                Err(crate::engines::virustotal::VtError::Error(message)) => {
                    limitations.push(Limitation::new(
                        "ENGINE_ERROR",
                        format!("ENGINE_ERROR: VirusTotal: {message}"),
                    ));
                    checks.push(CheckRun {
                        kind: CheckKind::Engine,
                        name: "virustotal".to_string(),
                        status: CheckStatus::Error,
                        version: None,
                        detail: Some(message),
                        duration_ms: duration,
                        ruleset_digest: None,
                        rule_count: None,
                        findings_count: 0,
                    });
                }
            }
        } else if explicit {
            let detail = vt.detail().unwrap_or("unavailable").to_string();
            limitations.push(Limitation::new(
                "ENGINE_UNAVAILABLE",
                format!("ENGINE_UNAVAILABLE: virustotal unavailable: {detail}"),
            ));
            checks.push(CheckRun {
                kind: CheckKind::Engine,
                name: "virustotal".to_string(),
                status: CheckStatus::Unavailable,
                version: None,
                detail: Some(detail),
                duration_ms: 0,
                ruleset_digest: None,
                rule_count: None,
                findings_count: 0,
            });
        } else if ctx.engines.is_auto() && vt.enabled() {
            // Enabled in auto but unavailable (for example missing API key):
            // recorded as unavailable without making coverage incomplete.
            checks.push(CheckRun {
                kind: CheckKind::Engine,
                name: "virustotal".to_string(),
                status: CheckStatus::Unavailable,
                version: None,
                detail: Some(vt.detail().unwrap_or("unavailable").to_string()),
                duration_ms: 0,
                ruleset_digest: None,
                rule_count: None,
                findings_count: 0,
            });
        }
    }

    // Consolidate findings: sort, dedupe by finding_key, enforce LIM-004.
    Finding::sort_findings(&mut findings);
    let mut unique: Vec<Finding> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    for finding in findings {
        if let Some(&i) = index.get(&finding.finding_key) {
            let existing = &mut unique[i];
            if existing.severity == finding.severity && existing.source.kind != finding.source.kind
            {
                existing.confidence = existing.confidence.bump();
            }
        } else {
            index.insert(finding.finding_key.clone(), unique.len());
            unique.push(finding);
        }
    }
    let max_findings = ctx.config.limits.max_findings_per_analysis;
    if unique.len() > max_findings {
        unique.truncate(max_findings);
        limitations.push(Limitation::new(
            "FINDINGS_TRUNCATED",
            format!("FINDINGS_TRUNCATED: findings limited to {max_findings} (LIM-004)"),
        ));
    }
    let findings = unique;

    let auto = ctx.engines.is_auto();
    let complete = limitations.is_empty()
        && checks.iter().all(|check| {
            check.status == CheckStatus::Ok
                || (auto
                    && check.kind == CheckKind::Engine
                    && matches!(
                        check.status,
                        CheckStatus::Unavailable | CheckStatus::Skipped
                    ))
        });
    let coverage = Coverage {
        complete,
        limitations,
        checks,
    };
    let verdict: Verdict = compute_verdict(&findings, &coverage);

    let file_name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    let analysis = Analysis {
        analysis_id: Uuid::now_v7().to_string(),
        created_at: format_utc_millis(OffsetDateTime::now_utc()),
        tool: ToolInfo {
            name: TOOL_NAME.to_string(),
            version: TOOL_VERSION.to_string(),
        },
        sample: Sample {
            input_path: path.display().to_string(),
            file_name,
            size_bytes,
            format,
            hashes,
        },
        metadata: metadata_out,
        verdict,
        findings,
        indicators: extracted_indicators,
        coverage,
        dynamic: None,
    };
    Ok(analysis)
}

pub(crate) fn format_utc_millis(now: OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        now.millisecond()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::Month;

    #[test]
    fn utc_timestamp_uses_rfc3339_with_milliseconds() {
        let dt = time::Date::from_calendar_date(2026, Month::December, 21)
            .unwrap()
            .with_hms_milli(19, 24, 57, 123)
            .unwrap()
            .assume_utc();
        assert_eq!(format_utc_millis(dt), "2026-12-21T19:24:57.123Z");
        assert_eq!(
            format_utc_millis(OffsetDateTime::UNIX_EPOCH),
            "1970-01-01T00:00:00.000Z"
        );
    }
}
