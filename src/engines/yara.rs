//! YARA-X rule loading and scanning.

use std::path::{Path, PathBuf};
use std::time::Duration;

use sha2::{Digest, Sha256};
use yara_x::{Compiler, MetaValue, Rules, Scanner};

use crate::config::RulesConfig;
use crate::domain::{
    Category, Confidence, EngineState, Evidence, Finding, Limitation, Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

pub const YARA_X_VERSION: &str = "1.25.0";

pub struct YaraLoad {
    pub rules: Option<Rules>,
    pub status: EngineState,
    pub detail: Option<String>,
    pub ruleset_digest: Option<String>,
    pub rule_count: u32,
    pub limitations: Vec<Limitation>,
}

pub enum YaraScanError {
    Timeout,
    Error(String),
}

fn max_severity_meta(value: &str) -> Option<Severity> {
    Severity::from_meta(value)
}

fn meta_to_string(value: &MetaValue<'_>) -> Option<String> {
    match value {
        MetaValue::String(s) => Some((*s).to_string()),
        MetaValue::Bytes(b) => Some(String::from_utf8_lossy(b).into_owned()),
        MetaValue::Integer(i) => Some(i.to_string()),
        MetaValue::Float(f) => Some(f.to_string()),
        MetaValue::Bool(b) => Some(b.to_string()),
    }
}

/// Loads and compiles all rule files from the effective directories.
///
/// `lenient_missing` is used for the default `<home>/rules` directory: a
/// missing default directory means "no rules", not an error.
pub fn load_rules(dirs: &[PathBuf], lenient_missing: bool, config: &RulesConfig) -> YaraLoad {
    let mut limitations = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    if dirs.is_empty() {
        limitations.push(Limitation::new(
            "RULES_EMPTY",
            "RULES_EMPTY: no rules directory configured",
        ));
        return YaraLoad {
            rules: None,
            status: EngineState::Degraded,
            detail: Some("no rules directory configured".to_string()),
            ruleset_digest: None,
            rule_count: 0,
            limitations,
        };
    }
    let multiple_dirs = dirs.len() > 1;
    let mut file_count = 0usize;
    for (dir_index, dir) in dirs.iter().enumerate() {
        match std::fs::metadata(dir) {
            Ok(meta) if meta.is_dir() => {}
            Ok(_) => {
                limitations.push(Limitation::new(
                    "RULES_COMPILE_ERROR",
                    format!(
                        "RULES_COMPILE_ERROR: rules path is not a directory: {}",
                        dir.display()
                    ),
                ));
                return YaraLoad {
                    rules: None,
                    status: EngineState::Error,
                    detail: Some(format!("rules path is not a directory: {}", dir.display())),
                    ruleset_digest: None,
                    rule_count: 0,
                    limitations,
                };
            }
            Err(err)
                if err.kind() == std::io::ErrorKind::NotFound
                    && lenient_missing
                    && dirs.len() == 1 =>
            {
                limitations.push(Limitation::new(
                    "RULES_EMPTY",
                    format!("RULES_EMPTY: no rules directory at {}", dir.display()),
                ));
                return YaraLoad {
                    rules: None,
                    status: EngineState::Degraded,
                    detail: Some("no rules loaded".to_string()),
                    ruleset_digest: None,
                    rule_count: 0,
                    limitations,
                };
            }
            Err(err) => {
                limitations.push(Limitation::new(
                    "RULES_COMPILE_ERROR",
                    format!(
                        "RULES_COMPILE_ERROR: rules directory unreadable: {} ({err})",
                        dir.display()
                    ),
                ));
                return YaraLoad {
                    rules: None,
                    status: EngineState::Error,
                    detail: Some(format!(
                        "rules directory unreadable: {} ({err})",
                        dir.display()
                    )),
                    ruleset_digest: None,
                    rule_count: 0,
                    limitations,
                };
            }
        }
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) => {
                limitations.push(Limitation::new(
                    "RULES_COMPILE_ERROR",
                    format!(
                        "RULES_COMPILE_ERROR: cannot read rules directory {}: {err}",
                        dir.display()
                    ),
                ));
                return YaraLoad {
                    rules: None,
                    status: EngineState::Error,
                    detail: Some(format!("cannot read rules directory: {}", dir.display())),
                    ruleset_digest: None,
                    rule_count: 0,
                    limitations,
                };
            }
        };
        let mut names: Vec<PathBuf> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            let meta = match std::fs::symlink_metadata(&path) {
                Ok(meta) => meta,
                Err(_) => continue,
            };
            if meta.file_type().is_symlink() || !meta.is_file() {
                continue;
            }
            let ext = path
                .extension()
                .map(|e| e.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if ext == "yar" || ext == "yara" {
                names.push(path);
            }
        }
        names.sort();
        for path in names {
            if file_count >= config.max_files {
                limitations.push(Limitation::new(
                    "RULES_LIMIT",
                    format!(
                        "RULES_LIMIT: rule file count limited to {}",
                        config.max_files
                    ),
                ));
                break;
            }
            let file_name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let rel = if multiple_dirs {
                format!("{dir_index}/{file_name}")
            } else {
                file_name
            };
            files.push((rel, path));
            file_count += 1;
        }
        if file_count >= config.max_files {
            break;
        }
    }

    if files.is_empty() {
        limitations.push(Limitation::new(
            "RULES_EMPTY",
            "RULES_EMPTY: no YARA rules found",
        ));
        return YaraLoad {
            rules: None,
            status: EngineState::Degraded,
            detail: Some("no rules found".to_string()),
            ruleset_digest: None,
            rule_count: 0,
            limitations,
        };
    }

    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut total_bytes = 0u64;
    let mut digest = Sha256::new();
    let mut compiler = Compiler::new();
    let mut compile_errors: Vec<String> = Vec::new();
    let mut loaded_digest_entries = 0usize;
    for (rel, path) in &files {
        let bytes = match std::fs::read(path) {
            Ok(bytes) => bytes,
            Err(err) => {
                compile_errors.push(format!("{}: unreadable ({err})", path.display()));
                continue;
            }
        };
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        if total_bytes > config.max_total_bytes {
            limitations.push(Limitation::new(
                "RULES_LIMIT",
                format!(
                    "RULES_LIMIT: ruleset byte size exceeded {} bytes (LIM-010)",
                    config.max_total_bytes
                ),
            ));
            break;
        }
        match std::str::from_utf8(&bytes) {
            Ok(text) => match compiler.add_source(text) {
                Ok(_) => {}
                Err(err) => compile_errors.push(format!("{}: {err}", path.display())),
            },
            Err(_) => compile_errors.push(format!("{}: invalid UTF-8", path.display())),
        }
        digest.update(rel.as_bytes());
        digest.update(b"\0");
        digest.update(&bytes);
        digest.update(b"\0");
        loaded_digest_entries += 1;
    }

    let rules = compiler.build();
    let rule_count = rules.iter().count();
    if rule_count > config.max_rule_count {
        limitations.push(Limitation::new(
            "RULES_LIMIT",
            format!(
                "RULES_LIMIT: compiled rule count {} exceeds {} (LIM-010)",
                rule_count, config.max_rule_count
            ),
        ));
        return YaraLoad {
            rules: None,
            status: EngineState::Error,
            detail: Some(format!(
                "compiled rule count {rule_count} exceeds limit {}",
                config.max_rule_count
            )),
            ruleset_digest: None,
            rule_count: 0,
            limitations,
        };
    }

    let digest_hex = hex::encode(digest.finalize());
    if !compile_errors.is_empty() {
        let joined = compile_errors.join("; ");
        let (detail, _) = truncate_bytes(&sanitize_inline(&joined), 512);
        limitations.push(Limitation::new(
            "RULES_COMPILE_ERROR",
            format!("RULES_COMPILE_ERROR: {detail}"),
        ));
    }

    if rule_count == 0 {
        let detail = if compile_errors.is_empty() {
            "no rules compiled".to_string()
        } else {
            let (d, _) = truncate_bytes(&sanitize_inline(&compile_errors.join("; ")), 512);
            format!("no rules compiled: {d}")
        };
        return YaraLoad {
            rules: None,
            status: EngineState::Error,
            detail: Some(detail),
            ruleset_digest: None,
            rule_count: 0,
            limitations,
        };
    }

    let status = if compile_errors.is_empty() {
        EngineState::Ready
    } else {
        EngineState::Degraded
    };
    let detail = if compile_errors.is_empty() {
        None
    } else {
        Some(format!(
            "{} rule file(s) had compile errors; valid rules were kept",
            compile_errors.len()
        ))
    };
    let _ = loaded_digest_entries;
    YaraLoad {
        rules: Some(rules),
        status,
        detail,
        ruleset_digest: Some(format!("sha256:{digest_hex}")),
        rule_count: rule_count as u32,
        limitations,
    }
}

/// Scans a file with compiled rules and maps matches to findings.
pub fn scan_file(
    rules: &Rules,
    path: &Path,
    timeout: Duration,
    max_evidence_bytes: usize,
) -> Result<Vec<Finding>, YaraScanError> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(timeout);
    scanner.max_matches_per_pattern(64);
    let results = scanner.scan_file(path).map_err(map_scan_error)?;
    Ok(map_results(&results, max_evidence_bytes))
}

/// Scans in-memory bytes (a decompressed ZIP entry, spec 002 §5.10).
pub fn scan_bytes(
    rules: &Rules,
    data: &[u8],
    timeout: Duration,
    max_evidence_bytes: usize,
) -> Result<Vec<Finding>, YaraScanError> {
    let mut scanner = Scanner::new(rules);
    scanner.set_timeout(timeout);
    scanner.max_matches_per_pattern(64);
    let results = scanner.scan(data).map_err(map_scan_error)?;
    Ok(map_results(&results, max_evidence_bytes))
}

fn map_scan_error(err: yara_x::ScanError) -> YaraScanError {
    match err {
        yara_x::ScanError::Timeout => YaraScanError::Timeout,
        other => YaraScanError::Error(sanitize_inline(&other.to_string())),
    }
}

fn map_results(results: &yara_x::ScanResults<'_, '_>, max_evidence_bytes: usize) -> Vec<Finding> {
    let mut findings = Vec::new();
    for rule in results.matching_rules() {
        let identifier = rule.identifier().to_string();
        let mut severity = Severity::Medium;
        let mut confidence = Confidence::High;
        let mut description: Option<String> = None;
        for (key, value) in rule.metadata() {
            let text = meta_to_string(&value);
            match key {
                "nethr_severity" => {
                    if let Some(parsed) = text.as_deref().and_then(max_severity_meta) {
                        severity = parsed;
                    }
                }
                "nethr_confidence" => {
                    if let Some(parsed) = text.as_deref().and_then(Confidence::from_meta) {
                        confidence = parsed;
                    }
                }
                "description" => {
                    description = text;
                }
                _ => {}
            }
        }
        let mut tags: Vec<String> = Vec::new();
        for tag in rule.tags() {
            if tags.len() >= 32 {
                break;
            }
            let (tag, _) = truncate_bytes(&sanitize_inline(tag.identifier()), 64);
            if !tag.is_empty() {
                tags.push(tag);
            }
        }
        let mut evidence: Vec<Evidence> = Vec::new();
        'patterns: for pattern in rule.patterns() {
            let pattern_id = pattern.identifier();
            for m in pattern.matches() {
                if evidence.len() >= 16 {
                    break 'patterns;
                }
                let range = m.range();
                let data = m.data();
                let truncated = data.len() > max_evidence_bytes;
                let slice = if truncated {
                    &data[..max_evidence_bytes]
                } else {
                    data
                };
                let value = sanitize_inline(&String::from_utf8_lossy(slice));
                evidence.push(Evidence {
                    kind: "match".to_string(),
                    label: format!("matched string {pattern_id}"),
                    value,
                    offset: Some(range.start as u64),
                    truncated,
                });
            }
        }
        let (description, _) = match description {
            Some(text) => truncate_bytes(&text, max_evidence_bytes),
            None => ("YARA rule matched the sample.".to_string(), false),
        };
        findings.push(Finding {
            finding_key: format!("yara:{identifier}"),
            category: Category::Signature,
            severity,
            confidence,
            title: format!("YARA rule matched: {}", sanitize_inline(&identifier)),
            description,
            source: Source {
                kind: SourceType::Yara,
                name: "yara-x".to_string(),
                version: Some(YARA_X_VERSION.to_string()),
                rule: Some(identifier),
                rule_namespace: Some(rule.namespace().to_string()),
            },
            tags,
            evidence,
        });
    }
    findings
}
