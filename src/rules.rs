//! Controlled YARA rule updates (spec 003 §3.6, spec 004 §7).
//!
//! A candidate set is acquired from a local directory or an explicit URL with
//! a mandatory SHA-256, compiled strictly in a staging directory, installed as
//! `sets/<digest-hex>/`, and activated by atomically rewriting `active.json`.
//! The active set is never modified in place.

use std::collections::BTreeSet;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::config::{Config, RulesConfig, engine_timeout, validate_api_base_url};
use crate::domain::{TOOL_NAME, TOOL_VERSION};
use crate::engines::yara;
use crate::error::{E_RULES_CHECKSUM, E_RULES_INVALID, NethrError, Result};
use crate::security::{sanitize_inline, truncate_bytes};

pub const ACTIVE_FILE: &str = "active.json";
pub const SETS_DIR: &str = "sets";
pub const MANIFEST_FILE: &str = "manifest.json";
/// Sets kept after an update: the active one and the two most recent others.
pub const KEEP_SETS: usize = 3;
const MAX_REPORTED_ERRORS: usize = 10;
const STAGING_PREFIX: &str = ".staging-";

/// Result of a successful update (`kind: "rules_update"`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesUpdateData {
    pub digest: String,
    pub rule_count: u32,
    pub files: usize,
    pub ignored_files: usize,
    pub source: String,
    pub installed_at: String,
    pub previous_digest: Option<String>,
    pub already_installed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
struct ActivePointer {
    digest: String,
    activated_at: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ManifestFile {
    path: String,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    digest: String,
    rule_count: u32,
    files: Vec<ManifestFile>,
    source: String,
    installed_at: String,
    nethr_version: String,
}

/// A candidate set held in memory before it touches the rules directory.
struct Candidate {
    files: Vec<(String, Vec<u8>)>,
    ignored: usize,
}

fn rules_invalid(message: impl Into<String>, details: serde_json::Value) -> NethrError {
    NethrError::new(E_RULES_INVALID, message, details, 1)
}

fn checksum_error(message: impl Into<String>) -> NethrError {
    NethrError::new(E_RULES_CHECKSUM, message, json!({}), 1)
}

pub(crate) fn utc_now() -> String {
    let now = OffsetDateTime::now_utc();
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

/// Flat, portable rule-bundle file name: `[A-Za-z0-9._-]+`, not `.`/`..`.
pub fn is_safe_file_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn is_rule_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".yar") || lower.ends_with(".yara")
}

fn parse_sha256(value: Option<&str>) -> Result<String> {
    let Some(value) = value else {
        return Err(checksum_error("--sha256 is required for a URL source"));
    };
    let value = value.trim().to_ascii_lowercase();
    if value.len() != 64 || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(checksum_error("--sha256 must be 64 hexadecimal characters"));
    }
    Ok(value)
}

fn check_limits(files: &[(String, Vec<u8>)], config: &RulesConfig) -> Result<()> {
    if files.len() > config.max_files {
        return Err(rules_invalid(
            format!(
                "rule set has more than {} files (LIM-010)",
                config.max_files
            ),
            json!({ "files": files.len(), "limit": config.max_files }),
        ));
    }
    let total: u64 = files.iter().map(|(_, bytes)| bytes.len() as u64).sum();
    if total > config.max_total_bytes {
        return Err(rules_invalid(
            format!(
                "rule set exceeds {} bytes (LIM-010)",
                config.max_total_bytes
            ),
            json!({ "bytes": total, "limit": config.max_total_bytes }),
        ));
    }
    Ok(())
}

fn acquire_dir(dir: &Path, config: &RulesConfig) -> Result<Candidate> {
    let display = dir.display().to_string();
    let meta = match std::fs::metadata(dir) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(display));
        }
        Err(err) => return Err(NethrError::io_path("stat", display, &err)),
    };
    if !meta.is_dir() {
        return Err(NethrError::not_a_file(
            display,
            "rules source must be a directory or an URL",
        ));
    }
    let entries =
        std::fs::read_dir(dir).map_err(|err| NethrError::io_path("read_dir", &display, &err))?;
    let mut files = Vec::new();
    let mut ignored = 0usize;
    let mut names: Vec<PathBuf> = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        names.push(path);
    }
    names.sort();
    let mut total = 0u64;
    for path in names {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        if !is_rule_file(&name) {
            ignored += 1;
            continue;
        }
        if !is_safe_file_name(&name) {
            return Err(rules_invalid(
                "rule file name is not a portable flat name",
                json!({ "file": sanitize_inline(&name) }),
            ));
        }
        if files.len() >= config.max_files {
            return Err(rules_invalid(
                format!(
                    "rule set has more than {} files (LIM-010)",
                    config.max_files
                ),
                json!({ "limit": config.max_files }),
            ));
        }
        let file = std::fs::File::open(&path)
            .map_err(|err| NethrError::io_path("open", path.display().to_string(), &err))?;
        let remaining = config.max_total_bytes.saturating_sub(total);
        let mut bytes = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|err| NethrError::io_path("read", path.display().to_string(), &err))?;
        total = total.saturating_add(bytes.len() as u64);
        if total > config.max_total_bytes {
            return Err(rules_invalid(
                format!(
                    "rule set exceeds {} bytes (LIM-010)",
                    config.max_total_bytes
                ),
                json!({ "limit": config.max_total_bytes }),
            ));
        }
        files.push((name, bytes));
    }
    Ok(Candidate { files, ignored })
}

fn url_file_name(url: &str) -> String {
    let path = url
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(url)
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let last = path.rsplit('/').next().unwrap_or("");
    if path.contains('/') && is_safe_file_name(last) && is_rule_file(last) {
        last.to_string()
    } else {
        "rules.yar".to_string()
    }
}

/// Validates the URL shape before any network access.
fn validate_url(url: &str) -> Result<()> {
    if let Err(reason) = validate_api_base_url(url) {
        return Err(NethrError::usage_with(
            format!("invalid rules URL: {reason}"),
            json!({ "url": sanitize_inline(url) }),
        ));
    }
    let authority = url
        .split_once("://")
        .map(|(_, rest)| rest.split('/').next().unwrap_or(""))
        .unwrap_or("");
    if authority.contains('@') {
        return Err(NethrError::usage(
            "rules URL must not contain credentials (user@host)",
        ));
    }
    Ok(())
}

fn download(url: &str, config: &Config) -> Result<Vec<u8>> {
    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(engine_timeout(config).max(Duration::from_secs(1))))
        .http_status_as_error(false)
        .max_redirects(0)
        .user_agent(format!("{TOOL_NAME}/{TOOL_VERSION}"))
        .build();
    let agent: ureq::Agent = agent_config.into();
    let network_error = |reason: String| {
        NethrError::io(
            "rules download failed",
            json!({ "url": sanitize_inline(url), "reason": sanitize_inline(&reason) }),
        )
    };
    let mut response = agent
        .get(url)
        .call()
        .map_err(|err| network_error(err.to_string()))?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(network_error(format!("HTTP status {status}")));
    }
    let limit = config.rules.max_total_bytes;
    response
        .body_mut()
        .with_config()
        .limit(limit)
        .read_to_vec()
        .map_err(|err| match err {
            ureq::Error::BodyExceedsLimit(_) => rules_invalid(
                format!("download exceeds {limit} bytes (LIM-010)"),
                json!({ "limit": limit }),
            ),
            other => network_error(other.to_string()),
        })
}

fn acquire_zip(bytes: &[u8], config: &RulesConfig) -> Result<Candidate> {
    let unsafe_zip =
        |reason: String| rules_invalid("unsafe rules bundle", json!({ "reason": reason }));
    // The declared count is read before parsing: the crate merges entries
    // with duplicate names, which would hide an ambiguous bundle.
    let declared = crate::analyze::zip::declared_entry_count(&mut Cursor::new(bytes))
        .map_err(|err| unsafe_zip(format!("unreadable ZIP: {err}")))?
        .ok_or_else(|| unsafe_zip("missing end of central directory record".to_string()))?;
    if declared > config.max_files as u64 {
        return Err(unsafe_zip(format!(
            "{declared} entries exceed rules.max_files {}",
            config.max_files
        )));
    }
    let mut archive = ::zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|err| unsafe_zip(format!("unreadable ZIP: {err}")))?;
    if archive.len() as u64 != declared {
        return Err(unsafe_zip(
            "duplicate or inconsistent entry names in the central directory".to_string(),
        ));
    }
    if archive.len() > config.max_files {
        return Err(unsafe_zip(format!(
            "{} entries exceed rules.max_files {}",
            archive.len(),
            config.max_files
        )));
    }
    let mut files = Vec::new();
    let mut ignored = 0usize;
    let mut seen = BTreeSet::new();
    let mut total = 0u64;
    for index in 0..archive.len() {
        let entry = archive
            .by_index(index)
            .map_err(|err| unsafe_zip(format!("entry {index}: {err}")))?;
        let name = String::from_utf8_lossy(entry.name_raw()).into_owned();
        let shown = truncate_bytes(&sanitize_inline(&name), 256).0;
        if entry.is_dir() || entry.is_symlink() || entry.encrypted() || !is_safe_file_name(&name) {
            return Err(unsafe_zip(format!(
                "entry '{shown}' is not a flat, plain, safely named file"
            )));
        }
        if !seen.insert(name.clone()) {
            return Err(unsafe_zip(format!("duplicate entry '{shown}'")));
        }
        if !is_rule_file(&name) {
            ignored += 1;
            continue;
        }
        let remaining = config.max_total_bytes.saturating_sub(total);
        let mut data = Vec::new();
        entry
            .take(remaining.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|err| unsafe_zip(format!("entry '{shown}': {err}")))?;
        total = total.saturating_add(data.len() as u64);
        if total > config.max_total_bytes {
            return Err(rules_invalid(
                format!(
                    "bundle exceeds {} uncompressed bytes (LIM-010)",
                    config.max_total_bytes
                ),
                json!({ "limit": config.max_total_bytes }),
            ));
        }
        files.push((name, data));
    }
    Ok(Candidate { files, ignored })
}

fn is_url(from: &str) -> bool {
    from.contains("://")
}

fn read_active(base: &Path) -> std::result::Result<Option<ActivePointer>, String> {
    let path = base.join(ACTIVE_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("cannot read {}: {err}", path.display())),
    };
    let pointer: ActivePointer = serde_json::from_str(&text)
        .map_err(|err| format!("malformed {}: {err}", path.display()))?;
    let hex = pointer
        .digest
        .strip_prefix("sha256:")
        .filter(|hex| hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("invalid digest in {}", path.display()))?;
    if !base.join(SETS_DIR).join(hex).is_dir() {
        return Err(format!("active set {hex} is missing"));
    }
    Ok(Some(pointer))
}

/// Rules directory for the default resolution (spec 004 §3.2 step 3):
/// `Ok(Some(dir))` for an active set, `Ok(None)` when no pointer exists
/// (manual files in `base`), `Err` for a broken pointer.
pub fn active_set_dir(base: &Path) -> std::result::Result<Option<PathBuf>, String> {
    Ok(read_active(base)?.map(|pointer| {
        base.join(SETS_DIR)
            .join(pointer.digest.trim_start_matches("sha256:"))
    }))
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".{}.tmp-{}", ACTIVE_FILE, uuid::Uuid::now_v7()));
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        std::fs::rename(&tmp, path)
    };
    write().map_err(|err| {
        let _ = std::fs::remove_file(&tmp);
        NethrError::io_path("write", path.display().to_string(), &err)
    })
}

fn compile_strict(dir: &Path, config: &RulesConfig) -> Result<(String, u32)> {
    let load = yara::load_rules(&[dir.to_path_buf()], false, config);
    let errors: Vec<String> = load
        .limitations
        .iter()
        .filter(|l| l.code != "RULES_EMPTY")
        .map(|l| truncate_bytes(&sanitize_inline(&l.detail), 512).0)
        .take(MAX_REPORTED_ERRORS)
        .collect();
    match (load.rules, load.ruleset_digest) {
        (Some(_), Some(digest)) if errors.is_empty() => Ok((digest, load.rule_count)),
        _ => {
            let mut errors = errors;
            if errors.is_empty() {
                errors.push(
                    load.detail
                        .unwrap_or_else(|| "no rules compiled".to_string()),
                );
            }
            Err(rules_invalid(
                "candidate rule set does not compile; the active set is unchanged",
                json!({ "errors": errors }),
            ))
        }
    }
}

fn installed_at_of(set: &Path) -> String {
    std::fs::read_to_string(set.join(MANIFEST_FILE))
        .ok()
        .and_then(|text| serde_json::from_str::<Manifest>(&text).ok())
        .map(|manifest| manifest.installed_at)
        .unwrap_or_default()
}

/// Keeps the active set and the most recently installed others.
fn apply_retention(sets: &Path, active_hex: &str) {
    let Ok(entries) = std::fs::read_dir(sets) else {
        return;
    };
    let mut others: Vec<(String, PathBuf)> = entries
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().to_string();
            let is_set = name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit());
            (is_set && name != active_hex && entry.path().is_dir())
                .then(|| (installed_at_of(&entry.path()), entry.path()))
        })
        .collect();
    others.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in others.into_iter().skip(KEEP_SETS - 1) {
        let _ = std::fs::remove_dir_all(path);
    }
}

/// Runs `rules update`. `base` is `<home>/rules` or `--rules-dir`.
pub fn update(
    from: &str,
    sha256: Option<&str>,
    base: &Path,
    config: &Config,
) -> Result<RulesUpdateData> {
    let rules_config = &config.rules;
    let (candidate, source) = if is_url(from) {
        validate_url(from)?;
        let expected = parse_sha256(sha256)?;
        let body = download(from, config)?;
        let actual = hex::encode(Sha256::digest(&body));
        if actual != expected {
            return Err(NethrError::new(
                E_RULES_CHECKSUM,
                "downloaded rules do not match --sha256; nothing was installed",
                json!({ "expected": expected, "actual": actual }),
                1,
            ));
        }
        let candidate = if body.starts_with(b"PK\x03\x04") || body.starts_with(b"PK\x05\x06") {
            acquire_zip(&body, rules_config)?
        } else {
            Candidate {
                files: vec![(url_file_name(from), body)],
                ignored: 0,
            }
        };
        (candidate, format!("url:{from}"))
    } else {
        if sha256.is_some() {
            return Err(NethrError::usage("--sha256 applies only to a URL source"));
        }
        let dir = Path::new(from);
        let candidate = acquire_dir(dir, rules_config)?;
        let shown = std::fs::canonicalize(dir)
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| from.to_string());
        (candidate, format!("dir:{shown}"))
    };
    if candidate.files.is_empty() {
        return Err(rules_invalid(
            "source contains no .yar/.yara rule files",
            json!({ "errors": ["no rule files"] }),
        ));
    }
    check_limits(&candidate.files, rules_config)?;

    let previous = read_active(base)
        .ok()
        .flatten()
        .map(|pointer| pointer.digest);
    let sets = base.join(SETS_DIR);
    std::fs::create_dir_all(&sets)
        .map_err(|err| NethrError::io_path("create_dir", sets.display().to_string(), &err))?;
    let staging = sets.join(format!("{STAGING_PREFIX}{}", uuid::Uuid::now_v7()));
    let result = install(&candidate, &source, &staging, &sets, rules_config);
    if staging.exists() {
        let _ = std::fs::remove_dir_all(&staging);
    }
    let (digest, rule_count, already_installed, installed_at) = result?;

    let pointer = ActivePointer {
        digest: digest.clone(),
        activated_at: utc_now(),
    };
    let text = serde_json::to_vec_pretty(&pointer)
        .map_err(|err| NethrError::internal(format!("serialization failed: {err}")))?;
    write_atomic(&base.join(ACTIVE_FILE), &text)?;
    apply_retention(&sets, digest.trim_start_matches("sha256:"));

    Ok(RulesUpdateData {
        digest,
        rule_count,
        files: candidate.files.len(),
        ignored_files: candidate.ignored,
        source,
        installed_at,
        previous_digest: previous,
        already_installed,
    })
}

/// Stages, compiles, and installs the candidate; returns
/// `(digest, rule_count, already_installed, installed_at)`.
fn install(
    candidate: &Candidate,
    source: &str,
    staging: &Path,
    sets: &Path,
    config: &RulesConfig,
) -> Result<(String, u32, bool, String)> {
    let io = |action: &str, path: &Path, err: std::io::Error| {
        NethrError::io_path(action, path.display().to_string(), &err)
    };
    std::fs::create_dir(staging).map_err(|err| io("create_dir", staging, err))?;
    for (name, bytes) in &candidate.files {
        let path = staging.join(name);
        std::fs::write(&path, bytes).map_err(|err| io("write", &path, err))?;
    }
    let (digest, rule_count) = compile_strict(staging, config)?;
    let hex = digest.trim_start_matches("sha256:").to_string();
    let target = sets.join(&hex);
    if target.is_dir() {
        return Ok((digest, rule_count, true, installed_at_of(&target)));
    }

    let installed_at = utc_now();
    let mut manifest_files: Vec<ManifestFile> = candidate
        .files
        .iter()
        .map(|(name, bytes)| ManifestFile {
            path: name.clone(),
            sha256: hex::encode(Sha256::digest(bytes)),
        })
        .collect();
    manifest_files.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = Manifest {
        digest: digest.clone(),
        rule_count,
        files: manifest_files,
        source: source.to_string(),
        installed_at: installed_at.clone(),
        nethr_version: TOOL_VERSION.to_string(),
    };
    let text = serde_json::to_vec_pretty(&manifest)
        .map_err(|err| NethrError::internal(format!("serialization failed: {err}")))?;
    let manifest_path = staging.join(MANIFEST_FILE);
    std::fs::write(&manifest_path, text).map_err(|err| io("write", &manifest_path, err))?;
    std::fs::rename(staging, &target).map_err(|err| io("rename", &target, err))?;

    // Verification (spec 004 §7 step 6): reload what is on disk.
    let reloaded = yara::load_rules(std::slice::from_ref(&target), false, config);
    if reloaded.ruleset_digest.as_deref() != Some(digest.as_str())
        || reloaded.rule_count != rule_count
    {
        let _ = std::fs::remove_dir_all(&target);
        return Err(NethrError::internal(
            "installed rule set does not match the compiled candidate",
        ));
    }
    Ok((digest, rule_count, false, installed_at))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_names() {
        for name in ["a.yar", "A-b_c.1.yara", "LICENSE"] {
            assert!(is_safe_file_name(name), "{name}");
        }
        for name in [
            "", ".", "..", "../a.yar", "a/b.yar", "a\\b.yar", "C:a.yar", "a b.yar", "é.yar",
        ] {
            assert!(!is_safe_file_name(name), "{name}");
        }
    }

    #[test]
    fn url_file_names() {
        assert_eq!(url_file_name("https://h/x/my.yar?x=1"), "my.yar");
        assert_eq!(url_file_name("https://h/x/rules"), "rules.yar");
        assert_eq!(url_file_name("https://h"), "rules.yar");
        assert_eq!(url_file_name("https://h/%2e%2e.yar"), "rules.yar");
    }

    #[test]
    fn checksum_parsing() {
        assert!(parse_sha256(None).is_err());
        assert!(parse_sha256(Some("abc")).is_err());
        assert_eq!(
            parse_sha256(Some(&"AB".repeat(32))).unwrap(),
            "ab".repeat(32)
        );
    }

    #[test]
    fn active_pointer_errors() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(active_set_dir(temp.path()).unwrap(), None);
        std::fs::write(temp.path().join(ACTIVE_FILE), "{}").unwrap();
        assert!(active_set_dir(temp.path()).is_err());
        let digest = format!("sha256:{}", "a".repeat(64));
        std::fs::write(
            temp.path().join(ACTIVE_FILE),
            format!("{{\"digest\":\"{digest}\",\"activated_at\":\"x\"}}"),
        )
        .unwrap();
        assert!(active_set_dir(temp.path()).unwrap_err().contains("missing"));
        std::fs::create_dir_all(temp.path().join(SETS_DIR).join("a".repeat(64))).unwrap();
        assert!(active_set_dir(temp.path()).unwrap().is_some());
    }
}
