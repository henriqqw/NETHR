//! Local offline SHA-256 hash database engine.

use std::collections::HashSet;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};

use crate::config::{HASHDB_MAX_FILES, HASHDB_MAX_HASHES, HASHDB_MAX_TOTAL_BYTES, HashdbConfig};
use crate::domain::{
    Category, Confidence, EngineState, Evidence, Finding, Limitation, Severity, Source, SourceType,
};
use crate::error::NethrError;
use serde_json::json;

pub struct HashDbLoad {
    pub hashes: Option<HashSet<String>>,
    pub status: EngineState,
    pub detail: Option<String>,
    pub ruleset_digest: Option<String>,
    pub rule_count: u32,
    pub limitations: Vec<Limitation>,
    /// Invalid lines are configuration errors (E_CONFIG with the line number).
    pub config_error: Option<NethrError>,
    pub enabled: bool,
    pub has_paths: bool,
}

impl HashDbLoad {
    fn unavailable(enabled: bool, has_paths: bool, detail: &str) -> Self {
        Self {
            hashes: None,
            status: EngineState::Unavailable,
            detail: Some(detail.to_string()),
            ruleset_digest: None,
            rule_count: 0,
            limitations: Vec::new(),
            config_error: None,
            enabled,
            has_paths,
        }
    }

    fn engine_error(enabled: bool, has_paths: bool, detail: String) -> Self {
        Self {
            hashes: None,
            status: EngineState::Error,
            detail: Some(detail),
            ruleset_digest: None,
            rule_count: 0,
            limitations: Vec::new(),
            config_error: None,
            enabled,
            has_paths,
        }
    }

    pub fn loaded_hashes(&self) -> usize {
        self.hashes.as_ref().map(|set| set.len()).unwrap_or(0)
    }

    pub fn is_available(&self) -> bool {
        self.status == EngineState::Ready && self.hashes.is_some()
    }
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn config_error(path: &Path, line: usize) -> NethrError {
    NethrError::config(
        format!(
            "invalid SHA-256 entry in hash database {} at line {}",
            path.display(),
            line
        ),
        json!({ "path": path.display().to_string(), "line": line }),
    )
}

fn finalize_digest(hashes: &HashSet<String>) -> (String, u32) {
    let mut sorted: Vec<&String> = hashes.iter().collect();
    sorted.sort();
    let mut digest = Sha256::new();
    for hash in &sorted {
        digest.update(hash.as_bytes());
        digest.update(b"\n");
    }
    (
        format!("sha256:{}", hex::encode(digest.finalize())),
        sorted.len() as u32,
    )
}

/// Loads all configured hash lists within the fixed LIM-013 bounds.
pub fn load_hashdb(config: &HashdbConfig) -> HashDbLoad {
    load_hashdb_with_limits(
        config,
        HASHDB_MAX_FILES,
        HASHDB_MAX_TOTAL_BYTES,
        HASHDB_MAX_HASHES,
    )
}

fn load_hashdb_with_limits(
    config: &HashdbConfig,
    max_files: usize,
    max_total_bytes: u64,
    max_hashes: usize,
) -> HashDbLoad {
    let has_paths = !config.paths.is_empty();
    if !config.enabled {
        return HashDbLoad::unavailable(false, has_paths, "disabled by configuration");
    }
    if !has_paths {
        return HashDbLoad::unavailable(true, false, "no hash database paths configured");
    }

    let mut hashes: HashSet<String> = HashSet::new();
    let mut total_bytes: u64 = 0;
    let mut limit_detail: Option<String> = None;

    'files: for (path_index, path) in config.paths.iter().enumerate() {
        if path_index >= max_files {
            limit_detail = Some(format!(
                "HASHDB_LIMIT: file count limit {max_files} reached (LIM-013)"
            ));
            break 'files;
        }
        let meta = match std::fs::metadata(path) {
            Ok(meta) => meta,
            Err(err) => {
                return HashDbLoad::engine_error(
                    true,
                    true,
                    format!(
                        "hash database file could not be read: {} ({err})",
                        path.display()
                    ),
                );
            }
        };
        if !meta.is_file() {
            return HashDbLoad::engine_error(
                true,
                true,
                format!(
                    "hash database path is not a regular file: {}",
                    path.display()
                ),
            );
        }
        if total_bytes.saturating_add(meta.len()) > max_total_bytes {
            limit_detail = Some(format!(
                "HASHDB_LIMIT: total input byte limit {max_total_bytes} reached (LIM-013)"
            ));
            break 'files;
        }
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(err) => {
                return HashDbLoad::engine_error(
                    true,
                    true,
                    format!(
                        "hash database file could not be opened: {} ({err})",
                        path.display()
                    ),
                );
            }
        };
        let mut bytes = Vec::new();
        let remaining = max_total_bytes.saturating_sub(total_bytes);
        if let Err(err) = file
            .by_ref()
            .take(remaining.saturating_add(1))
            .read_to_end(&mut bytes)
        {
            return HashDbLoad::engine_error(
                true,
                true,
                format!(
                    "hash database file could not be read: {} ({err})",
                    path.display()
                ),
            );
        }
        if bytes.len() as u64 > remaining {
            limit_detail = Some(format!(
                "HASHDB_LIMIT: total input byte limit {max_total_bytes} reached (LIM-013)"
            ));
            break 'files;
        }
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(_) => {
                return HashDbLoad::engine_error(
                    true,
                    true,
                    format!("hash database file is not valid UTF-8: {}", path.display()),
                );
            }
        };
        for (index, line) in text.lines().enumerate() {
            let line_number = index + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if !is_sha256_hex(trimmed) {
                let err = config_error(path, line_number);
                return HashDbLoad {
                    hashes: None,
                    status: EngineState::Error,
                    detail: Some(err.message.clone()),
                    ruleset_digest: None,
                    rule_count: 0,
                    limitations: Vec::new(),
                    config_error: Some(err),
                    enabled: true,
                    has_paths: true,
                };
            }
            let normalized = trimmed.to_ascii_lowercase();
            if !hashes.contains(&normalized) && hashes.len() >= max_hashes {
                limit_detail = Some(format!(
                    "HASHDB_LIMIT: unique hash limit {max_hashes} reached (LIM-013)"
                ));
                break 'files;
            }
            hashes.insert(normalized);
        }
    }

    let mut limitations = Vec::new();
    if let Some(detail) = &limit_detail {
        limitations.push(Limitation::new("HASHDB_LIMIT", detail.clone()));
    }
    if hashes.is_empty() {
        if limit_detail.is_some() {
            return HashDbLoad {
                hashes: None,
                status: EngineState::Error,
                detail: limit_detail,
                ruleset_digest: None,
                rule_count: 0,
                limitations,
                config_error: None,
                enabled: true,
                has_paths: true,
            };
        }
        let (digest, count) = finalize_digest(&hashes);
        return HashDbLoad {
            hashes: Some(hashes),
            status: EngineState::Ready,
            detail: Some("hash database loaded with no hashes".to_string()),
            ruleset_digest: Some(digest),
            rule_count: count,
            limitations: Vec::new(),
            config_error: None,
            enabled: true,
            has_paths: true,
        };
    }
    let (digest, count) = finalize_digest(&hashes);
    let detail = limit_detail
        .as_ref()
        .map(|detail| format!("loaded {count} unique hashes before reaching LIM-013 ({detail})"));
    HashDbLoad {
        hashes: Some(hashes),
        status: EngineState::Ready,
        detail,
        ruleset_digest: Some(digest),
        rule_count: count,
        limitations,
        config_error: None,
        enabled: true,
        has_paths: true,
    }
}

/// Maps a SHA-256 match to a critical signature finding.
pub fn match_finding(load: &HashDbLoad, sha256: &str) -> Option<Finding> {
    let hashes = load.hashes.as_ref()?;
    if !hashes.contains(sha256) {
        return None;
    }
    Some(Finding {
        finding_key: format!("hashdb:sha256:{sha256}"),
        category: Category::Signature,
        severity: Severity::Critical,
        confidence: Confidence::High,
        title: "SHA-256 matched local hash database".to_string(),
        description: format!(
            "The sample SHA-256 matches an entry in the configured local hash database ({} unique hashes loaded).",
            load.loaded_hashes()
        ),
        source: Source {
            kind: SourceType::Hashdb,
            name: "hashdb".to_string(),
            version: None,
            rule: None,
            rule_namespace: None,
        },
        tags: Vec::new(),
        evidence: vec![Evidence {
            kind: "hash".to_string(),
            label: "sha256".to_string(),
            value: sha256.to_string(),
            offset: None,
            truncated: false,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn write_list(dir: &Path, name: &str, content: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        let mut file = std::fs::File::create(&path).unwrap();
        file.write_all(content.as_bytes()).unwrap();
        path
    }

    fn hash_of(ch: char) -> String {
        let mut out = String::new();
        for _ in 0..64 {
            out.push(ch);
        }
        out
    }

    #[test]
    fn disabled_or_no_paths_is_unavailable() {
        let cfg = HashdbConfig::default();
        let load = load_hashdb(&cfg);
        assert_eq!(load.status, EngineState::Unavailable);
        assert!(load.config_error.is_none());
        let cfg = HashdbConfig {
            enabled: true,
            paths: Vec::new(),
        };
        assert_eq!(load_hashdb(&cfg).status, EngineState::Unavailable);
    }

    #[test]
    fn parses_comments_duplicates_and_normalizes_case() {
        let dir = tempfile::tempdir().unwrap();
        let a = hash_of('a');
        let b = hash_of('B');
        let content = format!("# comment\n\n  {}\r\n{}\n{}\n", a.to_uppercase(), a, b);
        let path = write_list(dir.path(), "list.txt", &content);
        let cfg = HashdbConfig {
            enabled: true,
            paths: vec![path],
        };
        let load = load_hashdb(&cfg);
        assert_eq!(load.status, EngineState::Ready);
        assert_eq!(load.rule_count, 2);
        assert!(load.hashes.as_ref().unwrap().contains(&a));
        assert!(load.hashes.as_ref().unwrap().contains(&b.to_lowercase()));
        assert!(load.limitations.is_empty());
        assert!(load.config_error.is_none());
        assert!(
            load.ruleset_digest
                .as_deref()
                .unwrap()
                .starts_with("sha256:")
        );
    }

    #[test]
    fn invalid_line_is_config_error_with_line_number() {
        let dir = tempfile::tempdir().unwrap();
        let content = format!("# c\n{}\nnot-a-hash\n", hash_of('a'));
        let path = write_list(dir.path(), "list.txt", &content);
        let cfg = HashdbConfig {
            enabled: true,
            paths: vec![path],
        };
        let load = load_hashdb(&cfg);
        let err = load.config_error.unwrap();
        assert_eq!(err.code, "E_CONFIG");
        assert_eq!(err.details["line"], 3);
        assert_eq!(load.status, EngineState::Error);
    }

    #[test]
    fn unreadable_or_invalid_utf8_is_engine_error() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = HashdbConfig {
            enabled: true,
            paths: vec![dir.path().join("missing.txt")],
        };
        let load = load_hashdb(&cfg);
        assert_eq!(load.status, EngineState::Error);
        assert!(load.config_error.is_none());

        let path = dir.path().join("binary.txt");
        std::fs::write(&path, [0xff, 0xfe, 0xfd]).unwrap();
        let cfg = HashdbConfig {
            enabled: true,
            paths: vec![path],
        };
        let load = load_hashdb(&cfg);
        assert_eq!(load.status, EngineState::Error);
        assert!(load.config_error.is_none());
    }

    #[test]
    fn file_limit_records_hashdb_limit_without_loading_extra_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut paths = Vec::new();
        let mut hashes = Vec::new();
        for i in 0..(HASHDB_MAX_FILES + 1) {
            let hex = format!("{i:064x}");
            let content = format!("{hex}\n");
            paths.push(write_list(dir.path(), &format!("list-{i}.txt"), &content));
            hashes.push(hex);
        }
        let cfg = HashdbConfig {
            enabled: true,
            paths,
        };
        let load = load_hashdb(&cfg);
        assert_eq!(load.status, EngineState::Ready);
        assert!(load.limitations.iter().any(|l| l.code == "HASHDB_LIMIT"));
        // Files 0..64 are loaded; the 65th file is not.
        assert_eq!(load.rule_count, HASHDB_MAX_FILES as u32);
        assert!(load.hashes.as_ref().unwrap().contains(&hashes[0]));
        assert!(
            !load
                .hashes
                .as_ref()
                .unwrap()
                .contains(&hashes[HASHDB_MAX_FILES])
        );
    }

    #[test]
    fn byte_limit_is_enforced_without_loading_beyond_bound() {
        let dir = tempfile::tempdir().unwrap();
        let first = hash_of('a');
        let second = hash_of('b');
        let p1 = write_list(dir.path(), "one.txt", &format!("{first}\n"));
        let p2 = write_list(dir.path(), "two.txt", &format!("{second}\n"));
        // Each file is 65 bytes; allow only the first file.
        let load = load_hashdb_with_limits(
            &HashdbConfig {
                enabled: true,
                paths: vec![p1, p2],
            },
            64,
            65,
            100,
        );
        assert_eq!(load.status, EngineState::Ready);
        assert_eq!(load.rule_count, 1);
        assert!(load.hashes.as_ref().unwrap().contains(&first));
        assert!(!load.hashes.as_ref().unwrap().contains(&second));
        assert!(load.limitations.iter().any(|l| l.code == "HASHDB_LIMIT"));
    }

    #[test]
    fn unique_hash_limit_is_enforced_without_loading_beyond_bound() {
        let dir = tempfile::tempdir().unwrap();
        let a = hash_of('a');
        let b = hash_of('b');
        let c = hash_of('c');
        let path = write_list(dir.path(), "list.txt", &format!("{a}\n{b}\n{c}\n"));
        let load = load_hashdb_with_limits(
            &HashdbConfig {
                enabled: true,
                paths: vec![path],
            },
            64,
            HASHDB_MAX_TOTAL_BYTES,
            2,
        );
        assert_eq!(load.status, EngineState::Ready);
        assert_eq!(load.rule_count, 2);
        let hashes = load.hashes.as_ref().unwrap();
        assert!(hashes.contains(&a));
        assert!(hashes.contains(&b));
        assert!(!hashes.contains(&c));
        assert!(load.limitations.iter().any(|l| l.code == "HASHDB_LIMIT"));
    }

    #[test]
    fn match_maps_to_critical_finding() {
        let dir = tempfile::tempdir().unwrap();
        let a = hash_of('a');
        let path = write_list(dir.path(), "list.txt", &format!("{a}\n"));
        let cfg = HashdbConfig {
            enabled: true,
            paths: vec![path],
        };
        let load = load_hashdb(&cfg);
        let finding = match_finding(&load, &a).unwrap();
        assert_eq!(finding.finding_key, format!("hashdb:sha256:{a}"));
        assert_eq!(finding.severity, Severity::Critical);
        assert_eq!(finding.category, Category::Signature);
        assert_eq!(finding.source.kind, SourceType::Hashdb);
        assert_eq!(finding.title, "SHA-256 matched local hash database");
        assert_eq!(finding.evidence[0].label, "sha256");
        assert_eq!(finding.evidence[0].value, a);
        assert!(match_finding(&load, &hash_of('c')).is_none());
    }

    #[test]
    fn digest_is_stable_and_order_independent() {
        let dir = tempfile::tempdir().unwrap();
        let a = hash_of('a');
        let b = hash_of('b');
        let p1 = write_list(dir.path(), "one.txt", &format!("{a}\n{b}\n"));
        let p2 = write_list(dir.path(), "two.txt", &format!("{b}\n{a}\n"));
        let l1 = load_hashdb(&HashdbConfig {
            enabled: true,
            paths: vec![p1],
        });
        let l2 = load_hashdb(&HashdbConfig {
            enabled: true,
            paths: vec![p2],
        });
        assert_eq!(l1.ruleset_digest, l2.ruleset_digest);
        assert_eq!(l1.rule_count, 2);
    }
}
