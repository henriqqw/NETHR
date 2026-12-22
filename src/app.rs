//! Use cases: input resolution, scan, hash, history, report, engines status.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::config::{Config, EngineSelection, effective_limits};
use crate::domain::{
    Analysis, EngineStatusEntry, HashData, HashItem, HistoryData, Limitation, ScanJsonItem,
    ScanResultData, ScanSummary, VerdictValue,
};
use crate::engines::EngineRuntime;
use crate::error::{self, ErrorBody, NethrError, Result};
use crate::pipeline::{self, PipelineContext};
use crate::security::{is_ignored, validate_input_path};
use crate::storage;
use crate::verdict::compute_verdict;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailOn {
    Never,
    Malicious,
    Suspicious,
    Inconclusive,
}

impl FailOn {
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "never" => Some(FailOn::Never),
            "malicious" => Some(FailOn::Malicious),
            "suspicious" => Some(FailOn::Suspicious),
            "inconclusive" => Some(FailOn::Inconclusive),
            _ => None,
        }
    }

    pub fn triggers(self, verdict: VerdictValue) -> bool {
        match self {
            FailOn::Never => false,
            FailOn::Malicious => verdict == VerdictValue::Malicious,
            FailOn::Suspicious => {
                matches!(verdict, VerdictValue::Malicious | VerdictValue::Suspicious)
            }
            FailOn::Inconclusive => matches!(
                verdict,
                VerdictValue::Malicious | VerdictValue::Suspicious | VerdictValue::Inconclusive
            ),
        }
    }
}

pub struct ScanParams {
    pub paths: Vec<PathBuf>,
    pub recursive: bool,
    pub ignore_globs: Vec<String>,
    pub engine_selection: EngineSelection,
    pub rules_dirs: Vec<PathBuf>,
    pub no_store: bool,
    pub fail_on: FailOn,
    pub max_file_bytes: Option<u64>,
    pub max_files: Option<usize>,
}

pub struct ScanOutcome {
    pub data: ScanResultData,
    pub exit_code: i32,
}

pub struct SandboxParams {
    pub path: PathBuf,
    pub engine_selection: EngineSelection,
    pub rules_dirs: Vec<PathBuf>,
    pub no_store: bool,
    pub fail_on: FailOn,
    pub network: Option<String>,
    pub allow_network: bool,
    pub timeout_seconds: Option<u64>,
}

pub struct HashParams {
    pub paths: Vec<PathBuf>,
    pub recursive: bool,
    pub ignore_globs: Vec<String>,
    pub algorithms: Vec<String>,
    pub max_file_bytes: Option<u64>,
    pub max_files: Option<usize>,
}

pub struct HashOutcome {
    pub data: HashData,
    pub exit_code: i32,
}

enum InputItem {
    File(PathBuf),
    Error { path: String, error: ErrorBody },
}

struct ResolvedInputs {
    items: Vec<InputItem>,
    limitations: Vec<Limitation>,
}

fn path_string(path: &Path) -> String {
    path.display().to_string()
}

fn embed_error(batch: bool, path: &Path, err: NethrError) -> Result<InputItem> {
    if batch {
        Ok(InputItem::Error {
            path: path_string(path),
            error: err.body(),
        })
    } else {
        Err(err)
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_dir(
    dir: &Path,
    depth: usize,
    recursive: bool,
    ignore_globs: &[String],
    batch: bool,
    max_files: usize,
    max_walk_depth: usize,
    items: &mut Vec<InputItem>,
    files_count: &mut usize,
    walk_limit: &mut bool,
) -> Result<()> {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(err) => {
            let nethr_err = NethrError::io_path("read_dir", path_string(dir), &err);
            return embed_error(batch, dir, nethr_err).map(|item| {
                if let InputItem::Error { .. } = item {
                    items.push(item);
                }
            });
        }
    };
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in read {
        match entry {
            Ok(entry) => entries.push(entry.path()),
            Err(err) => {
                let nethr_err = NethrError::io_path("read_dir", path_string(dir), &err);
                if batch {
                    items.push(InputItem::Error {
                        path: path_string(dir),
                        error: nethr_err.body(),
                    });
                } else {
                    return Err(nethr_err);
                }
            }
        }
    }
    entries.sort_by(|a, b| {
        a.file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .cmp(&b.file_name().map(|n| n.to_string_lossy().to_lowercase()))
            .then_with(|| {
                a.file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .cmp(&b.file_name().map(|n| n.to_string_lossy().to_string()))
            })
    });
    for entry_path in entries {
        let meta = match std::fs::symlink_metadata(&entry_path) {
            Ok(meta) => meta,
            Err(err) => {
                let nethr_err = NethrError::io_path("stat", path_string(&entry_path), &err);
                if batch {
                    items.push(InputItem::Error {
                        path: path_string(&entry_path),
                        error: nethr_err.body(),
                    });
                    continue;
                }
                return Err(nethr_err);
            }
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if !recursive {
                continue;
            }
            let new_depth = depth + 1;
            if new_depth >= max_walk_depth {
                *walk_limit = true;
                continue;
            }
            walk_dir(
                &entry_path,
                new_depth,
                recursive,
                ignore_globs,
                batch,
                max_files,
                max_walk_depth,
                items,
                files_count,
                walk_limit,
            )?;
        } else if meta.is_file() {
            if is_ignored(&entry_path, ignore_globs) {
                continue;
            }
            *files_count += 1;
            if *files_count > max_files {
                return Err(NethrError::max_files(max_files, *files_count));
            }
            items.push(InputItem::File(entry_path));
        }
    }
    Ok(())
}

/// Resolves CLI inputs into deterministic file/error items.
fn resolve_inputs(
    paths: &[PathBuf],
    recursive: bool,
    ignore_globs: &[String],
    max_files: usize,
    max_walk_depth: usize,
) -> Result<ResolvedInputs> {
    let batch = paths.len() > 1 || recursive;
    let mut items = Vec::new();
    let mut files_count = 0usize;
    let mut walk_limit = false;

    for raw_path in paths {
        if let Err(err) = validate_input_path(raw_path) {
            items.push(embed_error(batch, raw_path, err)?);
            continue;
        }
        let meta = match std::fs::metadata(raw_path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                items.push(embed_error(
                    batch,
                    raw_path,
                    NethrError::not_found(path_string(raw_path)),
                )?);
                continue;
            }
            Err(err) => {
                items.push(embed_error(
                    batch,
                    raw_path,
                    NethrError::io_path("stat", path_string(raw_path), &err),
                )?);
                continue;
            }
        };
        if meta.is_dir() {
            if !recursive {
                items.push(embed_error(
                    batch,
                    raw_path,
                    NethrError::not_a_file(
                        path_string(raw_path),
                        "path is a directory; pass --recursive",
                    ),
                )?);
                continue;
            }
            walk_dir(
                raw_path,
                0,
                recursive,
                ignore_globs,
                batch,
                max_files,
                max_walk_depth,
                &mut items,
                &mut files_count,
                &mut walk_limit,
            )?;
        } else if meta.is_file() {
            if batch && is_ignored(raw_path, ignore_globs) {
                continue;
            }
            files_count += 1;
            if files_count > max_files {
                return Err(NethrError::max_files(max_files, files_count));
            }
            items.push(InputItem::File(raw_path.clone()));
        } else {
            items.push(embed_error(
                batch,
                raw_path,
                NethrError::not_a_file(path_string(raw_path), "path is not a regular file"),
            )?);
        }
    }

    let mut limitations = Vec::new();
    if walk_limit {
        limitations.push(Limitation::new(
            "WALK_DEPTH_LIMIT",
            format!(
                "WALK_DEPTH_LIMIT: directory recursion stopped at max_walk_depth {} (LIM-011)",
                max_walk_depth
            ),
        ));
    }
    Ok(ResolvedInputs { items, limitations })
}

fn apply_walk_limitations(analysis: &mut Analysis, limitations: &[Limitation]) {
    if limitations.is_empty() {
        return;
    }
    for limitation in limitations {
        if !analysis
            .coverage
            .limitations
            .iter()
            .any(|existing| existing.code == limitation.code)
        {
            analysis.coverage.limitations.push(limitation.clone());
        }
    }
    analysis.coverage.complete = false;
    analysis.verdict = compute_verdict(&analysis.findings, &analysis.coverage);
}

/// Executes `nethr scan`.
pub fn scan(params: ScanParams, config: &Config, home: &Path) -> Result<ScanOutcome> {
    let effective = effective_limits(config, params.max_file_bytes, params.max_files)?;
    let engines =
        EngineRuntime::prepare(config, params.engine_selection, &params.rules_dirs, home)?;
    let resolved = resolve_inputs(
        &params.paths,
        params.recursive,
        &params.ignore_globs,
        effective.max_files_per_scan,
        config.limits.max_walk_depth,
    )?;
    let batch = params.paths.len() > 1 || params.recursive;
    let ctx = PipelineContext {
        config,
        limits: effective,
        engines: &engines,
    };

    let mut conn: Option<rusqlite::Connection> = None;
    let mut analyses: Vec<ScanJsonItem> = Vec::new();
    let mut verdicts: Vec<VerdictValue> = Vec::new();
    let mut all_complete = true;
    let mut produced = 0usize;
    let mut errors = 0usize;
    let mut any_policy_error = false;

    for item in resolved.items {
        match item {
            InputItem::Error { error, .. } => {
                errors += 1;
                if error.code == "E_POLICY_MAX_FILE_BYTES"
                    || error.code == "E_POLICY_PATH"
                    || error.code == "E_POLICY_MAX_FILES"
                {
                    any_policy_error = true;
                }
                analyses.push(ScanJsonItem::Error { error });
            }
            InputItem::File(path) => match pipeline::analyze_file(&path, &ctx) {
                Ok(mut analysis) => {
                    apply_walk_limitations(&mut analysis, &resolved.limitations);
                    if !params.no_store {
                        if conn.is_none() {
                            conn = Some(storage::open(home)?);
                        }
                        if let Some(connection) = conn.as_mut() {
                            storage::save_analysis(connection, &analysis)?;
                        }
                    }
                    verdicts.push(analysis.verdict.value);
                    if !analysis.coverage.complete {
                        all_complete = false;
                    }
                    analyses.push(ScanJsonItem::Analysis(Box::new(analysis)));
                    produced += 1;
                }
                Err(err) => {
                    if !batch {
                        return Err(err);
                    }
                    errors += 1;
                    if err.exit_code == 4 {
                        any_policy_error = true;
                    }
                    analyses.push(ScanJsonItem::Error { error: err.body() });
                }
            },
        }
    }

    let verdict = VerdictValue::aggregate(verdicts);
    let coverage_complete = errors == 0 && all_complete;
    let summary = ScanSummary {
        count: produced,
        verdict,
        coverage_complete,
        errors,
    };
    let exit_code = if produced == 0 && errors > 0 {
        if any_policy_error { 4 } else { 1 }
    } else if let Some(value) = verdict {
        if params.fail_on.triggers(value) { 3 } else { 0 }
    } else {
        0
    };
    Ok(ScanOutcome {
        data: ScanResultData { analyses, summary },
        exit_code,
    })
}

/// `sandbox submit` (spec 008 §3.3): static analysis as `scan`, then the
/// CAPE run attached as `analysis.dynamic`. Configuration and network
/// checks happen before the file is read or anything is sent.
pub fn sandbox_submit(params: SandboxParams, config: &Config, home: &Path) -> Result<ScanOutcome> {
    let settings = crate::sandbox::settings(&config.sandbox, params.timeout_seconds)?;
    let network = crate::sandbox::resolve_network(
        &config.sandbox.network,
        params.network.as_deref(),
        params.allow_network,
    )?;
    let effective = effective_limits(config, None, None)?;
    let resolved = resolve_inputs(
        std::slice::from_ref(&params.path),
        false,
        &[],
        1,
        config.limits.max_walk_depth,
    )?;
    let path = match resolved.items.into_iter().next() {
        Some(InputItem::File(path)) => path,
        // A single non-recursive path makes resolve_inputs return its error directly.
        Some(InputItem::Error { .. }) | None => {
            return Err(NethrError::internal(
                "sandbox input did not resolve to one file",
            ));
        }
    };
    let size = std::fs::metadata(&path)
        .map_err(|err| NethrError::io_path("stat", path.display().to_string(), &err))?
        .len();
    if size > settings.max_sample_bytes {
        return Err(NethrError::max_file_bytes(
            path.display().to_string(),
            settings.max_sample_bytes,
            Some(size),
        ));
    }

    let engines =
        EngineRuntime::prepare(config, params.engine_selection, &params.rules_dirs, home)?;
    let ctx = PipelineContext {
        config,
        limits: effective,
        engines: &engines,
    };
    let mut analysis = pipeline::analyze_file(&path, &ctx)?;
    let mut bytes = Vec::new();
    File::open(&path)
        .and_then(|file| {
            file.take(settings.max_sample_bytes + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|err| NethrError::io_path("read", path.display().to_string(), &err))?;
    if bytes.len() as u64 > settings.max_sample_bytes {
        return Err(NethrError::max_file_bytes(
            path.display().to_string(),
            settings.max_sample_bytes,
            Some(bytes.len() as u64),
        ));
    }
    analysis.dynamic = Some(crate::sandbox::run(
        &settings,
        network,
        &analysis.sample.file_name,
        &bytes,
        config.limits.max_evidence_bytes,
    ));
    if !params.no_store {
        let mut conn = storage::open(home)?;
        storage::save_analysis(&mut conn, &analysis)?;
    }
    let verdict = analysis.verdict.value;
    let summary = ScanSummary {
        count: 1,
        verdict: Some(verdict),
        coverage_complete: analysis.coverage.complete,
        errors: 0,
    };
    let exit_code = if params.fail_on.triggers(verdict) {
        3
    } else {
        0
    };
    Ok(ScanOutcome {
        data: ScanResultData {
            analyses: vec![ScanJsonItem::Analysis(Box::new(analysis))],
            summary,
        },
        exit_code,
    })
}

/// Parses `--algorithms`: a non-empty subset of sha256, sha1, md5.
pub fn parse_algorithms(value: &str) -> Result<Vec<String>> {
    let mut algorithms = Vec::new();
    for token in value.split(',') {
        let name = token.trim().to_ascii_lowercase();
        match name.as_str() {
            "sha256" | "sha1" | "md5" => {
                if !algorithms.contains(&name) {
                    algorithms.push(name);
                }
            }
            "" => return Err(NethrError::usage("empty algorithm name in --algorithms")),
            other => {
                return Err(NethrError::usage_with(
                    "unsupported hash algorithm",
                    serde_json::json!({ "algorithm": other }),
                ));
            }
        }
    }
    if algorithms.is_empty() {
        return Err(NethrError::usage("--algorithms must not be empty"));
    }
    Ok(algorithms)
}

fn hash_file(
    path: &Path,
    algorithms: &[String],
    max_file_bytes: u64,
) -> Result<(u64, BTreeMap<String, String>)> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(path_string(path)));
        }
        Err(err) => return Err(NethrError::io_path("stat", path_string(path), &err)),
    };
    if !meta.is_file() {
        return Err(NethrError::not_a_file(
            path_string(path),
            "path is not a regular file",
        ));
    }
    if meta.len() > max_file_bytes {
        return Err(NethrError::max_file_bytes(
            path_string(path),
            max_file_bytes,
            Some(meta.len()),
        ));
    }
    let mut file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(NethrError::not_found(path_string(path)));
        }
        Err(err) => return Err(NethrError::io_path("open", path_string(path), &err)),
    };
    let want_sha256 = algorithms.iter().any(|a| a == "sha256");
    let want_sha1 = algorithms.iter().any(|a| a == "sha1");
    let want_md5 = algorithms.iter().any(|a| a == "md5");
    let mut sha256 = Sha256::new();
    let mut sha1 = Sha1::new();
    let mut md5 = Md5::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let read = file
            .read(&mut buffer)
            .map_err(|err| NethrError::io_path("read", path_string(path), &err))?;
        if read == 0 {
            break;
        }
        total = total.saturating_add(read as u64);
        if total > max_file_bytes {
            return Err(NethrError::max_file_bytes(
                path_string(path),
                max_file_bytes,
                Some(total),
            ));
        }
        if want_sha256 {
            sha256.update(&buffer[..read]);
        }
        if want_sha1 {
            sha1.update(&buffer[..read]);
        }
        if want_md5 {
            md5.update(&buffer[..read]);
        }
    }
    let mut hashes = BTreeMap::new();
    if want_sha256 {
        hashes.insert("sha256".to_string(), hex::encode(sha256.finalize()));
    }
    if want_sha1 {
        hashes.insert("sha1".to_string(), hex::encode(sha1.finalize()));
    }
    if want_md5 {
        hashes.insert("md5".to_string(), hex::encode(md5.finalize()));
    }
    Ok((total, hashes))
}

/// Executes `nethr hash`.
pub fn hash(params: HashParams, config: &Config) -> Result<HashOutcome> {
    let effective = effective_limits(config, params.max_file_bytes, params.max_files)?;
    let resolved = resolve_inputs(
        &params.paths,
        params.recursive,
        &params.ignore_globs,
        effective.max_files_per_scan,
        config.limits.max_walk_depth,
    )?;
    let batch = params.paths.len() > 1 || params.recursive;
    let mut items = Vec::new();
    let mut errors = 0usize;
    let mut any_policy_error = false;
    let mut produced = 0usize;
    for item in resolved.items {
        match item {
            InputItem::Error { path, error } => {
                errors += 1;
                if error.code == "E_POLICY_MAX_FILE_BYTES"
                    || error.code == "E_POLICY_PATH"
                    || error.code == "E_POLICY_MAX_FILES"
                {
                    any_policy_error = true;
                }
                let file_name = Path::new(&path)
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                items.push(HashItem {
                    input_path: path,
                    file_name,
                    size_bytes: None,
                    hashes: BTreeMap::new(),
                    error: Some(error),
                });
            }
            InputItem::File(path) => {
                match hash_file(&path, &params.algorithms, effective.max_file_bytes) {
                    Ok((size_bytes, hashes)) => {
                        let file_name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        items.push(HashItem {
                            input_path: path_string(&path),
                            file_name,
                            size_bytes: Some(size_bytes),
                            hashes,
                            error: None,
                        });
                        produced += 1;
                    }
                    Err(err) => {
                        if !batch {
                            return Err(err);
                        }
                        errors += 1;
                        if err.exit_code == 4 {
                            any_policy_error = true;
                        }
                        let file_name = path
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        items.push(HashItem {
                            input_path: path_string(&path),
                            file_name,
                            size_bytes: None,
                            hashes: BTreeMap::new(),
                            error: Some(err.body()),
                        });
                    }
                }
            }
        }
    }
    let exit_code = if produced == 0 && errors > 0 {
        if any_policy_error { 4 } else { 1 }
    } else {
        0
    };
    Ok(HashOutcome {
        data: HashData { items },
        exit_code,
    })
}

/// Executes `nethr history`.
pub fn history(
    home: &Path,
    limit: usize,
    offset: usize,
    verdict: Option<VerdictValue>,
) -> Result<HistoryData> {
    let conn = storage::open(home)?;
    let (analyses, total) = storage::list_history(&conn, limit, offset, verdict)?;
    Ok(HistoryData {
        analyses,
        total,
        limit,
        offset,
    })
}

/// Executes `nethr report`: loads the stored snapshot.
pub fn report(home: &Path, analysis_id: &str) -> Result<Analysis> {
    let conn = storage::open(home)?;
    match storage::get_analysis(&conn, analysis_id)? {
        Some(analysis) => Ok(analysis),
        None => Err(NethrError::new(
            error::E_NOT_FOUND,
            "analysis id not found",
            serde_json::json!({ "analysis_id": analysis_id }),
            1,
        )),
    }
}

/// Executes `nethr rules update` (spec 003 §3.6). The only network access is
/// the explicit `--from` URL.
pub fn rules_update(
    from: &str,
    sha256: Option<&str>,
    base: &Path,
    config: &Config,
) -> Result<crate::rules::RulesUpdateData> {
    crate::rules::update(from, sha256, base, config)
}

/// Executes `nethr engines status`. Makes no network request.
pub fn engines_status(
    config: &Config,
    home: &Path,
    check_clamav: bool,
) -> Result<Vec<EngineStatusEntry>> {
    let runtime = EngineRuntime::for_status(config, home, check_clamav);
    Ok(runtime.status_entries(config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_on_parsing_and_triggers() {
        assert_eq!(FailOn::parse("never"), Some(FailOn::Never));
        assert!(FailOn::parse("clean").is_none());
        assert!(FailOn::Malicious.triggers(VerdictValue::Malicious));
        assert!(!FailOn::Malicious.triggers(VerdictValue::Suspicious));
        assert!(FailOn::Suspicious.triggers(VerdictValue::Malicious));
        assert!(FailOn::Suspicious.triggers(VerdictValue::Suspicious));
        assert!(!FailOn::Suspicious.triggers(VerdictValue::Inconclusive));
        assert!(FailOn::Inconclusive.triggers(VerdictValue::Inconclusive));
        assert!(!FailOn::Inconclusive.triggers(VerdictValue::Clean));
    }

    #[test]
    fn algorithms_are_validated() {
        assert_eq!(parse_algorithms("sha256").unwrap(), vec!["sha256"]);
        assert_eq!(
            parse_algorithms("sha256,md5").unwrap(),
            vec!["sha256", "md5"]
        );
        assert!(parse_algorithms("sha512").is_err());
        assert!(parse_algorithms("").is_err());
    }

    #[test]
    fn embedded_policy_error_tracks_code() {
        let err = NethrError::max_file_bytes("x", 1, Some(2));
        assert_eq!(err.exit_code, 4);
        assert_eq!(err.code, "E_POLICY_MAX_FILE_BYTES");
    }
}
