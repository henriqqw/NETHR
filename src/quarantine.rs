//! Local quarantine store (spec 008 §2, ADR-0015): content-addressed,
//! read-only copies of samples with origin metadata and an append-only
//! event log. Nothing here opens a sample other than as bytes to copy and
//! hash; nothing is executed.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::error::{E_NOT_FOUND, NethrError, Result};
use crate::pipeline::format_utc_millis;
use crate::security::validate_input_path;

/// Largest accepted `--note`, in bytes.
pub const MAX_NOTE_BYTES: usize = 1024;
const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Origin {
    pub path: String,
    pub added_at: String,
    pub moved: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuarantineEntry {
    pub sha256: String,
    pub size: u64,
    pub added_at: String,
    pub origins: Vec<Origin>,
    pub note: Option<String>,
    pub last_analysis_id: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddOutcome {
    pub entry: QuarantineEntry,
    pub already_present: bool,
    pub original_removed: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ListOutcome {
    pub items: Vec<QuarantineEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct EntryOutcome {
    pub entry: QuarantineEntry,
}

#[derive(Debug, Clone, Serialize)]
pub struct RestoreOutcome {
    pub sha256: String,
    pub path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeleteOutcome {
    pub sha256: String,
}

fn now() -> String {
    format_utc_millis(OffsetDateTime::now_utc())
}

fn display(path: &Path) -> String {
    std::path::absolute(path)
        .unwrap_or_else(|_| path.to_path_buf())
        .display()
        .to_string()
}

fn io_err(action: &str, path: &Path, err: &std::io::Error) -> NethrError {
    NethrError::io_path(action, path.display().to_string(), err)
}

fn not_found(digest: &str) -> NethrError {
    NethrError::new(
        E_NOT_FOUND,
        "quarantined object not found",
        json!({ "sha256": digest }),
        1,
    )
}

/// `<home>/quarantine`.
pub fn store_dir(home: &Path) -> PathBuf {
    home.join("quarantine")
}

fn objects_dir(home: &Path) -> PathBuf {
    store_dir(home).join("objects")
}

fn meta_path(home: &Path, digest: &str) -> PathBuf {
    objects_dir(home).join(format!("{digest}.json"))
}

/// Validates a SHA-256 argument: exactly 64 hex digits, normalized to
/// lowercase. This is also what keeps the digest from naming another path.
pub fn parse_digest(value: &str) -> Result<String> {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(value.to_ascii_lowercase())
    } else {
        Err(NethrError::usage_with(
            "invalid SHA-256 digest (expected 64 hex digits)",
            json!({ "value": crate::security::sanitize_inline(value) }),
        ))
    }
}

fn hash_file(path: &Path) -> std::io::Result<(String, u64)> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

/// Copies `from` into a newly created `to`, hashing on the way. Reads at
/// most `limit + 1` bytes so a file growing during the copy is caught.
fn copy_hashing(from: &Path, to: &mut File, limit: u64) -> std::io::Result<(String, u64)> {
    let file = File::open(from)?;
    let mut reader = file.take(limit.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0u64;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        to.write_all(&buf[..n])?;
        total += n as u64;
    }
    to.sync_all()?;
    Ok((hex::encode(hasher.finalize()), total))
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn ensure_store(home: &Path) -> Result<PathBuf> {
    let objects = objects_dir(home);
    fs::create_dir_all(&objects)
        .map_err(|err| io_err("create quarantine directory", &objects, &err))?;
    #[cfg(unix)]
    for dir in [store_dir(home), objects.clone()] {
        set_mode(&dir, 0o700).map_err(|err| io_err("restrict quarantine directory", &dir, &err))?;
    }
    Ok(objects)
}

fn make_read_only(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        set_mode(path, 0o400)
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms)
    }
}

fn make_writable(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        set_mode(path, 0o600)
    }
    #[cfg(not(unix))]
    {
        let mut perms = fs::metadata(path)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        fs::set_permissions(path, perms)
    }
}

fn load_entry(home: &Path, digest: &str) -> Result<Option<QuarantineEntry>> {
    let path = meta_path(home, digest);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(io_err("read quarantine metadata", &path, &err)),
    };
    serde_json::from_str(&text).map(Some).map_err(|err| {
        NethrError::io(
            "quarantine metadata is malformed",
            json!({ "path": path.display().to_string(), "error": err.to_string() }),
        )
    })
}

fn save_entry(home: &Path, entry: &QuarantineEntry) -> Result<()> {
    let path = meta_path(home, &entry.sha256);
    let staging = objects_dir(home).join(format!(".staging-{}.json", Uuid::now_v7()));
    let text = serde_json::to_string_pretty(entry)
        .map_err(|err| NethrError::internal(format!("serialize quarantine metadata: {err}")))?;
    let write = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staging)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&staging, &path)
    })();
    write.map_err(|err| {
        let _ = fs::remove_file(&staging);
        io_err("write quarantine metadata", &path, &err)
    })
}

fn log_event(home: &Path, event: &str, digest: &str, path: &str) -> Result<()> {
    let log = store_dir(home).join("events.jsonl");
    let mut line = serde_json::to_string(&json!({
        "event": event, "sha256": digest, "at": now(), "path": path,
    }))
    .map_err(|err| NethrError::internal(format!("serialize quarantine event: {err}")))?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&log)
        .map_err(|err| io_err("open quarantine event log", &log, &err))?;
    file.write_all(line.as_bytes())
        .map_err(|err| io_err("append quarantine event", &log, &err))
}

/// `quarantine add`: verified copy into the store; with `move_original`,
/// delete the original after re-checking its hash.
pub fn add(
    home: &Path,
    path: &Path,
    move_original: bool,
    note: Option<&str>,
    max_file_bytes: u64,
) -> Result<AddOutcome> {
    if let Some(note) = note
        && note.len() > MAX_NOTE_BYTES
    {
        return Err(NethrError::usage_with(
            "--note is too long",
            json!({ "limit_bytes": MAX_NOTE_BYTES, "size_bytes": note.len() }),
        ));
    }
    validate_input_path(path)?;
    let shown = path.display().to_string();
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(NethrError::not_found(shown)),
        Err(err) => return Err(io_err("stat", path, &err)),
    };
    if meta.file_type().is_symlink() {
        return Err(NethrError::not_a_file(
            shown,
            "symbolic links are not quarantined",
        ));
    }
    if !meta.is_file() {
        return Err(NethrError::not_a_file(shown, "input is not a regular file"));
    }
    if meta.len() > max_file_bytes {
        return Err(NethrError::max_file_bytes(
            shown,
            max_file_bytes,
            Some(meta.len()),
        ));
    }
    let (pre_digest, _) = hash_file(path).map_err(|err| io_err("read", path, &err))?;

    let objects = ensure_store(home)?;
    let staging = objects.join(format!(".staging-{}", Uuid::now_v7()));
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staging)
        .map_err(|err| io_err("create quarantine staging file", &staging, &err))?;
    let copied = copy_hashing(path, &mut out, max_file_bytes);
    drop(out);
    let (digest, size) = match copied {
        Ok(result) => result,
        Err(err) => {
            let _ = fs::remove_file(&staging);
            return Err(io_err("copy", path, &err));
        }
    };
    if digest != pre_digest || size > max_file_bytes {
        let _ = fs::remove_file(&staging);
        return Err(NethrError::io(
            "file changed while it was being quarantined",
            json!({ "path": shown }),
        ));
    }

    let object = objects.join(&digest);
    let already_present = object.exists();
    if already_present {
        let _ = fs::remove_file(&staging);
    } else {
        let placed = fs::rename(&staging, &object).and_then(|()| make_read_only(&object));
        if let Err(err) = placed {
            let _ = fs::remove_file(&staging);
            return Err(io_err("store quarantined object", &object, &err));
        }
    }

    let mut warnings = Vec::new();
    let mut original_removed = false;
    if move_original {
        match hash_file(path) {
            Ok((again, _)) if again == digest => match fs::remove_file(path) {
                Ok(()) => original_removed = true,
                Err(err) => warnings.push(format!("original not removed: {err}")),
            },
            Ok(_) => {
                warnings.push("original not removed: its content changed after the copy".into())
            }
            Err(err) => warnings.push(format!("original not removed: {err}")),
        }
    }

    let at = now();
    let origin = Origin {
        path: display(path),
        added_at: at.clone(),
        moved: original_removed,
    };
    let mut entry = load_entry(home, &digest)?.unwrap_or(QuarantineEntry {
        sha256: digest.clone(),
        size,
        added_at: at,
        origins: Vec::new(),
        note: None,
        last_analysis_id: None,
    });
    entry.origins.push(origin.clone());
    if let Some(note) = note {
        entry.note = Some(note.to_string());
    }
    save_entry(home, &entry)?;
    log_event(home, "add", &digest, &origin.path)?;
    Ok(AddOutcome {
        entry,
        already_present,
        original_removed,
        warnings,
    })
}

/// `quarantine list`: every entry, newest first.
pub fn list(home: &Path) -> Result<ListOutcome> {
    let objects = objects_dir(home);
    let reader = match fs::read_dir(&objects) {
        Ok(reader) => reader,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Ok(ListOutcome { items: Vec::new() });
        }
        Err(err) => return Err(io_err("list quarantine", &objects, &err)),
    };
    let mut items = Vec::new();
    for item in reader {
        let item = item.map_err(|err| io_err("list quarantine", &objects, &err))?;
        let name = item.file_name().to_string_lossy().to_string();
        let Some(stem) = name.strip_suffix(".json") else {
            continue;
        };
        let Ok(digest) = parse_digest(stem) else {
            continue;
        };
        match load_entry(home, &digest) {
            Ok(Some(entry)) => items.push(entry),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(sha256 = %digest, error = %err.message, "skipping quarantine entry")
            }
        }
    }
    items.sort_by(|a, b| b.added_at.cmp(&a.added_at).then(a.sha256.cmp(&b.sha256)));
    Ok(ListOutcome { items })
}

/// `quarantine show`.
pub fn show(home: &Path, digest: &str) -> Result<EntryOutcome> {
    let digest = parse_digest(digest)?;
    match load_entry(home, &digest)? {
        Some(entry) => Ok(EntryOutcome { entry }),
        None => Err(not_found(&digest)),
    }
}

/// Path of a stored object (for `scan --quarantined`).
pub fn object_path(home: &Path, digest: &str) -> Result<PathBuf> {
    let digest = parse_digest(digest)?;
    let object = objects_dir(home).join(&digest);
    if object.is_file() {
        Ok(object)
    } else {
        Err(not_found(&digest))
    }
}

/// Records the analysis of a quarantined object in its metadata.
pub fn record_analysis(home: &Path, digest: &str, analysis_id: &str) -> Result<()> {
    let digest = parse_digest(digest)?;
    let Some(mut entry) = load_entry(home, &digest)? else {
        return Err(not_found(&digest));
    };
    entry.last_analysis_id = Some(analysis_id.to_string());
    save_entry(home, &entry)
}

/// `quarantine restore`: copy to a new path after verifying the object hash.
pub fn restore(home: &Path, digest: &str, to: &Path) -> Result<RestoreOutcome> {
    let object = object_path(home, digest)?;
    let digest = parse_digest(digest)?;
    validate_input_path(to)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut out = match options.open(to) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {
            return Err(NethrError::usage_with(
                "restore target already exists",
                json!({ "path": to.display().to_string(), "reason": "target_exists" }),
            ));
        }
        Err(err) => return Err(io_err("create restore target", to, &err)),
    };
    let copied = copy_hashing(&object, &mut out, u64::MAX - 1);
    drop(out);
    match copied {
        Ok((actual, size)) if actual == digest => {
            let shown = display(to);
            log_event(home, "restore", &digest, &shown)?;
            Ok(RestoreOutcome {
                sha256: digest,
                path: shown,
                size,
            })
        }
        Ok(_) => {
            let _ = fs::remove_file(to);
            Err(NethrError::io(
                "quarantined object failed hash verification",
                json!({ "sha256": digest }),
            ))
        }
        Err(err) => {
            let _ = fs::remove_file(to);
            Err(io_err("restore", to, &err))
        }
    }
}

/// `quarantine delete`: remove the object and its metadata.
pub fn delete(home: &Path, digest: &str) -> Result<DeleteOutcome> {
    let digest = parse_digest(digest)?;
    let object = objects_dir(home).join(&digest);
    let meta = meta_path(home, &digest);
    let object_exists = object.exists();
    if !object_exists && !meta.exists() {
        return Err(not_found(&digest));
    }
    if object_exists {
        make_writable(&object)
            .and_then(|()| fs::remove_file(&object))
            .map_err(|err| io_err("delete quarantined object", &object, &err))?;
    }
    match fs::remove_file(&meta) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::NotFound => {}
        Err(err) => return Err(io_err("delete quarantine metadata", &meta, &err)),
    }
    log_event(home, "delete", &digest, "")?;
    Ok(DeleteOutcome { sha256: digest })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_validation() {
        let good = "A".repeat(64);
        assert_eq!(parse_digest(&good).unwrap(), "a".repeat(64));
        for bad in [
            "",
            "abc",
            &"g".repeat(64),
            &format!("../{}", "a".repeat(61)),
            &"a".repeat(65),
        ] {
            assert_eq!(parse_digest(bad).unwrap_err().code, "E_USAGE", "{bad}");
        }
    }

    #[test]
    fn add_dedupes_and_restore_verifies() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let sample = temp.path().join("s.bin");
        fs::write(&sample, b"inert bytes").unwrap();
        let first = add(&home, &sample, false, Some("first"), 1 << 20).unwrap();
        assert!(!first.already_present);
        let second = add(&home, &sample, false, None, 1 << 20).unwrap();
        assert!(second.already_present);
        assert_eq!(second.entry.origins.len(), 2);
        assert_eq!(second.entry.note.as_deref(), Some("first"));

        // Tamper with the stored object: restore must refuse it.
        let object = object_path(&home, &first.entry.sha256).unwrap();
        make_writable(&object).unwrap();
        fs::write(&object, b"tampered").unwrap();
        let target = temp.path().join("out.bin");
        let err = restore(&home, &first.entry.sha256, &target).unwrap_err();
        assert_eq!(err.code, "E_IO");
        assert!(!target.exists());
    }
}
