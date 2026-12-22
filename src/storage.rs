//! SQLite persistence: schema migration, analysis snapshots, and history.

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use crate::domain::{Analysis, HistoryItem, VerdictValue};
use crate::error::{NethrError, Result};

pub const DB_FILE_NAME: &str = "nethr.db";
pub const SCHEMA_DB_VERSION: i64 = 1;

const SCHEMA_V1: &str = r#"
CREATE TABLE analyses (
  id                TEXT PRIMARY KEY,
  created_at        TEXT NOT NULL,
  tool_version      TEXT NOT NULL,
  schema_version    INTEGER NOT NULL,
  policy_version    TEXT NOT NULL,
  input_path        TEXT NOT NULL,
  file_name         TEXT NOT NULL,
  size_bytes        INTEGER NOT NULL,
  format_id         TEXT NOT NULL,
  format_mime       TEXT,
  sha256            TEXT NOT NULL,
  sha1              TEXT,
  md5               TEXT,
  verdict           TEXT NOT NULL CHECK (verdict IN
                    ('clean','suspicious','malicious','unknown','inconclusive')),
  coverage_complete INTEGER NOT NULL CHECK (coverage_complete IN (0,1)),
  report_json       TEXT NOT NULL
);
CREATE INDEX idx_analyses_created_at ON analyses(created_at DESC);
CREATE INDEX idx_analyses_sha256     ON analyses(sha256);
CREATE INDEX idx_analyses_verdict    ON analyses(verdict);
CREATE INDEX idx_analyses_input_path ON analyses(input_path);

CREATE TABLE rule_sets (
  digest       TEXT PRIMARY KEY,
  rule_count   INTEGER NOT NULL,
  source       TEXT NOT NULL,
  installed_at TEXT NOT NULL,
  active       INTEGER NOT NULL DEFAULT 0
);
"#;

fn storage_error(message: impl Into<String>, details: serde_json::Value) -> NethrError {
    NethrError::storage(message, details)
}

/// Opens (and creates/migrates) the database under `<home>/nethr.db`.
pub fn open(home: &Path) -> Result<Connection> {
    if let Err(err) = std::fs::create_dir_all(home) {
        return Err(storage_error(
            "could not create data directory",
            json!({ "path": home.display().to_string(), "error": err.to_string() }),
        ));
    }
    let path = home.join(DB_FILE_NAME);
    let conn = Connection::open(&path).map_err(|err| {
        storage_error(
            "could not open database",
            json!({ "path": path.display().to_string(), "error": err.to_string() }),
        )
    })?;
    configure(&conn).map_err(|err| {
        storage_error(
            "could not configure database",
            json!({ "path": path.display().to_string(), "error": err.to_string() }),
        )
    })?;
    migrate(&conn).map_err(|err| {
        storage_error(
            format!("could not migrate database: {err}"),
            json!({ "path": path.display().to_string(), "error": err.to_string() }),
        )
    })?;
    Ok(conn)
}

fn configure(conn: &Connection) -> std::result::Result<(), rusqlite::Error> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA busy_timeout = 5000;",
    )
}

fn migrate(conn: &Connection) -> std::result::Result<(), rusqlite::Error> {
    let version: i64 = conn.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    if version > SCHEMA_DB_VERSION {
        return Err(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some(format!(
                "database schema version {} is newer than supported version {}",
                version, SCHEMA_DB_VERSION
            )),
        ));
    }
    if version == 0 {
        conn.execute_batch("BEGIN IMMEDIATE;")?;
        let result = (|| -> std::result::Result<(), rusqlite::Error> {
            conn.execute_batch(SCHEMA_V1)?;
            conn.execute_batch(&format!("PRAGMA user_version = {SCHEMA_DB_VERSION};"))?;
            Ok(())
        })();
        match result {
            Ok(()) => conn.execute_batch("COMMIT;")?,
            Err(err) => {
                let _ = conn.execute_batch("ROLLBACK;");
                return Err(err);
            }
        }
    }
    Ok(())
}

/// Persists one analysis snapshot atomically.
pub fn save_analysis(conn: &mut Connection, analysis: &Analysis) -> Result<()> {
    let report_json = serde_json::to_string(analysis)
        .map_err(|err| NethrError::internal(format!("could not serialize analysis: {err}")))?;
    let tx = conn.transaction().map_err(|err| {
        storage_error(
            "could not begin transaction",
            json!({ "error": err.to_string() }),
        )
    })?;
    let result = tx.execute(
        "INSERT INTO analyses (
            id, created_at, tool_version, schema_version, policy_version,
            input_path, file_name, size_bytes, format_id, format_mime,
            sha256, sha1, md5, verdict, coverage_complete, report_json
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
        params![
            analysis.analysis_id,
            analysis.created_at,
            analysis.tool.version,
            crate::error::SCHEMA_VERSION,
            analysis.verdict.policy_version,
            analysis.sample.input_path,
            analysis.sample.file_name,
            analysis.sample.size_bytes as i64,
            analysis.sample.format.id,
            analysis.sample.format.mime,
            analysis.sample.hashes.sha256,
            analysis.sample.hashes.sha1,
            analysis.sample.hashes.md5,
            analysis.verdict.value.as_str(),
            if analysis.coverage.complete {
                1i64
            } else {
                0i64
            },
            report_json,
        ],
    );
    match result {
        Ok(_) => tx.commit().map_err(|err| {
            storage_error(
                "could not commit transaction",
                json!({ "error": err.to_string() }),
            )
        }),
        Err(err) => {
            drop(tx);
            Err(storage_error(
                "could not store analysis",
                json!({ "error": err.to_string() }),
            ))
        }
    }
}

/// Loads a stored analysis snapshot by ID. Returns `None` when missing.
pub fn get_analysis(conn: &Connection, analysis_id: &str) -> Result<Option<Analysis>> {
    let row: Option<String> = conn
        .query_row(
            "SELECT report_json FROM analyses WHERE id = ?1",
            params![analysis_id],
            |row| row.get(0),
        )
        .optional()
        .map_err(|err| {
            storage_error(
                "could not query analysis",
                json!({ "error": err.to_string() }),
            )
        })?;
    match row {
        None => Ok(None),
        Some(text) => serde_json::from_str(&text).map(Some).map_err(|err| {
            storage_error(
                "stored analysis snapshot is not valid JSON",
                json!({ "analysis_id": analysis_id, "error": err.to_string() }),
            )
        }),
    }
}

/// Lists persisted analyses, most recent first.
pub fn list_history(
    conn: &Connection,
    limit: usize,
    offset: usize,
    verdict: Option<VerdictValue>,
) -> Result<(Vec<HistoryItem>, u64)> {
    let verdict_filter = verdict.map(|v| v.as_str());
    let total: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM analyses WHERE (?1 IS NULL OR verdict = ?1)",
            params![verdict_filter],
            |row| row.get(0),
        )
        .map_err(|err| {
            storage_error(
                "could not count analyses",
                json!({ "error": err.to_string() }),
            )
        })?;
    let mut stmt = conn
        .prepare(
            "SELECT id, created_at, file_name, sha256, verdict, coverage_complete
             FROM analyses
             WHERE (?1 IS NULL OR verdict = ?1)
             ORDER BY created_at DESC, id DESC
             LIMIT ?2 OFFSET ?3",
        )
        .map_err(|err| {
            storage_error(
                "could not prepare history query",
                json!({ "error": err.to_string() }),
            )
        })?;
    let rows = stmt
        .query_map(
            params![verdict_filter, limit as i64, offset as i64],
            |row| {
                let verdict_text: String = row.get(4)?;
                let coverage_int: i64 = row.get(5)?;
                Ok(HistoryItem {
                    id: row.get(0)?,
                    created_at: row.get(1)?,
                    file_name: row.get(2)?,
                    sha256: row.get(3)?,
                    verdict: VerdictValue::from_db(&verdict_text).unwrap_or(VerdictValue::Unknown),
                    coverage_complete: coverage_int != 0,
                })
            },
        )
        .map_err(|err| {
            storage_error(
                "could not query history",
                json!({ "error": err.to_string() }),
            )
        })?;
    let mut items = Vec::new();
    for row in rows {
        items.push(row.map_err(|err| {
            storage_error(
                "could not read history row",
                json!({ "error": err.to_string() }),
            )
        })?);
    }
    Ok((items, total.max(0) as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{
        Analysis, AnalysisMetadata, Coverage, FormatInfo, Hashes, Sample, ToolInfo,
        VERDICT_STATEMENT, Verdict, VerdictValue,
    };
    use tempfile::tempdir;

    fn sample_analysis(id: &str, created_at: &str) -> Analysis {
        Analysis {
            analysis_id: id.to_string(),
            created_at: created_at.to_string(),
            tool: ToolInfo {
                name: "nethr".to_string(),
                version: "0.1.0".to_string(),
            },
            sample: Sample {
                input_path: "test.bin".to_string(),
                file_name: "test.bin".to_string(),
                size_bytes: 3,
                format: FormatInfo {
                    id: "text".to_string(),
                    mime: Some("text/plain".to_string()),
                    description: "Text file".to_string(),
                },
                hashes: Hashes {
                    sha256: "a".repeat(64),
                    sha1: "b".repeat(40),
                    md5: "c".repeat(32),
                },
            },
            metadata: AnalysisMetadata {
                strings: Vec::new(),
                pe: None,
                elf: None,
                zip: None,
            },
            verdict: Verdict {
                value: VerdictValue::Unknown,
                policy_version: "1".to_string(),
                statement: VERDICT_STATEMENT.to_string(),
                reasons: Vec::new(),
            },
            findings: Vec::new(),
            indicators: Vec::new(),
            coverage: Coverage {
                complete: true,
                limitations: Vec::new(),
                checks: Vec::new(),
            },
            dynamic: None,
        }
    }

    #[test]
    fn round_trip_analysis_snapshot() {
        let dir = tempdir().unwrap();
        let mut conn = open(dir.path()).unwrap();
        let a = sample_analysis(
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "2026-01-01T00:00:00.000Z",
        );
        save_analysis(&mut conn, &a).unwrap();
        let loaded = get_analysis(&conn, &a.analysis_id).unwrap().unwrap();
        assert_eq!(loaded.analysis_id, a.analysis_id);
        assert_eq!(loaded.sample.hashes.sha256, a.sample.hashes.sha256);
        assert_eq!(loaded.verdict.value, a.verdict.value);
        let (items, total) = list_history(&conn, 20, 0, None).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items[0].id, a.analysis_id);
        assert!(items[0].coverage_complete);
    }

    #[test]
    fn history_filters_by_verdict_and_paginates() {
        let dir = tempdir().unwrap();
        let mut conn = open(dir.path()).unwrap();
        let a = sample_analysis(
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "2026-01-01T00:00:00.000Z",
        );
        save_analysis(&mut conn, &a).unwrap();
        let derived = Analysis {
            analysis_id: "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5c".to_string(),
            created_at: "2026-01-02T00:00:00.000Z".to_string(),
            ..a.clone()
        };
        let mut derived = derived;
        derived.verdict.value = VerdictValue::Malicious;
        save_analysis(&mut conn, &derived).unwrap();
        let (items, total) = list_history(&conn, 1, 0, Some(VerdictValue::Malicious)).unwrap();
        assert_eq!(total, 1);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].verdict, VerdictValue::Malicious);
    }

    #[test]
    fn duplicate_id_fails_without_partial_rows() {
        let dir = tempdir().unwrap();
        let mut conn = open(dir.path()).unwrap();
        let a = sample_analysis(
            "0190a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b",
            "2026-01-01T00:00:00.000Z",
        );
        save_analysis(&mut conn, &a).unwrap();
        assert!(save_analysis(&mut conn, &a).is_err());
        let (_, total) = list_history(&conn, 20, 0, None).unwrap();
        assert_eq!(total, 1);
    }

    #[test]
    fn newer_user_version_is_rejected() {
        let dir = tempdir().unwrap();
        {
            let conn = open(dir.path()).unwrap();
            conn.execute_batch("PRAGMA user_version = 99;").unwrap();
        }
        let err = open(dir.path()).unwrap_err();
        assert_eq!(err.code, "E_STORAGE");
        assert!(err.message.contains("newer"));
    }
}
