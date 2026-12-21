//! Stable error codes, exit codes, and the JSON error envelope.

use std::fmt;

use serde_json::{Value, json};
use uuid::Uuid;

pub const SCHEMA_VERSION: u32 = 1;

pub const E_USAGE: &str = "E_USAGE";
pub const E_CONFIG: &str = "E_CONFIG";
pub const E_NOT_FOUND: &str = "E_NOT_FOUND";
pub const E_NOT_A_FILE: &str = "E_NOT_A_FILE";
pub const E_IO: &str = "E_IO";
pub const E_POLICY_PATH: &str = "E_POLICY_PATH";
pub const E_POLICY_MAX_FILE_BYTES: &str = "E_POLICY_MAX_FILE_BYTES";
pub const E_POLICY_MAX_FILES: &str = "E_POLICY_MAX_FILES";
pub const E_POLICY_MUTATION_DISABLED: &str = "E_POLICY_MUTATION_DISABLED";
pub const E_POLICY_OUTPUT_TOO_LARGE: &str = "E_POLICY_OUTPUT_TOO_LARGE";
pub const E_STORAGE: &str = "E_STORAGE";
pub const E_RULES_INVALID: &str = "E_RULES_INVALID";
pub const E_RULES_CHECKSUM: &str = "E_RULES_CHECKSUM";
pub const E_ENGINE_UNKNOWN: &str = "E_ENGINE_UNKNOWN";
pub const E_INTERNAL: &str = "E_INTERNAL";

/// Error with a stable code, an exit code, and structured details.
#[derive(Debug, Clone)]
pub struct NethrError {
    pub code: &'static str,
    pub message: String,
    pub details: Value,
    pub exit_code: i32,
}

impl NethrError {
    pub fn new(
        code: &'static str,
        message: impl Into<String>,
        details: Value,
        exit_code: i32,
    ) -> Self {
        Self {
            code,
            message: message.into(),
            details,
            exit_code,
        }
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(E_USAGE, message, json!({}), 2)
    }

    pub fn usage_with(message: impl Into<String>, details: Value) -> Self {
        Self::new(E_USAGE, message, details, 2)
    }

    pub fn config(message: impl Into<String>, details: Value) -> Self {
        Self::new(E_CONFIG, message, details, 1)
    }

    pub fn not_found(path: impl Into<String>) -> Self {
        let path = path.into();
        Self::new(
            E_NOT_FOUND,
            "input path does not exist",
            json!({ "path": path }),
            1,
        )
    }

    pub fn not_a_file(path: impl Into<String>, reason: &str) -> Self {
        let path = path.into();
        Self::new(E_NOT_A_FILE, reason, json!({ "path": path }), 1)
    }

    pub fn io(message: impl Into<String>, details: Value) -> Self {
        Self::new(E_IO, message, details, 1)
    }

    pub fn io_path(action: &str, path: impl Into<String>, err: &std::io::Error) -> Self {
        let path = path.into();
        Self::new(
            E_IO,
            format!("{action} failed"),
            json!({ "path": path, "error": err.to_string() }),
            1,
        )
    }

    pub fn policy_path(message: impl Into<String>, path: impl Into<String>) -> Self {
        let path = path.into();
        Self::new(E_POLICY_PATH, message, json!({ "path": path }), 4)
    }

    pub fn max_file_bytes(path: impl Into<String>, limit: u64, size: Option<u64>) -> Self {
        let path = path.into();
        let mut details = json!({ "path": path, "limit_bytes": limit });
        if let Some(size) = size {
            details["size_bytes"] = json!(size);
        }
        Self::new(
            E_POLICY_MAX_FILE_BYTES,
            "file exceeds the maximum file size limit (LIM-001)",
            details,
            4,
        )
    }

    pub fn max_files(limit: usize, found: usize) -> Self {
        Self::new(
            E_POLICY_MAX_FILES,
            "batch exceeds the maximum number of files (LIM-003)",
            json!({ "limit": limit, "found": found }),
            4,
        )
    }

    pub fn storage(message: impl Into<String>, details: Value) -> Self {
        Self::new(E_STORAGE, message, details, 1)
    }

    pub fn engine_unknown(name: &str) -> Self {
        Self::new(
            E_ENGINE_UNKNOWN,
            "unknown engine name",
            json!({ "engine": name }),
            2,
        )
    }

    pub fn internal(message: impl Into<String>) -> Self {
        let request_id = Uuid::now_v7().to_string();
        Self::new(E_INTERNAL, message, json!({ "request_id": request_id }), 1)
    }

    /// Serializes the stable error body (without the envelope).
    pub fn body(&self) -> ErrorBody {
        ErrorBody {
            code: self.code.to_string(),
            message: self.message.clone(),
            details: self.details.clone(),
        }
    }

    /// Serializes the JSON error document.
    pub fn document(&self) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "kind": "error",
            "error": {
                "code": self.code,
                "message": self.message,
                "details": self.details,
            }
        })
    }
}

impl fmt::Display for NethrError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for NethrError {}

/// Error object embedded in batch items and hash items.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
    pub details: Value,
}

impl ErrorBody {
    pub fn code(&self) -> &str {
        &self.code
    }
}

pub type Result<T> = std::result::Result<T, NethrError>;
