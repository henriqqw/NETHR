//! Path policy, terminal sanitization, glob matching, and related guards.

use std::path::{Component, Path, PathBuf};

use crate::error::{NethrError, Result};

/// Rejects Windows device paths and alternate data streams in CLI input.
pub fn validate_input_path(path: &Path) -> Result<()> {
    let text = path.as_os_str().to_string_lossy();
    let lower = text.to_ascii_lowercase();
    if lower.starts_with(r"\\.\") || lower.starts_with(r"\\?\globalroot") {
        return Err(NethrError::policy_path(
            "Windows device paths are not allowed",
            text.to_string(),
        ));
    }
    if cfg!(windows) {
        // Drive prefix like C:\ is allowed; any other colon is an ADS or device syntax.
        let rest = if text.len() >= 2 && text.as_bytes()[1] == b':' {
            &text[2..]
        } else {
            text.as_ref()
        };
        if rest.contains(':') {
            return Err(NethrError::policy_path(
                "alternate data streams and colon paths are not allowed",
                text.to_string(),
            ));
        }
    }
    Ok(())
}

/// Replaces control characters (C0, C1, DEL) with spaces for single-line text output.
pub fn sanitize_inline(input: &str) -> String {
    input
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Truncates a string to at most `max_bytes` bytes on a UTF-8 boundary.
pub fn truncate_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    if input.len() <= max_bytes {
        return (input.to_string(), false);
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    (input[..end].to_string(), true)
}

/// Truncates a byte slice for evidence and sanitizes it as lossy UTF-8.
pub fn evidence_from_bytes(bytes: &[u8], max_bytes: usize) -> (String, bool) {
    let truncated = bytes.len() > max_bytes;
    let slice = if truncated {
        &bytes[..max_bytes]
    } else {
        bytes
    };
    (sanitize_inline(&String::from_utf8_lossy(slice)), truncated)
}

fn normalize_separators(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if ch == '\\' {
            out.push('/');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Simple glob matching: `*` matches any run (including separators), `?` one char.
/// Matching is case-insensitive on Windows.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let pattern = normalize_separators(pattern);
    let text = normalize_separators(text);
    let (pattern, text) = if cfg!(windows) {
        (pattern.to_lowercase(), text.to_lowercase())
    } else {
        (pattern, text)
    };
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![false; t.len() + 1];
    dp[0] = true;
    for pc in &p {
        let mut next = vec![false; t.len() + 1];
        if *pc == '*' {
            next[0] = dp[0];
            for j in 1..=t.len() {
                next[j] = dp[j] || next[j - 1];
            }
        } else {
            for j in 1..=t.len() {
                next[j] = dp[j - 1] && (*pc == '?' || *pc == t[j - 1]);
            }
        }
        dp = next;
    }
    dp[t.len()]
}

/// True if any pattern matches the full path or its file name.
pub fn is_ignored(path: &Path, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let full = normalize_separators(&path.to_string_lossy());
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    patterns
        .iter()
        .any(|pattern| glob_match(pattern, &full) || glob_match(pattern, &name))
}

/// Validates a rules directory name segment against traversal for future updates.
pub fn is_safe_relative_path(path: &Path) -> bool {
    if path.is_absolute() {
        return false;
    }
    for component in path.components() {
        match component {
            std::path::Component::Normal(_) => {}
            _ => return false,
        }
    }
    true
}

/// Removes the Windows verbatim prefix that `canonicalize` adds
/// (`\\?\C:\x` → `C:\x`, `\\?\UNC\server\share` → `\\server\share`).
pub fn strip_verbatim(path: &Path) -> PathBuf {
    let text = path.as_os_str().to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn component_eq(a: &Component<'_>, b: &Component<'_>) -> bool {
    if cfg!(windows) {
        a.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&b.as_os_str().to_string_lossy())
    } else {
        a == b
    }
}

/// Component-wise prefix test (case-insensitive on Windows).
fn is_within(path: &Path, root: &Path) -> bool {
    let path_buf = strip_verbatim(path);
    let path: Vec<Component<'_>> = path_buf.components().collect();
    let root_buf = strip_verbatim(root);
    let root: Vec<Component<'_>> = root_buf.components().collect();
    root.len() <= path.len() && root.iter().zip(&path).all(|(r, p)| component_eq(r, p))
}

/// MCP root confinement (spec 006 §2).
#[derive(Debug, Clone)]
pub struct RootPolicy {
    /// Canonical roots without the Windows verbatim prefix.
    roots: Vec<PathBuf>,
}

impl RootPolicy {
    /// Canonicalizes the roots; each must exist and be a directory.
    pub fn new(raw: &[PathBuf]) -> Result<Self> {
        if raw.is_empty() {
            return Err(NethrError::usage(
                "at least one --allow-root is required for mcp serve",
            ));
        }
        let mut roots = Vec::new();
        for root in raw {
            let shown = root.display().to_string();
            let canonical = std::fs::canonicalize(root).map_err(|err| {
                NethrError::usage_with(
                    "--allow-root must be an existing directory",
                    serde_json::json!({ "path": sanitize_inline(&shown), "reason": err.to_string() }),
                )
            })?;
            if !canonical.is_dir() {
                return Err(NethrError::usage_with(
                    "--allow-root must be a directory",
                    serde_json::json!({ "path": sanitize_inline(&shown) }),
                ));
            }
            roots.push(strip_verbatim(&canonical));
        }
        Ok(Self { roots })
    }

    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    fn inside(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| is_within(path, root))
    }

    /// Resolves an input path to its canonical form inside a root.
    ///
    /// Errors: `E_USAGE` (empty), `E_POLICY_PATH` (device/ADS, `..`,
    /// ambiguous relative path, outside every root), `E_NOT_FOUND` (missing
    /// but inside a root), `E_IO` (other failures inside a root).
    pub fn confine(&self, input: &str) -> Result<PathBuf> {
        if input.trim().is_empty() {
            return Err(NethrError::usage("path must not be empty"));
        }
        let shown = sanitize_inline(input);
        let path = Path::new(input);
        validate_input_path(path)?;
        if path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(NethrError::policy_path(
                "'..' is not allowed in paths",
                shown,
            ));
        }
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            if path.has_root()
                || path
                    .components()
                    .any(|component| matches!(component, Component::Prefix(_)))
            {
                return Err(NethrError::policy_path(
                    "drive-relative or root-relative paths are not allowed",
                    shown,
                ));
            }
            match self.roots.as_slice() {
                [root] => root.join(path),
                _ => {
                    return Err(NethrError::policy_path(
                        "relative paths need exactly one --allow-root",
                        shown,
                    ));
                }
            }
        };
        match std::fs::canonicalize(&absolute) {
            Ok(canonical) => {
                let canonical = strip_verbatim(&canonical);
                if self.inside(&canonical) {
                    Ok(canonical)
                } else {
                    Err(NethrError::policy_path(
                        "path is outside the allowed roots",
                        shown,
                    ))
                }
            }
            Err(err) => {
                // Decide on the nearest existing ancestor so that a missing
                // path outside the roots is never reported as missing.
                let mut ancestor = absolute.as_path();
                let mut rest: Vec<&std::ffi::OsStr> = Vec::new();
                let resolved = loop {
                    if let Ok(found) = std::fs::canonicalize(ancestor) {
                        let mut full = strip_verbatim(&found);
                        for part in rest.iter().rev() {
                            full.push(part);
                        }
                        break Some(full);
                    }
                    match (ancestor.parent(), ancestor.file_name()) {
                        (Some(parent), Some(name)) => {
                            rest.push(name);
                            ancestor = parent;
                        }
                        _ => break None,
                    }
                };
                match resolved {
                    Some(full) if self.inside(&full) => {
                        if err.kind() == std::io::ErrorKind::NotFound {
                            Err(NethrError::not_found(shown))
                        } else {
                            Err(NethrError::io_path("canonicalize", shown, &err))
                        }
                    }
                    _ => Err(NethrError::policy_path(
                        "path is outside the allowed roots",
                        shown,
                    )),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn root_policy_confines_paths() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("root");
        let other = temp.path().join("other");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(root.join("sub").join("a.txt"), "a").unwrap();
        std::fs::write(other.join("b.txt"), "b").unwrap();
        assert_eq!(RootPolicy::new(&[]).unwrap_err().code, "E_USAGE");
        assert_eq!(
            RootPolicy::new(&[root.join("missing")]).unwrap_err().code,
            "E_USAGE"
        );
        let policy = RootPolicy::new(std::slice::from_ref(&root)).unwrap();
        let found = policy.confine("sub/a.txt").unwrap();
        assert!(found.is_absolute() && found.ends_with("a.txt"));
        assert!(!found.to_string_lossy().starts_with(r"\\?\"));
        assert_eq!(policy.confine(".").unwrap(), policy.roots()[0]);
        let code = |input: &str| policy.confine(input).unwrap_err().code;
        assert_eq!(code(""), "E_USAGE");
        assert_eq!(code("sub/../sub/a.txt"), "E_POLICY_PATH");
        assert_eq!(
            code(&other.join("b.txt").display().to_string()),
            "E_POLICY_PATH"
        );
        assert_eq!(
            code(&other.join("nope.txt").display().to_string()),
            "E_POLICY_PATH"
        );
        assert_eq!(code("sub/missing/deeper.txt"), "E_NOT_FOUND");
        let two = RootPolicy::new(&[root.clone(), other.clone()]).unwrap();
        assert_eq!(two.confine("sub/a.txt").unwrap_err().code, "E_POLICY_PATH");
        assert!(
            two.confine(&other.join("b.txt").display().to_string())
                .is_ok()
        );
    }

    #[test]
    fn verbatim_prefix_and_prefix_test() {
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\C:\x\y")),
            PathBuf::from(r"C:\x\y")
        );
        assert_eq!(
            strip_verbatim(Path::new(r"\\?\UNC\srv\share\f")),
            PathBuf::from(r"\\srv\share\f")
        );
        assert_eq!(strip_verbatim(Path::new("/tmp/x")), PathBuf::from("/tmp/x"));
        assert!(is_within(Path::new("/a/b/c"), Path::new("/a/b")));
        assert!(!is_within(Path::new("/a/bc"), Path::new("/a/b")));
        assert!(!is_within(Path::new("/a"), Path::new("/a/b")));
    }

    #[test]
    fn glob_matches_star_and_question_mark() {
        assert!(glob_match("*.txt", "notes.txt"));
        assert!(glob_match("dir/*.bin", "dir/a.bin"));
        assert!(glob_match("a?c", "abc"));
        assert!(!glob_match("*.txt", "notes.bin"));
        assert!(glob_match("**/x", "a/b/x"));
    }

    #[test]
    fn control_characters_are_sanitized() {
        let out = sanitize_inline("a\u{1b}[31m\r\nb\0c");
        assert!(!out.chars().any(char::is_control));
        assert!(out.contains("[31m"));
    }

    #[test]
    fn truncation_respects_utf8_boundaries() {
        let (out, truncated) = truncate_bytes("abç", 3);
        assert!(truncated);
        assert_eq!(out, "ab");
        let (out, truncated) = truncate_bytes("abc", 3);
        assert!(!truncated);
        assert_eq!(out, "abc");
    }

    #[test]
    fn device_paths_are_rejected() {
        assert!(validate_input_path(Path::new(r"\\.\PhysicalDrive0")).is_err());
        assert!(validate_input_path(Path::new(r"\\?\GLOBALROOT\Device")).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn alternate_data_streams_are_rejected() {
        assert!(validate_input_path(Path::new(r"C:\temp\file.txt:stream")).is_err());
        assert!(validate_input_path(Path::new(r"C:\temp\file.txt")).is_ok());
    }
}
