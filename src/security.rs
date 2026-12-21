//! Path policy, terminal sanitization, glob matching, and related guards.

use std::path::Path;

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

#[cfg(test)]
mod tests {
    use super::*;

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
