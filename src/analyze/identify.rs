//! Content-based format identification (never extension-first).

use std::path::Path;

use crate::domain::FormatInfo;

pub const FORMAT_PE: &str = "pe";
pub const FORMAT_ELF: &str = "elf";
pub const FORMAT_ZIP: &str = "zip";
pub const FORMAT_PDF: &str = "pdf";
pub const FORMAT_OLE: &str = "ole";
pub const FORMAT_TEXT: &str = "text";
pub const FORMAT_BINARY: &str = "binary";

fn info(id: &str, mime: Option<&str>, description: &str) -> FormatInfo {
    FormatInfo {
        id: id.to_string(),
        mime: mime.map(str::to_string),
        description: description.to_string(),
    }
}

fn looks_like_pe(buf: &[u8]) -> bool {
    if buf.len() < 64 || &buf[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([buf[0x3c], buf[0x3d], buf[0x3e], buf[0x3f]]) as usize;
    if e_lfanew < 0x40 || e_lfanew.saturating_add(4) > buf.len() {
        return false;
    }
    &buf[e_lfanew..e_lfanew + 4] == b"PE\0\0"
}

fn looks_like_zip(buf: &[u8]) -> bool {
    const SIGNATURES: [&[u8; 4]; 4] = [b"PK\x03\x04", b"PK\x01\x02", b"PK\x05\x06", b"PK\x07\x08"];
    SIGNATURES.iter().any(|sig| buf.starts_with(*sig))
}

/// Heuristic: is the content predominantly readable text?
pub fn is_textual(buf: &[u8]) -> bool {
    let sample = &buf[..buf.len().min(4096)];
    if sample.is_empty() {
        return true;
    }
    if sample.contains(&0) {
        return false;
    }
    match std::str::from_utf8(sample) {
        Ok(text) => {
            let total = text.chars().count();
            if total == 0 {
                return true;
            }
            let bad = text
                .chars()
                .filter(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
                .count();
            bad * 100 <= total
        }
        Err(_) => {
            let printable = sample
                .iter()
                .filter(|b| matches!(**b, 9 | 10 | 13 | 32..=126))
                .count();
            printable * 100 >= sample.len() * 95
        }
    }
}

fn script_by_extension(ext: &str) -> Option<&'static str> {
    match ext {
        "ps1" | "psm1" | "psd1" => Some("script.powershell"),
        "js" | "mjs" | "cjs" => Some("script.javascript"),
        "py" | "pyw" => Some("script.python"),
        "sh" | "bash" | "zsh" => Some("script.shell"),
        "bat" | "cmd" => Some("script.batch"),
        _ => None,
    }
}

fn script_by_shebang(buf: &[u8]) -> Option<&'static str> {
    if !buf.starts_with(b"#!") {
        return None;
    }
    let line_end = buf
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(buf.len().min(256));
    let line = String::from_utf8_lossy(&buf[..line_end.min(256)]).to_ascii_lowercase();
    if line.contains("pwsh") || line.contains("powershell") {
        Some("script.powershell")
    } else if line.contains("node") || line.contains("deno") || line.contains("bun") {
        Some("script.javascript")
    } else if line.contains("python") {
        Some("script.python")
    } else if line.contains("/sh")
        || line.ends_with(" sh")
        || line.contains("bash")
        || line.contains("zsh")
    {
        Some("script.shell")
    } else if line.contains("cmd") || line.contains("bat") {
        Some("script.batch")
    } else {
        None
    }
}

fn script_markers(buf: &[u8]) -> Option<&'static str> {
    let text = String::from_utf8_lossy(&buf[..buf.len().min(4096)]);
    if text.contains("$PSVersionTable") || text.to_ascii_lowercase().contains("#requires -version")
    {
        Some("script.powershell")
    } else {
        None
    }
}

/// Identifies the format from content. The extension is only a secondary hint
/// to label a confirmed script.
pub fn identify(buf: &[u8], path: &Path) -> FormatInfo {
    if looks_like_pe(buf) {
        return info(
            FORMAT_PE,
            Some("application/vnd.microsoft.portable-executable"),
            "PE executable",
        );
    }
    if buf.starts_with(b"\x7fELF") {
        return info(FORMAT_ELF, Some("application/x-executable"), "ELF binary");
    }
    if looks_like_zip(buf) {
        return info(FORMAT_ZIP, Some("application/zip"), "ZIP archive");
    }
    if buf[..buf.len().min(1024)].windows(5).any(|w| w == b"%PDF-") {
        return info(FORMAT_PDF, Some("application/pdf"), "PDF document");
    }
    if buf.starts_with(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        return info(
            FORMAT_OLE,
            Some("application/x-ole-storage"),
            "OLE compound document",
        );
    }

    if is_textual(buf) {
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        let script = script_by_shebang(buf)
            .or_else(|| script_markers(buf))
            .or_else(|| script_by_extension(&ext));
        if let Some(id) = script {
            let description = match id {
                "script.powershell" => "PowerShell script",
                "script.javascript" => "JavaScript script",
                "script.python" => "Python script",
                "script.shell" => "Shell script",
                _ => "Batch script",
            };
            return info(id, Some("text/plain"), description);
        }
        let mime = infer::get(&buf[..buf.len().min(1024)]).map(|t| t.mime_type().to_string());
        return info(
            FORMAT_TEXT,
            Some(mime.as_deref().unwrap_or("text/plain")),
            "Text file",
        );
    }

    let mime = infer::get(&buf[..buf.len().min(1024)])
        .map(|t| t.mime_type().to_string())
        .unwrap_or_else(|| "application/octet-stream".to_string());
    info(FORMAT_BINARY, Some(&mime), "Binary data")
}

/// True for the `script.*` formats handled by the script analyzer.
pub fn is_script(format_id: &str) -> bool {
    format_id.starts_with("script.")
}

/// True when this format has a format-specific analyzer implemented in Phase 1.
pub fn has_phase1_analyzer(format_id: &str) -> bool {
    matches!(
        format_id,
        FORMAT_PE | FORMAT_ELF | FORMAT_TEXT | FORMAT_BINARY
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_mz_without_pe_header_as_binary_or_text() {
        let mut buf = vec![0u8; 128];
        buf[0] = b'M';
        buf[1] = b'Z';
        let f = identify(&buf, Path::new("x.bin"));
        assert_eq!(f.id, FORMAT_BINARY);
    }

    #[test]
    fn detects_pe_signature() {
        let mut buf = vec![0u8; 128];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        let f = identify(&buf, Path::new("x.txt"));
        assert_eq!(f.id, FORMAT_PE);
    }

    #[test]
    fn extension_only_labels_confirmed_scripts() {
        assert_eq!(
            identify(b"print('x')\n", Path::new("a.py")).id,
            "script.python"
        );
        assert_eq!(
            identify(b"#!/bin/bash\necho hi\n", Path::new("a")).id,
            "script.shell"
        );
        assert_eq!(identify(b"just text\n", Path::new("a.txt")).id, FORMAT_TEXT);
    }

    #[test]
    fn detects_signatures() {
        assert_eq!(identify(b"%PDF-1.7\n", Path::new("a")).id, FORMAT_PDF);
        assert_eq!(identify(b"PK\x03\x04rest", Path::new("a")).id, FORMAT_ZIP);
        assert_eq!(identify(b"\x7fELFrest", Path::new("a")).id, FORMAT_ELF);
    }
}
