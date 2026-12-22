//! OLE/CFB analyzer (spec 002 §5.8): VBA projects (with MS-OVBA source
//! decompression), embedded packages, and encrypted Office packages. The
//! compound file is parsed in memory; nothing is executed.

use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::analyze::document::{Collector, DocumentAnalysis, Rule};
use crate::domain::{Category, CheckStatus, Confidence, Finding, Limitation, Severity};

/// Directory entries walked per compound file.
pub const MAX_DIRECTORY_ENTRIES: usize = 4096;
/// VBA modules processed per project.
pub const MAX_MODULES: usize = 64;
/// Decompressed VBA source processed per project.
pub const MAX_SOURCE_BYTES: usize = 4 * 1024 * 1024;
/// Largest `dir` or module stream read.
const MAX_STREAM_BYTES: u64 = 16 * 1024 * 1024;

pub const VBA_MACROS: Rule = Rule {
    key: "document:vba.macros",
    title: "Document contains VBA macros",
    description: "The document carries a VBA project. Macros are common in business documents and also a frequent malware vector.",
    severity: Severity::Low,
    confidence: Confidence::High,
    category: Category::Heuristic,
};
pub const VBA_AUTOEXEC: Rule = Rule {
    key: "document:vba.autoexec",
    title: "VBA macro runs automatically",
    description: "The VBA source declares a procedure that Office runs automatically when the document opens or closes.",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
pub const VBA_SUSPICIOUS_CALL: Rule = Rule {
    key: "document:vba.suspicious_call",
    title: "VBA macro starts programs or downloads",
    description: "The VBA source uses calls that start processes, create automation objects, or download content.",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const EMBEDDED_PACKAGE: Rule = Rule {
    key: "document:ole.embedded_package",
    title: "OLE file embeds a package",
    description: "An Ole10Native stream embeds a file (an OLE package) that the user may be lured to open.",
    severity: Severity::Low,
    confidence: Confidence::High,
    category: Category::Heuristic,
};
const ENCRYPTED_PACKAGE: Rule = Rule {
    key: "document:ole.encrypted_package",
    title: "Encrypted Office document",
    description: "The compound file holds an EncryptedPackage stream; the document content cannot be inspected.",
    severity: Severity::Info,
    confidence: Confidence::High,
    category: Category::Metadata,
};
const MALFORMED: Rule = Rule {
    key: "document:ole.malformed",
    title: "Malformed OLE compound file",
    description: "The file has the OLE signature but its structure could not be parsed.",
    severity: Severity::Low,
    confidence: Confidence::High,
    category: Category::FormatAnomaly,
};

static AUTOEXEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:sub|function)\s+(autoopen|auto_open|autoexec|autoclose|auto_close|document_open|document_close|workbook_open|workbook_activate)\b",
    )
    .expect("static regex")
});
static SUSPICIOUS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\bshell\s*\(|\bshell\s+"|wscript\.shell|\bcreateobject\s*\(|urldownloadtofile|msxml2\.(?:server)?xmlhttp|\b(?:run|exec)\b[^\n]*\b(?:powershell|cmd(?:\.exe)?)\b|\bcallbyname\b"#,
    )
    .expect("static regex")
});

/// MS-OVBA §2.4.1 decompression. Returns `None` for an invalid container.
/// Output stops at `max_out` bytes.
pub fn decompress(data: &[u8], max_out: usize) -> Option<Vec<u8>> {
    if data.first() != Some(&1) {
        return None;
    }
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 1;
    while pos + 2 <= data.len() && out.len() < max_out {
        let header = u16::from_le_bytes([data[pos], data[pos + 1]]);
        if (header >> 12) & 0b111 != 0b011 {
            return None;
        }
        let size = usize::from(header & 0x0FFF) + 3;
        let chunk_end = (pos + size).min(data.len());
        pos += 2;
        let chunk_start = out.len();
        if header & 0x8000 == 0 {
            let end = (pos + 4096).min(data.len());
            out.extend_from_slice(&data[pos..end]);
            pos = end;
            continue;
        }
        while pos < chunk_end {
            let flags = data[pos];
            pos += 1;
            for bit in 0..8 {
                if pos >= chunk_end {
                    break;
                }
                if flags & (1 << bit) == 0 {
                    out.push(data[pos]);
                    pos += 1;
                    continue;
                }
                if pos + 2 > chunk_end {
                    return None;
                }
                let token = u16::from_le_bytes([data[pos], data[pos + 1]]);
                pos += 2;
                let difference = out.len() - chunk_start;
                let mut bit_count = 4u32;
                while (1usize << bit_count) < difference && bit_count < 12 {
                    bit_count += 1;
                }
                let length_mask = 0xFFFFu16 >> bit_count;
                let length = usize::from(token & length_mask) + 3;
                let offset = usize::from(token >> (16 - bit_count)) + 1;
                if offset > difference {
                    return None;
                }
                for _ in 0..length {
                    let byte = out[out.len() - offset];
                    out.push(byte);
                }
            }
        }
        pos = chunk_end;
    }
    out.truncate(max_out);
    Some(out)
}

/// A VBA module from the `dir` stream.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Module {
    pub name: String,
    pub stream: String,
    pub offset: u32,
}

/// Parses the decompressed `dir` stream (MS-OVBA §2.3.4.2) into modules.
pub fn parse_dir(dir: &[u8]) -> Option<Vec<Module>> {
    let mut modules = Vec::new();
    let mut current: Option<Module> = None;
    let mut pos = 0usize;
    while pos + 6 <= dir.len() {
        let id = u16::from_le_bytes([dir[pos], dir[pos + 1]]);
        let size =
            u32::from_le_bytes([dir[pos + 2], dir[pos + 3], dir[pos + 4], dir[pos + 5]]) as usize;
        pos += 6;
        // PROJECTVERSION declares Size 4 but carries 6 bytes.
        let len = if id == 0x0009 { 6 } else { size };
        let end = pos.checked_add(len)?;
        if end > dir.len() {
            return None;
        }
        let data = &dir[pos..end];
        match id {
            0x0019 => {
                if let Some(module) = current.take() {
                    modules.push(module);
                }
                current = Some(Module {
                    name: String::from_utf8_lossy(data).into_owned(),
                    ..Module::default()
                });
            }
            0x001A => {
                if let Some(module) = current.as_mut() {
                    module.stream = String::from_utf8_lossy(data).into_owned();
                }
            }
            0x0031 if data.len() >= 4 => {
                if let Some(module) = current.as_mut() {
                    module.offset = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                }
            }
            0x002B => {
                if let Some(module) = current.take() {
                    modules.push(module);
                }
            }
            0x0010 => break,
            _ => {}
        }
        pos = end;
        if modules.len() >= MAX_MODULES {
            break;
        }
    }
    if let Some(module) = current.take() {
        modules.push(module);
    }
    Some(modules)
}

fn is_comment(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with('\'')
        || trimmed.get(..4).is_some_and(|head| {
            head.eq_ignore_ascii_case("rem ") || head.eq_ignore_ascii_case("rem\t")
        })
}

/// Applies the VBA keyword rules to one module's source.
pub fn scan_source(collector: &mut Collector, module: &str, source: &str) {
    for line in source.lines() {
        if is_comment(line) {
            continue;
        }
        let shown = format!("{module}: {}", line.trim());
        if AUTOEXEC.is_match(line) {
            collector.hit(VBA_AUTOEXEC, "VBA source line", &shown, None);
        }
        if SUSPICIOUS.is_match(line) {
            collector.hit(VBA_SUSPICIOUS_CALL, "VBA source line", &shown, None);
        }
    }
}

fn read_stream<F: Read + std::io::Seek>(
    file: &mut cfb::CompoundFile<F>,
    path: &Path,
) -> std::io::Result<Vec<u8>> {
    let stream = file.open_stream(path)?;
    let mut bytes = Vec::new();
    stream.take(MAX_STREAM_BYTES).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Result of a compound-file walk.
pub struct OleScan {
    pub collector: Collector,
    pub limitations: Vec<Limitation>,
    pub malformed: Option<String>,
}

/// Walks a compound file and applies the §5.8 rules.
pub fn scan_ole(bytes: &[u8], source_name: &'static str, max_evidence_bytes: usize) -> OleScan {
    let mut collector = Collector::new(source_name, max_evidence_bytes);
    let mut limitations = Vec::new();
    let mut file = match cfb::CompoundFile::open(Cursor::new(bytes)) {
        Ok(file) => file,
        Err(err) => {
            return OleScan {
                collector,
                limitations,
                malformed: Some(crate::security::sanitize_inline(&err.to_string())),
            };
        }
    };
    let mut vba_storages: Vec<PathBuf> = Vec::new();
    let mut walked = 0usize;
    let mut truncated_walk = false;
    for entry in file.walk() {
        walked += 1;
        if walked > MAX_DIRECTORY_ENTRIES {
            truncated_walk = true;
            break;
        }
        let name = entry.name();
        if entry.is_storage() && name.eq_ignore_ascii_case("VBA") {
            vba_storages.push(entry.path().to_path_buf());
        }
        if entry.is_storage()
            && (name.eq_ignore_ascii_case("_VBA_PROJECT_CUR")
                || name.eq_ignore_ascii_case("Macros"))
        {
            collector.hit(VBA_MACROS, "OLE storage", name, None);
        }
        if entry.is_stream() && name == "\u{1}Ole10Native" {
            collector.hit(
                EMBEDDED_PACKAGE,
                "OLE stream",
                &entry.path().display().to_string(),
                None,
            );
        }
        if entry.is_stream() && name == "EncryptedPackage" {
            collector.hit(ENCRYPTED_PACKAGE, "OLE stream", name, None);
        }
    }
    if truncated_walk {
        limitations.push(Limitation::new(
            "FORMAT_MALFORMED",
            format!(
                "FORMAT_MALFORMED: OLE directory walk stopped at {MAX_DIRECTORY_ENTRIES} entries"
            ),
        ));
    }
    let mut source_total = 0usize;
    let mut unreadable: Vec<String> = Vec::new();
    for storage in vba_storages {
        let dir_path = storage.join("dir");
        if !file.is_stream(&dir_path) {
            continue;
        }
        collector.hit(
            VBA_MACROS,
            "VBA project",
            &storage.display().to_string(),
            None,
        );
        let modules = read_stream(&mut file, &dir_path)
            .ok()
            .and_then(|raw| decompress(&raw, MAX_STREAM_BYTES as usize))
            .and_then(|dir| parse_dir(&dir));
        let Some(modules) = modules else {
            unreadable.push(format!("{}: dir stream", storage.display()));
            continue;
        };
        for module in modules.iter().take(MAX_MODULES) {
            if source_total >= MAX_SOURCE_BYTES {
                unreadable.push("VBA source limit reached".to_string());
                break;
            }
            let path = storage.join(&module.stream);
            let source = read_stream(&mut file, &path).ok().and_then(|raw| {
                let start = module.offset as usize;
                raw.get(start..)
                    .and_then(|compressed| decompress(compressed, MAX_SOURCE_BYTES - source_total))
            });
            match source {
                Some(source) => {
                    source_total += source.len();
                    scan_source(
                        &mut collector,
                        &module.name,
                        &String::from_utf8_lossy(&source),
                    );
                }
                None => unreadable.push(format!("module {}", module.name)),
            }
        }
    }
    if !unreadable.is_empty() {
        let shown: Vec<String> = unreadable
            .iter()
            .take(5)
            .map(|item| crate::security::sanitize_inline(item))
            .collect();
        limitations.push(Limitation::new(
            "VBA_SOURCE_UNREADABLE",
            format!(
                "VBA_SOURCE_UNREADABLE: {} VBA item(s) could not be decompressed ({})",
                unreadable.len(),
                shown.join("; ")
            ),
        ));
    }
    OleScan {
        collector,
        limitations,
        malformed: None,
    }
}

/// Analyzes an OLE sample from the analysis buffer. `truncated` is true when
/// LIM-002 cut the buffer (the compound file cannot be parsed then).
pub fn analyze_ole(bytes: &[u8], truncated: bool, max_evidence_bytes: usize) -> DocumentAnalysis {
    if truncated {
        return malformed("analysis buffer truncated by LIM-002", max_evidence_bytes);
    }
    let scan = scan_ole(bytes, "ole", max_evidence_bytes);
    if let Some(reason) = scan.malformed {
        return malformed(&reason, max_evidence_bytes);
    }
    DocumentAnalysis {
        findings: scan.collector.into_findings(),
        limitations: scan.limitations,
        status: CheckStatus::Ok,
        detail: None,
    }
}

fn malformed(reason: &str, max_evidence_bytes: usize) -> DocumentAnalysis {
    let mut collector = Collector::new("ole", max_evidence_bytes);
    collector.hit(MALFORMED, "parse error", reason, None);
    let findings: Vec<Finding> = collector.into_findings();
    DocumentAnalysis {
        findings,
        limitations: vec![Limitation::new(
            "FORMAT_MALFORMED",
            format!("FORMAT_MALFORMED: OLE compound file could not be parsed ({reason})"),
        )],
        status: CheckStatus::Error,
        detail: Some("OLE compound file could not be parsed".to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompress_ms_ovba_example() {
        // MS-OVBA §3.2.2 example: compressed container and its source.
        let compressed: [u8; 51] = [
            0x01, 0x2F, 0xB0, 0x00, 0x23, 0x61, 0x61, 0x61, 0x62, 0x63, 0x64, 0x65, 0x82, 0x66,
            0x00, 0x70, 0x61, 0x67, 0x68, 0x69, 0x6A, 0x01, 0x38, 0x08, 0x61, 0x6B, 0x6C, 0x00,
            0x30, 0x6D, 0x6E, 0x6F, 0x70, 0x06, 0x71, 0x02, 0x70, 0x04, 0x10, 0x72, 0x73, 0x74,
            0x75, 0x76, 0x10, 0x77, 0x78, 0x79, 0x7A, 0x00, 0x3C,
        ];
        let out = decompress(&compressed, 1 << 20).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
        );
    }

    #[test]
    fn decompress_rejects_bad_containers() {
        assert!(decompress(&[], 10).is_none());
        assert!(decompress(&[0x02, 0x00, 0xB0], 10).is_none());
        // Copy token pointing before the chunk start.
        assert!(decompress(&[0x01, 0x03, 0xB0, 0x01, 0x00, 0x00], 10).is_none());
        // Output cap.
        let literal = [
            0x01, 0x08, 0xB0, 0x00, b'a', b'b', b'c', b'd', b'e', b'f', b'g',
        ];
        assert_eq!(decompress(&literal, 3).unwrap(), b"abc");
    }

    #[test]
    fn dir_records_and_source_rules() {
        let mut dir = Vec::new();
        let record = |dir: &mut Vec<u8>, id: u16, data: &[u8]| {
            dir.extend_from_slice(&id.to_le_bytes());
            dir.extend_from_slice(&(data.len() as u32).to_le_bytes());
            dir.extend_from_slice(data);
        };
        dir.extend_from_slice(&0x0009u16.to_le_bytes());
        dir.extend_from_slice(&4u32.to_le_bytes());
        dir.extend_from_slice(&[0; 6]);
        record(&mut dir, 0x0019, b"Module1");
        record(&mut dir, 0x001A, b"Module1");
        record(&mut dir, 0x0031, &7u32.to_le_bytes());
        record(&mut dir, 0x002B, &[]);
        record(&mut dir, 0x0010, &[]);
        let modules = parse_dir(&dir).unwrap();
        assert_eq!(
            modules,
            [Module {
                name: "Module1".to_string(),
                stream: "Module1".to_string(),
                offset: 7
            }]
        );
        assert!(parse_dir(&[0x19, 0, 0xFF, 0xFF, 0, 0]).is_none());

        let mut collector = Collector::new("ole", 2048);
        scan_source(
            &mut collector,
            "Module1",
            "' Sub AutoOpen() in a comment\nRem Shell(\"x\")\nSub Document_Open()\n  CreateObject(\"WScript.Shell\").Run \"powershell -nop\"\nEnd Sub",
        );
        let findings = collector.into_findings();
        let keys: Vec<&str> = findings.iter().map(|f| f.finding_key.as_str()).collect();
        assert_eq!(
            keys,
            ["document:vba.autoexec", "document:vba.suspicious_call"]
        );
        assert_eq!(findings[0].evidence.len(), 1);
    }
}
