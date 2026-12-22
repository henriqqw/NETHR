//! PDF analyzer (spec 002 §5.7): reads PDF names from the raw bytes and from
//! FlateDecode object streams decoded in memory. Nothing is rendered or run.

use std::io::Read;

use crate::analyze::document::{Collector, DocumentAnalysis, Rule};
use crate::domain::{Category, CheckStatus, Confidence, Limitation, Severity};

/// Object streams decoded per document.
pub const MAX_OBJECT_STREAMS: usize = 256;
/// How far around an `/ObjStm` name the stream dictionary is searched.
const DICT_WINDOW: usize = 4096;

const JAVASCRIPT: Rule = Rule {
    key: "document:pdf.javascript",
    title: "PDF contains JavaScript",
    description: "The document declares JavaScript (/JavaScript or /JS), which a PDF reader may run.",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const LAUNCH: Rule = Rule {
    key: "document:pdf.launch_action",
    title: "PDF contains a launch action",
    description: "The document declares a /Launch action, which can ask the reader to open a file or program.",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const OBFUSCATION: Rule = Rule {
    key: "document:pdf.name_obfuscation",
    title: "PDF names obfuscated with #xx escapes",
    description: "An action-related PDF name was written with #xx hexadecimal escapes, a common way to hide it from naive scanners.",
    severity: Severity::Medium,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const AUTO_ACTION: Rule = Rule {
    key: "document:pdf.auto_action",
    title: "PDF has an automatic action",
    description: "The document declares /OpenAction or /AA, actions that run when the document or a page opens.",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const EMBEDDED_FILE: Rule = Rule {
    key: "document:pdf.embedded_file",
    title: "PDF embeds a file",
    description: "The document carries an /EmbeddedFile attachment.",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const RICH_MEDIA: Rule = Rule {
    key: "document:pdf.rich_media",
    title: "PDF contains rich media or XFA forms",
    description: "The document declares /RichMedia or /XFA content, which extends what the reader processes.",
    severity: Severity::Low,
    confidence: Confidence::Medium,
    category: Category::Heuristic,
};
const ENCRYPTED: Rule = Rule {
    key: "document:pdf.encrypted",
    title: "PDF is encrypted",
    description: "The document declares /Encrypt; strings and streams are encrypted.",
    severity: Severity::Info,
    confidence: Confidence::Medium,
    category: Category::Metadata,
};

/// Stream filters other than FlateDecode that NETHR does not decode.
const OTHER_FILTERS: [&str; 9] = [
    "ASCIIHexDecode",
    "ASCII85Decode",
    "LZWDecode",
    "RunLengthDecode",
    "CCITTFaxDecode",
    "JBIG2Decode",
    "DCTDecode",
    "JPXDecode",
    "Crypt",
];

fn rule_for(name: &str) -> Option<Rule> {
    match name {
        "JavaScript" | "JS" => Some(JAVASCRIPT),
        "Launch" => Some(LAUNCH),
        "OpenAction" | "AA" => Some(AUTO_ACTION),
        "EmbeddedFile" => Some(EMBEDDED_FILE),
        "RichMedia" | "XFA" => Some(RICH_MEDIA),
        "Encrypt" => Some(ENCRYPTED),
        _ => None,
    }
}

fn is_delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'/' | b'[' | b']' | b'<' | b'>' | b'(' | b')' | b'{' | b'}' | b'%' | 0
        )
}

/// A PDF name token: decoded text, raw text, and start offset of the `/`.
pub struct Name {
    pub decoded: String,
    pub raw: String,
    pub offset: usize,
    pub escaped: bool,
}

fn hex(byte: u8) -> Option<u8> {
    (byte as char).to_digit(16).map(|d| d as u8)
}

/// Splits the bytes into PDF names (`/Name`), decoding `#xx` escapes.
pub fn names(data: &[u8]) -> Vec<Name> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < data.len() {
        if data[i] != b'/' {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        let mut decoded = Vec::new();
        let mut escaped = false;
        while i < data.len() && !is_delimiter(data[i]) {
            if data[i] == b'#'
                && i + 2 < data.len()
                && let (Some(h), Some(l)) = (hex(data[i + 1]), hex(data[i + 2]))
            {
                decoded.push(h * 16 + l);
                escaped = true;
                i += 3;
                continue;
            }
            decoded.push(data[i]);
            i += 1;
        }
        if !decoded.is_empty() && decoded.len() <= 127 {
            out.push(Name {
                decoded: String::from_utf8_lossy(&decoded).into_owned(),
                raw: String::from_utf8_lossy(&data[start..i]).into_owned(),
                offset: start,
                escaped,
            });
        }
    }
    out
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if from >= haystack.len() {
        return None;
    }
    haystack[from..]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| position + from)
}

fn rfind(haystack: &[u8], needle: &[u8], before: usize) -> Option<usize> {
    let end = before.min(haystack.len());
    haystack[..end]
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn record(collector: &mut Collector, name: &Name, in_stream: bool) {
    if let Some(rule) = rule_for(&name.decoded) {
        let offset = if in_stream {
            None
        } else {
            Some(name.offset as u64)
        };
        let label = if in_stream {
            "PDF name in object stream"
        } else {
            "PDF name"
        };
        collector.hit(rule, label, &name.raw, offset);
        if name.escaped && rule.severity != Severity::Info {
            collector.hit(OBFUSCATION, label, &name.raw, offset);
        }
    }
}

enum StreamOutcome {
    Decoded(Vec<u8>),
    Unreadable(&'static str),
}

/// Locates and decodes the object stream whose dictionary holds the `/ObjStm`
/// name at `at`.
fn decode_object_stream(data: &[u8], at: usize, budget: usize) -> StreamOutcome {
    let dict_start = rfind(data, b"obj", at)
        .filter(|start| at - start <= DICT_WINDOW)
        .unwrap_or_else(|| at.saturating_sub(DICT_WINDOW));
    let Some(keyword) = find(data, b"stream", at).filter(|pos| pos - at <= DICT_WINDOW) else {
        return StreamOutcome::Unreadable("stream keyword not found");
    };
    let dict = &data[dict_start..keyword];
    let dict_names = names(dict);
    let filter_count = dict_names
        .iter()
        .filter(|name| {
            name.decoded == "FlateDecode" || OTHER_FILTERS.contains(&name.decoded.as_str())
        })
        .count();
    let flate = dict_names.iter().any(|name| name.decoded == "FlateDecode");
    if filter_count > 1 || (filter_count == 1 && !flate) {
        return StreamOutcome::Unreadable("unsupported or chained stream filter");
    }
    let mut body_start = keyword + b"stream".len();
    if data.get(body_start) == Some(&b'\r') {
        body_start += 1;
    }
    if data.get(body_start) == Some(&b'\n') {
        body_start += 1;
    }
    let body_end = find(data, b"endstream", body_start).unwrap_or(data.len());
    let body = &data[body_start..body_end];
    if !flate {
        return StreamOutcome::Decoded(body.iter().take(budget).copied().collect());
    }
    let mut out = Vec::new();
    let mut decoder = flate2::read::ZlibDecoder::new(body).take(budget as u64 + 1);
    match decoder.read_to_end(&mut out) {
        Ok(_) if out.len() > budget => StreamOutcome::Unreadable("decoded size limit reached"),
        Ok(_) => StreamOutcome::Decoded(out),
        Err(_) => StreamOutcome::Unreadable("inflate error"),
    }
}

/// Analyzes a PDF from the analysis buffer. `max_decoded_bytes` bounds the
/// total output of decoded object streams (LIM-002).
pub fn analyze_pdf(
    data: &[u8],
    max_decoded_bytes: usize,
    max_evidence_bytes: usize,
) -> DocumentAnalysis {
    let mut collector = Collector::new("pdf", max_evidence_bytes);
    let mut unreadable: Vec<String> = Vec::new();
    let mut decoded_total = 0usize;
    let mut streams = 0usize;
    let mut skipped = 0usize;
    for name in names(data) {
        record(&mut collector, &name, false);
        if name.decoded != "ObjStm" {
            continue;
        }
        if streams >= MAX_OBJECT_STREAMS || decoded_total >= max_decoded_bytes {
            skipped += 1;
            continue;
        }
        streams += 1;
        match decode_object_stream(data, name.offset, max_decoded_bytes - decoded_total) {
            StreamOutcome::Decoded(bytes) => {
                decoded_total += bytes.len();
                for inner in names(&bytes) {
                    record(&mut collector, &inner, true);
                }
            }
            StreamOutcome::Unreadable(reason) => {
                unreadable.push(format!("object stream at offset {}: {reason}", name.offset));
            }
        }
    }
    let mut limitations = Vec::new();
    if skipped > 0 {
        unreadable.push(format!(
            "{skipped} object stream(s) beyond the decode limits"
        ));
    }
    if !unreadable.is_empty() {
        let shown: Vec<&str> = unreadable.iter().take(5).map(String::as_str).collect();
        limitations.push(Limitation::new(
            "PDF_STREAM_LIMIT",
            format!(
                "PDF_STREAM_LIMIT: names inside {} object stream(s) were not inspected ({})",
                unreadable.len(),
                shown.join("; ")
            ),
        ));
    }
    DocumentAnalysis {
        findings: collector.into_findings(),
        limitations,
        status: CheckStatus::Ok,
        detail: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_decode_escapes_and_stop_at_delimiters() {
        let found = names(b"<</J#61vaScript(x)/AA<</O 1>>/Type/ObjStm>>");
        let decoded: Vec<&str> = found.iter().map(|n| n.decoded.as_str()).collect();
        assert_eq!(decoded, ["JavaScript", "AA", "O", "Type", "ObjStm"]);
        assert!(found[0].escaped && !found[1].escaped);
        assert_eq!(found[0].raw, "/J#61vaScript");
    }

    #[test]
    fn invalid_escape_is_kept_literally() {
        let found = names(b"/A#zz");
        assert_eq!(found[0].decoded, "A#zz");
        assert!(!found[0].escaped);
    }
}
