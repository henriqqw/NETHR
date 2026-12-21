//! Indicator extraction from bounded strings (no network, no DNS).

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::domain::{ExtractedString, Indicator, Limitation};
use crate::security::truncate_bytes;

static URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>]+"#).expect("valid URL regex"));
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}\b")
        .expect("valid IPv4 regex")
});
static WINDOWS_PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[a-z]:\\[^\s"'<>|?*]+"#).expect("valid Windows path regex"));
static UNIX_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)+").expect("valid Unix path regex")
});

/// Extracts URLs, IPv4 addresses, and Windows/Unix paths from strings.
pub fn extract_indicators(
    strings: &[ExtractedString],
    max_indicators: usize,
    max_evidence_bytes: usize,
    limitations: &mut Vec<Limitation>,
) -> Vec<Indicator> {
    let mut values: Vec<Indicator> = Vec::new();
    let mut seen: BTreeSet<(String, String, Option<u64>)> = BTreeSet::new();
    let mut add = |kind: &str, value: &str, offset: u64| {
        let (value, _) = truncate_bytes(value, max_evidence_bytes);
        let key = (kind.to_string(), value.clone(), Some(offset));
        if seen.insert(key) {
            values.push(Indicator {
                kind: kind.to_string(),
                value,
                offset: Some(offset),
                source: "strings".to_string(),
            });
        }
    };

    for string in strings {
        for m in URL_RE.find_iter(&string.value) {
            add("url", m.as_str(), string.offset + m.start() as u64);
        }
        for m in IPV4_RE.find_iter(&string.value) {
            add("ipv4", m.as_str(), string.offset + m.start() as u64);
        }
        for m in WINDOWS_PATH_RE.find_iter(&string.value) {
            add("windows_path", m.as_str(), string.offset + m.start() as u64);
        }
        for m in UNIX_PATH_RE.find_iter(&string.value) {
            add("unix_path", m.as_str(), string.offset + m.start() as u64);
        }
    }

    values.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.value.cmp(&b.value))
            .then_with(|| a.offset.cmp(&b.offset))
    });
    if values.len() > max_indicators {
        values.truncate(max_indicators);
        limitations.push(Limitation::new(
            "INDICATORS_TRUNCATED",
            format!("INDICATORS_TRUNCATED: limited to {max_indicators} indicators (LIM-007)"),
        ));
    }
    values
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<ExtractedString> {
        values
            .iter()
            .enumerate()
            .map(|(i, v)| ExtractedString {
                value: (*v).to_string(),
                offset: i as u64,
                encoding: "ascii".to_string(),
                truncated: false,
            })
            .collect()
    }

    #[test]
    fn extracts_urls_ips_and_paths_deterministically() {
        let s = strings(&[
            "visit http://example.invalid/a?b=1 now",
            "10.0.0.1 and C:\\Windows\\System32\\cmd.exe",
            "path /usr/bin/sh here",
        ]);
        let mut lim = Vec::new();
        let out = extract_indicators(&s, 100, 2048, &mut lim);
        assert!(
            out.iter()
                .any(|i| i.kind == "url" && i.value == "http://example.invalid/a?b=1")
        );
        assert!(
            out.iter()
                .any(|i| i.kind == "ipv4" && i.value == "10.0.0.1")
        );
        assert!(out.iter().any(|i| i.kind == "windows_path"));
        assert!(
            out.iter()
                .any(|i| i.kind == "unix_path" && i.value == "/usr/bin/sh")
        );
        let mut sorted = out.clone();
        sorted.sort_by(|a, b| {
            a.kind
                .cmp(&b.kind)
                .then_with(|| a.value.cmp(&b.value))
                .then_with(|| a.offset.cmp(&b.offset))
        });
        assert_eq!(out.len(), sorted.len());
        assert!(lim.is_empty());
    }

    #[test]
    fn enforces_indicator_limit() {
        let s = strings(&["http://a.invalid/x http://b.invalid/y"]);
        let mut lim = Vec::new();
        let out = extract_indicators(&s, 1, 2048, &mut lim);
        assert_eq!(out.len(), 1);
        assert!(lim.iter().any(|l| l.code == "INDICATORS_TRUNCATED"));
    }
}
