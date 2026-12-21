//! Bounded ASCII and UTF-16LE string extraction.

use crate::config::StringsConfig;
use crate::domain::{ExtractedString, Limitation};

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

/// Extracts printable ASCII and UTF-16LE strings from the analysis buffer.
/// Records `STRINGS_TRUNCATED` when limits cut the result.
pub fn extract_strings(
    buf: &[u8],
    config: &StringsConfig,
    limitations: &mut Vec<Limitation>,
) -> Vec<ExtractedString> {
    let max_count = config.max_count;
    let min_length = config.min_length.max(1);
    let max_bytes = config.max_bytes_each.max(1);

    let mut ascii: Vec<ExtractedString> = Vec::new();
    let mut ascii_cut = false;
    let mut ascii_string_truncated = false;
    let mut i = 0usize;
    while i < buf.len() {
        if is_printable_ascii(buf[i]) {
            let start = i;
            while i < buf.len() && is_printable_ascii(buf[i]) {
                i += 1;
            }
            let len = i - start;
            if len >= min_length {
                if ascii.len() >= max_count {
                    ascii_cut = true;
                    break;
                }
                let raw = &buf[start..i];
                let truncated = raw.len() > max_bytes;
                if truncated {
                    ascii_string_truncated = true;
                    ascii.push(ExtractedString {
                        value: String::from_utf8_lossy(&raw[..max_bytes]).into_owned(),
                        offset: start as u64,
                        encoding: "ascii".to_string(),
                        truncated: true,
                    });
                } else {
                    ascii.push(ExtractedString {
                        value: String::from_utf8_lossy(raw).into_owned(),
                        offset: start as u64,
                        encoding: "ascii".to_string(),
                        truncated: false,
                    });
                }
            }
        } else {
            i += 1;
        }
    }

    let mut utf16: Vec<ExtractedString> = Vec::new();
    let mut utf16_cut = false;
    let mut utf16_string_truncated = false;
    let mut j = 0usize;
    while j + 1 < buf.len() {
        if buf[j] != 0x00 && buf[j + 1] == 0x00 && is_printable_ascii(buf[j]) {
            let start = j;
            let mut count = 0usize;
            while j + 1 < buf.len() && buf[j + 1] == 0x00 && is_printable_ascii(buf[j]) {
                count += 1;
                j += 2;
            }
            if count >= min_length {
                if utf16.len() >= max_count {
                    utf16_cut = true;
                    break;
                }
                let mut value = String::with_capacity(count.min(max_bytes));
                let mut truncated = false;
                for k in 0..count {
                    if k >= max_bytes {
                        truncated = true;
                        break;
                    }
                    value.push(buf[start + k * 2] as char);
                }
                if truncated {
                    utf16_string_truncated = true;
                }
                utf16.push(ExtractedString {
                    value,
                    offset: start as u64,
                    encoding: "utf16le".to_string(),
                    truncated,
                });
            }
        } else {
            j += 1;
        }
    }

    let mut all = ascii;
    all.extend(utf16);
    all.sort_by(|a, b| {
        a.offset
            .cmp(&b.offset)
            .then_with(|| a.encoding.cmp(&b.encoding))
    });
    let mut count_cut = false;
    if all.len() > max_count {
        all.truncate(max_count);
        count_cut = true;
    }
    if count_cut {
        ascii_cut = true;
        utf16_cut = true;
    }

    if ascii_cut || utf16_cut || ascii_string_truncated || utf16_string_truncated {
        let mut parts = Vec::new();
        if ascii_cut || utf16_cut {
            parts.push(format!("string count reached limit {}", max_count));
        }
        if ascii_string_truncated || utf16_string_truncated {
            parts.push(format!(
                "individual strings truncated to {} bytes",
                max_bytes
            ));
        }
        limitations.push(Limitation::new(
            "STRINGS_TRUNCATED",
            format!("STRINGS_TRUNCATED: {}", parts.join("; ")),
        ));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> StringsConfig {
        StringsConfig::default()
    }

    #[test]
    fn extracts_ascii_and_utf16_in_offset_order() {
        let mut buf = b"hello".to_vec();
        buf.extend_from_slice(b"\x00\x00\x00");
        for ch in "world".chars() {
            buf.push(ch as u8);
            buf.push(0);
        }
        let mut lim = Vec::new();
        let strings = extract_strings(&buf, &cfg(), &mut lim);
        assert!(
            strings
                .iter()
                .any(|s| s.value == "hello" && s.encoding == "ascii")
        );
        assert!(
            strings
                .iter()
                .any(|s| s.value == "world" && s.encoding == "utf16le")
        );
        let offs: Vec<u64> = strings.iter().map(|s| s.offset).collect();
        assert!(offs.windows(2).all(|w| w[0] <= w[1]));
        assert!(lim.is_empty());
    }

    #[test]
    fn enforces_count_and_size_limits() {
        let mut buf = Vec::new();
        for i in 0..10 {
            buf.extend_from_slice(format!("alpha{}", i).as_bytes());
            buf.push(0);
        }
        let mut config = cfg();
        config.max_count = 2;
        let mut lim = Vec::new();
        let strings = extract_strings(&buf, &config, &mut lim);
        assert_eq!(strings.len(), 2);
        assert!(lim.iter().any(|l| l.code == "STRINGS_TRUNCATED"));

        let mut config = cfg();
        config.max_bytes_each = 3;
        let mut lim = Vec::new();
        let strings = extract_strings(b"abcdef\x00", &config, &mut lim);
        assert_eq!(strings[0].value, "abc");
        assert!(strings[0].truncated);
        assert!(lim.iter().any(|l| l.code == "STRINGS_TRUNCATED"));
    }
}
