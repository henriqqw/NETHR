//! Static analyzers: format identification, strings, PE, ELF, ZIP, scripts,
//! documents (PDF, OLE, OOXML), and indicators.

pub mod document;
pub mod elf;
pub mod identify;
pub mod indicators;
pub mod ole;
pub mod ooxml;
pub mod pdf;
pub mod pe;
pub mod script;
pub mod strings;
pub mod zip;

/// Shannon entropy in bits per byte. Empty input has entropy 0.
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for byte in data {
        counts[*byte as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0f64;
    for count in counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::shannon_entropy;

    #[test]
    fn entropy_of_uniform_data_is_zero() {
        assert_eq!(shannon_entropy(b""), 0.0);
        assert_eq!(shannon_entropy(b"aaaa"), 0.0);
    }

    #[test]
    fn entropy_of_balanced_bytes_is_eight() {
        let data: Vec<u8> = (0..=255u8).cycle().take(256 * 4).collect();
        let e = shannon_entropy(&data);
        assert!((e - 8.0).abs() < 1e-9, "entropy was {e}");
    }
}
