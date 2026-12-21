//! ELF parsing and Phase 1 heuristics via goblin.

use crate::analyze::shannon_entropy;
use crate::domain::{
    Category, CheckStatus, Confidence, ElfMetadata, ElfSection, Evidence, Finding, Limitation,
    Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

pub struct ElfAnalysis {
    pub metadata: Option<ElfMetadata>,
    pub findings: Vec<Finding>,
    pub status: CheckStatus,
    pub detail: Option<String>,
    pub limitations: Vec<Limitation>,
}

fn machine_name(machine: u16) -> String {
    match machine {
        3 => "x86".to_string(),
        8 => "mips".to_string(),
        20 => "ppc".to_string(),
        21 => "ppc64".to_string(),
        40 => "arm".to_string(),
        62 => "x86_64".to_string(),
        183 => "arm64".to_string(),
        243 => "riscv".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn kind_name(e_type: u16) -> &'static str {
    match e_type {
        1 => "relocatable",
        2 => "executable",
        3 => "shared",
        4 => "core",
        _ => "unknown",
    }
}

fn malformed(error: &str) -> ElfAnalysis {
    let detail = sanitize_inline(error);
    let limitations = vec![Limitation::new(
        "FORMAT_MALFORMED",
        format!("FORMAT_MALFORMED: ELF header could not be parsed: {detail}"),
    )];
    let (value, truncated) = truncate_bytes(&detail, 512);
    let finding = Finding {
        finding_key: "elf:malformed_header".to_string(),
        category: Category::FormatAnomaly,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: "Malformed ELF header".to_string(),
        description: "The ELF header could not be parsed; structural metadata is unavailable."
            .to_string(),
        source: Source {
            kind: SourceType::Elf,
            name: "elf".to_string(),
            version: None,
            rule: None,
            rule_namespace: None,
        },
        tags: Vec::new(),
        evidence: vec![Evidence {
            kind: "header".to_string(),
            label: "parse error".to_string(),
            value,
            offset: None,
            truncated,
        }],
    };
    ElfAnalysis {
        metadata: None,
        findings: vec![finding],
        status: CheckStatus::Error,
        detail: Some(detail),
        limitations,
    }
}

/// Parses an ELF file from the analysis buffer.
pub fn analyze_elf(buf: &[u8]) -> ElfAnalysis {
    let elf = match goblin::elf::Elf::parse(buf) {
        Ok(elf) => elf,
        Err(err) => return malformed(&err.to_string()),
    };

    let mut sections = Vec::new();
    let mut entropy_finding: Option<Finding> = None;
    for sh in &elf.section_headers {
        let name = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("").to_string();
        let size = sh.sh_size;
        let offset = sh.sh_offset as usize;
        let raw = if offset < buf.len() && size > 0 && sh.sh_type != 8 {
            let end = offset.saturating_add(size as usize).min(buf.len());
            &buf[offset..end]
        } else {
            &[][..]
        };
        let entropy = if raw.is_empty() {
            0.0
        } else {
            shannon_entropy(raw)
        };
        let alloc = (sh.sh_flags & 0x2) != 0;
        if entropy_finding.is_none() && alloc && size >= 4096 && entropy >= 7.2 {
            let (section_value, section_truncated) = truncate_bytes(&sanitize_inline(&name), 256);
            entropy_finding = Some(Finding {
                finding_key: "elf:high_entropy_section".to_string(),
                category: Category::Heuristic,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                title: "High-entropy ELF section".to_string(),
                description: format!(
                    "Allocated section '{}' has Shannon entropy {:.2} bits/byte over {} bytes.",
                    sanitize_inline(&name),
                    entropy,
                    size
                ),
                source: Source {
                    kind: SourceType::Elf,
                    name: "elf".to_string(),
                    version: None,
                    rule: None,
                    rule_namespace: None,
                },
                tags: vec!["entropy".to_string()],
                evidence: vec![
                    Evidence {
                        kind: "section".to_string(),
                        label: "section name".to_string(),
                        value: section_value,
                        offset: Some(sh.sh_offset),
                        truncated: section_truncated,
                    },
                    Evidence {
                        kind: "metric".to_string(),
                        label: "entropy_bits_per_byte".to_string(),
                        value: format!("{entropy:.2}"),
                        offset: None,
                        truncated: false,
                    },
                ],
            });
        }
        sections.push(ElfSection {
            name,
            size,
            entropy,
        });
    }

    let mut libraries: Vec<String> = elf.libraries.iter().map(|s| (*s).to_string()).collect();
    libraries.sort();
    libraries.dedup();

    let metadata = ElfMetadata {
        class: if elf.is_64 {
            "64".to_string()
        } else {
            "32".to_string()
        },
        endianness: if elf.little_endian {
            "little".to_string()
        } else {
            "big".to_string()
        },
        kind: kind_name(elf.header.e_type).to_string(),
        machine: machine_name(elf.header.e_machine),
        entry: elf.entry,
        interpreter: elf.interpreter.map(str::to_string),
        sections,
        libraries,
    };

    let findings = entropy_finding.into_iter().collect();
    ElfAnalysis {
        metadata: Some(metadata),
        findings,
        status: CheckStatus::Ok,
        detail: None,
        limitations: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_elf_reports_error_finding() {
        let result = analyze_elf(b"\x7fELF");
        assert_eq!(result.status, CheckStatus::Error);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.finding_key == "elf:malformed_header")
        );
    }
}
