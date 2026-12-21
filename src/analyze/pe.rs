//! PE parsing and Phase 1 heuristics via goblin.

use std::collections::{BTreeMap, BTreeSet};

use crate::analyze::shannon_entropy;
use crate::domain::{
    Category, CheckStatus, Confidence, Evidence, Finding, Limitation, PeImport, PeMetadata,
    PeSection, Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

pub struct PeAnalysis {
    pub metadata: Option<PeMetadata>,
    pub findings: Vec<Finding>,
    pub status: CheckStatus,
    pub detail: Option<String>,
    pub limitations: Vec<Limitation>,
}

fn machine_name(machine: u16) -> String {
    match machine {
        0x014c => "x86".to_string(),
        0x8664 => "x86_64".to_string(),
        0x01c0 => "arm".to_string(),
        0x01c4 => "armnt".to_string(),
        0xaa64 => "arm64".to_string(),
        0x0200 => "ia64".to_string(),
        0x0e0e => "riscv32".to_string(),
        0x5064 => "riscv64".to_string(),
        0x0000 => "unknown".to_string(),
        other => format!("0x{other:04x}"),
    }
}

fn subsystem_name(subsystem: u16) -> String {
    match subsystem {
        1 => "native".to_string(),
        2 => "windows_gui".to_string(),
        3 => "windows_cui".to_string(),
        5 => "os2_cui".to_string(),
        7 => "posix_cui".to_string(),
        9 => "windows_ce_gui".to_string(),
        10 => "efi_application".to_string(),
        11 => "efi_boot_service_driver".to_string(),
        12 => "efi_runtime_driver".to_string(),
        13 => "efi_rom".to_string(),
        14 => "xbox".to_string(),
        16 => "windows_boot_application".to_string(),
        other => format!("0x{other:02x}"),
    }
}

fn section_name(section: &goblin::pe::section_table::SectionTable) -> String {
    section
        .name()
        .map(str::to_string)
        .unwrap_or_else(|_| "<invalid>".to_string())
}

fn malformed(error: &str) -> PeAnalysis {
    let detail = sanitize_inline(error);
    let limitations = vec![Limitation::new(
        "FORMAT_MALFORMED",
        format!("FORMAT_MALFORMED: PE header could not be parsed: {detail}"),
    )];
    let (value, truncated) = truncate_bytes(&detail, 512);
    let finding = Finding {
        finding_key: "pe:malformed_header".to_string(),
        category: Category::FormatAnomaly,
        severity: Severity::Low,
        confidence: Confidence::High,
        title: "Malformed PE header".to_string(),
        description: "The PE header could not be parsed; structural metadata is unavailable."
            .to_string(),
        source: Source {
            kind: SourceType::Pe,
            name: "pe".to_string(),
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
    PeAnalysis {
        metadata: None,
        findings: vec![finding],
        status: CheckStatus::Error,
        detail: Some(detail),
        limitations,
    }
}

/// Parses a PE file from the analysis buffer.
pub fn analyze_pe(buf: &[u8]) -> PeAnalysis {
    let pe = match goblin::pe::PE::parse(buf) {
        Ok(pe) => pe,
        Err(err) => return malformed(&err.to_string()),
    };

    let mut sections = Vec::new();
    let mut entropy_finding: Option<Finding> = None;
    for section in &pe.sections {
        let name = section_name(section);
        let raw_offset = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        let raw = if raw_offset < buf.len() && raw_size > 0 {
            let end = raw_offset.saturating_add(raw_size).min(buf.len());
            &buf[raw_offset..end]
        } else {
            &[][..]
        };
        let entropy = if raw.is_empty() {
            0.0
        } else {
            shannon_entropy(raw)
        };
        let section_meta = PeSection {
            name: name.clone(),
            virtual_size: u64::from(section.virtual_size),
            raw_size: u64::from(section.size_of_raw_data),
            raw_offset: u64::from(section.pointer_to_raw_data),
            entropy,
        };
        if entropy_finding.is_none() && section.size_of_raw_data as usize >= 4096 && entropy >= 7.2
        {
            let (section_value, section_truncated) = truncate_bytes(&sanitize_inline(&name), 256);
            entropy_finding = Some(Finding {
                finding_key: "pe:high_entropy_section".to_string(),
                category: Category::Heuristic,
                severity: Severity::Medium,
                confidence: Confidence::Medium,
                title: "High-entropy PE section".to_string(),
                description: format!(
                    "Section '{}' has Shannon entropy {:.2} bits/byte over {} raw bytes.",
                    sanitize_inline(&name),
                    entropy,
                    section.size_of_raw_data
                ),
                source: Source {
                    kind: SourceType::Pe,
                    name: "pe".to_string(),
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
                        offset: Some(u64::from(section.pointer_to_raw_data)),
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
        sections.push(section_meta);
    }

    let mut import_map: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for import in &pe.imports {
        let entry = import_map.entry(import.dll.to_string()).or_default();
        entry.insert(import.name.to_string());
    }
    let imports = import_map
        .into_iter()
        .map(|(dll, functions)| PeImport {
            dll,
            functions: functions.into_iter().collect(),
        })
        .collect();

    let mut exports: Vec<String> = pe
        .exports
        .iter()
        .filter_map(|export| export.name.map(str::to_string))
        .collect();
    exports.sort();
    exports.dedup();

    let (timestamp, subsystem, has_signature) = match pe.header.optional_header.as_ref() {
        Some(opt) => {
            let has_cert = opt
                .data_directories
                .get_certificate_table()
                .is_some_and(|dd| dd.size != 0);
            (
                pe.header.coff_header.time_date_stamp,
                subsystem_name(opt.windows_fields.subsystem),
                has_cert,
            )
        }
        None => (
            pe.header.coff_header.time_date_stamp,
            "unknown".to_string(),
            false,
        ),
    };

    let metadata = PeMetadata {
        machine: machine_name(pe.header.coff_header.machine),
        is_64bit: pe.is_64,
        timestamp,
        entry_point: u64::from(pe.entry),
        image_base: pe.image_base,
        subsystem,
        has_signature,
        sections,
        imports,
        exports,
    };

    let mut findings = Vec::new();
    if let Some(finding) = entropy_finding {
        findings.push(finding);
    }
    if metadata.has_signature {
        findings.push(Finding {
            finding_key: "pe:signature_present".to_string(),
            category: Category::Metadata,
            severity: Severity::Info,
            confidence: Confidence::High,
            title: "Authenticode certificate table present".to_string(),
            description: "The PE security directory is non-empty; presence is metadata and does not validate the signature.".to_string(),
            source: Source {
                kind: SourceType::Pe,
                name: "pe".to_string(),
                version: None,
                rule: None,
                rule_namespace: None,
            },
            tags: vec!["authenticode".to_string()],
            evidence: vec![Evidence {
                kind: "metadata".to_string(),
                label: "certificate_table".to_string(),
                value: "present".to_string(),
                offset: None,
                truncated: false,
            }],
        });
    }

    PeAnalysis {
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
    fn malformed_pe_reports_finding_and_error() {
        let mut buf = vec![0u8; 128];
        buf[0] = b'M';
        buf[1] = b'Z';
        buf[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        buf[64..68].copy_from_slice(b"PE\0\0");
        buf[68..70].copy_from_slice(&0x014cu16.to_le_bytes());
        buf[70..72].copy_from_slice(&1u16.to_le_bytes());
        buf[84..86].copy_from_slice(&0xffffu16.to_le_bytes());
        let result = analyze_pe(&buf);
        assert_eq!(result.status, CheckStatus::Error);
        assert!(
            result
                .findings
                .iter()
                .any(|f| f.finding_key == "pe:malformed_header")
        );
    }
}
