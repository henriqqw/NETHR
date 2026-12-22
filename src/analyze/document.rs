//! Shared result type and finding builder for the document analyzers
//! (PDF, OLE, OOXML; spec 002 §5.7–§5.9).

use std::collections::BTreeMap;

use crate::domain::{
    Category, CheckStatus, Confidence, Evidence, Finding, Limitation, Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

/// Evidence items kept per document finding.
pub const MAX_EVIDENCE_ITEMS: usize = 5;

pub struct DocumentAnalysis {
    pub findings: Vec<Finding>,
    pub limitations: Vec<Limitation>,
    pub status: CheckStatus,
    pub detail: Option<String>,
}

/// Static description of one document finding.
#[derive(Clone, Copy)]
pub struct Rule {
    pub key: &'static str,
    pub title: &'static str,
    pub description: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub category: Category,
}

/// Collects evidence per rule (deterministic order by key) and builds findings.
pub struct Collector {
    source_name: &'static str,
    max_evidence_bytes: usize,
    hits: BTreeMap<&'static str, (Rule, Vec<Evidence>)>,
}

impl Collector {
    pub fn new(source_name: &'static str, max_evidence_bytes: usize) -> Self {
        Self {
            source_name,
            max_evidence_bytes,
            hits: BTreeMap::new(),
        }
    }

    /// Records a hit; evidence beyond `MAX_EVIDENCE_ITEMS` is dropped.
    pub fn hit(&mut self, rule: Rule, label: &str, value: &str, offset: Option<u64>) {
        let entry = self
            .hits
            .entry(rule.key)
            .or_insert_with(|| (rule, Vec::new()));
        if entry.1.len() >= MAX_EVIDENCE_ITEMS {
            return;
        }
        let (value, truncated) = truncate_bytes(&sanitize_inline(value), self.max_evidence_bytes);
        entry.1.push(Evidence {
            kind: "document".to_string(),
            label: label.to_string(),
            value,
            offset,
            truncated,
        });
    }

    pub fn has(&self, key: &str) -> bool {
        self.hits.contains_key(key)
    }

    pub fn into_findings(self) -> Vec<Finding> {
        let source_name = self.source_name;
        self.hits
            .into_values()
            .map(|(rule, evidence)| Finding {
                finding_key: rule.key.to_string(),
                category: rule.category,
                severity: rule.severity,
                confidence: rule.confidence,
                title: rule.title.to_string(),
                description: rule.description.to_string(),
                source: Source {
                    kind: SourceType::Document,
                    name: source_name.to_string(),
                    version: None,
                    rule: None,
                    rule_namespace: None,
                },
                tags: vec!["document".to_string(), source_name.to_string()],
                evidence,
            })
            .collect()
    }
}

/// Appends another collector's hits (used when OOXML analyzes `vbaProject.bin`).
pub fn merge(into: &mut Collector, from: Collector) {
    for (key, (rule, evidence)) in from.hits {
        let entry = into.hits.entry(key).or_insert_with(|| (rule, Vec::new()));
        for item in evidence {
            if entry.1.len() < MAX_EVIDENCE_ITEMS {
                entry.1.push(item);
            }
        }
    }
}
