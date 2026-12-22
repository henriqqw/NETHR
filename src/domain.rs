//! Typed domain model shared by the pipeline, storage, and renderers.

use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const TOOL_NAME: &str = "nethr";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const POLICY_VERSION: &str = "1";
pub const VERDICT_STATEMENT: &str = "Absence of detection is not proof of safety.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn from_meta(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "info" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl PartialOrd for Severity {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Severity {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let rank = |s: Severity| match s {
            Severity::Info => 0,
            Severity::Low => 1,
            Severity::Medium => 2,
            Severity::High => 3,
            Severity::Critical => 4,
        };
        rank(*self).cmp(&rank(*other))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }

    pub fn from_meta(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Confidence::Low),
            "medium" => Some(Confidence::Medium),
            "high" => Some(Confidence::High),
            _ => None,
        }
    }

    pub fn bump(self) -> Self {
        match self {
            Confidence::Low => Confidence::Medium,
            Confidence::Medium | Confidence::High => Confidence::High,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Signature,
    Heuristic,
    FormatAnomaly,
    Metadata,
}

impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Category::Signature => "signature",
            Category::Heuristic => "heuristic",
            Category::FormatAnomaly => "format_anomaly",
            Category::Metadata => "metadata",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceType {
    Yara,
    Clamav,
    Hashdb,
    Virustotal,
    Pe,
    Elf,
    Zip,
    Script,
    Strings,
    Document,
    /// Dynamic findings imported from a sandbox report (spec 008 §3.4); they
    /// appear only in `Analysis::dynamic`.
    Sandbox,
}

impl SourceType {
    pub fn as_str(self) -> &'static str {
        match self {
            SourceType::Yara => "yara",
            SourceType::Clamav => "clamav",
            SourceType::Hashdb => "hashdb",
            SourceType::Virustotal => "virustotal",
            SourceType::Pe => "pe",
            SourceType::Elf => "elf",
            SourceType::Zip => "zip",
            SourceType::Script => "script",
            SourceType::Strings => "strings",
            SourceType::Document => "document",
            SourceType::Sandbox => "sandbox",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Source {
    #[serde(rename = "type")]
    pub kind: SourceType,
    pub name: String,
    pub version: Option<String>,
    pub rule: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_namespace: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub kind: String,
    pub label: String,
    pub value: String,
    pub offset: Option<u64>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub finding_key: String,
    pub category: Category,
    pub severity: Severity,
    pub confidence: Confidence,
    pub title: String,
    pub description: String,
    pub source: Source,
    pub tags: Vec<String>,
    pub evidence: Vec<Evidence>,
}

impl Finding {
    /// Finds in deterministic order: severity desc, source.type, finding_key.
    pub fn sort_findings(findings: &mut [Finding]) {
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.source.kind.as_str().cmp(b.source.kind.as_str()))
                .then_with(|| a.finding_key.cmp(&b.finding_key))
                .then_with(|| a.title.cmp(&b.title))
        });
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: String,
    pub value: String,
    pub offset: Option<u64>,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Limitation {
    pub code: String,
    pub detail: String,
}

impl Limitation {
    pub fn new(code: &str, detail: impl Into<String>) -> Self {
        Self {
            code: code.to_string(),
            detail: detail.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckKind {
    Analyzer,
    Engine,
}

impl CheckKind {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckKind::Analyzer => "analyzer",
            CheckKind::Engine => "engine",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Skipped,
    Error,
    Timeout,
    Unavailable,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            CheckStatus::Ok => "ok",
            CheckStatus::Skipped => "skipped",
            CheckStatus::Error => "error",
            CheckStatus::Timeout => "timeout",
            CheckStatus::Unavailable => "unavailable",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckRun {
    pub kind: CheckKind,
    pub name: String,
    pub status: CheckStatus,
    pub version: Option<String>,
    pub detail: Option<String>,
    pub duration_ms: u64,
    pub ruleset_digest: Option<String>,
    pub rule_count: Option<u32>,
    pub findings_count: u32,
}

impl CheckRun {
    pub fn analyzer(
        name: &str,
        status: CheckStatus,
        duration_ms: u64,
        findings_count: u32,
    ) -> Self {
        Self {
            kind: CheckKind::Analyzer,
            name: name.to_string(),
            status,
            version: None,
            detail: None,
            duration_ms,
            ruleset_digest: None,
            rule_count: None,
            findings_count,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Coverage {
    pub complete: bool,
    pub limitations: Vec<Limitation>,
    pub checks: Vec<CheckRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerdictReason {
    pub finding_key: String,
    pub effect: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictValue {
    Clean,
    Suspicious,
    Malicious,
    Unknown,
    Inconclusive,
}

impl VerdictValue {
    pub fn as_str(self) -> &'static str {
        match self {
            VerdictValue::Clean => "clean",
            VerdictValue::Suspicious => "suspicious",
            VerdictValue::Malicious => "malicious",
            VerdictValue::Unknown => "unknown",
            VerdictValue::Inconclusive => "inconclusive",
        }
    }

    pub fn from_db(value: &str) -> Option<Self> {
        match value {
            "clean" => Some(VerdictValue::Clean),
            "suspicious" => Some(VerdictValue::Suspicious),
            "malicious" => Some(VerdictValue::Malicious),
            "unknown" => Some(VerdictValue::Unknown),
            "inconclusive" => Some(VerdictValue::Inconclusive),
            _ => None,
        }
    }

    /// Aggregate precedence: malicious > suspicious > inconclusive > unknown > clean.
    pub fn precedence(self) -> u8 {
        match self {
            VerdictValue::Clean => 0,
            VerdictValue::Unknown => 1,
            VerdictValue::Inconclusive => 2,
            VerdictValue::Suspicious => 3,
            VerdictValue::Malicious => 4,
        }
    }

    pub fn aggregate(values: impl IntoIterator<Item = VerdictValue>) -> Option<VerdictValue> {
        values.into_iter().max_by_key(|v| v.precedence())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub value: VerdictValue,
    pub policy_version: String,
    pub statement: String,
    pub reasons: Vec<VerdictReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FormatInfo {
    pub id: String,
    pub mime: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hashes {
    pub sha256: String,
    pub sha1: String,
    pub md5: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub input_path: String,
    pub file_name: String,
    pub size_bytes: u64,
    pub format: FormatInfo,
    pub hashes: Hashes,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolInfo {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractedString {
    pub value: String,
    pub offset: u64,
    pub encoding: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeSection {
    pub name: String,
    pub virtual_size: u64,
    pub raw_size: u64,
    pub raw_offset: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeImport {
    pub dll: String,
    pub functions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeMetadata {
    pub machine: String,
    pub is_64bit: bool,
    pub timestamp: u32,
    pub entry_point: u64,
    pub image_base: u64,
    pub subsystem: String,
    pub has_signature: bool,
    pub sections: Vec<PeSection>,
    pub imports: Vec<PeImport>,
    pub exports: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfSection {
    pub name: String,
    pub size: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElfMetadata {
    pub class: String,
    pub endianness: String,
    pub kind: String,
    pub machine: String,
    pub entry: u64,
    pub interpreter: Option<String>,
    pub sections: Vec<ElfSection>,
    pub libraries: Vec<String>,
}

/// One ZIP entry as declared by the central directory (spec 002 §4.4).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipEntry {
    pub name: String,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub ratio: Option<f64>,
    pub compression: String,
    pub encrypted: bool,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub verified: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZipMetadata {
    pub declared_entries: u64,
    pub listed: bool,
    pub entries: Vec<ZipEntry>,
    pub total_compressed_bytes: u64,
    pub total_uncompressed_bytes: u64,
    pub encrypted_entries: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisMetadata {
    pub strings: Vec<ExtractedString>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe: Option<PeMetadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elf: Option<ElfMetadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zip: Option<ZipMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Analysis {
    pub analysis_id: String,
    pub created_at: String,
    pub tool: ToolInfo,
    pub sample: Sample,
    pub metadata: AnalysisMetadata,
    pub verdict: Verdict,
    pub findings: Vec<Finding>,
    pub indicators: Vec<Indicator>,
    pub coverage: Coverage,
    /// Sandbox results (spec 008 §3.3); never affects `verdict` or `coverage`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dynamic: Option<DynamicAnalysis>,
}

/// Dynamic-analysis block attached by `sandbox submit`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicAnalysis {
    pub backend: String,
    pub endpoint: String,
    pub task_id: Option<u64>,
    /// `completed`, `timeout`, or `error`.
    pub status: String,
    pub network: String,
    pub route: String,
    pub duration_ms: u64,
    pub malscore: Option<f64>,
    /// `suspicious` or `unknown` only.
    pub verdict: VerdictValue,
    pub findings: Vec<Finding>,
    pub limitations: Vec<Limitation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryItem {
    pub id: String,
    pub created_at: String,
    pub file_name: String,
    pub sha256: String,
    pub verdict: VerdictValue,
    pub coverage_complete: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineState {
    Ready,
    Degraded,
    Unavailable,
    Error,
}

impl EngineState {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineState::Ready => "ready",
            EngineState::Degraded => "degraded",
            EngineState::Unavailable => "unavailable",
            EngineState::Error => "error",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineStatusEntry {
    pub name: String,
    pub status: EngineState,
    pub version: Option<String>,
    pub detail: Option<String>,
    pub ruleset_digest: Option<String>,
    pub rule_count: Option<u32>,
    pub configuration: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EngineNameStatus {
    pub name: String,
    pub status: EngineState,
    pub version: Option<String>,
    pub detail: Option<String>,
    pub ruleset_digest: Option<String>,
    pub rule_count: Option<u32>,
    pub configuration: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanSummary {
    pub count: usize,
    pub verdict: Option<VerdictValue>,
    pub coverage_complete: bool,
    pub errors: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanResultData {
    pub analyses: Vec<ScanJsonItem>,
    pub summary: ScanSummary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ScanJsonItem {
    Analysis(Box<Analysis>),
    Error { error: crate::error::ErrorBody },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryData {
    pub analyses: Vec<HistoryItem>,
    pub total: u64,
    pub limit: usize,
    pub offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashItem {
    pub input_path: String,
    pub file_name: String,
    pub size_bytes: Option<u64>,
    pub hashes: std::collections::BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<crate::error::ErrorBody>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashData {
    pub items: Vec<HashItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnginesStatusData {
    pub engines: Vec<EngineStatusEntry>,
}
