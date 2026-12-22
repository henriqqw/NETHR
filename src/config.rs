//! Configuration, defaults, validation, and home/config path resolution.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde_json::json;

use crate::error::{self, NethrError, Result};

pub const DEFAULT_MAX_FILE_BYTES: u64 = 1_073_741_824;
pub const DEFAULT_MAX_ANALYSIS_BYTES: u64 = 67_108_864;
pub const DEFAULT_MAX_FILES_PER_SCAN: usize = 10_000;
pub const DEFAULT_MAX_FINDINGS: usize = 500;
pub const DEFAULT_MAX_EVIDENCE_BYTES: usize = 2_048;
pub const DEFAULT_MAX_INDICATORS: usize = 2_000;
pub const DEFAULT_MAX_WALK_DEPTH: usize = 32;
pub const DEFAULT_ENGINE_TIMEOUT_SECONDS: u64 = 300;
pub const DEFAULT_STRINGS_MIN_LENGTH: usize = 4;
pub const DEFAULT_STRINGS_MAX_COUNT: usize = 5_000;
pub const DEFAULT_STRINGS_MAX_BYTES_EACH: usize = 4_096;
pub const DEFAULT_ARCHIVE_MAX_ENTRIES: usize = 1_000;
pub const DEFAULT_ARCHIVE_MAX_ENTRY_BYTES: u64 = 67_108_864;
pub const DEFAULT_ARCHIVE_MAX_TOTAL_BYTES: u64 = 268_435_456;
pub const DEFAULT_ARCHIVE_MAX_RATIO: u64 = 100;
pub const DEFAULT_RULES_MAX_TOTAL_BYTES: u64 = 33_554_432;
pub const DEFAULT_RULES_MAX_RULE_COUNT: usize = 20_000;
pub const DEFAULT_RULES_MAX_FILES: usize = 512;
pub const DEFAULT_MCP_MAX_REPORT_BYTES: usize = 1_048_576;
pub const DEFAULT_CLAMAV_TIMEOUT_SECONDS: u64 = 120;
pub const DEFAULT_VT_TIMEOUT_SECONDS: u64 = 30;
pub const DEFAULT_VT_API_KEY_ENV: &str = "VT_API_KEY";
pub const DEFAULT_VT_API_BASE_URL: &str = "https://www.virustotal.com/api/v3";

/// HASHDB load limits (LIM-013), fixed constants in v0.1.
pub const HASHDB_MAX_FILES: usize = 64;
pub const HASHDB_MAX_TOTAL_BYTES: u64 = 268_435_456;
pub const HASHDB_MAX_HASHES: usize = 5_000_000;

fn d_u64_1g() -> u64 {
    DEFAULT_MAX_FILE_BYTES
}
fn d_u64_64m() -> u64 {
    DEFAULT_MAX_ANALYSIS_BYTES
}
fn d_usize_10k() -> usize {
    DEFAULT_MAX_FILES_PER_SCAN
}
fn d_usize_500() -> usize {
    DEFAULT_MAX_FINDINGS
}
fn d_usize_2048() -> usize {
    DEFAULT_MAX_EVIDENCE_BYTES
}
fn d_usize_2000() -> usize {
    DEFAULT_MAX_INDICATORS
}
fn d_usize_32() -> usize {
    DEFAULT_MAX_WALK_DEPTH
}
fn d_u64_300() -> u64 {
    DEFAULT_ENGINE_TIMEOUT_SECONDS
}
fn d_usize_4() -> usize {
    DEFAULT_STRINGS_MIN_LENGTH
}
fn d_usize_5000() -> usize {
    DEFAULT_STRINGS_MAX_COUNT
}
fn d_usize_4096() -> usize {
    DEFAULT_STRINGS_MAX_BYTES_EACH
}
fn d_usize_1000() -> usize {
    DEFAULT_ARCHIVE_MAX_ENTRIES
}
fn d_u64_archive_entry() -> u64 {
    DEFAULT_ARCHIVE_MAX_ENTRY_BYTES
}
fn d_u64_256m() -> u64 {
    DEFAULT_ARCHIVE_MAX_TOTAL_BYTES
}
fn d_u64_100() -> u64 {
    DEFAULT_ARCHIVE_MAX_RATIO
}
fn d_u64_32m() -> u64 {
    DEFAULT_RULES_MAX_TOTAL_BYTES
}
fn d_usize_20k() -> usize {
    DEFAULT_RULES_MAX_RULE_COUNT
}
fn d_usize_512() -> usize {
    DEFAULT_RULES_MAX_FILES
}
fn d_usize_1m() -> usize {
    DEFAULT_MCP_MAX_REPORT_BYTES
}
fn d_u64_120() -> u64 {
    DEFAULT_CLAMAV_TIMEOUT_SECONDS
}
fn d_u64_30() -> u64 {
    DEFAULT_VT_TIMEOUT_SECONDS
}
fn d_vt_key_env() -> String {
    DEFAULT_VT_API_KEY_ENV.to_string()
}
fn d_vt_base_url() -> String {
    DEFAULT_VT_API_BASE_URL.to_string()
}
fn d_mode() -> String {
    "auto".to_string()
}
fn d_clamd_endpoint() -> String {
    "tcp://127.0.0.1:3310".to_string()
}
fn d_clamscan_path() -> String {
    "clamscan".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    pub max_file_bytes: u64,
    pub max_analysis_bytes: u64,
    pub max_files_per_scan: usize,
    pub max_findings_per_analysis: usize,
    pub max_evidence_bytes: usize,
    pub max_indicators: usize,
    pub max_walk_depth: usize,
    pub engine_timeout_seconds: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: d_u64_1g(),
            max_analysis_bytes: d_u64_64m(),
            max_files_per_scan: d_usize_10k(),
            max_findings_per_analysis: d_usize_500(),
            max_evidence_bytes: d_usize_2048(),
            max_indicators: d_usize_2000(),
            max_walk_depth: d_usize_32(),
            engine_timeout_seconds: d_u64_300(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StringsConfig {
    pub min_length: usize,
    pub max_count: usize,
    pub max_bytes_each: usize,
}

impl Default for StringsConfig {
    fn default() -> Self {
        Self {
            min_length: d_usize_4(),
            max_count: d_usize_5000(),
            max_bytes_each: d_usize_4096(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ArchiveConfig {
    pub max_entries: usize,
    pub max_entry_bytes: u64,
    pub max_total_bytes: u64,
    pub max_ratio: u64,
}

impl Default for ArchiveConfig {
    fn default() -> Self {
        Self {
            max_entries: d_usize_1000(),
            max_entry_bytes: d_u64_archive_entry(),
            max_total_bytes: d_u64_256m(),
            max_ratio: d_u64_100(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RulesConfig {
    pub max_total_bytes: u64,
    pub max_rule_count: usize,
    pub max_files: usize,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            max_total_bytes: d_u64_32m(),
            max_rule_count: d_usize_20k(),
            max_files: d_usize_512(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct YaraConfig {
    pub enabled: bool,
    pub rules_dirs: Vec<PathBuf>,
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rules_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClamavConfig {
    pub enabled: bool,
    pub mode: String,
    pub clamd_endpoint: String,
    pub clamscan_path: String,
    pub timeout_seconds: u64,
}

impl Default for ClamavConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: d_mode(),
            clamd_endpoint: d_clamd_endpoint(),
            clamscan_path: d_clamscan_path(),
            timeout_seconds: d_u64_120(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HashdbConfig {
    pub enabled: bool,
    pub paths: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct VirustotalConfig {
    pub enabled: bool,
    pub api_key_env: String,
    pub timeout_seconds: u64,
    pub api_base_url: String,
}

impl Default for VirustotalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key_env: d_vt_key_env(),
            timeout_seconds: d_u64_30(),
            api_base_url: d_vt_base_url(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct EnginesConfig {
    pub yara: YaraConfig,
    pub clamav: ClamavConfig,
    pub hashdb: HashdbConfig,
    pub virustotal: VirustotalConfig,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpConfig {
    pub max_report_bytes: usize,
}

impl Default for McpConfig {
    fn default() -> Self {
        Self {
            max_report_bytes: d_usize_1m(),
        }
    }
}

/// `[sandbox]` (spec 008 §3.2). Validated when `sandbox submit` runs.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub enabled: bool,
    pub backend: String,
    pub endpoint: String,
    pub api_key_env: String,
    pub network: String,
    pub timeout_seconds: u64,
    pub grace_seconds: u64,
    pub poll_interval_ms: u64,
    pub max_sample_bytes: u64,
    pub max_report_bytes: u64,
    pub options: String,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            backend: "cape".to_string(),
            endpoint: String::new(),
            api_key_env: "NETHR_SANDBOX_API_KEY".to_string(),
            network: "none".to_string(),
            timeout_seconds: 300,
            grace_seconds: 300,
            poll_interval_ms: 5000,
            max_sample_bytes: 64 * 1024 * 1024,
            max_report_bytes: 16 * 1024 * 1024,
            options: String::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub limits: LimitsConfig,
    pub strings: StringsConfig,
    pub archive: ArchiveConfig,
    pub rules: RulesConfig,
    pub engines: EnginesConfig,
    pub mcp: McpConfig,
    pub sandbox: SandboxConfig,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineId {
    Yara,
    Clamav,
    Hashdb,
    Virustotal,
}

impl EngineId {
    pub fn canonical_name(self) -> &'static str {
        match self {
            EngineId::Yara => "yara",
            EngineId::Clamav => "clamav",
            EngineId::Hashdb => "hashdb",
            EngineId::Virustotal => "virustotal",
        }
    }

    pub fn engine_name(self) -> &'static str {
        match self {
            EngineId::Yara => "yara-x",
            EngineId::Clamav => "clamav",
            EngineId::Hashdb => "hashdb",
            EngineId::Virustotal => "virustotal",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EngineSelection {
    Auto,
    None,
    Explicit(Vec<EngineId>),
}

impl EngineSelection {
    pub fn is_explicit(&self, engine: EngineId) -> bool {
        match self {
            EngineSelection::Explicit(list) => list.contains(&engine),
            _ => false,
        }
    }

    pub fn includes_explicit(&self) -> bool {
        matches!(self, EngineSelection::Explicit(_))
    }
}

/// Parses `auto`, `none`, or a comma-separated engine list.
pub fn parse_engine_selection(value: &str) -> Result<EngineSelection> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(NethrError::usage("engine selection must not be empty"));
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "auto" => return Ok(EngineSelection::Auto),
        "none" => return Ok(EngineSelection::None),
        _ => {}
    }
    let mut engines = Vec::new();
    for token in trimmed.split(',') {
        let name = token.trim().to_ascii_lowercase();
        let engine = match name.as_str() {
            "yara" | "yara-x" => EngineId::Yara,
            "clamav" => EngineId::Clamav,
            "hashdb" => EngineId::Hashdb,
            "virustotal" => EngineId::Virustotal,
            "" => return Err(NethrError::usage("empty engine name in --engines")),
            _ => return Err(NethrError::engine_unknown(&name)),
        };
        if !engines.contains(&engine) {
            engines.push(engine);
        }
    }
    if engines.is_empty() {
        return Err(NethrError::usage("engine selection must not be empty"));
    }
    Ok(EngineSelection::Explicit(engines))
}

/// Resolves the effective home directory.
pub fn resolve_home(cli_home: Option<&Path>) -> Result<PathBuf> {
    if let Some(home) = cli_home {
        if home.as_os_str().is_empty() {
            return Err(NethrError::config("--home must not be empty", json!({})));
        }
        return Ok(home.to_path_buf());
    }
    if let Ok(env_home) = std::env::var("NETHR_HOME") {
        if env_home.trim().is_empty() {
            return Err(NethrError::config(
                "NETHR_HOME must not be empty",
                json!({ "variable": "NETHR_HOME" }),
            ));
        }
        return Ok(PathBuf::from(env_home));
    }
    let base = directories::BaseDirs::new().ok_or_else(|| {
        NethrError::config(
            "could not determine the platform local data directory",
            json!({}),
        )
    })?;
    Ok(base.data_local_dir().join("nethr"))
}

/// Loads configuration with precedence: --config > NETHR_CONFIG > <home>/config.toml > defaults.
pub fn load_config(cli_config: Option<&Path>, home: &Path) -> Result<Config> {
    let (path, required) = if let Some(path) = cli_config {
        (path.to_path_buf(), true)
    } else if let Ok(env_config) = std::env::var("NETHR_CONFIG") {
        if env_config.trim().is_empty() {
            return Err(NethrError::config(
                "NETHR_CONFIG must not be empty",
                json!({ "variable": "NETHR_CONFIG" }),
            ));
        }
        (PathBuf::from(env_config), true)
    } else {
        (home.join("config.toml"), false)
    };

    let config = match std::fs::read_to_string(&path) {
        Ok(text) => {
            let config: Config = toml::from_str(&text).map_err(|err| {
                NethrError::config(
                    "invalid configuration file",
                    json!({ "path": path.display().to_string(), "error": err.to_string() }),
                )
            })?;
            config
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound && !required => Config::default(),
        Err(err) => {
            return Err(NethrError::config(
                "configuration file could not be read",
                json!({ "path": path.display().to_string(), "error": err.to_string() }),
            ));
        }
    };
    validate_config(&config, &path)?;
    Ok(config)
}

fn validate_config(config: &Config, path: &Path) -> Result<()> {
    let limits = &config.limits;
    let checks: [(&str, u64); 3] = [
        ("limits.max_file_bytes", limits.max_file_bytes),
        ("limits.max_analysis_bytes", limits.max_analysis_bytes),
        (
            "limits.engine_timeout_seconds",
            limits.engine_timeout_seconds,
        ),
    ];
    for (name, value) in checks {
        if value == 0 {
            return Err(NethrError::config(
                "configuration value must be greater than zero",
                json!({ "path": path.display().to_string(), "key": name }),
            ));
        }
    }
    let usize_checks: [(&str, usize); 6] = [
        ("limits.max_files_per_scan", limits.max_files_per_scan),
        (
            "limits.max_findings_per_analysis",
            limits.max_findings_per_analysis,
        ),
        ("limits.max_evidence_bytes", limits.max_evidence_bytes),
        ("limits.max_indicators", limits.max_indicators),
        ("limits.max_walk_depth", limits.max_walk_depth),
        ("strings.min_length", config.strings.min_length),
    ];
    for (name, value) in usize_checks {
        if value == 0 {
            return Err(NethrError::config(
                "configuration value must be greater than zero",
                json!({ "path": path.display().to_string(), "key": name }),
            ));
        }
    }
    let more_usize: [(&str, usize); 5] = [
        ("strings.max_count", config.strings.max_count),
        ("strings.max_bytes_each", config.strings.max_bytes_each),
        ("archive.max_entries", config.archive.max_entries),
        ("rules.max_rule_count", config.rules.max_rule_count),
        ("rules.max_files", config.rules.max_files),
    ];
    for (name, value) in more_usize {
        if value == 0 {
            return Err(NethrError::config(
                "configuration value must be greater than zero",
                json!({ "path": path.display().to_string(), "key": name }),
            ));
        }
    }
    let u64_checks: [(&str, u64); 5] = [
        ("archive.max_entry_bytes", config.archive.max_entry_bytes),
        ("archive.max_total_bytes", config.archive.max_total_bytes),
        ("archive.max_ratio", config.archive.max_ratio),
        ("rules.max_total_bytes", config.rules.max_total_bytes),
        ("mcp.max_report_bytes", config.mcp.max_report_bytes as u64),
    ];
    for (name, value) in u64_checks {
        if value == 0 {
            return Err(NethrError::config(
                "configuration value must be greater than zero",
                json!({ "path": path.display().to_string(), "key": name }),
            ));
        }
    }
    if config.mcp.max_report_bytes == 0 {
        return Err(NethrError::config(
            "configuration value must be greater than zero",
            json!({ "path": path.display().to_string(), "key": "mcp.max_report_bytes" }),
        ));
    }
    let clamav = &config.engines.clamav;
    if !["auto", "clamd", "clamscan"].contains(&clamav.mode.as_str()) {
        return Err(NethrError::config(
            "invalid clamav mode",
            json!({ "path": path.display().to_string(), "key": "engines.clamav.mode", "value": clamav.mode }),
        ));
    }
    if clamav.timeout_seconds == 0 {
        return Err(NethrError::config(
            "configuration value must be greater than zero",
            json!({ "path": path.display().to_string(), "key": "engines.clamav.timeout_seconds" }),
        ));
    }
    crate::engines::clamav::validate_endpoint(&clamav.clamd_endpoint).map_err(|reason| {
        NethrError::config(
            "invalid engines.clamav.clamd_endpoint",
            json!({
                "path": path.display().to_string(),
                "value": clamav.clamd_endpoint,
                "reason": reason,
            }),
        )
    })?;
    let vt = &config.engines.virustotal;
    if vt.timeout_seconds == 0 {
        return Err(NethrError::config(
            "configuration value must be greater than zero",
            json!({ "path": path.display().to_string(), "key": "engines.virustotal.timeout_seconds" }),
        ));
    }
    if vt.api_key_env.trim().is_empty() {
        return Err(NethrError::config(
            "engines.virustotal.api_key_env must not be empty",
            json!({ "path": path.display().to_string() }),
        ));
    }
    validate_api_base_url(&vt.api_base_url).map_err(|reason| {
        NethrError::config(
            "invalid engines.virustotal.api_base_url",
            json!({
                "path": path.display().to_string(),
                "value": vt.api_base_url,
                "reason": reason,
            }),
        )
    })?;
    Ok(())
}

/// Validates the VirusTotal base URL: HTTPS required, or HTTP only for loopback (tests).
pub fn validate_api_base_url(url: &str) -> std::result::Result<(), String> {
    let url = url.trim();
    if url.is_empty() {
        return Err("URL must not be empty".to_string());
    }
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| "URL must include a scheme".to_string())?;
    let scheme = scheme.to_ascii_lowercase();
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL must include a host".to_string());
    }
    let host = if let Some(rest) = authority.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host_lower = host.to_ascii_lowercase();
    let is_loopback = host_lower == "localhost" || host_lower == "127.0.0.1" || host_lower == "::1";
    match scheme.as_str() {
        "https" => Ok(()),
        "http" if is_loopback => Ok(()),
        "http" => Err("HTTP is allowed only for loopback hosts (tests); use HTTPS".to_string()),
        _ => Err("scheme must be https (or http on loopback for tests)".to_string()),
    }
}

pub fn engine_timeout(config: &Config) -> Duration {
    Duration::from_secs(config.limits.engine_timeout_seconds)
}

/// Effective limits after CLI overrides.
#[derive(Debug, Clone, Copy)]
pub struct EffectiveLimits {
    pub max_file_bytes: u64,
    pub max_files_per_scan: usize,
}

pub fn effective_limits(
    config: &Config,
    max_file_bytes: Option<u64>,
    max_files: Option<usize>,
) -> Result<EffectiveLimits> {
    let max_file = max_file_bytes.unwrap_or(config.limits.max_file_bytes);
    let max_files_value = max_files.unwrap_or(config.limits.max_files_per_scan);
    if max_file == 0 {
        return Err(NethrError::usage_with(
            "--max-file-bytes must be greater than zero",
            json!({ "value": max_file }),
        ));
    }
    if max_files_value == 0 {
        return Err(NethrError::usage_with(
            "--max-files must be greater than zero",
            json!({ "value": max_files_value }),
        ));
    }
    Ok(EffectiveLimits {
        max_file_bytes: max_file,
        max_files_per_scan: max_files_value,
    })
}

/// Default TOML template documented in spec 007.
pub fn default_config_toml() -> &'static str {
    r#"# NETHR configuration
[limits]
max_file_bytes = 1073741824
max_analysis_bytes = 67108864
max_files_per_scan = 10000
max_findings_per_analysis = 500
max_evidence_bytes = 2048
max_indicators = 2000
max_walk_depth = 32
engine_timeout_seconds = 300

[strings]
min_length = 4
max_count = 5000
max_bytes_each = 4096

[archive]
max_entries = 1000
max_entry_bytes = 67108864
max_total_bytes = 268435456
max_ratio = 100

[rules]
max_total_bytes = 33554432
max_rule_count = 20000
max_files = 512

[engines.yara]
enabled = true
rules_dirs = [] # empty = active set in <home>/rules

[engines.clamav]
enabled = true
mode = "auto" # auto | clamd | clamscan
clamd_endpoint = "tcp://127.0.0.1:3310"
clamscan_path = "clamscan"
timeout_seconds = 120

[engines.hashdb]
enabled = false
paths = []

[engines.virustotal]
enabled = false
api_key_env = "VT_API_KEY"
timeout_seconds = 30
api_base_url = "https://www.virustotal.com/api/v3"

[mcp]
max_report_bytes = 1048576

[sandbox]
enabled = false # opt-in; every run also needs --confirm (spec 008)
backend = "cape"
endpoint = "" # e.g. https://cape.internal:8000
api_key_env = "NETHR_SANDBOX_API_KEY"
network = "none" # none | simulated | internet (internet also needs --allow-network)
timeout_seconds = 300
grace_seconds = 300
poll_interval_ms = 5000
max_sample_bytes = 67108864
max_report_bytes = 16777216
options = ""
"#
}

/// Kept for API symmetry and tests.
pub fn schema_version() -> u32 {
    error::SCHEMA_VERSION
}
