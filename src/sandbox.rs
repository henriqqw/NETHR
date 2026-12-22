//! CAPEv2 sandbox client (spec 008 §3, ADR-0015). NETHR never executes the
//! sample: it sends the bytes to an operator-run CAPE instance over HTTP(S),
//! polls the task, and imports confirmed report fields as dynamic findings.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use uuid::Uuid;

use crate::config::{SandboxConfig, validate_api_base_url};
use crate::domain::{
    Category, Confidence, DynamicAnalysis, Evidence, Finding, Limitation, Severity, Source,
    SourceType, VerdictValue,
};
use crate::error::{NethrError, Result};
use crate::security::{sanitize_inline, truncate_bytes};

/// Most signatures imported from one report.
pub const MAX_SIGNATURES: usize = 200;
const MAX_API_BODY: u64 = 1024 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// Guest network mode (spec 008 §3.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    None,
    Simulated,
    Internet,
}

impl Network {
    pub fn as_str(self) -> &'static str {
        match self {
            Network::None => "none",
            Network::Simulated => "simulated",
            Network::Internet => "internet",
        }
    }

    /// CAPE route. CAPE's own `none` route does not block traffic, so
    /// NETHR's `none` is sent as `drop`.
    pub fn cape_route(self) -> &'static str {
        match self {
            Network::None => "drop",
            Network::Simulated => "inetsim",
            Network::Internet => "internet",
        }
    }
}

/// Resolves the network mode; `internet` needs `--allow-network`.
pub fn resolve_network(
    configured: &str,
    cli: Option<&str>,
    allow_network: bool,
) -> Result<Network> {
    let value = cli.unwrap_or(configured);
    let network = match value {
        "none" => Network::None,
        "simulated" => Network::Simulated,
        "internet" => Network::Internet,
        other => {
            return Err(NethrError::usage_with(
                "invalid sandbox network mode (expected none, simulated, or internet)",
                json!({ "value": sanitize_inline(other) }),
            ));
        }
    };
    if network == Network::Internet && !allow_network {
        return Err(NethrError::usage_with(
            "network mode internet requires --allow-network on this run",
            json!({ "reason": "allow_network_required" }),
        ));
    }
    Ok(network)
}

/// Validated client settings.
#[derive(Debug, Clone)]
pub struct Settings {
    pub endpoint: String,
    pub api_key: Option<String>,
    pub analysis_timeout: u64,
    pub client_timeout: Duration,
    pub poll_interval: Duration,
    pub max_sample_bytes: u64,
    pub max_report_bytes: u64,
    pub options: String,
}

fn config_error(key: &str, message: &str) -> NethrError {
    NethrError::config(
        message.to_string(),
        json!({ "key": format!("sandbox.{key}") }),
    )
}

/// Validates `[sandbox]` for a run. Disabled → `E_CONFIG`
/// (`reason: sandbox_disabled`).
pub fn settings(config: &SandboxConfig, timeout_override: Option<u64>) -> Result<Settings> {
    if !config.enabled {
        return Err(NethrError::config(
            "the sandbox is disabled (set sandbox.enabled = true)",
            json!({ "key": "sandbox.enabled", "reason": "sandbox_disabled" }),
        ));
    }
    if config.backend != "cape" {
        return Err(config_error("backend", "sandbox.backend must be \"cape\""));
    }
    validate_api_base_url(&config.endpoint).map_err(|reason| {
        NethrError::config(
            "invalid sandbox.endpoint",
            json!({ "key": "sandbox.endpoint", "reason": reason }),
        )
    })?;
    let analysis_timeout = timeout_override.unwrap_or(config.timeout_seconds);
    if !(1..=1800).contains(&analysis_timeout) {
        return Err(NethrError::usage_with(
            "sandbox timeout must be between 1 and 1800 seconds (LIM-022)",
            json!({ "value": analysis_timeout }),
        ));
    }
    if config.grace_seconds > 3600 {
        return Err(config_error(
            "grace_seconds",
            "sandbox.grace_seconds must be at most 3600",
        ));
    }
    if !(50..=60_000).contains(&config.poll_interval_ms) {
        return Err(config_error(
            "poll_interval_ms",
            "sandbox.poll_interval_ms must be between 50 and 60000",
        ));
    }
    if config.max_sample_bytes == 0 || config.max_report_bytes == 0 {
        return Err(config_error(
            "max_report_bytes",
            "sandbox size limits must be greater than zero",
        ));
    }
    if config.options.contains(['\r', '\n']) {
        return Err(config_error(
            "options",
            "sandbox.options must be a single line",
        ));
    }
    let api_key = if config.api_key_env.trim().is_empty() {
        None
    } else {
        std::env::var(&config.api_key_env)
            .ok()
            .filter(|value| !value.trim().is_empty())
    };
    Ok(Settings {
        endpoint: config.endpoint.trim().trim_end_matches('/').to_string(),
        api_key,
        analysis_timeout,
        client_timeout: Duration::from_secs(analysis_timeout + config.grace_seconds),
        poll_interval: Duration::from_millis(config.poll_interval_ms),
        max_sample_bytes: config.max_sample_bytes,
        max_report_bytes: config.max_report_bytes,
        options: config.options.clone(),
    })
}

/// File name sent to CAPE: only `[A-Za-z0-9._-]`, at most 100 bytes, so
/// CAPE can still pick a package from the extension without receiving
/// hostile or identifying text.
pub fn upload_name(file_name: &str) -> String {
    let cleaned: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .take(100)
        .collect();
    let trimmed = cleaned.trim_matches('.');
    if trimmed.is_empty() {
        "sample.bin".to_string()
    } else {
        trimmed.to_string()
    }
}

fn multipart(boundary: &str, fields: &[(&str, String)], file_name: &str, bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len() + 512);
    for (name, value) in fields {
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{file_name}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    body
}

enum Failure {
    Error(String),
    ReportLimit,
}

struct Client<'a> {
    settings: &'a Settings,
    deadline: Instant,
}

impl Client<'_> {
    fn agent(&self) -> ureq::Agent {
        let remaining = self.deadline.saturating_duration_since(Instant::now());
        let timeout = remaining.clamp(Duration::from_secs(1), REQUEST_TIMEOUT);
        ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .http_status_as_error(false)
            .max_redirects(0)
            .build()
            .into()
    }

    fn url(&self, path: &str) -> String {
        format!("{}/apiv2/{path}", self.settings.endpoint)
    }

    fn read(
        &self,
        mut response: ureq::http::Response<ureq::Body>,
        limit: u64,
    ) -> std::result::Result<Vec<u8>, Failure> {
        let status = response.status().as_u16();
        if status != 200 {
            return Err(Failure::Error(format!("CAPE returned HTTP {status}")));
        }
        response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|err| match err {
                ureq::Error::BodyExceedsLimit(_) => Failure::ReportLimit,
                other => request_failure(other),
            })
    }

    fn get(&self, path: &str, limit: u64) -> std::result::Result<Vec<u8>, Failure> {
        let mut request = self.agent().get(&self.url(path));
        if let Some(key) = &self.settings.api_key {
            request = request.header("Authorization", &format!("Token {key}"));
        }
        let response = request.call().map_err(request_failure)?;
        self.read(response, limit)
    }

    fn post(
        &self,
        path: &str,
        content_type: &str,
        body: &[u8],
    ) -> std::result::Result<Vec<u8>, Failure> {
        let mut request = self
            .agent()
            .post(&self.url(path))
            .header("Content-Type", content_type);
        if let Some(key) = &self.settings.api_key {
            request = request.header("Authorization", &format!("Token {key}"));
        }
        let response = request.send(body).map_err(request_failure)?;
        self.read(response, MAX_API_BODY)
    }
}

fn request_failure(err: ureq::Error) -> Failure {
    let text = match err {
        ureq::Error::Timeout(_) => "request timed out".to_string(),
        other => sanitize_inline(&other.to_string()),
    };
    let (text, _) = truncate_bytes(&text, 256);
    Failure::Error(format!("CAPE request failed: {text}"))
}

/// Parses an apiv2 envelope: `error` false or `[]` means success.
fn api_data(body: &[u8]) -> std::result::Result<Value, Failure> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|_| Failure::Error("CAPE returned malformed JSON".to_string()))?;
    let ok = match root.get("error") {
        Some(Value::Bool(false)) => true,
        Some(Value::Array(items)) => items.is_empty(),
        _ => false,
    };
    if !ok {
        let reason = root
            .get("error_value")
            .and_then(Value::as_str)
            .unwrap_or("unspecified error");
        let (reason, _) = truncate_bytes(&sanitize_inline(reason), 256);
        return Err(Failure::Error(format!("CAPE reported an error: {reason}")));
    }
    Ok(root.get("data").cloned().unwrap_or(Value::Null))
}

fn severity(value: Option<&Value>) -> Severity {
    match value.and_then(Value::as_i64).unwrap_or(1) {
        i64::MIN..=1 => Severity::Low,
        2 => Severity::Medium,
        _ => Severity::High,
    }
}

fn confidence(value: Option<&Value>) -> Confidence {
    match value.and_then(Value::as_i64).unwrap_or(0) {
        80.. => Confidence::High,
        40..=79 => Confidence::Medium,
        _ => Confidence::Low,
    }
}

/// Maps the confirmed report fields (spec 008 §3.4).
pub fn import_report(
    report: &Value,
    max_evidence_bytes: usize,
) -> (Vec<Finding>, Option<f64>, Vec<Limitation>) {
    let mut limitations = Vec::new();
    let mut by_key: BTreeMap<String, Finding> = BTreeMap::new();
    let signatures = report.get("signatures").and_then(Value::as_array);
    if let Some(signatures) = signatures {
        if signatures.len() > MAX_SIGNATURES {
            limitations.push(Limitation::new(
                "SANDBOX_REPORT_LIMIT",
                format!(
                    "SANDBOX_REPORT_LIMIT: {} signatures, only the first {MAX_SIGNATURES} imported",
                    signatures.len()
                ),
            ));
        }
        for signature in signatures.iter().take(MAX_SIGNATURES) {
            let Some(name) = signature.get("name").and_then(Value::as_str) else {
                continue;
            };
            let (name, _) = truncate_bytes(&sanitize_inline(name), 128);
            if name.trim().is_empty() {
                continue;
            }
            let description = signature
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("");
            let families: Vec<String> = signature
                .get("families")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .take(8)
                        .map(|f| truncate_bytes(&sanitize_inline(f), 64).0)
                        .collect()
                })
                .unwrap_or_default();
            let mut text = description.to_string();
            if !families.is_empty() {
                text.push_str(&format!(" (families: {})", families.join(", ")));
            }
            let (value, truncated) = truncate_bytes(&sanitize_inline(&text), max_evidence_bytes);
            let (description, _) = truncate_bytes(&sanitize_inline(description), 512);
            let mut tags = vec!["sandbox".to_string(), "cape".to_string()];
            tags.extend(families);
            let key = format!("sandbox:{name}");
            by_key.entry(key.clone()).or_insert(Finding {
                finding_key: key,
                category: Category::Heuristic,
                severity: severity(signature.get("severity")),
                confidence: confidence(signature.get("confidence")),
                title: format!("CAPE signature: {name}"),
                description,
                source: Source {
                    kind: SourceType::Sandbox,
                    name: "cape".to_string(),
                    version: None,
                    rule: Some(name.clone()),
                    rule_namespace: None,
                },
                tags,
                evidence: vec![Evidence {
                    kind: "sandbox".to_string(),
                    label: "signature".to_string(),
                    value,
                    offset: None,
                    truncated,
                }],
            });
        }
    }
    let mut findings: Vec<Finding> = by_key.into_values().collect();
    Finding::sort_findings(&mut findings);
    let malscore = report
        .get("malscore")
        .and_then(Value::as_f64)
        .filter(|v| v.is_finite());
    (findings, malscore, limitations)
}

/// `suspicious` when any dynamic finding is medium or high; otherwise
/// `unknown`. Never `clean`, never `malicious`.
pub fn dynamic_verdict(findings: &[Finding]) -> VerdictValue {
    if findings.iter().any(|f| {
        matches!(
            f.severity,
            Severity::Medium | Severity::High | Severity::Critical
        )
    }) {
        VerdictValue::Suspicious
    } else {
        VerdictValue::Unknown
    }
}

/// Submits `bytes` to CAPE and waits for the report. Backend failures are
/// recorded in the returned block, never raised.
pub fn run(
    settings: &Settings,
    network: Network,
    file_name: &str,
    bytes: &[u8],
    max_evidence_bytes: usize,
) -> DynamicAnalysis {
    let started = Instant::now();
    let client = Client {
        settings,
        deadline: started + settings.client_timeout,
    };
    let mut block = DynamicAnalysis {
        backend: "cape".to_string(),
        endpoint: settings.endpoint.clone(),
        task_id: None,
        status: "error".to_string(),
        network: network.as_str().to_string(),
        route: network.cape_route().to_string(),
        duration_ms: 0,
        malscore: None,
        verdict: VerdictValue::Unknown,
        findings: Vec::new(),
        limitations: Vec::new(),
    };
    let outcome = drive(&client, network, file_name, bytes, &mut block);
    match outcome {
        Ok(report) => {
            let (findings, malscore, limitations) = import_report(&report, max_evidence_bytes);
            block.status = "completed".to_string();
            block.verdict = dynamic_verdict(&findings);
            block.findings = findings;
            block.malscore = malscore;
            block.limitations.extend(limitations);
        }
        Err(Outcome::Timeout) => {
            block.status = "timeout".to_string();
            let cancel = match block.task_id {
                Some(id) => match client.post_cancel(id) {
                    Ok(()) => "stop request sent".to_string(),
                    Err(reason) => format!("stop request failed: {reason}"),
                },
                None => "no task to stop".to_string(),
            };
            block.limitations.push(Limitation::new(
                "SANDBOX_TIMEOUT",
                format!(
                    "SANDBOX_TIMEOUT: no report within {} s (LIM-022); {cancel}",
                    settings.client_timeout.as_secs()
                ),
            ));
        }
        Err(Outcome::ReportLimit) => {
            block.status = "completed".to_string();
            block.limitations.push(Limitation::new(
                "SANDBOX_REPORT_LIMIT",
                format!(
                    "SANDBOX_REPORT_LIMIT: report exceeds {} bytes (LIM-021); nothing imported",
                    settings.max_report_bytes
                ),
            ));
        }
        Err(Outcome::Error(reason)) => {
            block.limitations.push(Limitation::new(
                "SANDBOX_ERROR",
                format!("SANDBOX_ERROR: {reason}"),
            ));
        }
    }
    block.duration_ms = started.elapsed().as_millis() as u64;
    block
}

enum Outcome {
    Timeout,
    ReportLimit,
    Error(String),
}

impl From<Failure> for Outcome {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Error(reason) => Outcome::Error(reason),
            Failure::ReportLimit => Outcome::Error("CAPE API response exceeds 1 MiB".to_string()),
        }
    }
}

impl Client<'_> {
    fn post_cancel(&self, id: u64) -> std::result::Result<(), String> {
        let saved = self.deadline;
        let client = Client {
            settings: self.settings,
            deadline: saved.max(Instant::now() + Duration::from_secs(10)),
        };
        let body = client
            .post(
                &format!("tasks/status/{id}/"),
                "application/x-www-form-urlencoded",
                b"status=stop",
            )
            .map_err(|failure| match failure {
                Failure::Error(reason) => reason,
                Failure::ReportLimit => "response too large".to_string(),
            })?;
        api_data(&body)
            .map(|_| ())
            .map_err(|failure| match failure {
                Failure::Error(reason) => reason,
                Failure::ReportLimit => "response too large".to_string(),
            })
    }
}

fn drive(
    client: &Client<'_>,
    network: Network,
    file_name: &str,
    bytes: &[u8],
    block: &mut DynamicAnalysis,
) -> std::result::Result<Value, Outcome> {
    let boundary = format!("nethr-{}", Uuid::now_v7().simple());
    let mut fields = vec![
        ("timeout", client.settings.analysis_timeout.to_string()),
        ("route", network.cape_route().to_string()),
    ];
    if !client.settings.options.is_empty() {
        fields.push(("options", client.settings.options.clone()));
    }
    let body = multipart(&boundary, &fields, &upload_name(file_name), bytes);
    let response = client.post(
        "tasks/create/file/",
        &format!("multipart/form-data; boundary={boundary}"),
        &body,
    )?;
    let data = api_data(&response)?;
    let task_id = data
        .get("task_ids")
        .and_then(Value::as_array)
        .and_then(|ids| ids.first())
        .and_then(Value::as_u64)
        .ok_or_else(|| Outcome::Error("CAPE response has no data.task_ids".to_string()))?;
    block.task_id = Some(task_id);

    loop {
        if Instant::now() >= client.deadline {
            return Err(Outcome::Timeout);
        }
        let body = client.get(&format!("tasks/status/{task_id}/"), MAX_API_BODY)?;
        let status = api_data(&body)?;
        match status.as_str().unwrap_or("") {
            "reported" => break,
            failed @ ("failed_analysis" | "failed_processing" | "failed_reporting" | "banned") => {
                return Err(Outcome::Error(format!(
                    "CAPE task {task_id} ended with status {failed}"
                )));
            }
            _ => {}
        }
        let remaining = client.deadline.saturating_duration_since(Instant::now());
        std::thread::sleep(client.settings.poll_interval.min(remaining));
    }

    let report = match client.get(
        &format!("tasks/get/report/{task_id}/json/"),
        client.settings.max_report_bytes,
    ) {
        Ok(body) => body,
        Err(Failure::ReportLimit) => return Err(Outcome::ReportLimit),
        Err(Failure::Error(reason)) => return Err(Outcome::Error(reason)),
    };
    let value: Value = serde_json::from_slice(&report)
        .map_err(|_| Outcome::Error("CAPE report is not valid JSON".to_string()))?;
    if value.get("error") == Some(&Value::Bool(true)) {
        let reason = value
            .get("error_value")
            .and_then(Value::as_str)
            .unwrap_or("unspecified error");
        return Err(Outcome::Error(format!(
            "CAPE report request failed: {}",
            truncate_bytes(&sanitize_inline(reason), 256).0
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_mapping_and_internet_gate() {
        assert_eq!(
            resolve_network("none", None, false).unwrap().cape_route(),
            "drop"
        );
        assert_eq!(
            resolve_network("none", Some("simulated"), false)
                .unwrap()
                .cape_route(),
            "inetsim"
        );
        assert_eq!(
            resolve_network("internet", None, false).unwrap_err().code,
            "E_USAGE"
        );
        assert_eq!(
            resolve_network("none", Some("internet"), true)
                .unwrap()
                .cape_route(),
            "internet"
        );
        assert_eq!(
            resolve_network("tor", None, true).unwrap_err().code,
            "E_USAGE"
        );
    }

    #[test]
    fn upload_names_are_restricted() {
        assert_eq!(upload_name("invoice.docm"), "invoice.docm");
        assert_eq!(upload_name("a b\u{1b}[31m.exe"), "a_b__31m.exe");
        assert_eq!(upload_name(".."), "sample.bin");
        assert_eq!(upload_name("\"x\r\n.js"), "_x__.js");
    }

    #[test]
    fn report_import_maps_and_bounds_signatures() {
        let report = json!({
            "malscore": 6.5,
            "signatures": [
                {"name": "injection_rwx", "description": "Creates RWX memory", "severity": 3, "confidence": 90, "families": ["fam\u{1b}x"]},
                {"name": "antivm_checks", "description": "Checks for VM", "severity": 2, "confidence": 50},
                {"name": "antivm_checks", "description": "duplicate", "severity": 1},
                {"name": "info_only", "severity": 1, "confidence": 10},
                {"description": "no name"}
            ]
        });
        let (findings, malscore, limits) = import_report(&report, 2048);
        assert_eq!(malscore, Some(6.5));
        assert!(limits.is_empty());
        let keys: Vec<&str> = findings.iter().map(|f| f.finding_key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "sandbox:injection_rwx",
                "sandbox:antivm_checks",
                "sandbox:info_only"
            ]
        );
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert!(!findings[0].evidence[0].value.contains('\u{1b}'));
        assert_eq!(findings[1].description, "Checks for VM");
        assert_eq!(dynamic_verdict(&findings), VerdictValue::Suspicious);
        assert_eq!(dynamic_verdict(&findings[2..]), VerdictValue::Unknown);

        let many: Vec<Value> = (0..250)
            .map(|i| json!({"name": format!("s{i}"), "severity": 1}))
            .collect();
        let (findings, _, limits) = import_report(&json!({ "signatures": many }), 2048);
        assert_eq!(findings.len(), MAX_SIGNATURES);
        assert_eq!(limits[0].code, "SANDBOX_REPORT_LIMIT");
    }

    #[test]
    fn api_envelope() {
        assert!(api_data(br#"{"error": [], "data": {"task_ids": [1]}}"#).is_ok());
        assert!(api_data(br#"{"error": false, "data": "running"}"#).is_ok());
        assert!(
            api_data(br#"{"error": true, "error_value": "File Create API is Disabled"}"#).is_err()
        );
        assert!(api_data(b"not json").is_err());
    }
}
