//! Opt-in VirusTotal SHA-256 lookup (hash-only, no upload).

use std::time::Duration;

use serde_json::Value;

use crate::config::{VirustotalConfig, validate_api_base_url};
use crate::domain::{
    Category, Confidence, EngineState, Evidence, Finding, Severity, Source, SourceType,
};
use crate::security::{sanitize_inline, truncate_bytes};

pub const VT_MAX_BODY_BYTES: usize = 256 * 1024;

pub struct VirusTotalState {
    enabled: bool,
    status: EngineState,
    detail: Option<String>,
    api_key: Option<String>,
    api_base_url: String,
    timeout_seconds: u64,
}

impl VirusTotalState {
    pub fn from_config(config: &VirustotalConfig) -> Self {
        if let Err(reason) = validate_api_base_url(&config.api_base_url) {
            return Self {
                enabled: config.enabled,
                status: EngineState::Error,
                detail: Some(format!("invalid api_base_url: {reason}")),
                api_key: None,
                api_base_url: config.api_base_url.clone(),
                timeout_seconds: config.timeout_seconds,
            };
        }
        if !config.enabled {
            return Self {
                enabled: false,
                status: EngineState::Unavailable,
                detail: Some("disabled by configuration".to_string()),
                api_key: None,
                api_base_url: config.api_base_url.clone(),
                timeout_seconds: config.timeout_seconds,
            };
        }
        let key = std::env::var(&config.api_key_env)
            .ok()
            .filter(|value| !value.trim().is_empty());
        let (status, detail) = match key {
            Some(_) => (
                EngineState::Ready,
                Some(
                    "configured; lookup is performed only during a scan and makes no network request at status"
                        .to_string(),
                ),
            ),
            None => (
                EngineState::Unavailable,
                Some(format!(
                    "API key missing: environment variable {} is not set or is empty",
                    config.api_key_env
                )),
            ),
        };
        Self {
            enabled: config.enabled,
            status,
            detail,
            api_key: key,
            api_base_url: config.api_base_url.clone(),
            timeout_seconds: config.timeout_seconds,
        }
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn status(&self) -> EngineState {
        self.status
    }

    pub fn detail(&self) -> Option<&str> {
        self.detail.as_deref()
    }

    pub fn is_ready(&self) -> bool {
        self.status == EngineState::Ready && self.api_key.is_some()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VtStats {
    pub malicious: u64,
    pub suspicious: u64,
    pub undetected: u64,
    pub harmless: u64,
    pub timeout: u64,
}

impl VtStats {
    fn to_json_string(self) -> String {
        serde_json::json!({
            "malicious": self.malicious,
            "suspicious": self.suspicious,
            "undetected": self.undetected,
            "harmless": self.harmless,
            "timeout": self.timeout,
        })
        .to_string()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LookupResult {
    NotFound,
    Stats(VtStats),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtError {
    Timeout,
    Error(String),
}

fn map_ureq_error(err: ureq::Error) -> VtError {
    match err {
        ureq::Error::Timeout(_) => VtError::Timeout,
        ureq::Error::Io(io)
            if io.kind() == std::io::ErrorKind::TimedOut
                || io.kind() == std::io::ErrorKind::WouldBlock =>
        {
            VtError::Timeout
        }
        ureq::Error::BodyExceedsLimit(_) => {
            VtError::Error("VirusTotal response exceeds the 256 KiB limit".to_string())
        }
        other => {
            let text = sanitize_inline(&other.to_string());
            let (text, _) = truncate_bytes(&text, 256);
            VtError::Error(format!("VirusTotal request failed: {text}"))
        }
    }
}

fn parse_stats(body: &[u8]) -> Result<VtStats, VtError> {
    let root: Value = serde_json::from_slice(body)
        .map_err(|_| VtError::Error("VirusTotal returned malformed JSON".to_string()))?;
    let stats = root
        .pointer("/data/attributes/last_analysis_stats")
        .and_then(Value::as_object)
        .ok_or_else(|| {
            VtError::Error("VirusTotal response is missing last_analysis_stats".to_string())
        })?;
    let count = |key: &str| -> Result<u64, VtError> {
        stats.get(key).and_then(Value::as_u64).ok_or_else(|| {
            VtError::Error(format!(
                "VirusTotal last_analysis_stats has missing or invalid count: {key}"
            ))
        })
    };
    Ok(VtStats {
        malicious: count("malicious")?,
        suspicious: count("suspicious")?,
        undetected: count("undetected")?,
        harmless: count("harmless")?,
        timeout: count("timeout")?,
    })
}

/// Performs the single allowed network request: GET {base}/files/{sha256}.
/// The API key is sent only in the `x-apikey` header and never appears in
/// returned error text.
pub fn lookup(state: &VirusTotalState, sha256: &str) -> Result<LookupResult, VtError> {
    let Some(key) = state.api_key.as_deref() else {
        return Err(VtError::Error(
            "VirusTotal API key is not available".to_string(),
        ));
    };
    let base = state.api_base_url.trim_end_matches('/');
    let url = format!("{base}/files/{sha256}");
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(state.timeout_seconds.max(1))))
        .http_status_as_error(false)
        .max_redirects(0)
        .build();
    let agent: ureq::Agent = config.into();
    let mut response = agent
        .get(&url)
        .header("x-apikey", key)
        .call()
        .map_err(map_ureq_error)?;
    let status = response.status().as_u16();
    match status {
        200 => {
            let body = response
                .body_mut()
                .with_config()
                .limit(VT_MAX_BODY_BYTES as u64)
                .read_to_vec()
                .map_err(map_ureq_error)?;
            let stats = parse_stats(&body)?;
            Ok(LookupResult::Stats(stats))
        }
        404 => Ok(LookupResult::NotFound),
        401 | 403 => Err(VtError::Error(
            "VirusTotal rejected the API key (HTTP 401/403)".to_string(),
        )),
        429 => Err(VtError::Error(
            "VirusTotal rate limit exceeded (HTTP 429)".to_string(),
        )),
        other => Err(VtError::Error(format!(
            "VirusTotal returned unexpected HTTP status {other}"
        ))),
    }
}

/// Maps VirusTotal stats to at most one finding.
pub fn finding_from_stats(
    stats: VtStats,
    sha256: &str,
    max_evidence_bytes: usize,
) -> Option<Finding> {
    let (severity, confidence, title, description) = if stats.malicious > 0 {
        (
            Severity::Critical,
            Confidence::High,
            "VirusTotal reports malicious detections",
            format!(
                "VirusTotal last_analysis_stats reports {} malicious and {} suspicious detections for this SHA-256.",
                stats.malicious, stats.suspicious
            ),
        )
    } else if stats.suspicious > 0 {
        (
            Severity::Medium,
            Confidence::Medium,
            "VirusTotal reports suspicious detections",
            format!(
                "VirusTotal last_analysis_stats reports 0 malicious and {} suspicious detections for this SHA-256.",
                stats.suspicious
            ),
        )
    } else {
        return None;
    };
    let stats_json = stats.to_json_string();
    let (value, truncated) = truncate_bytes(&stats_json, max_evidence_bytes);
    Some(Finding {
        finding_key: format!("virustotal:sha256:{sha256}"),
        category: Category::Signature,
        severity,
        confidence,
        title: title.to_string(),
        description,
        source: Source {
            kind: SourceType::Virustotal,
            name: "virustotal".to_string(),
            version: None,
            rule: None,
            rule_namespace: None,
        },
        tags: Vec::new(),
        evidence: vec![Evidence {
            kind: "analysis_stats".to_string(),
            label: "last_analysis_stats".to_string(),
            value,
            offset: None,
            truncated,
        }],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stats(overrides: Value) -> VtStats {
        let mut base = json!({
            "malicious": 0,
            "suspicious": 0,
            "undetected": 70,
            "harmless": 5,
            "timeout": 0,
        });
        if let (Some(map), Some(patch)) = (base.as_object_mut(), overrides.as_object()) {
            for (key, value) in patch {
                map.insert(key.clone(), value.clone());
            }
        }
        let body = json!({ "data": { "attributes": { "last_analysis_stats": base } } }).to_string();
        parse_stats(body.as_bytes()).unwrap()
    }

    #[test]
    fn parsing_rejects_missing_or_non_integer_stats() {
        assert!(parse_stats(b"not json").is_err());
        assert!(parse_stats(b"{}").is_err());
        let body =
            json!({ "data": { "attributes": { "last_analysis_stats": { "malicious": "1" } } } })
                .to_string();
        assert!(parse_stats(body.as_bytes()).is_err());
    }

    #[test]
    fn malicious_and_suspicious_mapping() {
        let s = stats(json!({ "malicious": 3, "suspicious": 1 }));
        let f = finding_from_stats(s, &"a".repeat(64), 2048).unwrap();
        assert_eq!(f.severity, Severity::Critical);
        assert_eq!(f.confidence, Confidence::High);
        assert_eq!(f.title, "VirusTotal reports malicious detections");
        assert_eq!(
            f.finding_key,
            format!("virustotal:sha256:{}", "a".repeat(64))
        );
        assert_eq!(f.source.kind, SourceType::Virustotal);
        assert_eq!(f.evidence[0].kind, "analysis_stats");
        let evidence: Value = serde_json::from_str(&f.evidence[0].value).unwrap();
        assert_eq!(evidence["malicious"], 3);
        assert_eq!(evidence["undetected"], 70);
        assert!(!f.evidence[0].truncated);

        let s = stats(json!({ "malicious": 0, "suspicious": 2 }));
        let f = finding_from_stats(s, &"b".repeat(64), 2048).unwrap();
        assert_eq!(f.severity, Severity::Medium);
        assert_eq!(f.confidence, Confidence::Medium);
        assert_eq!(f.title, "VirusTotal reports suspicious detections");

        let s = stats(json!({}));
        assert!(finding_from_stats(s, &"c".repeat(64), 2048).is_none());
    }

    #[test]
    fn evidence_is_truncated_per_limit() {
        let s = stats(json!({ "malicious": 1 }));
        let f = finding_from_stats(s, &"a".repeat(64), 10).unwrap();
        assert!(f.evidence[0].truncated);
        assert!(f.evidence[0].value.len() <= 10);
    }
}
