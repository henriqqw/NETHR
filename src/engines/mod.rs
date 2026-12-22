//! Signature engine runtime: selection, status, and rule loading.

pub mod clamav;
pub mod hashdb;
pub mod virustotal;
pub mod yara;

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::json;

use crate::config::{Config, EngineId, EngineSelection};
use crate::domain::{EngineState, EngineStatusEntry, Limitation};
use crate::engines::clamav::ClamavProbe;
use crate::engines::hashdb::HashDbLoad;
use crate::engines::virustotal::VirusTotalState;
use crate::engines::yara::{YARA_X_VERSION, YaraLoad};
use crate::error::Result;

pub struct EngineRuntime {
    pub selection: EngineSelection,
    pub yara_enabled: bool,
    pub yara_dirs: Vec<PathBuf>,
    pub yara: YaraLoad,
    pub hashdb: HashDbLoad,
    pub virustotal: VirusTotalState,
    pub clamav_enabled: bool,
    pub clamav_mode: String,
    pub clamav_endpoint: String,
    pub clamav_timeout_seconds: u64,
    clamav_check: bool,
    clamav_probe: OnceLock<ClamavProbe>,
}

impl EngineRuntime {
    /// Prepares engines for a scan. Invalid hash database content is a
    /// configuration error (E_CONFIG) and is returned here.
    pub fn prepare(
        config: &Config,
        selection: EngineSelection,
        rules_override: &[PathBuf],
        home: &Path,
    ) -> Result<Self> {
        let runtime = Self::build(config, selection, rules_override, home, true);
        if let Some(err) = &runtime.hashdb.config_error {
            return Err(crate::error::NethrError::config(
                err.message.clone(),
                err.details.clone(),
            ));
        }
        Ok(runtime)
    }

    /// Prepares engines for `engines status`; hash database configuration
    /// errors are reflected as engine status `error` instead of failing.
    pub fn for_status(config: &Config, home: &Path, check_clamav: bool) -> Self {
        Self::build(config, EngineSelection::None, &[], home, check_clamav)
    }

    fn build(
        config: &Config,
        selection: EngineSelection,
        rules_override: &[PathBuf],
        home: &Path,
        clamav_check: bool,
    ) -> Self {
        let yara_enabled = config.engines.yara.enabled;
        let mut pointer_error: Option<String> = None;
        let (dirs, lenient) = if !rules_override.is_empty() {
            (rules_override.to_vec(), false)
        } else if !config.engines.yara.rules_dirs.is_empty() {
            (config.engines.yara.rules_dirs.clone(), false)
        } else {
            // Spec 004 §3.2 step 3: the active set installed by `rules update`,
            // or the files placed directly in <home>/rules.
            let base = home.join("rules");
            match crate::rules::active_set_dir(&base) {
                Ok(Some(set)) => (vec![set], false),
                Ok(None) => (vec![base], true),
                Err(message) => {
                    pointer_error = Some(crate::security::sanitize_inline(&message));
                    (vec![base], true)
                }
            }
        };

        let yara = if let (true, Some(message)) = (yara_enabled, pointer_error) {
            YaraLoad {
                rules: None,
                status: EngineState::Error,
                detail: Some(format!("active rule set pointer is unusable: {message}")),
                ruleset_digest: None,
                rule_count: 0,
                limitations: vec![Limitation::new(
                    "RULES_COMPILE_ERROR",
                    format!("RULES_COMPILE_ERROR: active rule set pointer is unusable: {message}"),
                )],
            }
        } else if yara_enabled {
            yara::load_rules(&dirs, lenient, &config.rules)
        } else {
            YaraLoad {
                rules: None,
                status: EngineState::Unavailable,
                detail: Some("disabled by configuration".to_string()),
                ruleset_digest: None,
                rule_count: 0,
                limitations: Vec::new(),
            }
        };

        let hashdb = hashdb::load_hashdb(&config.engines.hashdb);
        let virustotal = VirusTotalState::from_config(&config.engines.virustotal);

        Self {
            selection,
            yara_enabled,
            yara_dirs: dirs,
            yara,
            hashdb,
            virustotal,
            clamav_enabled: config.engines.clamav.enabled,
            clamav_mode: config.engines.clamav.mode.clone(),
            clamav_endpoint: config.engines.clamav.clamd_endpoint.clone(),
            clamav_timeout_seconds: config.engines.clamav.timeout_seconds,
            clamav_check,
            clamav_probe: OnceLock::new(),
        }
    }

    /// Probes ClamAV at most once per scan/status run.
    pub fn clamav_probe(&self, config: &Config) -> &ClamavProbe {
        self.clamav_probe
            .get_or_init(|| clamav::probe(&config.engines.clamav, self.clamav_check))
    }

    pub fn is_auto(&self) -> bool {
        matches!(self.selection, EngineSelection::Auto)
    }

    pub fn explicit_contains(&self, engine: EngineId) -> bool {
        self.selection.is_explicit(engine)
    }

    pub fn wants_yara(&self) -> bool {
        match &self.selection {
            EngineSelection::Auto => {
                self.yara_enabled
                    && (self.yara.rules.is_some()
                        || self.yara.status == EngineState::Error
                        || self
                            .yara
                            .limitations
                            .iter()
                            .any(|limitation| limitation.code == "RULES_COMPILE_ERROR"))
            }
            EngineSelection::None => false,
            EngineSelection::Explicit(list) => list.contains(&EngineId::Yara),
        }
    }

    pub fn wants_hashdb(&self) -> bool {
        match &self.selection {
            EngineSelection::Auto => self.hashdb.enabled && self.hashdb.has_paths,
            EngineSelection::None => false,
            EngineSelection::Explicit(list) => list.contains(&EngineId::Hashdb),
        }
    }

    pub fn wants_virustotal(&self) -> bool {
        match &self.selection {
            EngineSelection::Auto => self.virustotal.enabled(),
            EngineSelection::None => false,
            EngineSelection::Explicit(list) => list.contains(&EngineId::Virustotal),
        }
    }

    /// Status entries for `nethr engines status`. No network calls.
    pub fn status_entries(&self, config: &Config) -> Vec<EngineStatusEntry> {
        let mut entries = Vec::new();
        entries.push(EngineStatusEntry {
            name: "yara-x".to_string(),
            status: if self.yara_enabled {
                self.yara.status
            } else {
                EngineState::Unavailable
            },
            version: Some(YARA_X_VERSION.to_string()),
            detail: if self.yara_enabled {
                self.yara.detail.clone()
            } else {
                Some("disabled by configuration".to_string())
            },
            ruleset_digest: if self.yara_enabled {
                self.yara.ruleset_digest.clone()
            } else {
                None
            },
            rule_count: if self.yara_enabled {
                Some(self.yara.rule_count)
            } else {
                None
            },
            configuration: json!({
                "enabled": self.yara_enabled,
                "rules_dirs": self.yara_dirs.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
            }),
        });

        let clamav_probe = self.clamav_probe(config);
        entries.push(EngineStatusEntry {
            name: "clamav".to_string(),
            status: if self.clamav_enabled {
                clamav_probe.state
            } else {
                EngineState::Unavailable
            },
            version: if self.clamav_enabled {
                clamav_probe.version.clone()
            } else {
                None
            },
            detail: if self.clamav_enabled {
                clamav_probe.detail.clone()
            } else {
                Some("disabled by configuration".to_string())
            },
            ruleset_digest: None,
            rule_count: None,
            configuration: json!({
                "enabled": self.clamav_enabled,
                "mode": self.clamav_mode,
                "clamd_endpoint": self.clamav_endpoint,
                "clamscan_path": config.engines.clamav.clamscan_path,
                "timeout_seconds": self.clamav_timeout_seconds,
            }),
        });

        let hashdb_status = if self.hashdb.config_error.is_some() {
            EngineState::Error
        } else {
            self.hashdb.status
        };
        let hashdb_detail = if let Some(err) = &self.hashdb.config_error {
            Some(err.message.clone())
        } else {
            self.hashdb.detail.clone()
        };
        entries.push(EngineStatusEntry {
            name: "hashdb".to_string(),
            status: hashdb_status,
            version: None,
            detail: hashdb_detail,
            ruleset_digest: if hashdb_status == EngineState::Ready {
                self.hashdb.ruleset_digest.clone()
            } else {
                None
            },
            rule_count: if hashdb_status == EngineState::Ready {
                Some(self.hashdb.rule_count)
            } else {
                None
            },
            configuration: json!({
                "enabled": config.engines.hashdb.enabled,
                "paths": config.engines.hashdb.paths.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                "limits": {
                    "max_files": crate::config::HASHDB_MAX_FILES,
                    "max_total_bytes": crate::config::HASHDB_MAX_TOTAL_BYTES,
                    "max_hashes": crate::config::HASHDB_MAX_HASHES,
                },
            }),
        });

        let vt = &config.engines.virustotal;
        entries.push(EngineStatusEntry {
            name: "virustotal".to_string(),
            status: self.virustotal.status(),
            version: None,
            detail: self.virustotal.detail().map(str::to_string),
            ruleset_digest: None,
            rule_count: None,
            configuration: json!({
                "enabled": vt.enabled,
                "api_key_env": vt.api_key_env,
                "api_key_present": std::env::var(&vt.api_key_env).map(|v| !v.trim().is_empty()).unwrap_or(false),
                "timeout_seconds": vt.timeout_seconds,
                "api_base_url": vt.api_base_url,
                "network": "only when selected for a scan; SHA-256 lookup only; no upload",
            }),
        });
        entries
    }
}
