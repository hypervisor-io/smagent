use figment::{
    providers::{Env, Format, Toml},
    Figment,
};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use url::Url;

use crate::error::{AgentError, Result};

/// Default paths relative to agent data directory.
fn default_data_dir() -> PathBuf {
    dirs::data_local_dir()
        .unwrap_or_else(|| PathBuf::from("/var/lib"))
        .join("servermanager")
}

fn default_config_path() -> PathBuf {
    default_data_dir().join("config.toml")
}

fn default_credentials_path() -> PathBuf {
    default_data_dir().join("credentials")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Manager WebSocket URL (wss:// required in production).
    #[serde(default = "default_manager_url")]
    pub manager_url: Url,

    /// Path to config file.
    #[serde(default = "default_config_path")]
    pub config_path: PathBuf,

    /// Path to encrypted credentials file.
    #[serde(default = "default_credentials_path")]
    pub credentials_path: PathBuf,

    /// Path to agent log file. None = stdout only.
    pub log_file: Option<PathBuf>,

    /// Telemetry snapshot interval in seconds.
    #[serde(default = "default_telemetry_interval")]
    pub telemetry_interval_secs: u64,

    /// Live telemetry interval in seconds.
    #[serde(default = "default_live_interval")]
    pub live_interval_secs: u64,

    /// Default command execution timeout in seconds.
    #[serde(default = "default_command_timeout")]
    pub command_timeout_secs: u64,

    /// Idle shell session timeout in seconds.
    #[serde(default = "default_shell_idle_timeout")]
    pub shell_idle_timeout_secs: u64,

    /// Interval to check for agent updates in seconds.
    #[serde(default = "default_update_check_interval")]
    pub update_check_interval_secs: u64,

    /// How often to collect + report pending OS package updates (default 12 h).
    #[serde(default = "default_inventory_interval")]
    pub inventory_interval_secs: u64,

    /// Command allowlist: regex patterns. Empty = allow all.
    #[serde(default)]
    pub allowlist_patterns: Vec<String>,

    /// Command blocklist: regex patterns.
    #[serde(default)]
    pub blocklist_patterns: Vec<String>,

    /// Enable sandbox mode via user namespaces.
    #[serde(default)]
    pub sandbox_enabled: bool,

    /// Reconnect base delay in seconds.
    #[serde(default = "default_reconnect_delay")]
    pub reconnect_delay_secs: u64,

    /// Startup jitter max seconds.
    #[serde(default = "default_startup_jitter")]
    pub startup_jitter_secs: u64,

    /// Tags applied to this agent (e.g., ["prod", "web"]).
    #[serde(default)]
    pub tags: Vec<String>,

    /// VictoriaMetrics base URL for metrics push.
    /// E.g., "http://victoriametrics:8428". None = disabled.
    #[serde(default)]
    pub victoria_metrics_url: Option<String>,

    /// Bearer token for per-org vmauth authentication on metrics push.
    /// Delivered at enroll time. None = unauthenticated push (dev/pre-cutover).
    #[serde(default)]
    pub victoria_metrics_token: Option<String>,

    /// How often to re-poll the manager for check definitions, in seconds.
    #[serde(default = "default_check_poll_interval")]
    pub check_poll_interval_secs: u64,
}

fn default_manager_url() -> Url {
    Url::parse("ws://localhost:8787").expect("valid default URL")
}

const fn default_telemetry_interval() -> u64 { 60 }
const fn default_live_interval() -> u64 { 1 }
const fn default_command_timeout() -> u64 { 300 }
const fn default_shell_idle_timeout() -> u64 { 1800 }
const fn default_update_check_interval() -> u64 { 300 }
const fn default_reconnect_delay() -> u64 { 5 }
const fn default_startup_jitter() -> u64 { 30 }
const fn default_check_poll_interval() -> u64 { 60 }
const fn default_inventory_interval() -> u64 { 43_200 }

impl AgentConfig {
    /// Load configuration from config file and environment variables.
    /// Precedence: env vars > config file > defaults.
    pub fn load(config_path: Option<PathBuf>) -> Result<Self> {
        let config_path = config_path.unwrap_or_else(default_config_path);

        let mut figment = Figment::new();

        // NOTE: do not seed a `manager_url` default here. A literal figment tuple
        // outranks `Toml::file`, which would shadow the gateway URL that enrollment
        // writes into config.toml. The `manager_url` field's `#[serde(default =
        // "default_manager_url")]` already supplies ws://localhost:8787 when the key
        // is absent from every provider, so config.toml/env values win as intended.

        // Config file if it exists
        if config_path.exists() {
            figment = figment.merge(Toml::file(&config_path));
        }

        // Environment overrides (SM_ prefix)
        figment = figment.merge(Env::prefixed("SM_"));

        let config: Self = figment.extract().map_err(|e| {
            AgentError::Config(format!("failed to load config: {e}"))
        })?;

        // Validate required settings
        if config.manager_url.scheme() != "wss" {
            tracing::warn!(
                "Manager URL is not WSS: {}. Plaintext WebSocket in use.",
                config.manager_url
            );
        }

        // Ensure parent directories exist
        if let Some(parent) = config.credentials_path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                AgentError::Config(format!("cannot create data dir {}: {e}", parent.display()))
            })?;
        }

        if let Some(log_file) = &config.log_file {
            if let Some(parent) = log_file.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    AgentError::Config(format!("cannot create log dir {}: {e}", parent.display()))
                })?;
            }
        }

        Ok(config)
    }

    /// Load from env vars only (for enrollment before config file exists).
    pub fn from_env() -> Result<Self> {
        let config_path = std::env::var("SM_CONFIG_PATH")
            .ok()
            .map(PathBuf::from);
        Self::load(config_path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Serialize tests that touch process-wide env vars to avoid flakes
    /// when cargo runs tests in parallel threads.
    static ENV_TEST_MUTEX: Mutex<()> = Mutex::new(());

    #[test]
    fn test_check_poll_interval_default() {
        let _lock = ENV_TEST_MUTEX.lock().unwrap();
        let config = AgentConfig::load(None).expect("default config");
        assert_eq!(config.check_poll_interval_secs, 60);
    }

    #[test]
    fn test_inventory_interval_default() {
        let _lock = ENV_TEST_MUTEX.lock().unwrap();
        let config = AgentConfig::load(None).expect("default config");
        assert_eq!(config.inventory_interval_secs, 43_200);
    }

    #[test]
    fn test_default_config() {
        let _lock = ENV_TEST_MUTEX.lock().unwrap();
        let config = AgentConfig::load(None).expect("default config should load");
        assert_eq!(config.telemetry_interval_secs, 60);
        assert_eq!(config.live_interval_secs, 1);
        assert_eq!(config.command_timeout_secs, 300);
        assert!(config.allowlist_patterns.is_empty());
    }

    #[test]
    fn test_env_override() {
        let _lock = ENV_TEST_MUTEX.lock().unwrap();
        std::env::set_var("SM_COMMAND_TIMEOUT_SECS", "600");
        let config = AgentConfig::from_env().expect("config from env");
        assert_eq!(config.command_timeout_secs, 600);
        std::env::remove_var("SM_COMMAND_TIMEOUT_SECS");
    }

    /// Regression: the gateway URL + metrics URL that enrollment writes into
    /// config.toml must survive `load`. A hardcoded `manager_url` figment default
    /// previously shadowed the file, so an enrolled agent connected to localhost.
    #[test]
    fn test_toml_routing_overrides_defaults() {
        let _lock = ENV_TEST_MUTEX.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            "manager_url = \"wss://gw.example:8787\"\nvictoria_metrics_url = \"https://vm.example:8427\"\n",
        )
        .unwrap();

        let config = AgentConfig::load(Some(cfg_path)).expect("load config");
        assert_eq!(config.manager_url.as_str(), "wss://gw.example:8787/");
        assert_eq!(
            config.victoria_metrics_url.as_deref(),
            Some("https://vm.example:8427")
        );
    }
}
