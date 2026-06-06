//! Agent enrollment: POST /api/enroll, persist split credentials/config.

use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::config::AgentConfig;
use crate::crypto::{self, AgentCredentials, AgentKeypair};
use crate::error::{AgentError, Result};

/// Parse `/etc/os-release` contents → human OS string.
/// Prefers `PRETTY_NAME`, falls back to `VERSION`. None if neither present.
pub fn parse_os_release(contents: &str) -> Option<String> {
    let find = |key: &str| -> Option<String> {
        contents.lines().find_map(|line| {
            let rest = line.trim().strip_prefix(key)?.strip_prefix('=')?;
            let val = rest.trim().trim_matches('"').to_string();
            (!val.is_empty()).then_some(val)
        })
    };
    find("PRETTY_NAME").or_else(|| find("VERSION"))
}

/// Read `/etc/os-release` from disk; None if unreadable/absent.
pub fn detect_os_version() -> Option<String> {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|c| parse_os_release(&c))
}

/// Merge routing values into an existing `config.toml` body.
/// Sets `manager_url` = gateway_url and (if Some) `victoria_metrics_url`.
/// Strips any `victoria_metrics_token` key — the secret token lives only in the
/// encrypted credentials file, never in plaintext config. Preserves all other keys.
pub fn merge_config_toml(
    existing: Option<&str>,
    gateway_url: &str,
    metrics_url: Option<&str>,
) -> Result<String> {
    let mut table: toml::Table = match existing {
        Some(s) => s
            .parse()
            .map_err(|e| AgentError::Config(format!("parse config.toml: {e}")))?,
        None => toml::Table::new(),
    };
    // Defense in depth: the secret metrics token must never live in plaintext
    // config.toml — strip it if a prior/hand-edited config contained it.
    table.remove("victoria_metrics_token");
    table.insert(
        "manager_url".into(),
        toml::Value::String(gateway_url.to_string()),
    );
    if let Some(m) = metrics_url {
        table.insert(
            "victoria_metrics_url".into(),
            toml::Value::String(m.to_string()),
        );
    }
    toml::to_string(&table)
        .map_err(|e| AgentError::Config(format!("serialize config.toml: {e}")))
}

/// Body sent to manager `POST /api/enroll`.
#[derive(Debug, Serialize)]
pub struct EnrollRequest {
    pub token: String,
    pub hostname: String,
    pub os_version: Option<String>,
    pub public_key: String,
}

/// Manager `POST /api/enroll` 201 response.
#[derive(Debug, Deserialize)]
pub struct EnrollResponse {
    pub agent_id: uuid::Uuid,
    pub session_token: String,
    pub gateway_url: String,
    pub ca_fingerprint: String,
    #[serde(default)]
    pub metrics_url: Option<String>,
    #[serde(default)]
    pub metrics_token: Option<String>,
    #[serde(default)]
    pub api_token: Option<String>,
}

/// Build the on-disk credential record from an enroll response + the keypair.
/// `manager_base` is the HTTP manager URL used to enroll; persisted for check polling.
pub fn build_credentials(
    resp: &EnrollResponse,
    keypair: &AgentKeypair,
    manager_base: &str,
) -> AgentCredentials {
    AgentCredentials {
        agent_id: resp.agent_id,
        session_token: resp.session_token.clone(),
        secret_key_hex: hex::encode(keypair.to_bytes()),
        public_key_hex: hex::encode(keypair.verifying_key.to_bytes()),
        ca_fingerprint: resp.ca_fingerprint.clone(),
        gateway_url: resp.gateway_url.clone(),
        victoria_metrics_url: resp.metrics_url.clone(),
        victoria_metrics_token: resp.metrics_token.clone(),
        api_token: resp.api_token.clone(),
        manager_api_url: Some(manager_base.trim_end_matches('/').to_string()),
    }
}

/// Metrics-token precedence: credentials (enroll) over config/env fallback.
pub fn resolve_vm_token(creds_token: Option<String>, config_token: Option<String>) -> Option<String> {
    creds_token.or(config_token)
}

/// Run the full enrollment flow: generate keypair, POST `/api/enroll`,
/// write routing to `config_file` and secrets to `config.credentials_path`.
pub async fn run_enroll(
    token: &str,
    manager_base: &str,
    config: &AgentConfig,
    config_file: &Path,
) -> Result<()> {
    // The api_token + session token traverse this base both at enroll and on
    // every later check poll. Warn (don't hard-fail — dev/docker use http) if it
    // is plaintext, mirroring how config.rs flags a non-wss gateway URL.
    if !manager_base.starts_with("https://") {
        tracing::warn!(
            "manager URL is not HTTPS: {manager_base}. The enrollment + check-poll bearer tokens will traverse plaintext HTTP."
        );
    }

    let hostname = gethostname::gethostname().to_string_lossy().to_string();
    let os_version = detect_os_version();
    let keypair = AgentKeypair::generate();
    let public_key = hex::encode(keypair.verifying_key.to_bytes());

    let req = EnrollRequest {
        token: token.to_string(),
        hostname,
        os_version,
        public_key,
    };

    let url = format!("{}/api/enroll", manager_base.trim_end_matches('/'));
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| AgentError::Connection(format!("http client build: {e}")))?;

    let resp = client
        .post(&url)
        .json(&req)
        .send()
        .await
        .map_err(|e| AgentError::Connection(format!("enroll request failed: {e}")))?;

    let status = resp.status();
    if status == reqwest::StatusCode::UNAUTHORIZED {
        return Err(AgentError::Auth(
            "enrollment rejected: invalid or expired token".into(),
        ));
    }
    if !status.is_success() {
        let body: String = resp.text().await.unwrap_or_default().chars().take(500).collect();
        return Err(AgentError::Connection(format!(
            "enrollment failed: HTTP {status} — {body}"
        )));
    }

    let enroll: EnrollResponse = resp
        .json()
        .await
        .map_err(|e| AgentError::Protocol(format!("invalid enroll response: {e}")))?;

    if config.credentials_path.exists() {
        tracing::warn!(
            "existing credentials at {} will be overwritten (re-enroll)",
            config.credentials_path.display()
        );
    }

    // Secrets → encrypted credentials FIRST. Credentials are the authoritative
    // store; a failed credential write must not leave a rewritten config.toml
    // pointing at a new gateway with no usable credentials. Worst case on a later
    // failure is a degraded agent (missing metrics_url), not a broken one.
    let creds = build_credentials(&enroll, &keypair, manager_base);
    let passphrase = crypto::machine_passphrase()?;
    crypto::save_credentials(&config.credentials_path, &creds, &passphrase)?;

    // Routing → plaintext config.toml (never the token).
    let existing = std::fs::read_to_string(config_file).ok();
    let merged = merge_config_toml(
        existing.as_deref(),
        &enroll.gateway_url,
        enroll.metrics_url.as_deref(),
    )?;
    std::fs::write(config_file, merged)
        .map_err(|e| AgentError::Config(format!("write config.toml: {e}")))?;

    println!("✓ enrolled as {}", enroll.agent_id);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_os_release_pretty_name() {
        let s = "NAME=\"Ubuntu\"\nPRETTY_NAME=\"Ubuntu 22.04.5 LTS\"\nVERSION=\"22.04.5 LTS (Jammy)\"\n";
        assert_eq!(parse_os_release(s), Some("Ubuntu 22.04.5 LTS".to_string()));
    }

    #[test]
    fn test_parse_os_release_version_fallback() {
        let s = "NAME=\"Alpine Linux\"\nVERSION_ID=3.20.0\nVERSION=\"3.20-stable\"\n";
        assert_eq!(parse_os_release(s), Some("3.20-stable".to_string()));
    }

    #[test]
    fn test_parse_os_release_none() {
        assert_eq!(parse_os_release("FOO=bar\n"), None);
    }

    #[test]
    fn test_merge_preserves_existing_and_adds_routing() {
        let existing = "manager_url = \"ws://old:8787\"\ntelemetry_interval_secs = 60\n";
        let out = merge_config_toml(Some(existing), "wss://gw:8787", Some("https://vm:8427")).unwrap();
        let t: toml::Table = out.parse().unwrap();
        assert_eq!(t["manager_url"].as_str(), Some("wss://gw:8787"));
        assert_eq!(t["victoria_metrics_url"].as_str(), Some("https://vm:8427"));
        assert_eq!(t["telemetry_interval_secs"].as_integer(), Some(60));
    }

    #[test]
    fn test_merge_strips_preexisting_token_and_writes_none() {
        // A config that somehow already holds the secret token must come out clean.
        let existing = "manager_url = \"ws://old:8787\"\nvictoria_metrics_token = \"leaked-secret\"\n";
        let out = merge_config_toml(Some(existing), "wss://gw:8787", Some("https://vm:8427")).unwrap();
        assert!(!out.contains("victoria_metrics_token"));
        assert!(!out.contains("leaked-secret"));
        // And it never introduces a token when none existed.
        let fresh = merge_config_toml(None, "wss://gw:8787", Some("https://vm:8427")).unwrap();
        assert!(!fresh.contains("victoria_metrics_token"));
    }

    #[test]
    fn test_merge_idempotent() {
        let a = merge_config_toml(None, "wss://gw:8787", Some("https://vm:8427")).unwrap();
        let b = merge_config_toml(Some(&a), "wss://gw:8787", Some("https://vm:8427")).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn test_merge_no_metrics_url_omits_key() {
        let out = merge_config_toml(None, "wss://gw:8787", None).unwrap();
        assert!(!out.contains("victoria_metrics_url"));
    }

    #[test]
    fn test_merge_rejects_malformed_toml() {
        let res = merge_config_toml(Some("]{ not valid toml"), "wss://gw:8787", None);
        assert!(res.is_err());
    }

    fn sample_response() -> EnrollResponse {
        serde_json::from_str(
            r#"{
                "agent_id": "018f6f3e-0000-7000-8000-000000000000",
                "session_token": "jwt.abc.def",
                "gateway_url": "wss://gw:8787",
                "ca_fingerprint": "ab12cd",
                "metrics_url": "https://vm:8427",
                "metrics_token": "secret-metrics-tok",
                "api_token": "sanctum-tok"
            }"#,
        )
        .unwrap()
    }

    #[test]
    fn test_enroll_response_metrics_optional() {
        let r: EnrollResponse = serde_json::from_str(
            r#"{"agent_id":"018f6f3e-0000-7000-8000-000000000000","session_token":"t","gateway_url":"wss://gw","ca_fingerprint":"x"}"#,
        )
        .unwrap();
        assert!(r.metrics_url.is_none());
        assert!(r.metrics_token.is_none());
        assert!(r.api_token.is_none());
    }

    #[test]
    fn test_build_credentials_maps_fields() {
        let resp = sample_response();
        let kp = AgentKeypair::generate();
        let creds = build_credentials(&resp, &kp, "https://mgr.example/");

        assert_eq!(creds.agent_id, resp.agent_id);
        assert_eq!(creds.session_token, "jwt.abc.def");
        assert_eq!(creds.gateway_url, "wss://gw:8787");
        assert_eq!(creds.ca_fingerprint, "ab12cd");
        assert_eq!(creds.victoria_metrics_url.as_deref(), Some("https://vm:8427"));
        assert_eq!(creds.victoria_metrics_token.as_deref(), Some("secret-metrics-tok"));
        // Bind each hex field to its true source — catches a secret/public swap.
        assert_eq!(creds.secret_key_hex, hex::encode(kp.to_bytes()));
        assert_eq!(creds.public_key_hex, hex::encode(kp.verifying_key.to_bytes()));
        assert_eq!(creds.api_token.as_deref(), Some("sanctum-tok"));
        assert_eq!(creds.manager_api_url.as_deref(), Some("https://mgr.example"));
    }

    #[test]
    fn test_resolve_vm_token_prefers_creds() {
        assert_eq!(resolve_vm_token(Some("a".into()), Some("b".into())), Some("a".into()));
        assert_eq!(resolve_vm_token(None, Some("b".into())), Some("b".into()));
        assert_eq!(resolve_vm_token(None, None), None);
    }
}
