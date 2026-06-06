//! Fetches short-lived gateway JWTs from the manager.
//!
//! The enroll-time `session_token` expires in minutes, so before each WS
//! connect the agent exchanges its long-lived Sanctum `api_token` for a fresh
//! gateway JWT (`POST /api/agent/gateway-token`). The gateway verifies it with
//! the manager's Ed25519 public key.

use serde::Deserialize;

use crate::error::{AgentError, Result};

#[derive(Debug, Deserialize)]
struct TokenResponse {
    token: String,
}

/// Source of fresh gateway JWTs. Cheap to clone; holds a pooled HTTP client.
#[derive(Debug, Clone)]
pub struct GatewayTokenSource {
    manager_base: String,
    api_token: String,
    client: reqwest::Client,
}

impl GatewayTokenSource {
    pub fn new(manager_base: String, api_token: String) -> Self {
        Self {
            manager_base: manager_base.trim_end_matches('/').to_string(),
            api_token,
            client: reqwest::Client::new(),
        }
    }

    /// Fetch a fresh gateway JWT. Errors are non-fatal to the caller — the
    /// connection attempt proceeds tokenless (a gateway without JWT enforcement
    /// still accepts it; an enforcing gateway rejects and we retry).
    pub async fn fetch(&self) -> Result<String> {
        let url = format!("{}/api/agent/gateway-token", self.manager_base);

        let resp = self
            .client
            .post(&url)
            .bearer_auth(&self.api_token)
            .header("Accept", "application/json")
            .send()
            .await
            .map_err(|e| AgentError::Connection(format!("gateway-token request failed: {e}")))?;

        let status = resp.status();
        if !status.is_success() {
            return Err(AgentError::Connection(format!(
                "gateway-token request returned HTTP {status}"
            )));
        }

        let body: TokenResponse = resp
            .json()
            .await
            .map_err(|e| AgentError::Connection(format!("gateway-token response invalid: {e}")))?;

        Ok(body.token)
    }
}

/// Append `?token=` to a gateway URL. Kept separate from the fetch so the URL
/// shaping is unit-testable without HTTP.
pub fn with_token(base: &url::Url, token: &str) -> url::Url {
    let mut url = base.clone();
    url.query_pairs_mut().append_pair("token", token);
    url
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_with_token_appends_query() {
        let base = url::Url::parse("wss://gw.example.com:8787/").unwrap();
        let url = with_token(&base, "abc.def.ghi");
        assert_eq!(url.as_str(), "wss://gw.example.com:8787/?token=abc.def.ghi");
    }

    #[test]
    fn test_with_token_preserves_existing_query() {
        let base = url::Url::parse("wss://gw.example.com/ws?keep=1").unwrap();
        let url = with_token(&base, "t");
        assert_eq!(url.as_str(), "wss://gw.example.com/ws?keep=1&token=t");
    }

    #[test]
    fn test_trailing_slash_normalized() {
        let src = GatewayTokenSource::new("https://manager.example/".into(), "tok".into());
        assert_eq!(src.manager_base, "https://manager.example");
    }

    #[tokio::test]
    async fn test_fetch_returns_token_on_200() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .and(wiremock::matchers::path("/api/agent/gateway-token"))
            .and(wiremock::matchers::header("Authorization", "Bearer api-tok"))
            .respond_with(wiremock::ResponseTemplate::new(200).set_body_json(
                serde_json::json!({"token": "jwt.x.y", "expires_in": 900}),
            ))
            .mount(&server)
            .await;

        let src = GatewayTokenSource::new(server.uri(), "api-tok".into());
        assert_eq!(src.fetch().await.unwrap(), "jwt.x.y");
    }

    #[tokio::test]
    async fn test_fetch_errors_on_403() {
        let server = wiremock::MockServer::start().await;
        wiremock::Mock::given(wiremock::matchers::method("POST"))
            .respond_with(wiremock::ResponseTemplate::new(403))
            .mount(&server)
            .await;

        let src = GatewayTokenSource::new(server.uri(), "bad".into());
        let err = src.fetch().await.unwrap_err().to_string();
        assert!(err.contains("403"), "got: {err}");
    }
}
