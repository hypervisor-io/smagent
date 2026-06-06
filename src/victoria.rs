use reqwest::Client;
use std::time::Duration;

/// VictoriaMetrics ingestion client.
/// Pushes Prometheus exposition format metrics to a VictoriaMetrics instance.
#[derive(Clone)]
pub struct VictoriaClient {
    client: Client,
    url: String,
    pub token: Option<String>,
}

impl VictoriaClient {
    /// Create a new VictoriaMetrics client.
    /// `base_url` should be the root VictoriaMetrics URL (e.g., "http://vm:8428").
    /// `token` is an optional Bearer token for per-org vmauth authentication.
    pub fn new(base_url: String, token: Option<String>) -> Self {
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .pool_max_idle_per_host(2)
            .build()
            .expect("reqwest client build");

        let url = format!("{}/api/v1/import/prometheus", base_url.trim_end_matches('/'));

        Self { client, url, token }
    }

    /// Push Prometheus exposition format metrics to VictoriaMetrics.
    /// Returns true if the push was successful (HTTP 2xx).
    pub async fn push(&self, prometheus_text: &str) -> bool {
        let mut req = self.client.post(&self.url).header("Content-Type", "text/plain");
        if let Some(t) = &self.token {
            req = req.bearer_auth(t);
        }
        match req
            .body(prometheus_text.to_string())
            .send()
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    tracing::debug!("VictoriaMetrics push OK ({} bytes)", prometheus_text.len());
                    true
                } else {
                    let body = resp.text().await.unwrap_or_default();
                    tracing::warn!(
                        "VictoriaMetrics push failed: HTTP {} — {}",
                        status, body
                    );
                    false
                }
            }
            Err(e) => {
                tracing::warn!("VictoriaMetrics push error: {e}");
                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_construction() {
        let c = VictoriaClient::new("http://localhost:8428".into(), None);
        assert!(c.url.ends_with("/api/v1/import/prometheus"));
    }

    #[test]
    fn test_client_strips_trailing_slash() {
        let c = VictoriaClient::new("http://localhost:8428/".into(), None);
        assert_eq!(c.url, "http://localhost:8428/api/v1/import/prometheus");
    }

    #[test]
    fn test_client_stores_token() {
        let c = VictoriaClient::new("http://vm:8428".into(), Some("tok".into()));
        assert!(c.token.as_deref() == Some("tok"));
    }
}
