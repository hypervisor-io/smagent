use servermanager_agent::config::AgentConfig;
use servermanager_agent::crypto;
use servermanager_agent::enroll::run_enroll;
use wiremock::matchers::{body_string_contains, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn temp_config(dir: &std::path::Path) -> (AgentConfig, std::path::PathBuf) {
    let config_path = dir.join("config.toml");
    let creds_path = dir.join("credentials");
    std::fs::write(
        &config_path,
        format!(
            "manager_url = \"ws://localhost:8787\"\ncredentials_path = \"{}\"\ntelemetry_interval_secs = 60\n",
            creds_path.display()
        ),
    )
    .unwrap();
    let config = AgentConfig::load(Some(config_path.clone())).unwrap();
    (config, config_path)
}

#[tokio::test]
async fn enroll_happy_path_splits_secrets_and_routing() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/enroll"))
        .and(body_string_contains("enrolltoken"))
        .and(body_string_contains("public_key"))
        .respond_with(ResponseTemplate::new(201).set_body_json(serde_json::json!({
            "agent_id": "018f6f3e-0000-7000-8000-000000000000",
            "session_token": "jwt.abc",
            "gateway_url": "wss://gw:8787",
            "ca_fingerprint": "ab12",
            "metrics_url": "https://vm:8427",
            "metrics_token": "secret-metrics-tok"
        })))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (config, config_path) = temp_config(dir.path());

    run_enroll("enrolltoken", &server.uri(), &config, &config_path)
        .await
        .expect("enroll should succeed");

    // Secret token landed ONLY in encrypted credentials.
    let pass = crypto::machine_passphrase().unwrap();
    let creds = crypto::load_credentials(&config.credentials_path, &pass)
        .unwrap()
        .expect("credentials written");
    assert_eq!(creds.session_token, "jwt.abc");
    assert_eq!(creds.victoria_metrics_token.as_deref(), Some("secret-metrics-tok"));

    // Routing in plaintext config; token absent from it.
    let toml_body = std::fs::read_to_string(&config_path).unwrap();
    assert!(toml_body.contains("victoria_metrics_url"));
    assert!(toml_body.contains("https://vm:8427"));
    assert!(!toml_body.contains("secret-metrics-tok"));
    // Installer's pre-existing key preserved.
    assert!(toml_body.contains("telemetry_interval_secs"));
}

#[tokio::test]
async fn enroll_rejects_bad_token() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/enroll"))
        .respond_with(ResponseTemplate::new(401).set_body_json(serde_json::json!({
            "message": "Invalid or expired enrollment token."
        })))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (config, config_path) = temp_config(dir.path());

    let res = run_enroll("badtoken", &server.uri(), &config, &config_path).await;
    assert!(res.is_err());
    assert!(!config.credentials_path.exists(), "no creds on rejection");
}

#[tokio::test]
async fn enroll_maps_server_error_to_err() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/enroll"))
        .respond_with(ResponseTemplate::new(503))
        .mount(&server)
        .await;

    let dir = tempfile::tempdir().unwrap();
    let (config, config_path) = temp_config(dir.path());

    let res = run_enroll("tok", &server.uri(), &config, &config_path).await;
    assert!(res.is_err());
    assert!(!config.credentials_path.exists(), "no creds on server error");
}
