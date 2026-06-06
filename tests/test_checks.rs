use servermanager_agent::checks::{poll_checks, run_check, CheckDef};
use servermanager_agent::exec::Interpreter;
use servermanager_agent::metrics::MetricsBuilder;
use servermanager_agent::victoria::VictoriaClient;
use uuid::Uuid;
use wiremock::matchers::{body_string_contains, bearer_token, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn test_poll_checks_parses_definitions() {
    let server = MockServer::start().await;
    let body = serde_json::json!({
        "checks": [{
            "id": "00000000-0000-0000-0000-000000000001",
            "metric_name": "disk_root_free_pct",
            "check_type": "bash",
            "script": "echo 90",
            "interval_secs": 300
        }]
    });
    Mock::given(method("GET"))
        .and(path("/api/agent/checks"))
        .and(bearer_token("sanctum-tok"))
        .respond_with(ResponseTemplate::new(200).set_body_json(body))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let checks = poll_checks(&client, &server.uri(), "sanctum-tok").await.unwrap();
    assert_eq!(checks.len(), 1);
    assert_eq!(checks[0].metric_name, "disk_root_free_pct");
    assert_eq!(checks[0].check_type, Interpreter::Bash);
}

#[tokio::test]
async fn test_poll_checks_errors_on_401() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/api/agent/checks"))
        .respond_with(ResponseTemplate::new(401))
        .mount(&server)
        .await;

    let client = reqwest::Client::new();
    let res = poll_checks(&client, &server.uri(), "bad").await;
    assert!(res.is_err());
}

#[tokio::test]
async fn test_run_check_pushes_sm_check_metrics() {
    let vm = MockServer::start().await;
    // VictoriaMetrics import endpoint; assert the pushed body carries sm_check_*.
    Mock::given(method("POST"))
        .and(path("/api/v1/import/prometheus"))
        .and(body_string_contains("sm_check_exit_code"))
        .and(body_string_contains("sm_check_value"))
        .respond_with(ResponseTemplate::new(204))
        .expect(1)
        .mount(&vm)
        .await;

    let client = VictoriaClient::new(vm.uri(), None);
    let mb = MetricsBuilder::new("host".into(), "agent-1".into(), vec![]);
    let def = CheckDef {
        id: Uuid::from_u128(1),
        metric_name: "answer".into(),
        check_type: Interpreter::Bash,
        script: "echo 42".into(),
        interval_secs: 60,
    };

    run_check(&def, 5, &client, &mb).await;
    // Mock `.expect(1)` is verified on server drop.
}
