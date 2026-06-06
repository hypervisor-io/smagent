mod common;

use common::MockManager;
use futures_util::{SinkExt, StreamExt};

#[tokio::test]
async fn test_mock_manager_starts_and_accepts_connections() {
    let manager = MockManager::start().await;
    let url = manager.url();
    assert!(url.starts_with("ws://127.0.0.1:"));

    // Connect a WebSocket client to the mock manager
    let (mut ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();

    // Send a session.hello message
    let hello = serde_json::json!({
        "id": uuid::Uuid::now_v7().to_string(),
        "ts": chrono::Utc::now().to_rfc3339(),
        "type": "session.hello",
        "payload": {
            "agent_id": uuid::Uuid::now_v7().to_string(),
            "version": "2026.6.0",
            "hostname": "test-host",
            "os": "linux",
            "arch": "x86_64"
        }
    });
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        hello.to_string().into(),
    ))
    .await
    .unwrap();

    // Read the session.welcome response from the server
    if let Some(Ok(msg)) = ws.next().await {
        let text = msg.to_text().unwrap().to_string();
        assert!(text.contains("session.welcome"), "Expected welcome message, got: {text}");
    } else {
        panic!("Expected welcome message, got none");
    }

    // Drop the client connection
    drop(ws);

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    // Verify the mock manager recorded the hello
    {
        let received = manager.received.lock().await;
        assert!(!received.is_empty(), "Mock manager should have received hello message");
        assert!(
            received[0].contains("session.hello"),
            "First received message should be hello"
        );
    }
    drop(manager);
}

#[tokio::test]
async fn test_discovery_runner_parses_proc_net() {
    let runner = servermanager_agent::discovery::DiscoveryRunner::new();
    let result = runner.scan();

    if cfg!(target_os = "linux") {
        assert!(result.is_ok(), "Discovery scan should succeed on Linux");
        let data = result.unwrap();
        assert!(!data.hostname.is_empty());
    }
}
