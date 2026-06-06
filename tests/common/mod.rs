use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_tungstenite::accept_async;
use futures_util::{SinkExt, StreamExt};

/// A simple mock manager WebSocket server for integration testing.
pub struct MockManager {
    pub addr: SocketAddr,
    shutdown_tx: Option<tokio::sync::oneshot::Sender<()>>,
    pub received: Arc<Mutex<Vec<String>>>,
}

impl MockManager {
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let received = Arc::new(Mutex::new(Vec::new()));
        let received_clone = received.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    Ok((stream, _)) = listener.accept() => {
                        let ws_stream = accept_async(stream).await.unwrap();
                        let (mut write, mut read) = ws_stream.split();

                        // Read first message (session.hello)
                        if let Some(Ok(msg)) = read.next().await {
                            if let Ok(text) = msg.to_text() {
                                received_clone.lock().await.push(text.to_string());
                            }
                        }

                        // Send session.welcome
                        let welcome = serde_json::json!({
                            "id": uuid::Uuid::now_v7().to_string(),
                            "ts": chrono::Utc::now().to_rfc3339(),
                            "type": "session.welcome",
                            "payload": {
                                "config": {
                                    "telemetry_interval_secs": 60,
                                    "live_interval_secs": 1,
                                    "command_timeout_secs": 300,
                                    "shell_idle_timeout_secs": 1800,
                                    "update_check_interval_secs": 300,
                                    "allowlist_patterns": [],
                                    "blocklist_patterns": []
                                },
                                "manager_version": "2026.6.0"
                            }
                        });
                        let _ = write.send(tokio_tungstenite::tungstenite::Message::Text(
                            welcome.to_string().into(),
                        )).await;

                        // Echo loop: record messages
                        while let Some(Ok(msg)) = read.next().await {
                            if let Ok(text) = msg.to_text() {
                                received_clone.lock().await.push(text.to_string());
                            }
                        }
                    }
                    _ = &mut shutdown_rx => break,
                }
            }
        });

        Self { addr, shutdown_tx: Some(shutdown_tx), received }
    }

    pub fn url(&self) -> String {
        format!("ws://{}", self.addr)
    }
}

impl Drop for MockManager {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}
