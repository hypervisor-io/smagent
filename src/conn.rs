use std::sync::{Arc, Mutex};
use std::time::Duration;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;
use tokio::time::sleep;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message as WsMessage;
use url::Url;

use crate::crypto::AgentKeypair;
use crate::error::{AgentError, Result};
use crate::protocol::{
    Message, MessageType, SessionHelloPayload, SessionWelcomePayload, ManagerConfig,
};

/// Messages the conn module sends to other subsystems.
#[derive(Debug)]
pub enum ConnEvent {
    /// A command request from the manager.
    CommandRequest(Message),
    /// A task request from the manager.
    TaskRequest(Message),
    /// Session config received after welcome.
    SessionConfig(ManagerConfig),
    /// Connection was lost and reconnection is in progress.
    Disconnected,
    /// Connection was established.
    Connected,
    /// Fatal error — agent should exit.
    Fatal(AgentError),
    /// Shell open request from the manager.
    ShellOpen(Message),
    /// Shell input (keystrokes) from the manager.
    ShellInput(Message),
    /// Shell resize request from the manager.
    ShellResize(Message),
    /// Shell close request from the manager.
    ShellClose(Message),
    /// Discovery scan request from the manager.
    DiscoveryScan(Message),
}

/// Messages sent to the conn module for transmission.
#[derive(Debug)]
pub enum ConnCommand {
    /// Send a message to the manager.
    Send(Message),
    /// Request graceful shutdown.
    Shutdown,
}

/// Connection state and configuration.
pub struct Connection {
    gateway_url: Url,
    agent_id: uuid::Uuid,
    hostname: String,
    os_version: String,
    arch: String,
    tags: Vec<String>,
    agent_version: String,
    keypair: Arc<Mutex<AgentKeypair>>,
    reconnect_delay: Duration,
    /// Fresh-JWT source for `?token=` gateway auth (None = legacy tokenless).
    token_source: Option<crate::gateway_token::GatewayTokenSource>,
    /// Channel to receive messages to send.
    cmd_rx: mpsc::Receiver<ConnCommand>,
    /// Channel to emit events to nexus.
    event_tx: mpsc::Sender<ConnEvent>,
}

impl Connection {
    pub fn new(
        gateway_url: Url,
        agent_id: uuid::Uuid,
        keypair: Arc<Mutex<AgentKeypair>>,
        reconnect_delay: Duration,
        token_source: Option<crate::gateway_token::GatewayTokenSource>,
        event_tx: mpsc::Sender<ConnEvent>,
        cmd_rx: mpsc::Receiver<ConnCommand>,
    ) -> Self {
        Self {
            gateway_url,
            agent_id,
            hostname: gethostname::gethostname().to_string_lossy().to_string(),
            os_version: format!(
                "{} {}",
                std::env::consts::OS,
                std::env::consts::ARCH
            ),
            arch: std::env::consts::ARCH.to_string(),
            tags: Vec::new(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            keypair,
            reconnect_delay,
            token_source,
            cmd_rx,
            event_tx,
        }
    }

    /// Run the connection loop: connect, authenticate, then relay messages.
    pub async fn run(mut self) -> Result<()> {
        let mut retry_count: u32 = 0;

        loop {
            let connection_start = tokio::time::Instant::now();

            match self.connect_and_serve().await {
                Ok(()) => {
                    tracing::info!("Connection closed normally");
                    break Ok(());
                }
                Err(e) => {
                    tracing::warn!("Connection error: {e}, reconnecting...");
                    let _ = self.event_tx.send(ConnEvent::Disconnected).await;

                    // Reset retry counter if connection was stable
                    if connection_start.elapsed().as_secs() > 120 {
                        retry_count = 0;
                    } else {
                        retry_count += 1;
                    }

                    // Exponential backoff: min(60, base * 2^(retries-1))
                    let backoff = if retry_count == 0 {
                        self.reconnect_delay
                    } else {
                        Duration::from_secs(
                            (self.reconnect_delay.as_secs() * 2u64.pow(retry_count - 1))
                                .min(60),
                        )
                    };

                    // Add jitter (0-5s)
                    let jitter = rand::random::<f64>() * 5.0;
                    let sleep_time = backoff + Duration::from_secs_f64(jitter);
                    tracing::info!(
                        "Reconnecting in {:.1}s (retry {})",
                        sleep_time.as_secs_f64(),
                        retry_count
                    );

                    sleep(sleep_time).await;
                }
            }
        }
    }

    async fn connect_and_serve(&mut self) -> Result<()> {
        // Log the base URL only — the effective URL may carry a ?token= JWT.
        tracing::info!("Connecting to {}", self.gateway_url);

        // Fetch a fresh gateway JWT (the enroll-time one expires in minutes).
        // Failure is non-fatal: connect tokenless and let the gateway decide.
        let connect_url = match &self.token_source {
            Some(source) => match source.fetch().await {
                Ok(token) => crate::gateway_token::with_token(&self.gateway_url, &token),
                Err(e) => {
                    tracing::warn!("Gateway token fetch failed ({e}); connecting without token");
                    self.gateway_url.clone()
                }
            },
            None => self.gateway_url.clone(),
        };

        // Connect WebSocket
        let (ws_stream, _) = connect_async(connect_url.as_str())
            .await
            .map_err(|e| AgentError::Connection(format!("WebSocket connect failed: {e}")))?;

        tracing::info!("WebSocket connected");

        let (mut ws_write, mut ws_read) = ws_stream.split();

        // Send session.hello
        let hello = self.build_hello()?;
        let hello_json = hello.to_json()?;
        ws_write
            .send(WsMessage::Text(hello_json.into()))
            .await
            .map_err(|e| AgentError::Connection(format!("failed to send hello: {e}")))?;

        // Wait for session.welcome
        let welcome_msg = loop {
            let raw = ws_read
                .next()
                .await
                .ok_or_else(|| AgentError::Connection("connection closed before welcome".into()))?
                .map_err(|e| AgentError::Connection(format!("read error: {e}")))?;

            if let WsMessage::Text(text) = raw {
                let msg = Message::from_json(&text)?;
                match msg.msg_type {
                    MessageType::SessionWelcome => break msg,
                    MessageType::SessionReject => {
                        let payload: crate::protocol::SessionRejectPayload = msg.payload_as()?;
                        return Err(AgentError::Auth(format!(
                            "session rejected: {} — {}",
                            payload.reason, payload.message
                        )));
                    }
                    _ => {
                        tracing::warn!("Unexpected message before welcome: {:?}", msg.msg_type);
                    }
                }
            }
        };

        let welcome: SessionWelcomePayload = welcome_msg.payload_as()?;
        tracing::info!(
            "Session established. Manager version: {}",
            welcome.manager_version
        );
        let _ = self.event_tx.send(ConnEvent::SessionConfig(welcome.config)).await;
        let _ = self.event_tx.send(ConnEvent::Connected).await;

        // Main message loop: relay between websocket and nexus channels
        loop {
            tokio::select! {
                // Inbound messages from gateway
                inbound = ws_read.next() => {
                    match inbound {
                        Some(Ok(WsMessage::Text(text))) => {
                            if let Ok(msg) = Message::from_json(&text) {
                                self.handle_inbound(msg).await;
                            }
                        }
                        Some(Ok(WsMessage::Close(_))) => {
                            tracing::info!("Gateway sent close frame");
                            break Ok(());
                        }
                        Some(Ok(_)) => continue,
                        Some(Err(e)) => {
                            return Err(AgentError::Connection(format!("WS read error: {e}")));
                        }
                        None => {
                            tracing::info!("Gateway closed connection");
                            break Ok(());
                        }
                    }
                }

                // Outbound messages from other modules
                cmd = self.cmd_rx.recv() => {
                    match cmd {
                        Some(ConnCommand::Send(mut msg)) => {
                            // Sign the message using shared keypair
                            let canonical = msg.canonical_json()?;
                            let sig = {
                                let mut kp = self.keypair.lock().unwrap();
                                kp.sign(canonical.as_bytes())
                            };
                            msg.sign(sig);

                            let json = msg.to_json()?;
                            if let Err(e) = ws_write.send(WsMessage::Text(json.into())).await {
                                return Err(AgentError::Connection(format!("WS write error: {e}")));
                            }
                        }
                        Some(ConnCommand::Shutdown) => {
                            tracing::info!("Initiating graceful shutdown");
                            let goodbye = Message::new(
                                MessageType::SessionGoodbye,
                                serde_json::json!({"reason": "shutdown", "drain_complete": true}),
                            );
                            let _ = ws_write
                                .send(WsMessage::Text(goodbye.to_json()?.into()))
                                .await;
                            break Ok(());
                        }
                        None => {
                            break Ok(());
                        }
                    }
                }
            }
        }
    }

    fn build_hello(&self) -> Result<Message> {
        let payload = serde_json::to_value(SessionHelloPayload {
            agent_id: self.agent_id,
            version: self.agent_version.clone(),
            hostname: self.hostname.clone(),
            os: self.os_version.clone(),
            arch: self.arch.clone(),
            tags: self.tags.clone(),
        }).map_err(|e| AgentError::Protocol(format!("hello payload: {e}")))?;

        Ok(Message::new(MessageType::SessionHello, payload))
    }

    async fn handle_inbound(&mut self, msg: Message) {
        match msg.msg_type {
            MessageType::CommandRequest => {
                let _ = self.event_tx.send(ConnEvent::CommandRequest(msg)).await;
            }
            MessageType::TaskRequest => {
                let _ = self.event_tx.send(ConnEvent::TaskRequest(msg)).await;
            }
            MessageType::ShellOpen => {
                let _ = self.event_tx.send(ConnEvent::ShellOpen(msg)).await;
            }
            MessageType::ShellInput => {
                let _ = self.event_tx.send(ConnEvent::ShellInput(msg)).await;
            }
            MessageType::ShellResize => {
                let _ = self.event_tx.send(ConnEvent::ShellResize(msg)).await;
            }
            MessageType::ShellClose => {
                let _ = self.event_tx.send(ConnEvent::ShellClose(msg)).await;
            }
            MessageType::DiscoveryScan => {
                let _ = self.event_tx.send(ConnEvent::DiscoveryScan(msg)).await;
            }
            MessageType::Heartbeat => {
                // Echo back is handled transparently by gateway
            }
            _ => {
                tracing::debug!("Unhandled inbound message type: {:?}", msg.msg_type);
            }
        }
    }
}

/// Build the channel pair for communicating with the conn module.
pub fn conn_channel() -> (mpsc::Sender<ConnCommand>, mpsc::Receiver<ConnCommand>) {
    mpsc::channel(256)
}
