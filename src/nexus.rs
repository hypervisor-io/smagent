use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, watch};

use crate::config::AgentConfig;
use crate::conn::{self, ConnCommand, ConnEvent, Connection};
use crate::crypto::{self, AgentKeypair};
use crate::discovery;
use crate::error::{AgentError, Result};
use crate::exec;
use crate::metrics::MetricsBuilder;
use crate::protocol::{ManagerConfig, Message, MessageType};
use crate::shell;
use crate::telemetry::TelemetryCollector;
use crate::victoria::VictoriaClient;

/// The Nexus supervisor orchestrates all agent subsystems:
/// credentials, connection, command execution, task execution, and telemetry.
pub struct Nexus {
    config: AgentConfig,
    #[allow(dead_code)]
    keypair: Arc<Mutex<AgentKeypair>>,
    telemetry: TelemetryCollector,
    manager_config: Option<ManagerConfig>,
    cmd_tx: mpsc::Sender<ConnCommand>,
    event_rx: mpsc::Receiver<ConnEvent>,
    shell_manager: Option<Arc<shell::ShellManager>>,
    discovery: discovery::DiscoveryRunner,
    shutdown_rx: watch::Receiver<bool>,
    vm_client: Option<VictoriaClient>,
    metrics_builder: MetricsBuilder,
}

impl Nexus {
    /// Bootstrap the agent and run the event loop.
    ///
    /// 1. Loads or generates credentials + keypair.
    /// 2. Spawns the WebSocket connection as a tokio task.
    /// 3. Enters the main event loop (telemetry timers + ConnEvent dispatch).
    /// 4. On exit, sends `Shutdown` to the connection and awaits its task.
    pub async fn run(config: AgentConfig, shutdown_rx: watch::Receiver<bool>) -> Result<()> {
        // ── credentials ────────────────────────────────────────────────
        let passphrase = crypto::machine_passphrase()?;
        let credentials =
            crypto::load_credentials(&config.credentials_path, &passphrase)?;

        let (keypair, agent_id, creds_vm_token, creds_api_token, creds_manager_url) =
            if let Some(creds) = credentials {
            tracing::info!("Loaded existing credentials for agent {}", creds.agent_id);

            let sk_bytes: [u8; 32] = hex::decode(&creds.secret_key_hex)
                .map_err(|e| AgentError::Crypto(format!("invalid secret key hex: {e}")))?
                .try_into()
                .map_err(|_| {
                    AgentError::Crypto("secret key must be exactly 32 bytes".into())
                })?;

            let kp = AgentKeypair::from_bytes(&sk_bytes);
            (
                kp,
                creds.agent_id,
                creds.victoria_metrics_token.clone(),
                creds.api_token.clone(),
                creds.manager_api_url.clone(),
            )
        } else {
            tracing::warn!(
                "No credentials found at {} — generating ephemeral keypair",
                config.credentials_path.display()
            );
            let kp = AgentKeypair::generate();
            let id = uuid::Uuid::nil();
            (kp, id, None, None, None)
        };

        let keypair = Arc::new(Mutex::new(keypair));
        let telemetry = TelemetryCollector::new();

        // ── channels ───────────────────────────────────────────────────
        let (event_tx, event_rx) = mpsc::channel::<ConnEvent>(256);
        let (cmd_tx, cmd_rx) = conn::conn_channel();

        // ── spawn connection task ──────────────────────────────────────
        // Gateway JWT auth: needs the enroll-provided api_token + manager base.
        // Older credentials lack them — connect tokenless (degraded-not-broken;
        // re-enroll to enable when the gateway enforces JWTs).
        let token_source = match (creds_api_token.clone(), creds_manager_url.clone()) {
            (Some(api_token), Some(manager_base)) => Some(
                crate::gateway_token::GatewayTokenSource::new(manager_base, api_token),
            ),
            _ => {
                tracing::warn!(
                    "No api_token/manager_api_url in credentials — gateway connect will be tokenless (re-enroll to enable JWT auth)"
                );
                None
            }
        };

        let conn = Connection::new(
            config.manager_url.clone(),
            agent_id,
            keypair.clone(),
            Duration::from_secs(config.reconnect_delay_secs),
            token_source,
            event_tx,
            cmd_rx,
        );

        let conn_handle = tokio::spawn(async move {
            if let Err(e) = conn.run().await {
                tracing::error!("Connection task exited with error: {e}");
            }
        });

        let shell_idle = config.shell_idle_timeout_secs;
        let shell_mgr = Arc::new(shell::ShellManager::new(cmd_tx.clone(), shell_idle));

        // VictoriaMetrics client (optional)
        let vm_hostname = gethostname::gethostname().to_string_lossy().to_string();
        let vm_token = crate::enroll::resolve_vm_token(
            creds_vm_token,
            config.victoria_metrics_token.clone(),
        );
        let vm_client = config.victoria_metrics_url.as_ref().map(|url| {
            tracing::info!("VictoriaMetrics push enabled: {url}");
            VictoriaClient::new(url.clone(), vm_token.clone())
        });
        let metrics_builder = MetricsBuilder::new(
            vm_hostname,
            agent_id.to_string(),
            config.tags.clone(),
        );

        // Monitoring-check scheduler — independent of the WS connection.
        // Requires enroll-provided api_token + manager_api_url + a metrics target.
        // Capture presence before the `if let` moves the Options, so the disabled
        // warn can name which prerequisite is missing.
        let has_api_token = creds_api_token.is_some();
        let has_manager_url = creds_manager_url.is_some();
        let has_metrics_target = vm_client.is_some();
        if let (Some(api_token), Some(manager_base), Some(vm)) =
            (creds_api_token, creds_manager_url, vm_client.clone())
        {
            let scheduler = crate::checks::CheckScheduler::new(
                manager_base,
                api_token,
                vm,
                metrics_builder.clone(),
                config.check_poll_interval_secs,
                config.command_timeout_secs,
            );
            let sched_shutdown = shutdown_rx.clone();
            tokio::spawn(async move { scheduler.run(sched_shutdown).await });
            tracing::info!("monitoring check scheduler started");
        } else {
            tracing::warn!(
                api_token = has_api_token,
                manager_url = has_manager_url,
                metrics_target = has_metrics_target,
                "monitoring checks disabled — re-enroll (for api_token/manager_url) or set victoria_metrics_url to enable"
            );
        }

        // Pending-OS-update inventory — independent of the WS connection;
        // reports flow through the normal signed-message path via cmd_tx.
        let inv_interval = config.inventory_interval_secs;
        let inv = crate::inventory::InventoryScheduler::new(
            cmd_tx.clone(),
            inv_interval,
        );
        let inv_shutdown = shutdown_rx.clone();
        tokio::spawn(async move { inv.run(inv_shutdown).await });
        tracing::info!("inventory scheduler started");

        let mut nexus = Self {
            config,
            keypair,
            telemetry,
            manager_config: None,
            cmd_tx,
            event_rx,
            shell_manager: Some(shell_mgr),
            discovery: discovery::DiscoveryRunner::new(),
            shutdown_rx,
            vm_client,
            metrics_builder,
        };

        let result = nexus.event_loop().await;

        // ── graceful shutdown ─────────────────────────────────────────
        tracing::info!("Nexus shutting down…");
        let _ = nexus.cmd_tx.send(ConnCommand::Shutdown).await;

        match tokio::time::timeout(Duration::from_secs(10), conn_handle).await {
            Ok(Ok(())) => tracing::info!("Connection task exited cleanly"),
            Ok(Err(je)) => tracing::warn!("Connection task panicked: {je}"),
            Err(_) => tracing::warn!("Connection task did not exit within 10 s"),
        }

        result
    }

    // ── event loop ────────────────────────────────────────────────────
    async fn event_loop(&mut self) -> Result<()> {
        let snapshot_dur = Duration::from_secs(self.snapshot_interval());
        let live_dur = Duration::from_secs(self.live_interval());

        let mut snapshot_timer = tokio::time::interval(snapshot_dur);
        let mut live_timer = tokio::time::interval(live_dur);

        // Suppress the first immediate tick so timers start from "now + interval".
        snapshot_timer.tick().await;
        live_timer.tick().await;

        let mut shell_reap_interval = tokio::time::interval(Duration::from_secs(30));

        loop {
            tokio::select! {
                // Full telemetry snapshot (default every 60 s)
                _ = snapshot_timer.tick() => {
                    let snap = self.telemetry.collect_snapshot();
                    let msg = Message::new(
                        MessageType::TelemetrySnapshot,
                        serde_json::to_value(&snap).unwrap_or_default(),
                    );
                    let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;

                    // Push to VictoriaMetrics if configured
                    if let Some(ref vm) = self.vm_client {
                        let text = self.metrics_builder.build_snapshot(&snap);
                        let vm = vm.clone();
                        tokio::spawn(async move { vm.push(&text).await });
                    }
                }

                // Lightweight live telemetry (default every 1 s)
                _ = live_timer.tick() => {
                    let live = self.telemetry.collect_live();
                    let msg = Message::new(
                        MessageType::TelemetryLive,
                        serde_json::to_value(&live).unwrap_or_default(),
                    );
                    let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;

                    // Push to VictoriaMetrics if configured
                    if let Some(ref vm) = self.vm_client {
                        let text = self.metrics_builder.build_live(&live);
                        let vm = vm.clone();
                        tokio::spawn(async move { vm.push(&text).await });
                    }
                }

                // Shell idle session reaper (every 30 s)
                _ = shell_reap_interval.tick() => {
                    if let Some(ref mgr) = self.shell_manager {
                        let idle_sessions = mgr.reap_idle();
                        for session_id in idle_sessions {
                            tracing::info!("Reaping idle shell session {session_id}");
                            let payload = crate::protocol::ShellClosedPayload {
                                session_id,
                                exit_code: -1,
                            };
                            let msg = Message::new(
                                MessageType::ShellClosed,
                                serde_json::to_value(&payload).unwrap_or_default(),
                            );
                            let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;
                        }
                    }
                }

                // Inbound events from the connection module
                event = self.event_rx.recv() => {
                    match event {
                        Some(evt) => {
                            if !self.dispatch(evt).await {
                                break;
                            }
                        }
                        None => {
                            tracing::error!("Event channel closed — exiting");
                            break;
                        }
                    }
                }

                // External shutdown signal (SIGTERM / SIGINT)
                _ = self.shutdown_rx.changed() => {
                    tracing::info!("Shutdown signal received, draining...");
                    break;
                }
            }
        }

        Ok(())
    }

    // ── event dispatch ────────────────────────────────────────────────
    /// Returns `false` when the event loop should exit.
    async fn dispatch(&mut self, event: ConnEvent) -> bool {
        match event {
            ConnEvent::CommandRequest(msg) => {
                self.handle_command_request(msg).await;
                true
            }
            ConnEvent::TaskRequest(msg) => {
                self.handle_task_request(msg).await;
                true
            }
            ConnEvent::SessionConfig(manager_config) => {
                tracing::info!(
                    "Manager config applied: telemetry={}s live={}s cmd_timeout={}s allowlist={} blocklist={}",
                    manager_config.telemetry_interval_secs,
                    manager_config.live_interval_secs,
                    manager_config.command_timeout_secs,
                    manager_config.allowlist_patterns.len(),
                    manager_config.blocklist_patterns.len(),
                );
                self.manager_config = Some(manager_config);
                true
            }
            ConnEvent::Connected => {
                tracing::info!("Agent connected to manager");
                true
            }
            ConnEvent::Disconnected => {
                tracing::warn!("Agent disconnected from manager");
                self.telemetry
                    .reconnect_count
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            ConnEvent::Fatal(e) => {
                tracing::error!("Fatal connection error: {e}");
                false
            }
            ConnEvent::ShellOpen(msg) => {
                self.handle_shell_open(msg).await;
                true
            }
            ConnEvent::ShellInput(msg) => {
                self.handle_shell_input(msg);
                true
            }
            ConnEvent::ShellResize(msg) => {
                self.handle_shell_resize(msg);
                true
            }
            ConnEvent::ShellClose(msg) => {
                self.handle_shell_close(msg).await;
                true
            }
            ConnEvent::DiscoveryScan(_msg) => {
                self.handle_discovery_scan().await;
                true
            }
        }
    }

    // ── command handling ──────────────────────────────────────────────
    async fn handle_command_request(&self, msg: Message) {
        let payload: crate::protocol::CommandRequestPayload = match msg.payload_as() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("Failed to parse CommandRequest payload: {e}");
                return;
            }
        };

        // Enforce allowlist / blocklist
        if let Err(e) = self.check_command_allowed(&payload.command) {
            tracing::warn!("Command rejected: {e}");
            let result = crate::protocol::CommandResultPayload {
                command_id: payload.command_id,
                exit_code: -1,
                stdout: String::new(),
                stderr: e.to_string(),
                duration_ms: 0,
                status: crate::protocol::CommandStatus::Rejected,
            };
            let response = Message::new(
                MessageType::CommandResult,
                serde_json::to_value(&result).unwrap_or_default(),
            );
            let _ = self.cmd_tx.send(ConnCommand::Send(response)).await;
            return;
        }

        let timeout_secs = if payload.timeout_secs > 0 {
            payload.timeout_secs
        } else {
            self.manager_config
                .as_ref()
                .map(|mc| mc.command_timeout_secs)
                .unwrap_or(self.config.command_timeout_secs)
        };

        let cmd_tx = self.cmd_tx.clone();
        tokio::spawn(async move {
            let mut result =
                exec::execute_command(&payload.command, timeout_secs, &payload.env).await;
            // exec mints its own uuid — the manager correlates results by the
            // REQUEST's command_id. Without this, every result echoes a fresh
            // id and the manager rejects it ("command not owned by agent").
            // The task path already does this (exec.rs result_map handling).
            result.command_id = payload.command_id;
            let response = Message::new(
                MessageType::CommandResult,
                serde_json::to_value(&result).unwrap_or_default(),
            );
            let _ = cmd_tx.send(ConnCommand::Send(response)).await;
        });
    }

    // ── task handling ─────────────────────────────────────────────────
    async fn handle_task_request(&self, msg: Message) {
        let payload: crate::protocol::TaskRequestPayload = match msg.payload_as() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("Failed to parse TaskRequest payload: {e}");
                return;
            }
        };

        // Reject the entire task if any command is disallowed
        for cmd in &payload.commands {
            if let Err(e) = self.check_command_allowed(&cmd.command) {
                tracing::warn!("Task rejected: {e}");
                let mut results = std::collections::HashMap::new();
                results.insert(
                    cmd.command_id.to_string(),
                    crate::protocol::CommandStatus::Rejected,
                );
                let complete = crate::protocol::TaskCompletePayload {
                    task_id: payload.task_id,
                    status: crate::protocol::TaskStatus::PartialFailure,
                    results,
                };
                let response = Message::new(
                    MessageType::TaskComplete,
                    serde_json::to_value(&complete).unwrap_or_default(),
                );
                let _ = self.cmd_tx.send(ConnCommand::Send(response)).await;
                return;
            }
        }

        let cmd_tx = self.cmd_tx.clone();
        tokio::spawn(async move {
            let (results, complete) =
                exec::execute_task(&payload.commands, payload.stop_on_failure).await;

            // Emit each command result
            for result in results {
                let msg = Message::new(
                    MessageType::CommandResult,
                    serde_json::to_value(&result).unwrap_or_default(),
                );
                let _ = cmd_tx.send(ConnCommand::Send(msg)).await;
            }

            // Emit task completion
            let msg = Message::new(
                MessageType::TaskComplete,
                serde_json::to_value(&complete).unwrap_or_default(),
            );
            let _ = cmd_tx.send(ConnCommand::Send(msg)).await;
        });
    }

    // ── shell event handlers ─────────────────────────────────────────
    async fn handle_shell_open(&self, msg: Message) {
        let payload: crate::protocol::ShellOpenPayload = match msg.payload_as() {
            Ok(p) => p,
            Err(e) => {
                tracing::error!("Failed to parse ShellOpen: {e}");
                return;
            }
        };
        let session_id = payload.session_id;
        let shell_mgr = match &self.shell_manager {
            Some(m) => m.clone(),
            None => {
                tracing::error!("ShellManager not initialized");
                return;
            }
        };
        match shell_mgr.open(session_id, payload.cols, payload.rows, &payload.shell) {
            Ok(()) => {
                let response = crate::protocol::ShellOpenedPayload { session_id };
                let msg = Message::new(
                    MessageType::ShellOpened,
                    serde_json::to_value(&response).unwrap_or_default(),
                );
                let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;
            }
            Err(e) => {
                let error = crate::protocol::ShellErrorPayload {
                    session_id,
                    message: e.to_string(),
                };
                let msg = Message::new(
                    MessageType::ShellError,
                    serde_json::to_value(&error).unwrap_or_default(),
                );
                let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;
            }
        }
    }

    fn handle_shell_input(&self, msg: Message) {
        let shell_mgr = match &self.shell_manager {
            Some(m) => m.clone(),
            None => return,
        };
        if let Ok(payload) = msg.payload_as::<crate::protocol::ShellInputPayload>() {
            if let Err(e) = shell_mgr.send_input(payload.session_id, &payload.data) {
                tracing::warn!("Shell input error: {e}");
            }
        }
    }

    fn handle_shell_resize(&self, msg: Message) {
        let shell_mgr = match &self.shell_manager {
            Some(m) => m.clone(),
            None => return,
        };
        if let Ok(payload) = msg.payload_as::<crate::protocol::ShellResizePayload>() {
            if let Err(e) = shell_mgr.resize(payload.session_id, payload.cols, payload.rows) {
                tracing::warn!("Shell resize error: {e}");
            }
        }
    }

    async fn handle_shell_close(&self, msg: Message) {
        let shell_mgr = match &self.shell_manager {
            Some(m) => m.clone(),
            None => return,
        };
        if let Ok(payload) = msg.payload_as::<crate::protocol::ShellClosePayload>() {
            match shell_mgr.close(payload.session_id) {
                Ok(()) => {
                    let response = crate::protocol::ShellClosedPayload {
                        session_id: payload.session_id,
                        exit_code: 0,
                    };
                    let msg = Message::new(
                        MessageType::ShellClosed,
                        serde_json::to_value(&response).unwrap_or_default(),
                    );
                    let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;
                }
                Err(e) => {
                    tracing::warn!("Shell close error: {e}");
                }
            }
        }
    }

    async fn handle_discovery_scan(&self) {
        tracing::info!("Running discovery scan...");
        let result = match self.discovery.scan() {
            Ok(r) => r,
            Err(e) => {
                tracing::error!("Discovery scan failed: {e}");
                return;
            }
        };
        let msg = Message::new(
            MessageType::DiscoveryResult,
            serde_json::to_value(&result).unwrap_or_default(),
        );
        let _ = self.cmd_tx.send(ConnCommand::Send(msg)).await;
        tracing::info!(
            "Discovery scan complete: {} connections, {} listening",
            result.connections.len(),
            result.listening.len()
        );
    }

    // ── helpers ───────────────────────────────────────────────────────
    fn check_command_allowed(&self, command: &str) -> Result<()> {
        let (allowlist, blocklist) = if let Some(mc) = &self.manager_config {
            (&mc.allowlist_patterns, &mc.blocklist_patterns)
        } else {
            (&self.config.allowlist_patterns, &self.config.blocklist_patterns)
        };
        exec::check_command_allowed(command, allowlist, blocklist)
    }

    fn snapshot_interval(&self) -> u64 {
        self.manager_config
            .as_ref()
            .map(|mc| mc.telemetry_interval_secs)
            .unwrap_or(self.config.telemetry_interval_secs)
    }

    fn live_interval(&self) -> u64 {
        self.manager_config
            .as_ref()
            .map(|mc| mc.live_interval_secs)
            .unwrap_or(self.config.live_interval_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_nexus_interval_defaults() {
        // Quick unit test for interval fallback logic.
        // We can't easily construct a full Nexus without channels,
        // but we can test the interval helper logic indirectly
        // by constructing a minimal config-based path.

        let config = AgentConfig::load(None).expect("default config");
        assert_eq!(config.telemetry_interval_secs, 60);
        assert_eq!(config.live_interval_secs, 1);
    }
}
