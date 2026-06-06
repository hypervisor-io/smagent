use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Every message sent over the WebSocket carries this envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    /// UUIDv7, unique per message, time-ordered.
    pub id: Uuid,

    /// ISO 8601 with milliseconds. Messages older than 30s are rejected.
    pub ts: DateTime<Utc>,

    /// Dot-notation message type.
    #[serde(rename = "type")]
    pub msg_type: MessageType,

    /// Type-specific payload.
    pub payload: serde_json::Value,

    /// Ed25519 signature over canonical JSON of {id, ts, type, payload}.
    /// Set after serialization and signing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sig: Option<String>,
}

/// All recognized message types.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageType {
    // Session
    #[serde(rename = "session.hello")]
    SessionHello,
    #[serde(rename = "session.welcome")]
    SessionWelcome,
    #[serde(rename = "session.reject")]
    SessionReject,
    #[serde(rename = "session.goodbye")]
    SessionGoodbye,

    // Commands
    #[serde(rename = "command.request")]
    CommandRequest,
    #[serde(rename = "command.result")]
    CommandResult,
    #[serde(rename = "command.result.chunk")]
    CommandResultChunk,

    // Tasks
    #[serde(rename = "task.request")]
    TaskRequest,
    #[serde(rename = "task.complete")]
    TaskComplete,

    // Telemetry
    #[serde(rename = "telemetry.live")]
    TelemetryLive,
    #[serde(rename = "telemetry.snapshot")]
    TelemetrySnapshot,

    // Shell
    #[serde(rename = "shell.open")]
    ShellOpen,
    #[serde(rename = "shell.opened")]
    ShellOpened,
    #[serde(rename = "shell.input")]
    ShellInput,
    #[serde(rename = "shell.output")]
    ShellOutput,
    #[serde(rename = "shell.resize")]
    ShellResize,
    #[serde(rename = "shell.close")]
    ShellClose,
    #[serde(rename = "shell.closed")]
    ShellClosed,
    #[serde(rename = "shell.error")]
    ShellError,

    // Updates
    #[serde(rename = "update.available")]
    UpdateAvailable,
    #[serde(rename = "update.status")]
    UpdateStatus,

    // Discovery
    #[serde(rename = "discovery.scan")]
    DiscoveryScan,
    #[serde(rename = "discovery.result")]
    DiscoveryResult,

    // Inventory
    #[serde(rename = "inventory.report")]
    InventoryReport,

    // Heartbeat
    #[serde(rename = "heartbeat")]
    Heartbeat,
}

impl Message {
    /// Create a new unsigned message.
    pub fn new(msg_type: MessageType, payload: serde_json::Value) -> Self {
        Self {
            id: Uuid::now_v7(),
            ts: Utc::now(),
            msg_type,
            payload,
            sig: None,
        }
    }

    /// Serialize to canonical JSON for signing.
    /// Produces `{id, ts, type, payload}` without the `sig` field.
    pub fn canonical_json(&self) -> crate::Result<String> {
        #[derive(Serialize)]
        struct Canonical<'a> {
            id: &'a Uuid,
            ts: &'a DateTime<Utc>,
            #[serde(rename = "type")]
            msg_type: &'a MessageType,
            payload: &'a serde_json::Value,
        }

        let canonical = Canonical {
            id: &self.id,
            ts: &self.ts,
            msg_type: &self.msg_type,
            payload: &self.payload,
        };

        serde_json::to_string(&canonical).map_err(|e| {
            crate::AgentError::Protocol(format!("canonical serialization failed: {e}"))
        })
    }

    /// Attach a signature to this message.
    pub fn sign(&mut self, signature: String) {
        self.sig = Some(signature);
    }

    /// Parse a raw JSON string into a Message struct.
    pub fn from_json(json_str: &str) -> crate::Result<Self> {
        serde_json::from_str(json_str).map_err(|e| {
            crate::AgentError::Protocol(format!("message parse error: {e}"))
        })
    }

    /// Serialize to JSON string for transmission.
    pub fn to_json(&self) -> crate::Result<String> {
        serde_json::to_string(self).map_err(|e| {
            crate::AgentError::Protocol(format!("message serialize error: {e}"))
        })
    }

    /// Check if this message's timestamp is within the allowed window (30s).
    pub fn is_fresh(&self) -> bool {
        let age = Utc::now() - self.ts;
        let age_secs = age.num_seconds().unsigned_abs();
        age_secs <= 30
    }

    /// Extract a typed payload from this message.
    pub fn payload_as<T: for<'de> Deserialize<'de>>(&self) -> crate::Result<T> {
        serde_json::from_value(self.payload.clone()).map_err(|e| {
            crate::AgentError::Protocol(format!(
                "cannot deserialize payload as {}: {e}",
                std::any::type_name::<T>()
            ))
        })
    }
}

// --- Payload type definitions ---

/// session.hello payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionHelloPayload {
    pub agent_id: Uuid,
    pub version: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// session.welcome payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionWelcomePayload {
    pub config: ManagerConfig,
    pub manager_version: String,
}

/// Manager-provided agent configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManagerConfig {
    #[serde(default = "default_60")]
    pub telemetry_interval_secs: u64,
    #[serde(default = "default_1")]
    pub live_interval_secs: u64,
    #[serde(default = "default_300")]
    pub command_timeout_secs: u64,
    #[serde(default = "default_1800")]
    pub shell_idle_timeout_secs: u64,
    #[serde(default = "default_300")]
    pub update_check_interval_secs: u64,
    #[serde(default)]
    pub allowlist_patterns: Vec<String>,
    #[serde(default)]
    pub blocklist_patterns: Vec<String>,
}

fn default_1() -> u64 { 1 }
fn default_60() -> u64 { 60 }
fn default_300() -> u64 { 300 }
fn default_1800() -> u64 { 1800 }

/// session.reject payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRejectPayload {
    pub reason: String,
    pub message: String,
    pub reconnect_after_secs: Option<u64>,
}

/// command.request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRequestPayload {
    pub command_id: Uuid,
    pub command: String,
    #[serde(default = "default_300")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub sandbox: bool,
}

/// command.result payload — fits in a single message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResultPayload {
    pub command_id: Uuid,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    #[serde(default)]
    pub status: CommandStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum CommandStatus {
    #[default]
    Completed,
    Failed,
    Timeout,
    Rejected,
}

/// command.result.chunk payload — for large results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandResultChunkPayload {
    pub command_id: Uuid,
    pub message_id: String,
    pub chunk_index: u32,
    pub chunk_count: u32,
    #[serde(default)]
    pub compression: Option<String>,
    pub data: String,
    pub status: ChunkStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkStatus {
    Start,
    Streaming,
    End,
}

/// task.request payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskRequestPayload {
    pub task_id: Uuid,
    pub stop_on_failure: bool,
    pub commands: Vec<SubCommand>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubCommand {
    pub command_id: Uuid,
    pub command: String,
    #[serde(default = "default_300")]
    pub timeout_secs: u64,
}

/// task.complete payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCompletePayload {
    pub task_id: Uuid,
    pub status: TaskStatus,
    pub results: HashMap<String, CommandStatus>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Completed,
    PartialFailure,
    Cancelled,
}

/// telemetry.snapshot payload — comprehensive system metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshotPayload {
    pub timestamp: i64,
    pub system: SystemInfoPayload,
    pub cpu: CpuMetricsPayload,
    pub memory: MemoryMetricsPayload,
    pub disk: Vec<DiskMetricsPayload>,
    pub disk_io: HashMap<String, DiskIoMetricsPayload>,
    pub network: HashMap<String, NetworkMetricsPayload>,
    pub top_cpu: Vec<ProcessInfoPayload>,
    pub top_memory: Vec<ProcessInfoPayload>,
    pub agent_health: AgentHealthPayload,
}

/// telemetry.live payload — lightweight high-frequency data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryLivePayload {
    pub timestamp: i64,
    pub cpu_percent: f64,
    pub memory_percent: f64,
    /// Used memory in bytes — the manager's snapshot/KPI path wants bytes,
    /// not percent. serde default keeps old payloads deserializable.
    #[serde(default)]
    pub memory_used_bytes: u64,
    pub load_1m: f64,
    pub disk_used_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfoPayload {
    pub hostname: String,
    pub os_version: String,
    pub uptime_secs: u64,
    pub agent_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CpuMetricsPayload {
    pub percent: f64,
    pub load_1m: f64,
    pub load_5m: f64,
    pub load_15m: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MemoryMetricsPayload {
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    #[serde(default)]
    pub swap_total_bytes: u64,
    #[serde(default)]
    pub swap_used_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMetricsPayload {
    pub device: String,
    pub mountpoint: String,
    #[serde(default)]
    pub fstype: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
    pub free_bytes: u64,
    pub percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskIoMetricsPayload {
    pub reads_per_sec: f64,
    pub writes_per_sec: f64,
    pub read_kb_per_sec: f64,
    pub write_kb_per_sec: f64,
    #[serde(default)]
    pub read_await_ms: f64,
    #[serde(default)]
    pub write_await_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkMetricsPayload {
    pub bytes_sent: u64,
    pub bytes_recv: u64,
    pub packets_sent: u64,
    pub packets_recv: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessInfoPayload {
    pub pid: u32,
    pub name: String,
    pub cpu_percent: f64,
    pub memory_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentHealthPayload {
    pub rss_bytes: u64,
    pub event_loop_lag_ms: u64,
    pub reconnect_count: u32,
    pub uptime_secs: u64,
}

// --- Shell payloads ---

/// shell.open payload (Manager → Agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellOpenPayload {
    pub session_id: uuid::Uuid,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
    #[serde(default = "default_shell")]
    pub shell: String,
}

fn default_cols() -> u16 { 120 }
fn default_rows() -> u16 { 40 }
fn default_shell() -> String { "/bin/bash".into() }

/// shell.opened payload (Agent → Manager).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellOpenedPayload {
    pub session_id: uuid::Uuid,
}

/// shell.input payload (Manager → Agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellInputPayload {
    pub session_id: uuid::Uuid,
    pub data: String,
}

/// shell.output payload (Agent → Manager).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellOutputPayload {
    pub session_id: uuid::Uuid,
    pub data: String,
}

/// shell.resize payload (Manager → Agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellResizePayload {
    pub session_id: uuid::Uuid,
    pub cols: u16,
    pub rows: u16,
}

/// shell.close payload (Manager → Agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellClosePayload {
    pub session_id: uuid::Uuid,
}

/// shell.closed payload (Agent → Manager).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellClosedPayload {
    pub session_id: uuid::Uuid,
    pub exit_code: i32,
}

/// shell.error payload (Agent → Manager).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellErrorPayload {
    pub session_id: uuid::Uuid,
    pub message: String,
}

// --- Discovery payloads ---

/// discovery.scan payload (Manager → Agent).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryScanPayload {
    /// Optional subnet filter (e.g., "10.0.0.0/8").
    #[serde(default)]
    pub subnet: Option<String>,
}

/// discovery.result payload (Agent → Manager).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveryResultPayload {
    pub hostname: String,
    pub primary_ip: String,
    pub connections: Vec<ConnectionEntry>,
    pub listening: Vec<ListeningEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectionEntry {
    #[serde(rename = "type")]
    pub conn_type: String,
    pub status: String,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ListeningEntry {
    pub ip: String,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process_name: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_roundtrip() {
        let msg = Message::new(
            MessageType::CommandRequest,
            serde_json::json!({"command": "echo hi"}),
        );

        let json = msg.to_json().expect("serialize");
        let parsed = Message::from_json(&json).expect("deserialize");
        assert_eq!(parsed.msg_type, MessageType::CommandRequest);
    }

    #[test]
    fn test_canonical_json_excludes_sig() {
        let mut msg = Message::new(
            MessageType::Heartbeat,
            serde_json::json!({"timestamp": 123}),
        );
        msg.sign("fakesig".into());

        let canonical = msg.canonical_json().expect("canonical");
        assert!(!canonical.contains("\"sig\""));
        assert!(canonical.contains("\"id\""));
        assert!(canonical.contains("\"ts\""));
    }

    #[test]
    fn test_is_fresh() {
        let msg = Message::new(
            MessageType::Heartbeat,
            serde_json::json!({}),
        );
        assert!(msg.is_fresh());
    }

    #[test]
    fn test_is_not_fresh_after_31_seconds() {
        let mut msg = Message::new(
            MessageType::Heartbeat,
            serde_json::json!({}),
        );
        msg.ts = Utc::now() - chrono::Duration::seconds(31);
        assert!(!msg.is_fresh());
    }

    #[test]
    fn test_payload_deserialization() {
        let msg = Message::new(
            MessageType::CommandRequest,
            serde_json::to_value(CommandRequestPayload {
                command_id: Uuid::now_v7(),
                command: "ls".into(),
                timeout_secs: 60,
                env: HashMap::new(),
                sandbox: false,
            }).unwrap(),
        );

        let payload: CommandRequestPayload = msg.payload_as().expect("deserialize payload");
        assert_eq!(payload.command, "ls");
        assert_eq!(payload.timeout_secs, 60);
    }

    #[test]
    fn test_message_type_serde_dots() {
        // Verify dot-notation types survive round-trip
        let msg = Message::new(
            MessageType::SessionHello,
            serde_json::json!({"agent_id": "00000000-0000-0000-0000-000000000000"}),
        );
        let json = msg.to_json().unwrap();
        assert!(json.contains("\"session.hello\""));
    }

    #[test]
    fn test_inventory_report_serializes_to_dot_notation() {
        let msg = Message::new(
            MessageType::InventoryReport,
            serde_json::json!({"manager": "apt", "updates": []}),
        );
        let json = msg.to_json().unwrap();
        assert!(json.contains(r#""type":"inventory.report""#));
        let parsed = Message::from_json(&json).unwrap();
        assert_eq!(parsed.msg_type, MessageType::InventoryReport);
    }
}
