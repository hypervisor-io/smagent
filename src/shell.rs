use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};

use portable_pty::{CommandBuilder, MasterPty, NativePtySystem, PtySize, PtySystem};
use tokio::sync::mpsc;
use uuid::Uuid;

use crate::conn::ConnCommand;
use crate::error::{AgentError, Result};
use crate::protocol::{
    Message, MessageType, ShellClosedPayload, ShellErrorPayload, ShellOutputPayload,
};

/// Manages interactive PTY-backed shell sessions.
///
/// Each session is identified by a UUID and consists of a spawned process,
/// a PTY master for I/O, and a background reader task that forwards output
/// to the connection's send channel.
pub struct ShellManager {
    sessions: Arc<Mutex<HashMap<Uuid, ShellHandle>>>,
    cmd_tx: mpsc::Sender<ConnCommand>,
    idle_timeout_secs: u64,
}

struct ShellHandle {
    kill_tx: tokio::sync::oneshot::Sender<()>,
    writer: Box<dyn Write + Send>,
    master: Box<dyn MasterPty + Send>,
    child_pid: u32,
    last_activity: Instant,
}

impl ShellManager {
    /// Create a new shell manager.
    ///
    /// * `cmd_tx` — channel to send output/closed/error messages to the manager connection.
    /// * `idle_timeout_secs` — sessions idle longer than this are reaped by `reap_idle()`.
    pub fn new(cmd_tx: mpsc::Sender<ConnCommand>, idle_timeout_secs: u64) -> Self {
        Self {
            sessions: Arc::new(Mutex::new(HashMap::new())),
            cmd_tx,
            idle_timeout_secs,
        }
    }

    /// Open a new shell session.
    ///
    /// Allocates a PTY, spawns the shell, starts a background reader task,
    /// and stores the session handle for later I/O.
    pub fn open(
        &self,
        session_id: Uuid,
        cols: u16,
        rows: u16,
        shell_path: &str,
    ) -> Result<()> {
        let pty_system = NativePtySystem::default();
        let pty_size = PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        };

        let pty_pair = pty_system
            .openpty(pty_size)
            .map_err(|e| AgentError::Exec(format!("failed to open PTY: {e}")))?;

        let cmd = CommandBuilder::new(shell_path);
        let child = pty_pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| AgentError::Exec(format!("failed to spawn shell: {e}")))?;

        let child_pid = child.process_id().unwrap_or(0);

        let reader = pty_pair
            .master
            .try_clone_reader()
            .map_err(|e| AgentError::Exec(format!("failed to clone PTY reader: {e}")))?;

        let writer: Box<dyn Write + Send> = pty_pair
            .master
            .take_writer()
            .map_err(|e| AgentError::Exec(format!("failed to take PTY writer: {e}")))?;

        let master: Box<dyn MasterPty + Send> = pty_pair.master;

        let (kill_tx, kill_rx) = tokio::sync::oneshot::channel::<()>();

        let sessions = self.sessions.clone();
        let cmd_tx = self.cmd_tx.clone();

        tokio::task::spawn_blocking(move || {
            Self::reader_loop(reader, kill_rx, session_id, sessions, cmd_tx);
        });

        let handle = ShellHandle {
            kill_tx,
            writer,
            master,
            child_pid,
            last_activity: Instant::now(),
        };

        self.sessions.lock().unwrap().insert(session_id, handle);

        Ok(())
    }

    /// Blocking loop that reads PTY output and sends it as messages.
    ///
    /// Runs inside `tokio::task::spawn_blocking`. Exits on EOF, read error,
    /// or kill signal. The `data` field of each `ShellOutputPayload` is the
    /// raw PTY bytes base64-encoded so that binary/multi-byte sequences and
    /// partial UTF-8 at buffer boundaries are transmitted without corruption.
    fn reader_loop(
        mut reader: Box<dyn Read + Send>,
        mut kill_rx: tokio::sync::oneshot::Receiver<()>,
        session_id: Uuid,
        sessions: Arc<Mutex<HashMap<Uuid, ShellHandle>>>,
        cmd_tx: mpsc::Sender<ConnCommand>,
    ) {
        let mut buf = [0u8; 4096];

        loop {
            // Check for kill signal before each read.
            if kill_rx.try_recv().is_ok() {
                tracing::debug!("Shell reader received kill signal, exiting");
                break;
            }

            match reader.read(&mut buf) {
                Ok(0) => {
                    tracing::debug!("Shell reader EOF, exiting");
                    break;
                }
                Ok(n) => {
                    let output_payload = ShellOutputPayload {
                        session_id,
                        data: BASE64.encode(&buf[..n]),
                    };
                    let msg = Message::new(
                        MessageType::ShellOutput,
                        serde_json::to_value(&output_payload).unwrap_or_default(),
                    );
                    if cmd_tx.try_send(ConnCommand::Send(msg)).is_err() {
                        tracing::warn!("Shell output channel full or closed, dropping data");
                        break;
                    }
                }
                Err(e) => {
                    tracing::error!("Shell read error: {e}");
                    // Notify the manager about the error.
                    let error_payload = ShellErrorPayload {
                        session_id,
                        message: format!("shell read error: {e}"),
                    };
                    let error_msg = Message::new(
                        MessageType::ShellError,
                        serde_json::to_value(&error_payload).unwrap_or_default(),
                    );
                    let _ = cmd_tx.try_send(ConnCommand::Send(error_msg));
                    break;
                }
            }
        }

        // Remove session from the map (no-op if already removed by close()).
        let mut sessions = sessions.lock().unwrap();
        sessions.remove(&session_id);

        // Send shell.closed notification.
        let closed_payload = ShellClosedPayload {
            session_id,
            exit_code: 0,
        };
        let msg = Message::new(
            MessageType::ShellClosed,
            serde_json::to_value(&closed_payload).unwrap_or_default(),
        );
        let _ = cmd_tx.try_send(ConnCommand::Send(msg));
    }

    /// Send input data (keystrokes) to a shell session.
    ///
    /// `data` must be the base64-encoded bytes to write into the PTY. The
    /// caller (browser) encodes keystrokes with `btoa(TextEncoder.encode(…))`
    /// so we decode before writing, matching the output direction.
    pub fn send_input(&self, session_id: Uuid, data: &str) -> Result<()> {
        // Decode first (fail fast, no lock held) so a malformed payload is
        // rejected before we even touch session state.
        let bytes = BASE64
            .decode(data)
            .map_err(|e| AgentError::Exec(format!("invalid base64 shell input: {e}")))?;

        let mut sessions = self.sessions.lock().unwrap();
        let handle = sessions.get_mut(&session_id).ok_or_else(|| {
            AgentError::Exec(format!("shell session not found: {session_id}"))
        })?;

        handle
            .writer
            .write_all(&bytes)
            .map_err(|e| AgentError::Exec(format!("failed to write to shell: {e}")))?;
        handle
            .writer
            .flush()
            .map_err(|e| AgentError::Exec(format!("failed to flush shell writer: {e}")))?;
        handle.last_activity = Instant::now();

        Ok(())
    }

    /// Resize a shell session's PTY.
    pub fn resize(&self, session_id: Uuid, cols: u16, rows: u16) -> Result<()> {
        let mut sessions = self.sessions.lock().unwrap();
        let handle = sessions.get_mut(&session_id).ok_or_else(|| {
            AgentError::Exec(format!("shell session not found: {session_id}"))
        })?;

        let new_size = PtySize {
            rows,
            cols,
            pixel_width: 0,
            pixel_height: 0,
        };

        handle
            .master
            .resize(new_size)
            .map_err(|e| AgentError::Exec(format!("PTY resize failed: {e}")))?;

        tracing::debug!("Shell resized: session={session_id} cols={cols} rows={rows}");

        Ok(())
    }

    /// Close a shell session.
    ///
    /// Removes the session from the map, signals the reader task,
    /// and escalates process termination (SIGHUP -> SIGTERM -> SIGKILL).
    pub fn close(&self, session_id: Uuid) -> Result<()> {
        let handle = self
            .sessions
            .lock()
            .unwrap()
            .remove(&session_id)
            .ok_or_else(|| {
                AgentError::Exec(format!("shell session not found: {session_id}"))
            })?;

        let _ = handle.kill_tx.send(());
        self.escalate_kill(handle.child_pid);

        Ok(())
    }

    /// Escalate process termination: SIGHUP, wait 2s, SIGTERM, wait 2s, SIGKILL.
    fn escalate_kill(&self, pid: u32) {
        if pid == 0 {
            return;
        }

        let pid_signed = pid as i32;

        // SIGHUP — ask politely
        unsafe {
            libc::kill(pid_signed, libc::SIGHUP);
        }
        std::thread::sleep(Duration::from_secs(2));

        // SIGTERM — ask firmly
        unsafe {
            libc::kill(pid_signed, libc::SIGTERM);
        }
        std::thread::sleep(Duration::from_secs(2));

        // SIGKILL — force
        unsafe {
            libc::kill(pid_signed, libc::SIGKILL);
        }
    }

    /// Reap sessions that have been idle longer than the configured timeout.
    ///
    /// Returns the list of reaped session UUIDs.
    pub fn reap_idle(&self) -> Vec<Uuid> {
        let now = Instant::now();
        let timeout = Duration::from_secs(self.idle_timeout_secs);

        let mut kill_list: Vec<(Uuid, u32)> = Vec::new();

        {
            let mut sessions = self.sessions.lock().unwrap();
            let mut keep = HashMap::with_capacity(sessions.len());

            for (id, handle) in sessions.drain() {
                if now.duration_since(handle.last_activity) >= timeout {
                    let _ = handle.kill_tx.send(());
                    kill_list.push((id, handle.child_pid));
                } else {
                    keep.insert(id, handle);
                }
            }

            *sessions = keep;
        }

        let reaped: Vec<Uuid> = kill_list.iter().map(|(id, _)| *id).collect();

        for (_, pid) in &kill_list {
            self.escalate_kill(*pid);
        }

        reaped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::mpsc;

    #[test]
    fn test_shell_manager_new() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        assert_eq!(sm.idle_timeout_secs, 300);
        assert!(sm.sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn test_reap_idle_empty() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        let reaped = sm.reap_idle();
        assert!(reaped.is_empty());
    }

    /// send_input with invalid base64 must fail before the session lookup.
    #[test]
    fn test_send_input_invalid_base64() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        let result = sm.send_input(Uuid::now_v7(), "not!!base64");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("invalid base64 shell input"), "unexpected error: {msg}");
    }

    /// send_input with valid base64 but a missing session returns a session-not-found error.
    #[test]
    fn test_send_input_no_session() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        // "hello" base64-encoded
        let valid_b64 = BASE64.encode(b"hello");
        let result = sm.send_input(Uuid::now_v7(), &valid_b64);
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("shell session not found"), "unexpected error: {msg}");
    }

    #[test]
    fn test_resize_no_session() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        let result = sm.resize(Uuid::now_v7(), 80, 24);
        assert!(result.is_err());
    }

    #[test]
    fn test_close_no_session() {
        let (tx, _rx) = mpsc::channel(256);
        let sm = ShellManager::new(tx, 300);
        let result = sm.close(Uuid::now_v7());
        assert!(result.is_err());
    }

    /// Sanity-check the base64 round-trip contract used on the wire.
    #[test]
    fn test_base64_roundtrip() {
        let original = b"\x1b[?2004h$ echo hi\r\n";
        let encoded = BASE64.encode(original);
        let decoded = BASE64.decode(&encoded).expect("decode failed");
        assert_eq!(decoded, original);
    }
}
