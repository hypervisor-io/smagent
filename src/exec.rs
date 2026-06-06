use std::collections::HashMap;
use std::io::Write;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;
use uuid::Uuid;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use flate2::write::GzEncoder;
use flate2::Compression;

use serde::Deserialize;

use crate::error::{AgentError, Result};
use crate::protocol::{
    ChunkStatus, CommandResultChunkPayload, CommandResultPayload, CommandStatus, SubCommand,
    TaskCompletePayload, TaskStatus,
};

/// Maximum result size before chunking is needed (512 KiB).
pub const CHUNK_THRESHOLD: usize = 512 * 1024;

/// Which interpreter runs a script body.
/// Doubles as the wire type for a monitoring check's `check_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Interpreter {
    Bash,
    #[serde(rename = "python")]
    Python3,
}

/// Execute a single bash command (back-compat wrapper over `execute_script`).
pub async fn execute_command(
    command: &str,
    timeout_secs: u64,
    env: &HashMap<String, String>,
) -> CommandResultPayload {
    execute_script(command, Interpreter::Bash, timeout_secs, env).await
}

/// Execute a script body with the chosen interpreter.
pub async fn execute_script(
    body: &str,
    interpreter: Interpreter,
    timeout_secs: u64,
    env: &HashMap<String, String>,
) -> CommandResultPayload {
    let start = std::time::Instant::now();
    let command_id = Uuid::now_v7();

    let result = run_script_inner(body, interpreter, timeout_secs, env).await;
    let duration_ms = start.elapsed().as_millis() as u64;

    match result {
        Ok(output) => {
            let status = if output.exit_code == 0 {
                CommandStatus::Completed
            } else {
                CommandStatus::Failed
            };
            CommandResultPayload {
                command_id,
                exit_code: output.exit_code,
                stdout: output.stdout,
                stderr: output.stderr,
                duration_ms,
                status,
            }
        }
        Err(e) => CommandResultPayload {
            command_id,
            exit_code: -1,
            stdout: String::new(),
            stderr: e.to_string(),
            duration_ms,
            status: CommandStatus::Failed,
        },
    }
}

struct CommandOutput {
    exit_code: i32,
    stdout: String,
    stderr: String,
}

async fn run_script_inner(
    body: &str,
    interpreter: Interpreter,
    timeout_secs: u64,
    env: &HashMap<String, String>,
) -> std::result::Result<CommandOutput, AgentError> {
    let tmp_dir = tempfile::TempDir::new().map_err(|e| {
        AgentError::Exec(format!("failed to create temp dir: {e}"))
    })?;

    let (filename, program, contents) = match interpreter {
        Interpreter::Bash => (
            "smagent-script.sh",
            "bash",
            format!("#!/usr/bin/env bash\nset -eo pipefail\n{body}\n"),
        ),
        Interpreter::Python3 => ("smagent-script.py", "python3", format!("{body}\n")),
    };

    let script_path = tmp_dir.path().join(filename);
    std::fs::write(&script_path, &contents).map_err(|e| {
        AgentError::Exec(format!("failed to write script: {e}"))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o700);
        std::fs::set_permissions(&script_path, perms)?;
    }

    let mut cmd = TokioCommand::new(program);
    cmd.arg(&script_path);

    for (key, value) in env {
        cmd.env(key, value);
    }

    cmd.stdin(Stdio::null());
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());

    let output_future = cmd.output();
    let output = timeout(Duration::from_secs(timeout_secs), output_future)
        .await
        .map_err(|_| AgentError::Timeout(timeout_secs))?
        .map_err(|e| AgentError::Exec(format!("failed to execute command: {e}")))?;

    Ok(CommandOutput {
        exit_code: output.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

/// Execute a multi-command task sequentially.
pub async fn execute_task(
    commands: &[SubCommand],
    stop_on_failure: bool,
) -> (Vec<CommandResultPayload>, TaskCompletePayload) {
    let task_id = Uuid::now_v7();
    let mut results = Vec::new();
    let mut result_map: HashMap<String, CommandStatus> = HashMap::new();
    let mut task_status = TaskStatus::Completed;

    for cmd in commands {
        let env = HashMap::new();
        let mut result = execute_command(&cmd.command, cmd.timeout_secs, &env).await;

        // Override with the manager-assigned command ID
        result.command_id = cmd.command_id;

        let cmd_status = result.status.clone();
        result_map.insert(cmd.command_id.to_string(), cmd_status.clone());
        results.push(result);

        if matches!(cmd_status, CommandStatus::Failed | CommandStatus::Timeout) && stop_on_failure {
            task_status = TaskStatus::PartialFailure;

            // Mark remaining commands as skipped
            for remaining in &commands[results.len()..] {
                result_map.insert(
                    remaining.command_id.to_string(),
                    CommandStatus::Failed,
                );
            }
            break;
        }
    }

    let complete = TaskCompletePayload {
        task_id,
        status: task_status,
        results: result_map,
    };

    (results, complete)
}

/// Check if a command is allowed based on allowlist and blocklist patterns.
pub fn check_command_allowed(
    command: &str,
    allowlist: &[String],
    blocklist: &[String],
) -> Result<()> {
    // If allowlist is populated, command must match at least one pattern
    if !allowlist.is_empty() {
        let allowed = allowlist.iter().any(|pattern| {
            regex::Regex::new(pattern)
                .map(|re| re.is_match(command))
                .unwrap_or(false)
        });
        if !allowed {
            return Err(AgentError::Exec(format!(
                "command not in allowlist: {command}"
            )));
        }
    }

    // Check blocklist
    for pattern in blocklist {
        let re = regex::Regex::new(pattern).map_err(|e| {
            AgentError::Exec(format!("invalid blocklist pattern '{pattern}': {e}"))
        })?;
        if re.is_match(command) {
            return Err(AgentError::Exec(format!(
                "command matches blocklist pattern '{pattern}': {command}"
            )));
        }
    }

    Ok(())
}

/// Determine if a result needs chunking (>512 KiB).
pub fn needs_chunking(stdout: &str, stderr: &str) -> bool {
    stdout.len() + stderr.len() > CHUNK_THRESHOLD
}

/// Split a large command result into gzip-compressed, base64-encoded chunks.
/// Returns an empty Vec if the result fits in a single message.
pub fn chunk_result(result: &CommandResultPayload) -> Vec<CommandResultChunkPayload> {
    // 1. Combine stdout + stderr
    let combined = format!("{}\n{}", result.stdout, result.stderr);

    // 2. If combined size <= CHUNK_THRESHOLD, return empty vec (no chunking needed)
    if combined.len() <= CHUNK_THRESHOLD {
        return vec![];
    }

    // 3. Gzip compress the combined output
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(combined.as_bytes()).unwrap();
    let compressed = encoder.finish().unwrap();

    // 4. Base64 encode
    let encoded = BASE64.encode(&compressed);

    // 5. Split into chunks (max ~32KB per chunk after base64)
    let chunk_data_size = 32 * 1024; // 32KB of base64 data per chunk

    let message_id = Uuid::now_v7().to_string();
    let bytes = encoded.as_bytes();
    let total = (bytes.len() + chunk_data_size - 1) / chunk_data_size;
    let chunk_count = total as u32;

    let mut chunks = Vec::with_capacity(total);

    for i in 0..total {
        let start = i * chunk_data_size;
        let end = std::cmp::min(start + chunk_data_size, bytes.len());
        let data = String::from_utf8_lossy(&bytes[start..end]).to_string();

        let status = if i == 0 {
            ChunkStatus::Start
        } else if i == total - 1 {
            ChunkStatus::End
        } else {
            ChunkStatus::Streaming
        };

        let chunk = CommandResultChunkPayload {
            command_id: result.command_id,
            message_id: message_id.clone(),
            chunk_index: i as u32,
            chunk_count,
            compression: Some("gzip".into()),
            data,
            status,
            exit_code: if i == total - 1 {
                Some(result.exit_code)
            } else {
                None
            },
            duration_ms: if i == total - 1 {
                Some(result.duration_ms)
            } else {
                None
            },
        };

        chunks.push(chunk);
    }

    chunks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_execute_simple_command() {
        let env = HashMap::new();
        let result = execute_command("echo hello", 5, &env).await;
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.contains("hello"));
        assert_eq!(result.status, CommandStatus::Completed);
    }

    #[tokio::test]
    async fn test_execute_failing_command() {
        let env = HashMap::new();
        let result = execute_command("exit 42", 5, &env).await;
        assert_eq!(result.exit_code, 42);
        assert_eq!(result.status, CommandStatus::Failed);
    }

    #[tokio::test]
    async fn test_execute_timeout() {
        let env = HashMap::new();
        let result = execute_command("sleep 10", 1, &env).await;
        assert!(matches!(result.status, CommandStatus::Failed));
        // Timeout produces error message in stderr
        assert!(!result.stderr.is_empty() || result.exit_code != 0);
    }

    #[tokio::test]
    async fn test_execute_task_success() {
        let commands = vec![
            SubCommand {
                command_id: Uuid::now_v7(),
                command: "echo first".into(),
                timeout_secs: 5,
            },
            SubCommand {
                command_id: Uuid::now_v7(),
                command: "echo second".into(),
                timeout_secs: 5,
            },
        ];
        let (results, complete) = execute_task(&commands, false).await;
        assert_eq!(results.len(), 2);
        assert_eq!(complete.status, TaskStatus::Completed);
    }

    #[tokio::test]
    async fn test_execute_task_stop_on_failure() {
        let cmd1_id = Uuid::now_v7();
        let cmd2_id = Uuid::now_v7();
        let commands = vec![
            SubCommand {
                command_id: cmd1_id,
                command: "exit 1".into(),
                timeout_secs: 5,
            },
            SubCommand {
                command_id: cmd2_id,
                command: "should-not-run".into(),
                timeout_secs: 5,
            },
        ];
        let (results, complete) = execute_task(&commands, true).await;
        assert_eq!(results.len(), 1); // Only first ran
        assert_eq!(complete.status, TaskStatus::PartialFailure);
    }

    #[test]
    fn test_allowlist_blocks_unmatched() {
        let result = check_command_allowed(
            "rm -rf /",
            &["^echo".into(), "^systemctl".into()],
            &[],
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_allowlist_allows_matched() {
        let result = check_command_allowed("echo hello", &["^echo".into()], &[]);
        assert!(result.is_ok());
    }

    #[test]
    fn test_blocklist_blocks_dangerous() {
        let result = check_command_allowed("rm -rf /", &[], &["^rm -rf /$".into()]);
        assert!(result.is_err());
    }

    #[test]
    fn test_empty_lists_allow_all() {
        let result = check_command_allowed("anything", &[], &[]);
        assert!(result.is_ok());
    }

    #[test]
    fn test_needs_chunking_false() {
        let small = "a".repeat(1024);
        assert!(!needs_chunking(&small, ""));
    }

    #[test]
    fn test_needs_chunking_true() {
        let large = "a".repeat(600 * 1024);
        assert!(needs_chunking(&large, ""));
    }

    #[test]
    fn test_chunk_result_small_output() {
        let result = CommandResultPayload {
            command_id: Uuid::now_v7(),
            exit_code: 0,
            stdout: "hello".into(),
            stderr: String::new(),
            duration_ms: 42,
            status: CommandStatus::Completed,
        };
        let chunks = chunk_result(&result);
        assert!(chunks.is_empty(), "small output should not be chunked");
    }

    #[test]
    fn test_chunk_result_large_output() {
        // Use pseudo-random data that doesn't compress well with gzip
        // to reliably produce multiple chunks
        let target_size = CHUNK_THRESHOLD + 65536;
        let mut large = String::with_capacity(target_size);
        let mut state: u64 = 42;
        while large.len() < target_size {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            // Map to printable ASCII range (33..=126)
            let ch = ((state >> 32) % 94 + 33) as u8 as char;
            large.push(ch);
        }
        let result = CommandResultPayload {
            command_id: Uuid::now_v7(),
            exit_code: 0,
            stdout: large,
            stderr: String::new(),
            duration_ms: 1234,
            status: CommandStatus::Completed,
        };
        let chunks = chunk_result(&result);
        assert!(!chunks.is_empty(), "large output should be chunked");
        assert!(chunks.len() > 1, "should produce multiple chunks");

        // First chunk is Start
        assert_eq!(chunks[0].status, ChunkStatus::Start);
        assert!(chunks[0].exit_code.is_none());
        assert!(chunks[0].duration_ms.is_none());

        // Last chunk is End
        let last = chunks.last().unwrap();
        assert_eq!(last.status, ChunkStatus::End);
        assert_eq!(last.exit_code, Some(0));
        assert_eq!(last.duration_ms, Some(1234));

        // All chunks share the same message_id and chunk_count
        for chunk in &chunks {
            assert_eq!(chunk.message_id, chunks[0].message_id);
            assert_eq!(chunk.chunk_count, chunks.len() as u32);
            assert_eq!(chunk.compression.as_deref(), Some("gzip"));
        }

        // Chunk indices are sequential
        for (i, chunk) in chunks.iter().enumerate() {
            assert_eq!(chunk.chunk_index, i as u32);
        }
    }

    #[test]
    fn test_chunk_result_compression_reduces_size() {
        // For highly repetitive data, compressed should be much smaller
        let large = "The quick brown fox jumps over the lazy dog. ".repeat(20_000);
        let result = CommandResultPayload {
            command_id: Uuid::now_v7(),
            exit_code: 1,
            stdout: large,
            stderr: String::new(),
            duration_ms: 500,
            status: CommandStatus::Failed,
        };
        let chunks = chunk_result(&result);
        assert!(!chunks.is_empty(), "should be chunked");

        // Verify we can reconstruct base64 and decompress
        let mut raw = String::new();
        for chunk in &chunks {
            raw.push_str(&chunk.data);
        }

        use base64::engine::general_purpose::STANDARD as B64;
        let compressed_bytes = B64.decode(&raw).expect("valid base64");
        use flate2::read::GzDecoder;
        use std::io::Read;
        let mut decoder = GzDecoder::new(&compressed_bytes[..]);
        let mut decompressed = String::new();
        decoder.read_to_string(&mut decompressed).expect("valid gzip");
        assert!(decompressed.contains("The quick brown fox"));
    }

    #[test]
    fn test_chunk_result_exit_code_only_in_last() {
        let large = "a".repeat(600 * 1024);
        let result = CommandResultPayload {
            command_id: Uuid::now_v7(),
            exit_code: 42,
            stdout: large,
            stderr: String::new(),
            duration_ms: 999,
            status: CommandStatus::Failed,
        };
        let chunks = chunk_result(&result);
        for (i, chunk) in chunks.iter().enumerate() {
            if i == chunks.len() - 1 {
                assert_eq!(chunk.exit_code, Some(42));
                assert_eq!(chunk.duration_ms, Some(999));
            } else {
                assert!(chunk.exit_code.is_none(), "non-final chunk has exit_code");
                assert!(chunk.duration_ms.is_none(), "non-final chunk has duration_ms");
            }
        }
    }

    #[tokio::test]
    async fn test_execute_script_bash() {
        let env = HashMap::new();
        let r = execute_script("echo bash-ok", Interpreter::Bash, 5, &env).await;
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.contains("bash-ok"));
    }

    #[tokio::test]
    async fn test_execute_script_python() {
        // Skip when python3 is unavailable (some CI images lack it).
        if std::process::Command::new("python3").arg("--version").output().is_err() {
            eprintln!("python3 not present — skipping");
            return;
        }
        let env = HashMap::new();
        let r = execute_script("print('py-ok')", Interpreter::Python3, 5, &env).await;
        assert_eq!(r.exit_code, 0);
        assert!(r.stdout.contains("py-ok"));
    }

    #[test]
    fn test_interpreter_deserializes_check_type() {
        assert_eq!(serde_json::from_str::<Interpreter>("\"bash\"").unwrap(), Interpreter::Bash);
        assert_eq!(serde_json::from_str::<Interpreter>("\"python\"").unwrap(), Interpreter::Python3);
    }
}
