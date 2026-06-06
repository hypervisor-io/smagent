use std::time::Duration;
use sha2::{Digest, Sha256};
use tokio::process::Command as TokioCommand;
use tokio::time::timeout;

use crate::error::{AgentError, Result};
use crate::protocol::{CommandResultPayload, CommandStatus};

/// Executes scripts downloaded from the manager with validation and sandboxing.
pub struct ScriptRunner;

impl ScriptRunner {
    /// Verify a SHA256 checksum against raw bytes.
    pub fn verify_checksum(data: &[u8], expected_sha256: &str) -> Result<()> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = hex::encode(hasher.finalize());

        if digest != expected_sha256 {
            return Err(AgentError::Exec(format!(
                "checksum mismatch: expected {expected_sha256}, got {digest}"
            )));
        }

        Ok(())
    }

    /// Execute a script in an isolated temp directory.
    /// Detects interpreter from shebang or falls back to bash.
    pub async fn execute(
        script_content: &str,
        timeout_secs: u64,
        env: &std::collections::HashMap<String, String>,
    ) -> CommandResultPayload {
        let start = std::time::Instant::now();
        let command_id = uuid::Uuid::now_v7();

        // Create isolated temp directory
        let tmp_dir = match tempfile::TempDir::new() {
            Ok(d) => d,
            Err(e) => {
                return CommandResultPayload {
                    command_id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("failed to create temp dir: {e}"),
                    duration_ms: 0,
                    status: CommandStatus::Failed,
                };
            }
        };

        let script_path = tmp_dir.path().join("script");

        // Write script to file
        if let Err(e) = std::fs::write(&script_path, script_content) {
            return CommandResultPayload {
                command_id,
                exit_code: -1,
                stdout: String::new(),
                stderr: format!("failed to write script: {e}"),
                duration_ms: 0,
                status: CommandStatus::Failed,
            };
        }

        // Make executable on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = std::fs::metadata(&script_path) {
                let mut perms = meta.permissions();
                perms.set_mode(0o700);
                let _ = std::fs::set_permissions(&script_path, perms);
            }
        }

        // Detect interpreter from shebang
        let interpreter = if script_content.starts_with("#!") {
            let first_line = script_content.lines().next().unwrap_or("");
            first_line.trim_start_matches("#!").trim()
        } else {
            "/bin/bash"
        };

        let mut cmd = TokioCommand::new(interpreter);
        cmd.arg(&script_path);
        cmd.current_dir(tmp_dir.path());

        for (key, value) in env {
            cmd.env(key, value);
        }

        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::piped());
        cmd.stderr(std::process::Stdio::piped());

        let output = match timeout(Duration::from_secs(timeout_secs), cmd.output()).await {
            Ok(Ok(o)) => o,
            Ok(Err(e)) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                return CommandResultPayload {
                    command_id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("script execution failed: {e}"),
                    duration_ms,
                    status: CommandStatus::Failed,
                };
            }
            Err(_) => {
                let duration_ms = start.elapsed().as_millis() as u64;
                return CommandResultPayload {
                    command_id,
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: format!("script timed out after {timeout_secs}s"),
                    duration_ms,
                    status: CommandStatus::Failed,
                };
            }
        };

        let duration_ms = start.elapsed().as_millis() as u64;
        let exit_code = output.status.code().unwrap_or(-1);
        let status = if exit_code == 0 {
            CommandStatus::Completed
        } else {
            CommandStatus::Failed
        };

        CommandResultPayload {
            command_id,
            exit_code,
            stdout: String::from_utf8_lossy(&output.stdout).to_string(),
            stderr: String::from_utf8_lossy(&output.stderr).to_string(),
            duration_ms,
            status,
        }
    }

    /// Download script from URL, verify checksum, return content.
    pub async fn download_and_verify(
        url: &str,
        expected_sha256: &str,
    ) -> Result<String> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| AgentError::Other(format!("HTTP client build failed: {e}")))?;

        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| AgentError::Other(format!("script download failed: {e}")))?;

        let bytes = response
            .bytes()
            .await
            .map_err(|e| AgentError::Other(format!("script read failed: {e}")))?;

        // Verify checksum
        Self::verify_checksum(&bytes, expected_sha256)?;

        String::from_utf8(bytes.to_vec())
            .map_err(|e| AgentError::Other(format!("script is not valid UTF-8: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_checksum_match() {
        let content = b"echo hello";
        let expected = {
            let mut hasher = Sha256::new();
            hasher.update(content);
            hex::encode(hasher.finalize())
        };
        assert!(ScriptRunner::verify_checksum(content, &expected).is_ok());
    }

    #[test]
    fn test_verify_checksum_mismatch() {
        assert!(ScriptRunner::verify_checksum(b"hello", "deadbeef").is_err());
    }

    #[tokio::test]
    async fn test_execute_echo_script() {
        let env = std::collections::HashMap::new();
        let result = ScriptRunner::execute("#!/bin/bash\necho hello-script", 5, &env).await;
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.contains("hello-script"));
    }

    #[tokio::test]
    async fn test_execute_failing_script() {
        let env = std::collections::HashMap::new();
        let result = ScriptRunner::execute("#!/bin/bash\nexit 99", 5, &env).await;
        assert_eq!(result.exit_code, 99);
    }
}
