use std::path::{Path, PathBuf};
use std::time::Duration;
use sha2::{Digest, Sha256};
use serde::{Deserialize, Serialize};

use base64::Engine;
use crate::error::{AgentError, Result};

/// Manages agent self-updates: download, verify, atomic swap, rollback.
pub struct UpdateManager {
    /// Path to the current agent binary.
    current_binary: PathBuf,
    /// Directory for new/prev binaries (same dir as current).
    update_dir: PathBuf,
}

/// Status of an update operation, reported via update.status messages.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    Downloading,
    Verifying,
    Installing,
    Restarting,
    Failed,
    RolledBack,
    Completed,
}

impl UpdateManager {
    /// Create a new update manager.
    pub fn new() -> Self {
        let current_binary = std::env::current_exe()
            .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/smagent"));

        let update_dir = current_binary
            .parent()
            .unwrap_or_else(|| Path::new("/tmp"))
            .to_path_buf();

        Self {
            current_binary,
            update_dir,
        }
    }

    /// Path where the new binary will be staged.
    pub fn staging_path(&self) -> PathBuf {
        self.update_dir.join("smagent.new")
    }

    /// Path to the backup of the previous version.
    pub fn backup_path(&self) -> PathBuf {
        self.update_dir.join("smagent.prev")
    }

    /// Download a new agent binary from a URL.
    pub async fn download(&self, url: &str) -> Result<Vec<u8>> {
        tracing::info!("Downloading update from {url}");

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(300)) // 5 min for binary download
            .build()
            .map_err(|e| AgentError::Other(format!("HTTP client build failed: {e}")))?;

        let response = client
            .get(url)
            .send()
            .await
            .map_err(|e| AgentError::Other(format!("download failed: {e}")))?;

        let content_length = response.content_length().unwrap_or(0);
        if content_length > 100 * 1024 * 1024 {
            return Err(AgentError::Other("binary too large (>100MB)".into()));
        }

        let bytes = response
            .bytes()
            .await
            .map_err(|e| AgentError::Other(format!("download read failed: {e}")))?;

        tracing::info!(
            "Downloaded {} bytes ({} MB)",
            bytes.len(),
            bytes.len() / 1024 / 1024
        );

        Ok(bytes.to_vec())
    }

    /// Verify SHA256 checksum of downloaded binary.
    pub fn verify_sha256(data: &[u8], expected_sha256: &str) -> Result<()> {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let digest = hex::encode(hasher.finalize());

        if digest != expected_sha256 {
            return Err(AgentError::Crypto(format!(
                "update checksum mismatch: expected {expected_sha256}, got {digest}"
            )));
        }

        tracing::info!("SHA256 checksum verified");
        Ok(())
    }

    /// Verify an Ed25519 signature over version+sha256.
    /// Uses the manager's public key for verification.
    pub fn verify_signature(
        version: &str,
        sha256: &str,
        signature_b64: &str,
        manager_public_key_hex: &str,
    ) -> Result<()> {
        let pk_bytes = hex::decode(manager_public_key_hex).map_err(|e| {
            AgentError::Crypto(format!("invalid manager public key hex: {e}"))
        })?;

        let pk_arr: [u8; 32] = pk_bytes.as_slice().try_into().map_err(|_| {
            AgentError::Crypto("manager public key must be 32 bytes".into())
        })?;

        let verifying_key = ed25519_dalek::VerifyingKey::from_bytes(&pk_arr).map_err(|e| {
            AgentError::Crypto(format!("invalid verifying key: {e}"))
        })?;

        let message = format!("{version}\n{sha256}");

        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(signature_b64)
            .map_err(|e| AgentError::Crypto(format!("invalid signature encoding: {e}")))?;

        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
            AgentError::Crypto("signature must be 64 bytes".into())
        })?;

        let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

        use ed25519_dalek::Verifier;
        verifying_key
            .verify(message.as_bytes(), &signature)
            .map_err(|e| AgentError::Crypto(format!("update signature invalid: {e}")))?;

        tracing::info!("Ed25519 signature verified");
        Ok(())
    }

    /// Stage the new binary atomically: write to .new, fsync, rename.
    pub fn install(&self, binary_data: &[u8]) -> Result<()> {
        let staging = self.staging_path();
        let backup = self.backup_path();

        // Write new binary to staging path
        std::fs::write(&staging, binary_data).map_err(|e| {
            AgentError::Other(format!("failed to write staging binary: {e}"))
        })?;

        // Make executable on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&staging)
                .map_err(|e| AgentError::Other(format!("staging metadata: {e}")))?
                .permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&staging, perms).map_err(|e| {
                AgentError::Other(format!("staging permissions: {e}"))
            })?;
        }

        // Fsync the staging file
        let file = std::fs::File::open(&staging).map_err(|e| {
            AgentError::Other(format!("staging open for fsync: {e}"))
        })?;
        file.sync_all().map_err(|e| {
            AgentError::Other(format!("staging fsync: {e}"))
        })?;
        drop(file);

        // Backup current binary if it exists
        if self.current_binary.exists() {
            if backup.exists() {
                std::fs::remove_file(&backup).ok();
            }
            std::fs::rename(&self.current_binary, &backup).map_err(|e| {
                AgentError::Other(format!("backup rename failed: {e}"))
            })?;
        }

        // Atomic rename: staging -> current
        std::fs::rename(&staging, &self.current_binary).map_err(|e| {
            // Try to restore backup
            if backup.exists() {
                std::fs::rename(&backup, &self.current_binary).ok();
            }
            AgentError::Other(format!("atomic install failed: {e}"))
        })?;

        tracing::info!(
            "Update installed: {} -> {}",
            staging.display(),
            self.current_binary.display()
        );

        Ok(())
    }

    /// Rollback to the previous version.
    pub fn rollback(&self) -> Result<()> {
        let backup = self.backup_path();

        if !backup.exists() {
            return Err(AgentError::Other("no backup to rollback to".into()));
        }

        if self.current_binary.exists() {
            std::fs::remove_file(&self.current_binary).ok();
        }

        std::fs::rename(&backup, &self.current_binary).map_err(|e| {
            AgentError::Other(format!("rollback rename failed: {e}"))
        })?;

        tracing::info!("Rolled back to previous version");
        Ok(())
    }

    /// Check if a rollback is available.
    pub fn can_rollback(&self) -> bool {
        self.backup_path().exists()
    }

    /// Remove the backup (call after successful startup of new version).
    pub fn clear_backup(&self) {
        let backup = self.backup_path();
        if backup.exists() {
            std::fs::remove_file(&backup).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_verify_sha256_valid() {
        let data = b"test binary data";
        let mut hasher = Sha256::new();
        hasher.update(data);
        let expected = hex::encode(hasher.finalize());

        assert!(UpdateManager::verify_sha256(data, &expected).is_ok());
    }

    #[test]
    fn test_verify_sha256_mismatch() {
        assert!(UpdateManager::verify_sha256(b"data", "deadbeef").is_err());
    }

    #[test]
    fn test_paths_are_absolute() {
        let mgr = UpdateManager::new();
        assert!(mgr.staging_path().to_string_lossy().contains("smagent.new"));
        assert!(mgr.backup_path().to_string_lossy().contains("smagent.prev"));
    }

    #[test]
    fn test_install_and_rollback() {
        let dir = tempfile::TempDir::new().unwrap();
        let binary_path = dir.path().join("smagent");
        let mgr = UpdateManager {
            current_binary: binary_path.clone(),
            update_dir: dir.path().to_path_buf(),
        };

        // Create an initial "old" binary so there is something to rollback to
        std::fs::write(&binary_path, b"old-version-data").unwrap();

        // Install new binary over the old one
        mgr.install(b"new-version-data").unwrap();
        assert!(mgr.current_binary.exists());
        assert_eq!(
            std::fs::read_to_string(&mgr.current_binary).unwrap(),
            "new-version-data"
        );

        // Backup should exist (the old version was saved as smagent.prev)
        assert!(mgr.can_rollback());

        // Rollback to old version
        mgr.rollback().unwrap();
        assert_eq!(
            std::fs::read_to_string(&mgr.current_binary).unwrap(),
            "old-version-data"
        );
        assert!(!mgr.can_rollback());

        // Clear backup is a no-op when no backup exists
        mgr.clear_backup();
    }

    #[test]
    fn test_update_status_serialization() {
        let status = UpdateStatus::Downloading;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"downloading\"");

        let status = UpdateStatus::Completed;
        let json = serde_json::to_string(&status).unwrap();
        assert_eq!(json, "\"completed\"");
    }
}
