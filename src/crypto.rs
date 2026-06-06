use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use ed25519_dalek::{ed25519::signature::SignerMut, SigningKey, VerifyingKey, Signature, Verifier};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;

use crate::error::{AgentError, Result};

/// An Ed25519 keypair for the agent.
/// Note: NOT Clone — SigningKey does not implement Clone in ed25519-dalek 2.x.
/// Share via `Arc<Mutex<AgentKeypair>>` when multiple owners are needed.
pub struct AgentKeypair {
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
}

impl AgentKeypair {
    /// Generate a new random keypair.
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let mut sk_bytes = [0u8; 32];
        csprng.fill_bytes(&mut sk_bytes);
        let signing_key = SigningKey::from_bytes(&sk_bytes);
        let verifying_key = signing_key.verifying_key();
        Self { signing_key, verifying_key }
    }

    /// Sign a message and return the base64-encoded signature.
    pub fn sign(&mut self, message: &[u8]) -> String {
        let signature = self.signing_key.sign(message);
        BASE64.encode(signature.to_bytes())
    }

    /// Verify a signature against this keypair's public key.
    pub fn verify(&self, message: &[u8], signature_b64: &str) -> Result<()> {
        let sig_bytes = BASE64.decode(signature_b64).map_err(|e| {
            AgentError::Crypto(format!("invalid signature encoding: {e}"))
        })?;
        let sig_arr: [u8; 64] = sig_bytes.as_slice().try_into().map_err(|_| {
            AgentError::Crypto("signature must be 64 bytes".into())
        })?;
        let signature = Signature::from_bytes(&sig_arr);
        self.verifying_key.verify(message, &signature).map_err(|e| {
            AgentError::Crypto(format!("signature verification failed: {e}"))
        })
    }

    /// Serialize the keypair for encrypted storage (returns 32-byte seed).
    pub fn to_bytes(&self) -> Vec<u8> {
        self.signing_key.to_bytes().to_vec()
    }

    /// Deserialize a keypair from raw 32-byte seed.
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        let signing_key = SigningKey::from_bytes(bytes);
        let verifying_key = signing_key.verifying_key();
        Self { signing_key, verifying_key }
    }
}

/// A pinned CA certificate fingerprint (hex-encoded SHA256).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaFingerprint(String);

impl CaFingerprint {
    pub fn new(der_bytes: &[u8]) -> Self {
        let hash = Sha256::digest(der_bytes);
        Self(hex::encode(hash))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The agent's credentials, stored encrypted on disk.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentCredentials {
    /// Agent UUID assigned by manager.
    pub agent_id: uuid::Uuid,
    /// Manager-assigned session token (PASETO or opaque).
    pub session_token: String,
    /// The agent's Ed25519 secret key bytes (hex-encoded).
    pub secret_key_hex: String,
    /// The agent's Ed25519 public key bytes (hex-encoded).
    pub public_key_hex: String,
    /// Pinned CA certificate fingerprint for gateway TLS.
    pub ca_fingerprint: String,
    /// Gateway URL for connections.
    pub gateway_url: String,
    /// VictoriaMetrics (vmauth) push URL delivered at enroll time.
    /// Uses `#[serde(default)]` so existing encrypted credentials (without this field)
    /// still deserialize successfully.
    #[serde(default)]
    pub victoria_metrics_url: Option<String>,
    /// Per-org bearer token for vmauth metrics push, delivered at enroll time.
    #[serde(default)]
    pub victoria_metrics_token: Option<String>,
    /// Sanctum API token (ability `agent`) for agent → manager HTTP polling,
    /// delivered at enroll time. None = enrolled before M2a-2 (re-enroll to enable checks).
    #[serde(default)]
    pub api_token: Option<String>,
    /// HTTP base URL of the manager (the `--manager-url` used at enroll), for
    /// polling check definitions. None = enrolled before M2a-2.
    #[serde(default)]
    pub manager_api_url: Option<String>,
}

/// Encrypt credentials using the age encryption library.
/// Uses a passphrase derived from the machine identity for key derivation.
pub fn encrypt_credentials(
    credentials: &AgentCredentials,
    passphrase: &str,
) -> Result<String> {
    let plaintext = serde_json::to_string(credentials).map_err(|e| {
        AgentError::Crypto(format!("serialization failed: {e}"))
    })?;

    let encryptor = age::Encryptor::with_user_passphrase(
        age::secrecy::Secret::new(passphrase.to_owned()),
    );

    let mut encrypted = vec![];
    let mut writer = encryptor.wrap_output(&mut encrypted).map_err(|e| {
        AgentError::Crypto(format!("age encryption setup failed: {e}"))
    })?;
    std::io::Write::write_all(&mut writer, plaintext.as_bytes()).map_err(|e| {
        AgentError::Crypto(format!("age write failed: {e}"))
    })?;
    writer.finish().map_err(|e| {
        AgentError::Crypto(format!("age finish failed: {e}"))
    })?;

    Ok(BASE64.encode(&encrypted))
}

/// Decrypt credentials using the age encryption library.
pub fn decrypt_credentials(
    encrypted_b64: &str,
    passphrase: &str,
) -> Result<AgentCredentials> {
    let encrypted = BASE64.decode(encrypted_b64).map_err(|e| {
        AgentError::Crypto(format!("base64 decode failed: {e}"))
    })?;

    let decryptor = age::Decryptor::new(&encrypted[..]).map_err(|e| {
        AgentError::Crypto(format!("age decryptor setup failed: {e}"))
    })?;

    let mut plaintext = String::new();
    {
        use std::io::Read;
        let mut reader = match decryptor {
            age::Decryptor::Passphrase(d) => {
                d.decrypt(&age::secrecy::Secret::new(passphrase.to_owned()), None)
                    .map_err(|e| {
                        AgentError::Crypto(format!("age passphrase decrypt failed: {e}"))
                    })?
            }
            _ => return Err(AgentError::Crypto("unsupported age decryptor type".into())),
        };
        reader.read_to_string(&mut plaintext).map_err(|e| {
            AgentError::Crypto(format!("age read failed: {e}"))
        })?;
    }

    serde_json::from_str(&plaintext).map_err(|e| {
        AgentError::Crypto(format!("credential deserialization failed: {e}"))
    })
}

/// Load credentials from the encrypted file on disk.
pub fn load_credentials(
    path: &Path,
    passphrase: &str,
) -> Result<Option<AgentCredentials>> {
    if !path.exists() {
        return Ok(None);
    }

    let encrypted_b64 = std::fs::read_to_string(path).map_err(|e| {
        AgentError::Crypto(format!("cannot read credentials file: {e}"))
    })?;

    let creds = decrypt_credentials(&encrypted_b64, passphrase)?;
    Ok(Some(creds))
}

/// Save credentials to disk (encrypted, mode 0600).
pub fn save_credentials(
    path: &Path,
    credentials: &AgentCredentials,
    passphrase: &str,
) -> Result<()> {
    let encrypted = encrypt_credentials(credentials, passphrase)?;

    std::fs::write(path, &encrypted).map_err(|e| {
        AgentError::Crypto(format!("cannot write credentials file: {e}"))
    })?;

    // Set restrictive permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms)?;
    }

    Ok(())
}

/// Generate a machine-identity-derived passphrase for age encryption.
/// Uses /etc/machine-id on Linux combined with a fixed salt.
pub fn machine_passphrase() -> Result<String> {
    let machine_id = std::fs::read_to_string("/etc/machine-id")
        .or_else(|_| std::fs::read_to_string("/var/lib/dbus/machine-id"))
        .unwrap_or_else(|_| {
            // Fallback: hash the hostname
            let hostname = hostname::get()
                .unwrap_or_default()
                .to_string_lossy()
                .to_string();
            hostname
        })
        .trim()
        .to_string();

    // Derive a 256-bit key using SHA256
    let mut hasher = Sha256::new();
    hasher.update(b"servermanager.ai/age-passphrase/v1");
    hasher.update(machine_id.as_bytes());
    let digest = hasher.finalize();
    Ok(hex::encode(digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generate_sign_verify() {
        let mut kp = AgentKeypair::generate();
        let msg = b"test message";

        let sig = kp.sign(msg);
        assert!(!sig.is_empty());

        kp.verify(msg, &sig).expect("signature should verify");
    }

    #[test]
    fn test_keypair_tampered_message_fails() {
        let mut kp = AgentKeypair::generate();
        let sig = kp.sign(b"original");

        let result = kp.verify(b"tampered", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn test_keypair_wrong_key_fails() {
        let mut kp1 = AgentKeypair::generate();
        let kp2 = AgentKeypair::generate();
        let sig = kp1.sign(b"message");

        let result = kp2.verify(b"message", &sig);
        assert!(result.is_err());
    }

    #[test]
    fn test_keypair_roundtrip_bytes() {
        let mut kp = AgentKeypair::generate();
        let bytes: [u8; 32] = kp.to_bytes().try_into().unwrap();
        let restored = AgentKeypair::from_bytes(&bytes);

        let msg = b"test";
        let sig = kp.signing_key.sign(msg);
        restored.verifying_key.verify(msg, &sig).expect("should verify with restored key");
    }

    #[test]
    fn test_encrypt_decrypt_credentials() {
        let creds = AgentCredentials {
            agent_id: uuid::Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)),
            session_token: "test-token".into(),
            secret_key_hex: "abcd1234".repeat(4),
            public_key_hex: "ef567890".repeat(4),
            ca_fingerprint: "sha256:abcdef".into(),
            gateway_url: "wss://gateway.example.com".into(),
            victoria_metrics_url: None,
            victoria_metrics_token: None,
            api_token: Some("sanctum-tok".into()),
            manager_api_url: Some("https://mgr.example".into()),
        };

        let encrypted = encrypt_credentials(&creds, "test-passphrase")
            .expect("encryption should succeed");
        assert!(!encrypted.is_empty());

        let decrypted = decrypt_credentials(&encrypted, "test-passphrase")
            .expect("decryption should succeed");
        assert_eq!(decrypted.agent_id, creds.agent_id);
        assert_eq!(decrypted.session_token, creds.session_token);
        // New secret/routing fields survive the age encrypt → decrypt cycle.
        assert_eq!(decrypted.api_token.as_deref(), Some("sanctum-tok"));
        assert_eq!(decrypted.manager_api_url.as_deref(), Some("https://mgr.example"));
    }

    #[test]
    fn test_old_credentials_without_new_fields_decrypt() {
        // A credentials JSON written before M2a-2 (no api_token / manager_api_url)
        // must still decrypt thanks to #[serde(default)].
        let json = r#"{
            "agent_id":"018f6f3e-0000-7000-8000-000000000000",
            "session_token":"t","secret_key_hex":"00","public_key_hex":"01",
            "ca_fingerprint":"x","gateway_url":"wss://gw"
        }"#;
        let creds: AgentCredentials = serde_json::from_str(json).expect("old creds deserialize");
        assert!(creds.api_token.is_none());
        assert!(creds.manager_api_url.is_none());
        assert!(creds.victoria_metrics_token.is_none());
    }

    #[test]
    fn test_decrypt_wrong_passphrase_fails() {
        let creds = AgentCredentials {
            agent_id: uuid::Uuid::new_v7(uuid::Timestamp::now(uuid::NoContext)),
            session_token: "test".into(),
            secret_key_hex: "abcd".repeat(8),
            public_key_hex: "ef56".repeat(8),
            ca_fingerprint: "sha256:abc".into(),
            gateway_url: "wss://gw.example.com".into(),
            victoria_metrics_url: None,
            victoria_metrics_token: None,
            api_token: None,
            manager_api_url: None,
        };

        let encrypted = encrypt_credentials(&creds, "correct").unwrap();
        let result = decrypt_credentials(&encrypted, "wrong");
        assert!(result.is_err());
    }
}
