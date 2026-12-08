use aes_gcm::{
    aead::{Aead, Generate, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use common::error::PlatformError;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Magic prefix identifying AAD-authenticated v1 ciphertexts (`WCP1 || nonce(12) || ciphertext`).
const AAD_BLOB_MAGIC_V1: &[u8; 4] = b"WCP1";

/// Build the AAD binding a secret value to its `(app_id, key)`.
pub fn secret_value_aad(app_id: &str, key: &str) -> String {
    format!("wcp-secret-v1|{app_id}|{key}")
}

/// Build the AAD binding an encrypted DEK to its `app_id`.
pub fn dek_aad(app_id: &str) -> String {
    format!("wcp-dek-v1|{app_id}")
}

/// A symmetric key (e.g. DEK or KEK).
/// - Zeroized on drop to prevent memory scraping.
/// - Does not implement Debug or Serialize to prevent accidental leakage.
/// - Does not implement Clone; share via `Arc<SymmetricKey>` if needed.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SymmetricKey(pub [u8; 32]);

impl SymmetricKey {
    /// Generate a new random key using the operating system's CSPRNG.
    pub fn generate() -> Self {
        let key: [u8; 32] = rand::random();
        Self::from_bytes(key)
    }

    /// Load from raw bytes (e.g. from env or TPM).
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        SymmetricKey(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Encrypted blob: either legacy `nonce(12) || ciphertext` or v1 `WCP1(4) || nonce(12) || ciphertext`.
pub struct EncryptedBlob(pub Vec<u8>);

impl std::fmt::Debug for EncryptedBlob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("EncryptedBlob")
            .field(&format!("[{} bytes]", self.0.len()))
            .finish()
    }
}

/// Encrypt plaintext with AES-256-GCM (legacy unassociated format).
/// Nonce is prepended to the ciphertext.
pub fn encrypt(key: &SymmetricKey, plaintext: &[u8]) -> Result<EncryptedBlob, PlatformError> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| PlatformError::encryption(e.to_string()))?;
    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| PlatformError::encryption(e.to_string()))?;

    let mut blob = nonce.to_vec();
    blob.extend_from_slice(&ciphertext);
    Ok(EncryptedBlob(blob))
}

/// Decrypt a legacy EncryptedBlob (`nonce || ciphertext`).
pub fn decrypt(key: &SymmetricKey, blob: &EncryptedBlob) -> Result<Vec<u8>, PlatformError> {
    if blob.0.len() < 12 {
        return Err(PlatformError::encryption("blob too short"));
    }
    let (nonce_bytes, ciphertext) = blob.0.split_at(12);
    let nonce = Nonce::try_from(nonce_bytes)
        .map_err(|_| PlatformError::encryption("invalid nonce length"))?;
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| PlatformError::encryption(e.to_string()))?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|e| PlatformError::encryption(e.to_string()))
}

/// Encrypt plaintext with AES-256-GCM bound to Associated Authenticated Data (`aad`).
/// Format: `WCP1(4) || nonce(12) || ciphertext`.
pub fn encrypt_with_aad(
    key: &SymmetricKey,
    plaintext: &[u8],
    aad: &[u8],
) -> Result<EncryptedBlob, PlatformError> {
    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|e| PlatformError::encryption(e.to_string()))?;
    let nonce = Nonce::generate();
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|e| PlatformError::encryption(e.to_string()))?;

    let mut blob = Vec::with_capacity(AAD_BLOB_MAGIC_V1.len() + 12 + ciphertext.len());
    blob.extend_from_slice(AAD_BLOB_MAGIC_V1);
    blob.extend_from_slice(nonce.as_slice());
    blob.extend_from_slice(&ciphertext);
    Ok(EncryptedBlob(blob))
}

/// Decrypt an AAD-bound blob (`WCP1 || nonce || ciphertext`), returning a `Zeroizing<Vec<u8>>`.
///
/// For backward compatibility with existing redb bundles written prior to AAD binding,
/// blobs without the `WCP1` prefix fall back to legacy decryption. Blobs WITH the `WCP1`
/// prefix strictly require the matching `aad` and never fall back.
pub fn decrypt_with_aad(
    key: &SymmetricKey,
    blob: &EncryptedBlob,
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    if blob.0.starts_with(AAD_BLOB_MAGIC_V1) {
        if blob.0.len() < AAD_BLOB_MAGIC_V1.len() + 12 {
            return Err(PlatformError::encryption("AAD blob too short"));
        }
        let rest = &blob.0[AAD_BLOB_MAGIC_V1.len()..];
        let (nonce_bytes, ciphertext) = rest.split_at(12);
        let nonce = Nonce::try_from(nonce_bytes)
            .map_err(|_| PlatformError::encryption("invalid nonce length"))?;
        let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
            .map_err(|e| PlatformError::encryption(e.to_string()))?;
        let plaintext = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|e| PlatformError::encryption(e.to_string()))?;
        Ok(Zeroizing::new(plaintext))
    } else {
        decrypt(key, blob).map(Zeroizing::new)
    }
}

/// Per-app encrypted secret bundle stored in redb.
#[derive(Serialize, Deserialize)]
pub struct AppSecretBundle {
    pub app_id: String,
    /// The DEK encrypted with the node's KEK.
    pub encrypted_dek: Vec<u8>,
    /// Map of secret_key → value encrypted with the DEK.
    pub secrets: HashMap<String, Vec<u8>>,
    /// Monotonically increasing version for rotation tracking.
    pub version: u64,
    /// Unix timestamp of last update.
    pub updated_at: u64,
}

impl std::fmt::Debug for AppSecretBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppSecretBundle")
            .field("app_id", &self.app_id)
            .field("version", &self.version)
            .field(
                "encrypted_dek",
                &format!("[{} bytes]", self.encrypted_dek.len()),
            )
            .field("secrets", &format!("{{{} keys}}", self.secrets.len()))
            .field("updated_at", &self.updated_at)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_symmetric_key_generate() {
        let key1 = SymmetricKey::generate();
        let key2 = SymmetricKey::generate();
        assert_ne!(key1.as_bytes(), key2.as_bytes());
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key = SymmetricKey::generate();
        for i in 0..10 {
            let plaintext = format!("test_secret_data_{}", i).into_bytes();
            let encrypted = encrypt(&key, &plaintext).unwrap();
            assert!(encrypted.0.len() >= 13); // nonce is 12 + min ciphertext

            let decrypted = decrypt(&key, &encrypted).unwrap();
            assert_eq!(decrypted, plaintext);
        }
    }

    #[test]
    fn test_encrypt_decrypt_with_aad_rejects_swapped_context() {
        let key = SymmetricKey::generate();
        let aad_a = secret_value_aad("ns/app-a:v1", "DB_PASS");
        let aad_b = secret_value_aad("ns/app-b:v1", "DB_PASS");
        let aad_other_key = secret_value_aad("ns/app-a:v1", "API_KEY");

        let encrypted = encrypt_with_aad(&key, b"top-secret", aad_a.as_bytes()).unwrap();
        let decrypted = decrypt_with_aad(&key, &encrypted, aad_a.as_bytes()).unwrap();
        assert_eq!(&*decrypted, b"top-secret");

        // Swapping app_id or key name must fail authentication
        assert!(decrypt_with_aad(&key, &encrypted, aad_b.as_bytes()).is_err());
        assert!(decrypt_with_aad(&key, &encrypted, aad_other_key.as_bytes()).is_err());
    }

    #[test]
    fn test_decrypt_with_aad_supports_legacy_blobs() {
        let key = SymmetricKey::generate();
        let legacy = encrypt(&key, b"legacy-value").unwrap();
        let decrypted = decrypt_with_aad(&key, &legacy, b"wcp-secret-v1|app|key").unwrap();
        assert_eq!(&*decrypted, b"legacy-value");
    }

    #[test]
    fn test_decrypt_wrong_key() {
        let key1 = SymmetricKey::generate();
        let key2 = SymmetricKey::generate();

        let plaintext = b"super_secret_data";
        let encrypted = encrypt(&key1, plaintext).unwrap();

        let result = decrypt(&key2, &encrypted);
        assert!(result.is_err());
    }

    #[test]
    fn test_app_secret_bundle_debug_redacts_sensitive_fields() {
        let bundle = AppSecretBundle {
            app_id: "test-app".to_string(),
            encrypted_dek: vec![1u8; 48],
            secrets: {
                let mut map = HashMap::new();
                map.insert("DB_PASS".to_string(), vec![2u8; 64]);
                map.insert("API_KEY".to_string(), vec![3u8; 64]);
                map
            },
            version: 3,
            updated_at: 1712400000,
        };

        let debug_str = format!("{:?}", bundle);
        assert!(debug_str.contains("test-app"));
        assert!(debug_str.contains("version: 3"));
        assert!(debug_str.contains("[48 bytes]"));
        assert!(debug_str.contains("{2 keys}"));
        // Ensure raw bytes are NOT leaked
        assert!(!debug_str.contains("[1, 1, 1"));
        assert!(!debug_str.contains("[2, 2, 2"));
    }

    #[test]
    fn test_encrypted_blob_debug_redacts_content() {
        let blob = EncryptedBlob(vec![0xAA; 100]);
        let debug_str = format!("{:?}", blob);
        assert!(debug_str.contains("EncryptedBlob"));
        assert!(debug_str.contains("[100 bytes]"));
        assert!(!debug_str.contains("170"));
    }
}
