use crate::{
    crypto::{
        decrypt_with_aad, dek_aad, encrypt_with_aad, secret_value_aad, AppSecretBundle,
        EncryptedBlob, SymmetricKey,
    },
    provider::SecretProvider,
};
use async_trait::async_trait;
use ciborium::{from_reader, into_writer};
use common::{error::PlatformError, types::AppId};
use redb::{ReadableDatabase, ReadableTable};
use std::sync::Arc;
use storage::{tables::SECRETS, Store};
use tokio::sync::RwLock;

pub struct LocalSecretProvider {
    store: Store,
    kek: Arc<SymmetricKey>,
    /// In-memory cache of decrypted DEKs (keyed by app_id).
    dek_cache: Arc<RwLock<std::collections::HashMap<String, Arc<SymmetricKey>>>>,
}

impl LocalSecretProvider {
    pub fn new(store: Store, kek: SymmetricKey) -> Self {
        LocalSecretProvider {
            store,
            kek: Arc::new(kek),
            dek_cache: Default::default(),
        }
    }

    /// Evict one app's cached DEK, or clear the entire DEK cache (e.g. on KEK rotation).
    pub async fn invalidate_dek_cache(&self, app_id: Option<&AppId>) {
        let mut cache = self.dek_cache.write().await;
        match app_id {
            Some(id) => {
                cache.remove(&id.0);
            }
            None => cache.clear(),
        }
    }

    fn decode_bundle(bytes: &[u8]) -> Result<AppSecretBundle, PlatformError> {
        let mut slice = bytes;
        from_reader(&mut slice)
            .map_err(|e| PlatformError::storage(format!("failed to decode secret bundle: {e}")))
    }

    fn encode_bundle(bundle: &AppSecretBundle) -> Result<Vec<u8>, PlatformError> {
        let mut bytes = Vec::new();
        into_writer(bundle, &mut bytes)
            .map_err(|e| PlatformError::storage(format!("failed to encode secret bundle: {e}")))?;
        Ok(bytes)
    }

    fn decrypt_dek(
        &self,
        app_id: &AppId,
        encrypted_dek: &[u8],
    ) -> Result<Arc<SymmetricKey>, PlatformError> {
        let aad = dek_aad(&app_id.0);
        let decrypted = decrypt_with_aad(
            &self.kek,
            &EncryptedBlob(encrypted_dek.to_vec()),
            aad.as_bytes(),
        )?;
        if decrypted.len() != 32 {
            return Err(PlatformError::encryption(format!(
                "decrypted DEK for app '{}' had invalid length {}",
                app_id.0,
                decrypted.len()
            )));
        }
        let mut key_bytes = [0u8; 32];
        key_bytes.copy_from_slice(&decrypted);
        Ok(Arc::new(SymmetricKey::from_bytes(key_bytes)))
    }

    /// Decrypt or fetch from cache the DEK for an already-loaded bundle (no write side-effect).
    async fn get_cached_or_decrypt_dek(
        &self,
        app_id: &AppId,
        bundle: &AppSecretBundle,
    ) -> Result<Arc<SymmetricKey>, PlatformError> {
        {
            let cache = self.dek_cache.read().await;
            if let Some(key) = cache.get(&app_id.0) {
                return Ok(Arc::clone(key));
            }
        }

        let dek = self.decrypt_dek(app_id, &bundle.encrypted_dek)?;
        let mut cache = self.dek_cache.write().await;
        cache.insert(app_id.0.clone(), Arc::clone(&dek));
        Ok(dek)
    }

    fn load_bundle(&self, app_id: &AppId) -> Result<Option<AppSecretBundle>, PlatformError> {
        let tx = self
            .store
            .db()
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(SECRETS)
            .map_err(PlatformError::storage_source)?;
        let raw = table
            .get(app_id.0.as_str())
            .map_err(PlatformError::storage_source)?
            .map(|v| v.value().to_vec());
        match raw {
            Some(bytes) => Ok(Some(Self::decode_bundle(&bytes)?)),
            None => Ok(None),
        }
    }
}

#[async_trait]
impl SecretProvider for LocalSecretProvider {
    async fn get(&self, app_id: &AppId, key: &str) -> Result<String, PlatformError> {
        // Read-only: return AppNotFound without creating/persisting any bundle or DEK.
        let bundle = self
            .load_bundle(app_id)?
            .ok_or_else(|| PlatformError::AppNotFound(app_id.0.clone()))?;
        let encrypted_value = bundle.secrets.get(key).ok_or_else(|| {
            PlatformError::storage(format!("secret '{}' not found for app '{}'", key, app_id.0))
        })?;
        let dek = self.get_cached_or_decrypt_dek(app_id, &bundle).await?;
        let aad = secret_value_aad(&app_id.0, key);
        let plaintext = decrypt_with_aad(
            &dek,
            &EncryptedBlob(encrypted_value.clone()),
            aad.as_bytes(),
        )?;
        // Convert from Zeroizing<Vec<u8>> while ensuring the intermediate buffer is zeroized on drop.
        let s = std::str::from_utf8(&plaintext)
            .map_err(|e| PlatformError::encryption(e.to_string()))?
            .to_owned();
        Ok(s)
    }

    async fn set(&self, app_id: &AppId, key: &str, value: &str) -> Result<(), PlatformError> {
        // Perform read-modify-write atomically inside a single redb write transaction
        // so concurrent `set()` calls on the same app can never overwrite each other.
        let cached_dek = {
            let cache = self.dek_cache.read().await;
            cache.get(&app_id.0).cloned()
        };

        let val_aad = secret_value_aad(&app_id.0, key);
        let dek_context = dek_aad(&app_id.0);

        let dek_to_cache = self.store.update_secrets_atomic(app_id, |current_raw| {
            let (mut bundle, dek) = match current_raw {
                Some(bytes) => {
                    let bundle = Self::decode_bundle(&bytes)?;
                    let dek = match cached_dek {
                        Some(d) => d,
                        None => self.decrypt_dek(app_id, &bundle.encrypted_dek)?,
                    };
                    (bundle, dek)
                }
                None => {
                    let new_dek = Arc::new(SymmetricKey::generate());
                    let encrypted_dek =
                        encrypt_with_aad(&self.kek, new_dek.as_bytes(), dek_context.as_bytes())?;
                    let bundle = AppSecretBundle {
                        app_id: app_id.0.clone(),
                        encrypted_dek: encrypted_dek.0,
                        secrets: Default::default(),
                        version: 0,
                        updated_at: now_secs(),
                    };
                    (bundle, new_dek)
                }
            };

            let encrypted_value = encrypt_with_aad(&dek, value.as_bytes(), val_aad.as_bytes())?;
            bundle.secrets.insert(key.to_string(), encrypted_value.0);
            bundle.version += 1;
            bundle.updated_at = now_secs();

            let encoded = Self::encode_bundle(&bundle)?;
            Ok((encoded, dek))
        })?;

        let mut cache = self.dek_cache.write().await;
        cache.insert(app_id.0.clone(), dek_to_cache);
        Ok(())
    }

    async fn delete(&self, app_id: &AppId, key: &str) -> Result<(), PlatformError> {
        // Atomic read-modify-write inside a single redb write transaction.
        let became_empty = self.store.update_secrets_atomic(app_id, |current_raw| {
            let raw = current_raw.ok_or_else(|| PlatformError::AppNotFound(app_id.0.clone()))?;
            let mut bundle = Self::decode_bundle(&raw)?;
            if bundle.secrets.remove(key).is_none() {
                // Unchanged — re-encode existing bytes without bumping version
                return Ok((raw, bundle.secrets.is_empty()));
            }
            bundle.version += 1;
            bundle.updated_at = now_secs();
            let empty = bundle.secrets.is_empty();
            let encoded = Self::encode_bundle(&bundle)?;
            Ok((encoded, empty))
        })?;

        if became_empty {
            self.invalidate_dek_cache(Some(app_id)).await;
        }
        Ok(())
    }

    async fn list_keys(&self, app_id: &AppId) -> Result<Vec<String>, PlatformError> {
        Ok(self
            .load_bundle(app_id)?
            .map(|b| b.secrets.keys().cloned().collect())
            .unwrap_or_default())
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::AppId;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn temp_store() -> Store {
        let idx = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path =
            std::env::temp_dir().join(format!("secrets_test_db_{}_{}", std::process::id(), idx));
        let _ = std::fs::remove_dir_all(&path);
        let _ = std::fs::remove_file(&path);
        Store::open(&path).unwrap()
    }

    #[tokio::test]
    async fn test_local_provider_lifecycle() {
        let store = temp_store();
        let kek = SymmetricKey::generate();
        let provider = LocalSecretProvider::new(store, kek);
        let app = AppId::new("myapp", "v1");

        // Getting from unknown app returns AppNotFound without creating a bundle
        assert!(provider.get(&app, "MISSING").await.is_err());
        assert!(provider.load_bundle(&app).unwrap().is_none());

        provider.set(&app, "DB_PASS", "s3cr3t").await.unwrap();
        assert_eq!(provider.get(&app, "DB_PASS").await.unwrap(), "s3cr3t");

        let mut keys = provider.list_keys(&app).await.unwrap();
        keys.sort();
        assert_eq!(keys, vec!["DB_PASS"]);

        provider.delete(&app, "DB_PASS").await.unwrap();
        assert!(provider.get(&app, "DB_PASS").await.is_err());
        assert!(provider.list_keys(&app).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_concurrent_set_preserves_all_secrets() {
        let store = temp_store();
        let kek = SymmetricKey::generate();
        let provider = Arc::new(LocalSecretProvider::new(store, kek));
        let app = AppId::new("concurrent-app", "v1");

        let mut handles = Vec::new();
        for i in 0..16 {
            let p = Arc::clone(&provider);
            let a = app.clone();
            handles.push(tokio::spawn(async move {
                p.set(&a, &format!("KEY_{i}"), &format!("VAL_{i}"))
                    .await
                    .unwrap();
            }));
        }
        for h in handles {
            h.await.unwrap();
        }

        for i in 0..16 {
            assert_eq!(
                provider.get(&app, &format!("KEY_{i}")).await.unwrap(),
                format!("VAL_{i}")
            );
        }
    }

    #[tokio::test]
    async fn test_dek_cache_invalidation() {
        let store = temp_store();
        let kek = SymmetricKey::generate();
        let provider = LocalSecretProvider::new(store, kek);
        let app = AppId::new("cache-app", "v1");

        provider.set(&app, "K", "V").await.unwrap();
        assert!(provider.dek_cache.read().await.contains_key(&app.0));
        provider.invalidate_dek_cache(Some(&app)).await;
        assert!(!provider.dek_cache.read().await.contains_key(&app.0));
        // Still decrypts cleanly from store
        assert_eq!(provider.get(&app, "K").await.unwrap(), "V");
    }
}
