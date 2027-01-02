// crates/storage/src/artifact.rs
use crate::{
    tables::{ARTIFACTS, ARTIFACT_HASHES, RAW_WASM, SCHEMA_META},
    Store,
};
use common::{deploy::ArtifactVerificationRecord, error::PlatformError, types::AppId};
use redb::{ReadableDatabase, ReadableTable};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

const RAW_WASM_TS_PREFIX: &str = "_raw_wasm_ts:";

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn raw_wasm_ts_key(sha256: &str) -> String {
    format!("{RAW_WASM_TS_PREFIX}{sha256}")
}

fn version_sort_key(version_id: &str) -> (u8, Vec<u64>, &str) {
    let suffix = version_id.rsplit(':').next().unwrap_or(version_id);
    let trimmed = suffix.trim_start_matches('v');
    let parts: Option<Vec<u64>> = trimmed
        .split('.')
        .map(|part| part.parse::<u64>().ok())
        .collect();
    match parts {
        Some(nums) if !nums.is_empty() => (1, nums, suffix),
        // Keep non-numeric tags sorted lexicographically after numeric tags or
        // deterministically without collapsing all of them to 0.
        _ => (0, Vec::new(), suffix),
    }
}

impl Store {
    /// Publish all persisted deployment state and clear its undeploy fence in
    /// one transaction. Concurrent undeploy GC cannot observe a partial redeploy.
    pub fn persist_deployment(
        &self,
        id: &AppId,
        bytes: &[u8],
        config: &common::types::AppConfig,
        sha256: &str,
    ) -> Result<(), PlatformError> {
        if id != &config.id {
            return Err(PlatformError::ConfigValidation(
                "deployment identity differs from config identity".into(),
            ));
        }
        common::triggers::validate_app_config(config).map_err(PlatformError::ConfigValidation)?;
        let json = serde_json::to_string(config).map_err(PlatformError::storage_source)?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        tx.open_table(ARTIFACTS)
            .map_err(PlatformError::storage_source)?
            .insert(id.0.as_str(), bytes)
            .map_err(PlatformError::storage_source)?;
        tx.open_table(crate::tables::CONFIGS)
            .map_err(PlatformError::storage_source)?
            .insert(id.0.as_str(), json.as_str())
            .map_err(PlatformError::storage_source)?;
        tx.open_table(ARTIFACT_HASHES)
            .map_err(PlatformError::storage_source)?
            .insert(id.0.as_str(), sha256)
            .map_err(PlatformError::storage_source)?;
        tx.open_table(SCHEMA_META)
            .map_err(PlatformError::storage_source)?
            .remove(format!("_undeploy:{}", id.0).as_str())
            .map_err(PlatformError::storage_source)?;
        crate::deployment_history::record(&tx, config, sha256)?;
        tx.commit().map_err(PlatformError::storage_source)?;
        tracing::info!(app=%id.0,bytes=bytes.len(),"deployment state committed atomically");
        Ok(())
    }

    /// Persist a compiled Wasm artifact.
    /// `bytes` is the serialized Wasmtime Engine Artifact.
    pub fn store_artifact(&self, id: &AppId, bytes: &[u8]) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ARTIFACTS)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(id.0.as_str(), bytes)
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        tracing::info!(app = %id.0, bytes = bytes.len(), "artifact stored");
        Ok(())
    }

    /// Load a compiled artifact. Returns None if not yet compiled.
    pub fn load_artifact(&self, id: &AppId) -> Result<Option<Vec<u8>>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(ARTIFACTS)
            .map_err(PlatformError::storage_source)?;
        let result = table
            .get(id.0.as_str())
            .map_err(PlatformError::storage_source)?
            .map(|v| v.value().to_vec());
        Ok(result)
    }

    /// Check if an artifact exists without loading the bytes.
    pub fn artifact_exists(&self, id: &AppId) -> Result<bool, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(ARTIFACTS)
            .map_err(PlatformError::storage_source)?;
        let exists = table
            .get(id.0.as_str())
            .map_err(PlatformError::storage_source)?
            .is_some();
        Ok(exists)
    }

    /// Delete an artifact (e.g. when an app is undeployed).
    pub fn delete_artifact(&self, id: &AppId) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ARTIFACTS)
                .map_err(PlatformError::storage_source)?;
            table
                .remove(id.0.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Enforce max N versions atomically in a single write transaction.
    /// Deletes oldest non-active versions when exceeded.
    pub fn prune_old_versions(
        &self,
        app_name: &str,
        keep: usize,
        active_versions: &[&str],
    ) -> Result<(), PlatformError> {
        let prefix = format!("{app_name}:");
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ARTIFACTS)
                .map_err(PlatformError::storage_source)?;

            let end = format!("{app_name};");
            let mut versions = Vec::new();
            for entry in table
                .range(prefix.as_str()..end.as_str())
                .map_err(PlatformError::storage_source)?
            {
                let (key, _) = entry.map_err(PlatformError::storage_source)?;
                if key
                    .value()
                    .rsplit_once(':')
                    .is_some_and(|(owner, _)| owner == app_name)
                {
                    versions.push(key.value().to_owned());
                }
            }

            versions.sort_by(|a, b| version_sort_key(a).cmp(&version_sort_key(b)));
            for key in versions
                .into_iter()
                .rev()
                .skip(keep)
                .filter(|v| !active_versions.contains(&v.as_str()))
            {
                table
                    .remove(key.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    // ── Raw Wasm Storage ─────────────────────────────────────────────────────

    /// Save raw .wasm bytes (pre-compilation) keyed by SHA-256 and record its timestamp.
    pub fn save_raw_wasm(&self, sha256: &str, bytes: &[u8]) -> Result<(), PlatformError> {
        let now_secs = now_unix_secs().to_string();
        let ts_key = raw_wasm_ts_key(sha256);
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(RAW_WASM)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(sha256, bytes)
                .map_err(PlatformError::storage_source)?;
        }
        {
            let mut meta = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            meta.insert(ts_key.as_str(), now_secs.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Load raw .wasm bytes by SHA-256.
    pub fn load_raw_wasm(&self, sha256: &str) -> Result<Option<Vec<u8>>, PlatformError> {
        self.with_raw_wasm(sha256, |stored| stored.map(<[u8]>::to_vec))
    }

    /// Compare a verified download with the cached bytes in place.
    pub fn raw_wasm_matches(&self, sha256: &str, bytes: &[u8]) -> Result<bool, PlatformError> {
        self.with_raw_wasm(sha256, |stored| stored == Some(bytes))
    }

    /// Check if raw wasm exists without copying the bytes.
    pub fn raw_wasm_exists(&self, sha256: &str) -> Result<bool, PlatformError> {
        self.with_raw_wasm(sha256, |stored| stored.is_some())
    }

    fn with_raw_wasm<T>(
        &self,
        sha256: &str,
        inspect: impl FnOnce(Option<&[u8]>) -> T,
    ) -> Result<T, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(RAW_WASM)
            .map_err(PlatformError::storage_source)?;
        let stored = table.get(sha256).map_err(PlatformError::storage_source)?;
        Ok(inspect(stored.as_ref().map(|value| value.value())))
    }

    /// Delete raw wasm bytes and its timestamp metadata.
    pub fn delete_raw_wasm(&self, sha256: &str) -> Result<(), PlatformError> {
        let ts_key = raw_wasm_ts_key(sha256);
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(RAW_WASM)
                .map_err(PlatformError::storage_source)?;
            table
                .remove(sha256)
                .map_err(PlatformError::storage_source)?;
        }
        {
            let mut meta = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            meta.remove(ts_key.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    pub fn save_artifact_verification(
        &self,
        sha256: &str,
        record: &ArtifactVerificationRecord,
    ) -> Result<(), PlatformError> {
        let json = serde_json::to_string(record).map_err(|e| {
            PlatformError::storage_with_msg("failed to serialize artifact verification", e)
        })?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(crate::tables::ARTIFACT_VERIFICATIONS)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(sha256, json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(())
    }

    pub fn load_artifact_verification(
        &self,
        sha256: &str,
    ) -> Result<Option<ArtifactVerificationRecord>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(crate::tables::ARTIFACT_VERIFICATIONS)
            .map_err(PlatformError::storage_source)?;
        let raw = table
            .get(sha256)
            .map_err(PlatformError::storage_source)?
            .map(|value| value.value().to_string());
        match raw {
            Some(value) => serde_json::from_str(&value).map(Some).map_err(|e| {
                PlatformError::storage_with_msg("failed to deserialize artifact verification", e)
            }),
            None => Ok(None),
        }
    }

    /// Prune unreferenced raw wasm bytes older than `hours` in a single atomic write transaction.
    ///
    /// Raw wasm hashes still referenced by any entry in `ARTIFACT_HASHES` (active deployed apps)
    /// are always preserved so engine upgrades and peer bootstraps can recompile or serve them.
    /// Returns the number of entries deleted.
    pub fn prune_raw_wasm_older_than(&self, hours: u64) -> Result<u64, PlatformError> {
        let cutoff_secs = now_unix_secs().saturating_sub(hours.saturating_mul(3600));
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;

        let referenced_hashes: HashSet<String> = {
            let hash_table = tx
                .open_table(ARTIFACT_HASHES)
                .map_err(PlatformError::storage_source)?;
            let hashes = hash_table
                .iter()
                .map_err(PlatformError::storage_source)?
                .map(|entry| entry.map(|(_, hash)| hash.value().to_owned()))
                .collect::<Result<_, _>>()
                .map_err(PlatformError::storage_source)?;
            hashes
        };

        let to_delete: Vec<String> = {
            let raw_table = tx
                .open_table(RAW_WASM)
                .map_err(PlatformError::storage_source)?;
            let meta_table = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;

            let mut candidates = Vec::new();
            for entry in raw_table.iter().map_err(PlatformError::storage_source)? {
                let (k, _) = entry.map_err(PlatformError::storage_source)?;
                let sha256 = k.value();
                if referenced_hashes.contains(sha256) {
                    continue;
                }
                if hours == 0 {
                    candidates.push(sha256.to_owned());
                    continue;
                }
                let ts_key = raw_wasm_ts_key(sha256);
                let saved_at = meta_table
                    .get(ts_key.as_str())
                    .map_err(PlatformError::storage_source)?
                    .map(|v| v.value().parse::<u64>())
                    .transpose()
                    .map_err(PlatformError::storage_source)?;
                // Legacy entries without a recorded timestamp are eligible for pruning once unreferenced.
                if saved_at.is_none_or(|ts| ts <= cutoff_secs) {
                    candidates.push(sha256.to_owned());
                }
            }
            candidates
        };

        let deleted = to_delete.len() as u64;
        if !to_delete.is_empty() {
            let mut raw_table = tx
                .open_table(RAW_WASM)
                .map_err(PlatformError::storage_source)?;
            let mut meta_table = tx
                .open_table(SCHEMA_META)
                .map_err(PlatformError::storage_source)?;
            for sha256 in &to_delete {
                raw_table
                    .remove(sha256.as_str())
                    .map_err(PlatformError::storage_source)?;
                let ts_key = raw_wasm_ts_key(sha256);
                meta_table
                    .remove(ts_key.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }

        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(deleted)
    }

    // ── Artifact Hash Metadata ───────────────────────────────────────────────

    /// Save the SHA-256 hash associated with an app_id.
    pub fn save_artifact_hash(&self, app_id: &AppId, sha256: &str) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ARTIFACT_HASHES)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(app_id.0.as_str(), sha256)
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Load the SHA-256 hash associated with an app_id.
    pub fn get_artifact_sha256(&self, app_id: &AppId) -> Result<Option<String>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(ARTIFACT_HASHES)
            .map_err(PlatformError::storage_source)?;
        let res = table
            .get(app_id.0.as_str())
            .map_err(PlatformError::storage_source)?
            .map(|v| v.value().to_string());
        Ok(res)
    }

    /// Delete artifact hash metadata.
    pub fn delete_artifact_hash(&self, app_id: &AppId) -> Result<(), PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(ARTIFACT_HASHES)
                .map_err(PlatformError::storage_source)?;
            table
                .remove(app_id.0.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn corrupt_age_metadata_aborts_raw_pruning() {
        let file = NamedTempFile::new().unwrap();
        let store = Store::open(file.path()).unwrap();
        for key in ["a", "b"] {
            store.save_raw_wasm(key, b"raw").unwrap();
        }
        let tx = store.db.begin_write().unwrap();
        {
            let mut meta = tx.open_table(SCHEMA_META).unwrap();
            meta.insert(raw_wasm_ts_key("a").as_str(), "1").unwrap();
            meta.insert(raw_wasm_ts_key("b").as_str(), "invalid")
                .unwrap();
        }
        tx.commit().unwrap();
        assert!(store.prune_raw_wasm_older_than(1).is_err());
        assert!(store.raw_wasm_exists("a").unwrap());
        assert!(store.raw_wasm_exists("b").unwrap());
    }

    #[test]
    fn test_raw_wasm_lifecycle() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = Store::open(temp_file.path()).unwrap();

        let wasm_bytes = b"fake wasm binary content";
        let sha256 = "abc123def456";

        // 1. Initially should not exist
        assert!(!store.raw_wasm_exists(sha256).unwrap());
        assert!(store.load_raw_wasm(sha256).unwrap().is_none());

        // 2. Save and verify exists
        store.save_raw_wasm(sha256, wasm_bytes).unwrap();
        assert!(store.raw_wasm_exists(sha256).unwrap());

        // 3. Load and verify content
        let loaded = store.load_raw_wasm(sha256).unwrap().unwrap();
        assert_eq!(loaded, wasm_bytes);

        // 4. Delete and verify gone
        store.delete_raw_wasm(sha256).unwrap();
        assert!(!store.raw_wasm_exists(sha256).unwrap());
        assert!(store.load_raw_wasm(sha256).unwrap().is_none());
    }

    #[test]
    fn test_raw_wasm_persistence() {
        let temp_file = NamedTempFile::new().unwrap();
        let path = temp_file.path().to_path_buf();

        let wasm_bytes = b"persistent wasm data";
        let sha256 = "persistent123";

        {
            let store = Store::open(&path).unwrap();
            store.save_raw_wasm(sha256, wasm_bytes).unwrap();
        }

        // Reopen and verify data survived
        let store = Store::open(&path).unwrap();
        let loaded = store.load_raw_wasm(sha256).unwrap().unwrap();
        assert_eq!(loaded, wasm_bytes);
    }

    #[test]
    fn test_prune_raw_wasm_honors_age_and_preserves_referenced() {
        let temp_file = NamedTempFile::new().unwrap();
        let store = Store::open(temp_file.path()).unwrap();

        // Add multiple entries
        store.save_raw_wasm("sha_fresh", b"data1").unwrap();
        store.save_raw_wasm("sha_old", b"data2").unwrap();
        store.save_raw_wasm("sha_referenced_old", b"data3").unwrap();

        // Reference sha_referenced_old from an active app
        store
            .save_artifact_hash(&AppId("default/app:v1".to_string()), "sha_referenced_old")
            .unwrap();

        // Backdate sha_old and sha_referenced_old by 48 hours
        let old_ts = now_unix_secs().saturating_sub(48 * 3600).to_string();
        store
            .save_meta(&raw_wasm_ts_key("sha_old"), &old_ts)
            .unwrap();
        store
            .save_meta(&raw_wasm_ts_key("sha_referenced_old"), &old_ts)
            .unwrap();

        // Pruning entries older than 24h should delete ONLY sha_old
        let deleted = store.prune_raw_wasm_older_than(24).unwrap();
        assert_eq!(deleted, 1);
        assert!(store.raw_wasm_exists("sha_fresh").unwrap());
        assert!(!store.raw_wasm_exists("sha_old").unwrap());
        assert!(store.raw_wasm_exists("sha_referenced_old").unwrap());

        // Pruning with hours == 0 still preserves referenced artifacts
        let deleted_zero = store.prune_raw_wasm_older_than(0).unwrap();
        assert_eq!(deleted_zero, 1);
        assert!(!store.raw_wasm_exists("sha_fresh").unwrap());
        assert!(store.raw_wasm_exists("sha_referenced_old").unwrap());
    }
}
