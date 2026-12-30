use crate::{tables, Store, CURRENT_SCHEMA_VERSION};
use common::error::PlatformError;
use redb::Database;
use std::path::Path;
use std::sync::Arc;

/// Cap redb's in-memory page cache at 64 MiB instead of redb's 1 GiB default
/// so node RSS stays bounded on memory-constrained VMs and hosts.
const REDB_CACHE_SIZE_BYTES: usize = 64 * 1024 * 1024;

impl Store {
    /// Write and remove a health probe key in a single redb write transaction
    /// (1 fsync instead of 2) to verify that redb is writable.
    pub fn write_health_probe(&self) -> Result<(), PlatformError> {
        const HEALTH_PROBE_TABLE: redb::TableDefinition<&str, &str> =
            redb::TableDefinition::new("__health_probe");

        let write_txn = self
            .db
            .begin_write()
            .map_err(|e| PlatformError::storage(format!("health probe write begin: {}", e)))?;

        {
            let mut table = write_txn
                .open_table(HEALTH_PROBE_TABLE)
                .map_err(|e| PlatformError::storage(format!("health probe open: {}", e)))?;
            table
                .insert("probe", jiff::Timestamp::now().to_string().as_str())
                .map_err(|e| PlatformError::storage(format!("health probe insert: {}", e)))?;
            table
                .remove("probe")
                .map_err(|e| PlatformError::storage(format!("health probe remove: {}", e)))?;
        }

        write_txn
            .commit()
            .map_err(|e| PlatformError::storage(format!("health probe commit: {}", e)))?;

        Ok(())
    }
}

pub(crate) fn open_store(path: &Path) -> Result<Store, redb::Error> {
    if path.exists() {
        let current_version = {
            let temp_db = Database::builder()
                .set_cache_size(REDB_CACHE_SIZE_BYTES)
                .create(path)?;
            let temp_store = Store {
                db: Arc::new(temp_db),
                db_path: path.to_path_buf(),
            };
            temp_store.read_schema_version().unwrap_or(0)
        };
        if current_version < CURRENT_SCHEMA_VERSION {
            let backup_path = path.with_extension(format!("redb.v{current_version}.bak"));
            if !backup_path.exists() {
                std::fs::copy(path, &backup_path).map_err(redb::Error::Io)?;
                tracing::warn!(
                    backup = %backup_path.display(),
                    from_version = current_version,
                    to_version = CURRENT_SCHEMA_VERSION,
                    "Created backup before migration"
                );
            }
        }
    }

    let mut db = Database::builder()
        .set_cache_size(REDB_CACHE_SIZE_BYTES)
        .create(path)?;
    let tx = db.begin_write()?;
    {
        tx.open_table(tables::SCHEMA_META)?;
        tx.open_table(tables::ARTIFACTS)?;
        tx.open_table(tables::CONFIGS)?;
        tx.open_table(tables::SECRETS)?;
        tx.open_table(tables::METRICS)?;
        tx.open_table(tables::ROUTES)?;
        tx.open_table(tables::RAW_WASM)?;
        tx.open_table(tables::ARTIFACT_HASHES)?;
        tx.open_table(tables::BILLING)?;
        tx.open_table(tables::KEK)?;
        tx.open_table(tables::GATEWAY_CONFIGS)?;
        tx.open_table(tables::API_KEYS)?;
        tx.open_table(tables::CLUSTER_NODES)?;
        tx.open_table(tables::ARTIFACT_VERIFICATIONS)?;
    }
    tx.commit()?;

    // Reclaim freed pages from prior GC runs before sharing the Database handle.
    // Compaction requires exclusive access and zero open transactions, so running
    // it here on files >= 8 MiB is completely deadlock-free and bounds disk growth.
    if let Ok(meta) = std::fs::metadata(path) {
        const COMPACT_THRESHOLD_BYTES: u64 = 8 * 1024 * 1024;
        if meta.len() >= COMPACT_THRESHOLD_BYTES {
            let before = meta.len();
            match db.compact(redb::CompactionMode::Balanced) {
                Ok(true) => {
                    let after = std::fs::metadata(path).map(|m| m.len()).unwrap_or(before);
                    tracing::info!(
                        path = %path.display(),
                        before_bytes = before,
                        after_bytes = after,
                        "compacted redb database on startup"
                    );
                }
                Ok(false) => {}
                Err(err) => {
                    tracing::warn!(
                        path = %path.display(),
                        error = %err,
                        "startup redb compaction skipped"
                    );
                }
            }
        }
    }

    let store = Store {
        db: Arc::new(db),
        db_path: path.to_path_buf(),
    };
    store.run_migrations()?;
    Ok(store)
}
