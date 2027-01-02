// crates/storage/src/config.rs
use crate::{tables::CONFIGS, Store};
use common::{
    error::PlatformError,
    types::{AppConfig, AppId},
};
use redb::{ReadableDatabase, ReadableTable};

impl Store {
    pub fn save_config(&self, config: &AppConfig) -> Result<(), PlatformError> {
        common::triggers::validate_app_config(config).map_err(PlatformError::ConfigValidation)?;
        let json = serde_json::to_string(config).map_err(PlatformError::storage_source)?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(CONFIGS)
                .map_err(PlatformError::storage_source)?;
            table
                .insert(config.id.0.as_str(), json.as_str())
                .map_err(PlatformError::storage_source)?;
        }
        let artifact = {
            let hash_table = tx
                .open_table(crate::tables::ARTIFACT_HASHES)
                .map_err(PlatformError::storage_source)?;
            let found = hash_table
                .get(config.id.0.as_str())
                .map_err(PlatformError::storage_source)?
                .map(|v| v.value().to_owned());
            found
        };
        if let Some(artifact) = artifact {
            crate::deployment_history::record(&tx, config, &artifact)?;
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    pub fn load_config(&self, id: &AppId) -> Result<Option<AppConfig>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(CONFIGS)
            .map_err(PlatformError::storage_source)?;
        let raw = table
            .get(id.0.as_str())
            .map_err(PlatformError::storage_source)?
            .map(|v| v.value().to_string());
        match raw {
            Some(v) => {
                let config = serde_json::from_str(&v).map_err(PlatformError::storage_source)?;
                Ok(Some(config))
            }
            None => Ok(None),
        }
    }

    /// Update a single env var without touching the rest of the config.
    /// Safe for live config updates without restart.
    pub fn set_env_var(&self, id: &AppId, key: &str, value: &str) -> Result<(), PlatformError> {
        let mut config = self
            .load_config(id)?
            .ok_or_else(|| PlatformError::AppNotFound(id.0.clone()))?;
        config.env_vars.insert(key.to_string(), value.to_string());
        self.save_config(&config)
    }

    /// List all deployed app IDs.
    pub fn list_apps(&self) -> Result<Vec<AppId>, PlatformError> {
        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(CONFIGS)
            .map_err(PlatformError::storage_source)?;
        let mut ids = Vec::new();
        for entry in table.iter().map_err(PlatformError::storage_source)? {
            let (k, _) = entry.map_err(PlatformError::storage_source)?;
            ids.push(AppId(k.value().to_string()));
        }
        Ok(ids)
    }
}
