use async_trait::async_trait;
use common::billing::BillingRecord;
use common::error::PlatformError;
use std::sync::Arc;
use std::time::Duration;
use storage::Store;

#[async_trait]
pub trait BillingExporter: Send + Sync {
    async fn export_batch(&self, records: &[BillingRecord]) -> Result<(), PlatformError>;
}

pub struct S3Exporter {
    pub bucket: String,
    pub prefix: String,
    pub endpoint: String,
    pub access_key: Option<String>,
    pub secret_key: Option<String>,
    pub region: String,
    client: reqwest::Client,
}

impl S3Exporter {
    pub fn new(
        bucket: String,
        prefix: String,
        endpoint: String,
        access_key: Option<String>,
        secret_key: Option<String>,
        region: String,
    ) -> Self {
        Self {
            bucket,
            prefix,
            endpoint,
            access_key,
            secret_key,
            region,
            client: reqwest::Client::new(),
        }
    }

    pub fn with_creds(
        bucket: String,
        prefix: String,
        endpoint: String,
        access_key: String,
        secret_key: String,
        region: String,
    ) -> Self {
        Self::new(
            bucket,
            prefix,
            endpoint,
            Some(access_key),
            Some(secret_key),
            region,
        )
    }
}

#[async_trait]
impl BillingExporter for S3Exporter {
    async fn export_batch(&self, records: &[BillingRecord]) -> Result<(), PlatformError> {
        if records.is_empty() {
            return Ok(());
        }

        let mut body = Vec::new();
        for record in records {
            let line = serde_json::to_string(record).map_err(PlatformError::storage_source)?;
            body.extend(line.as_bytes());
            body.push(b'\n');
        }

        let first_ts = records.first().map(|r| r.timestamp_ms).unwrap_or(0);
        let first_seq = records.first().map(|r| r.seq).unwrap_or(0);
        let last_seq = records.last().map(|r| r.seq).unwrap_or(0);
        let key = format!(
            "{}/{}/{}_{}_{}.ndjson",
            self.prefix, records[0].node_id, first_ts, first_seq, last_seq
        );

        let url = format!(
            "{}/{}/{}",
            self.endpoint.trim_end_matches('/'),
            self.bucket,
            key
        );

        if self.access_key.is_some() || self.secret_key.is_some() {
            return Err(PlatformError::config_validation(
                "S3Exporter SigV4 signing is not implemented; configure FileExporter or an authenticated S3 gateway",
            ));
        }

        let request = self
            .client
            .put(&url)
            .timeout(std::time::Duration::from_secs(30))
            .header("Content-Type", "application/x-ndjson");

        let response = request
            .body(body)
            .send()
            .await
            .map_err(|e| PlatformError::external(format!("S3 export failed: {}", e)))?;

        if response.status().is_success() {
            tracing::info!(key = %key, records = records.len(), "billing batch exported to S3");
            Ok(())
        } else {
            let status = response.status();
            let body = response.text().await.unwrap_or_default();
            Err(PlatformError::external(format!(
                "S3 export failed: {} - {}",
                status, body
            )))
        }
    }
}

pub struct FileExporter {
    pub dir: std::path::PathBuf,
}

impl FileExporter {
    pub fn new(dir: std::path::PathBuf) -> Self {
        Self { dir }
    }
}

#[async_trait]
impl BillingExporter for FileExporter {
    async fn export_batch(&self, records: &[BillingRecord]) -> Result<(), PlatformError> {
        if records.is_empty() {
            return Ok(());
        }

        let first_ts = records.first().map(|r| r.timestamp_ms).unwrap_or(0);
        let first_seq = records.first().map(|r| r.seq).unwrap_or(0);
        let last_seq = records.last().map(|r| r.seq).unwrap_or(0);
        let node_id = records
            .first()
            .map(|r| r.node_id.clone())
            .unwrap_or_default();
        let path = self.dir.join(format!(
            "billing_{}_{}_{}_{}.ndjson",
            node_id, first_ts, first_seq, last_seq
        ));

        let mut body = String::new();
        for record in records {
            let line = serde_json::to_string(record).map_err(PlatformError::storage_source)?;
            body.push_str(&line);
            body.push('\n');
        }

        tokio::fs::create_dir_all(&self.dir)
            .await
            .map_err(PlatformError::storage_source)?;

        let tmp_path = path.with_extension("ndjson.tmp");
        let body_bytes = body.into_bytes();
        let tmp_clone = tmp_path.clone();
        let final_clone = path.clone();
        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            use std::io::Write;
            let mut file = std::fs::File::create(&tmp_clone)?;
            file.write_all(&body_bytes)?;
            file.sync_all()?;
            std::fs::rename(&tmp_clone, &final_clone)?;
            Ok(())
        })
        .await
        .map_err(|e| PlatformError::storage(format!("billing export write task failed: {e}")))?
        .map_err(PlatformError::storage_source)?;

        tracing::info!(
            path = %path.display(),
            records = records.len(),
            "billing batch exported"
        );
        Ok(())
    }
}

pub fn start_export_loop(store: Store, exporter: Arc<dyn BillingExporter>, interval: Duration) {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tick.tick().await;

            // Read unexported records using spawn_blocking to avoid blocking
            // the async runtime (redb operations are synchronous).
            let store_clone = store.clone();
            let records = match tokio::task::spawn_blocking(move || {
                store_clone.read_unexported_billing_records(10_000)
            })
            .await
            {
                Ok(Ok(records)) => records,
                Ok(Err(e)) => {
                    tracing::error!(error = %e, "failed to read billing records for export");
                    continue;
                }
                Err(e) => {
                    tracing::error!(error = %e, "spawn_blocking task panicked");
                    continue;
                }
            };

            if records.is_empty() {
                continue;
            }

            let count = records.len();
            let last_seq = records.last().map(|r| r.seq).unwrap_or(0);

            match exporter.export_batch(&records).await {
                Ok(()) => {
                    // Persist the export watermark using spawn_blocking
                    let store_clone = store.clone();
                    if let Err(e) = tokio::task::spawn_blocking(move || {
                        store_clone.acknowledge_billing_export(&records)
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r.map_err(|e| e.to_string()))
                    {
                        tracing::error!(error = %e, "failed to acknowledge billing export");
                        continue;
                    }
                    tracing::info!(count, last_seq, "billing export complete");
                }
                Err(e) => {
                    tracing::error!(error = %e, "billing export failed — will retry next tick");
                }
            }
        }
    });
}
