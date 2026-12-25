// crates/storage/src/metrics.rs
use crate::{tables::METRICS, Store};
use common::error::PlatformError;
use redb::{ReadableDatabase, ReadableTable};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricBucket {
    pub app_id: String,
    pub minute_ts: u64, // unix timestamp floored to minute
    pub request_count: u64,
    pub fuel_consumed_total: u64,
    pub fuel_consumed_avg: u64,
    pub ram_usage_peak_bytes: u64,
    pub latency_p50_ms: f64,
    pub latency_p99_ms: f64,
    pub trap_count: u64, // Out-of-Fuel or OOM events
}

impl Store {
    pub fn write_metric_bucket(&self, bucket: &MetricBucket) -> Result<(), PlatformError> {
        self.write_metric_buckets(std::slice::from_ref(bucket))
    }

    /// Persist a batch of completed metric buckets in a single redb write
    /// transaction (1 fsync instead of N; 0 fsyncs when empty).
    pub fn write_metric_buckets(&self, buckets: &[MetricBucket]) -> Result<(), PlatformError> {
        if buckets.is_empty() {
            return Ok(());
        }
        let encoded: Vec<(String, String)> = buckets
            .iter()
            .map(|bucket| {
                let key = format!("{}:{}", bucket.app_id, bucket.minute_ts);
                let json = serde_json::to_string(bucket).map_err(PlatformError::storage_source)?;
                Ok((key, json))
            })
            .collect::<Result<_, PlatformError>>()?;
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        {
            let mut table = tx
                .open_table(METRICS)
                .map_err(PlatformError::storage_source)?;
            for (key, json) in &encoded {
                table
                    .insert(key.as_str(), json.as_str())
                    .map_err(PlatformError::storage_source)?;
            }
        }
        tx.commit().map_err(PlatformError::storage_source)
    }

    /// Load last N minutes of metrics for an app.
    pub fn load_recent_metrics(
        &self,
        app_id: &str,
        last_n_minutes: u64,
    ) -> Result<Vec<MetricBucket>, PlatformError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cutoff = (now / 60).saturating_sub(last_n_minutes) * 60;
        let prefix = format!("{app_id}:");

        let tx = self
            .db
            .begin_read()
            .map_err(PlatformError::storage_source)?;
        let table = tx
            .open_table(METRICS)
            .map_err(PlatformError::storage_source)?;

        let mut buckets = Vec::new();
        let end = format!("{app_id};");
        for entry in table
            .range(prefix.as_str()..end.as_str())
            .map_err(PlatformError::storage_source)?
        {
            let (key, value) = entry.map_err(PlatformError::storage_source)?;
            if key.value()[prefix.len()..]
                .parse::<u64>()
                .is_ok_and(|ts| ts >= cutoff)
            {
                buckets.push(
                    serde_json::from_str(value.value()).map_err(PlatformError::storage_source)?,
                );
            }
        }
        Ok(buckets)
    }

    /// Prune metrics older than `retention_minutes`.
    pub fn prune_old_metrics(&self, retention_minutes: u64) -> Result<u64, PlatformError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let cutoff = (now / 60).saturating_sub(retention_minutes) * 60;

        self.prune_metrics_before(cutoff)
    }

    pub(crate) fn prune_metrics_before(&self, cutoff: u64) -> Result<u64, PlatformError> {
        let tx = self
            .db
            .begin_write()
            .map_err(PlatformError::storage_source)?;
        let mut removed = 0u64;
        {
            let mut table = tx
                .open_table(METRICS)
                .map_err(PlatformError::storage_source)?;
            table
                .retain(|key, _| {
                    let stale = key
                        .rsplit_once(':')
                        .and_then(|(_, ts)| ts.parse::<u64>().ok())
                        .is_some_and(|ts| ts < cutoff);
                    if stale {
                        removed += 1;
                    }
                    !stale
                })
                .map_err(PlatformError::storage_source)?;
        }
        tx.commit().map_err(PlatformError::storage_source)?;
        Ok(removed)
    }
}
