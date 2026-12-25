use super::ExecutionSample;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;
use storage::{metrics::MetricBucket, Store};
use tokio::sync::mpsc;
use tracing::error;

const CHANNEL_CAPACITY: usize = 10_000;

/// Retention period for metric buckets in minutes (7 days).
const METRICS_RETENTION_MINUTES: u64 = 60 * 24 * 7;
type BucketKey = (String, u64);

pub struct MetricsCollector {
    tx: mpsc::Sender<ExecutionSample>,
}

impl MetricsCollector {
    /// Create the collector and start the background aggregation task.
    pub fn start(store: Store) -> Self {
        let (tx, rx) = mpsc::channel::<ExecutionSample>(CHANNEL_CAPACITY);
        tokio::spawn(aggregation_loop(rx, store));
        MetricsCollector { tx }
    }

    /// Record an execution sample. Non-blocking (drops if channel is full).
    pub fn record(&self, sample: ExecutionSample) {
        if self.tx.try_send(sample).is_err() {
            tracing::warn!("metrics channel full, dropping sample");
        }
    }

    pub fn sender(&self) -> mpsc::Sender<ExecutionSample> {
        self.tx.clone()
    }
}

/// Background task: accumulates samples and flushes to redb once per minute.
async fn aggregation_loop(mut rx: mpsc::Receiver<ExecutionSample>, store: Store) {
    // In-memory accumulators: (app_id, minute_ts) -> accumulated bucket data
    let mut buckets: HashMap<BucketKey, InProgressBucket> = HashMap::new();
    let mut flush_interval = tokio::time::interval(Duration::from_secs(60));
    let mut ticks_since_prune: u64 = 0;

    flush_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let closed = tokio::select! {
            sample = rx.recv() => match sample {
                Some(sample) => {
                    record_sample(&mut buckets, sample);
                    continue;
                }
                None => true,
            },
            _ = flush_interval.tick() => false,
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let completed: Vec<MetricBucket> = take_completed_buckets(
            &mut buckets,
            if closed {
                u64::MAX
            } else {
                now.as_secs() / 60 * 60
            },
        )
        .into_iter()
        .map(InProgressBucket::finalize)
        .collect();
        ticks_since_prune = ticks_since_prune.saturating_add(1);
        let should_prune = !closed && ticks_since_prune >= 60;
        if should_prune {
            ticks_since_prune = 0;
        }
        if !completed.is_empty() || should_prune {
            let store = store.clone();
            let result = tokio::task::spawn_blocking(move || {
                if !completed.is_empty() {
                    if let Err(e) = store.write_metric_buckets(&completed) {
                        error!(error = %e, "failed to write metric buckets");
                    }
                }
                if should_prune {
                    if let Err(e) = store.prune_old_metrics(METRICS_RETENTION_MINUTES) {
                        error!(error = %e, "failed to prune metric buckets");
                    }
                }
            })
            .await;
            if let Err(e) = result {
                error!(error = %e, "metric storage worker failed");
            }
        }
        if closed {
            return;
        }
    }
}

fn record_sample(buckets: &mut HashMap<BucketKey, InProgressBucket>, sample: ExecutionSample) {
    let minute_ts = floor_to_minute(sample.timestamp_ms);
    let bucket = buckets
        .entry((sample.app_id.clone(), minute_ts))
        .or_insert_with(|| InProgressBucket::new(&sample.app_id, minute_ts));
    bucket.add(&sample);
}

fn take_completed_buckets(
    buckets: &mut HashMap<BucketKey, InProgressBucket>,
    current_minute: u64,
) -> Vec<InProgressBucket> {
    buckets
        .extract_if(|(_, ts), _| *ts < current_minute)
        .map(|(_, bucket)| bucket)
        .collect()
}

struct InProgressBucket {
    app_id: String,
    minute_ts: u64,
    count: u64,
    fuel_sum: u128,
    ram_peak: u64,
    latencies: BTreeMap<u64, u64>,
    grouped: bool,
    trap_count: u64,
}

impl InProgressBucket {
    fn new(app_id: &str, minute_ts: u64) -> Self {
        InProgressBucket {
            app_id: app_id.to_string(),
            minute_ts,
            count: 0,
            fuel_sum: 0,
            ram_peak: 0,
            latencies: BTreeMap::new(),
            grouped: false,
            trap_count: 0,
        }
    }

    fn add(&mut self, s: &ExecutionSample) {
        self.count += 1;
        self.fuel_sum += u128::from(s.fuel_consumed);
        self.ram_peak = self.ram_peak.max(s.ram_bytes as u64);
        if !self.grouped
            && self.latencies.len() == 1024
            && !self.latencies.contains_key(&s.wall_clock_ms)
        {
            for (ms, count) in std::mem::take(&mut self.latencies) {
                *self.latencies.entry(latency_bin(ms)).or_default() += count;
            }
            self.grouped = true;
        }
        let latency = if self.grouped {
            latency_bin(s.wall_clock_ms)
        } else {
            s.wall_clock_ms
        };
        *self.latencies.entry(latency).or_default() += 1;
        if s.is_trap {
            self.trap_count += 1;
        }
    }

    fn percentile(&self, percent: u64) -> f64 {
        let mut rank = (u128::from(self.count) * u128::from(percent) / 100) as u64;
        for (&latency, &count) in &self.latencies {
            if rank < count {
                return latency as f64;
            }
            rank -= count;
        }
        0.0
    }

    fn finalize(self) -> MetricBucket {
        let p50 = self.percentile(50);
        let p99 = self.percentile(99);
        MetricBucket {
            app_id: self.app_id,
            minute_ts: self.minute_ts,
            request_count: self.count,
            fuel_consumed_total: self.fuel_sum.try_into().unwrap_or(u64::MAX),
            fuel_consumed_avg: self.fuel_sum.checked_div(self.count.into()).unwrap_or(0) as u64,
            ram_usage_peak_bytes: self.ram_peak,
            latency_p50_ms: p50,
            latency_p99_ms: p99,
            trap_count: self.trap_count,
        }
    }
}

// Keep seven significant binary digits, giving at most 64 bins per octave.
fn latency_bin(ms: u64) -> u64 {
    let shift = ms.checked_ilog2().unwrap_or(0).saturating_sub(6);
    (ms >> shift) << shift
}

fn floor_to_minute(timestamp_ms: u64) -> u64 {
    (timestamp_ms / 1000 / 60) * 60
}

#[cfg(test)]
mod tests {
    use super::{floor_to_minute, record_sample, take_completed_buckets, InProgressBucket};
    use crate::ExecutionSample;
    use std::collections::HashMap;

    fn sample(app_id: &str, timestamp_ms: u64, wall_clock_ms: u64) -> ExecutionSample {
        ExecutionSample {
            app_id: app_id.to_string(),
            instance_id: "inst-1".to_string(),
            timestamp_ms,
            fuel_consumed: 100,
            fuel_limit: 1000,
            ram_bytes: 2048,
            wall_clock_ms,
            status_code: 200,
            is_trap: false,
            trap_reason: None,
            trace_id: None,
        }
    }

    #[test]
    fn busy_bucket_bounds_latency_storage_and_preserves_percentile_rank() {
        let mut bucket = InProgressBucket::new("app", 0);
        let mut event = sample("app", 0, 0);
        event.fuel_consumed = u64::MAX;
        for ms in 0..100_000 {
            event.wall_clock_ms = ms;
            bucket.add(&event);
        }
        assert!(bucket.grouped);
        assert!(bucket.latencies.len() <= 64 * 64);
        let result = bucket.finalize();
        assert_eq!(result.latency_p50_ms, super::latency_bin(50_000) as f64);
        assert_eq!(result.latency_p99_ms, super::latency_bin(99_000) as f64);
        assert_eq!(result.fuel_consumed_avg, u64::MAX);
        assert_eq!(result.fuel_consumed_total, u64::MAX);
    }

    #[tokio::test]
    async fn closed_collector_drains_and_persists_the_current_minute() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let store = storage::Store::open(file.path()).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(2);
        let timestamp = jiff::Timestamp::now().as_millisecond() as u64;
        tx.send(sample("app", timestamp, 23)).await.unwrap();
        drop(tx);
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::aggregation_loop(rx, store.clone()),
        )
        .await
        .unwrap();
        let rows = store.load_recent_metrics("app", 2).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].latency_p99_ms, 23.0);
    }

    #[test]
    fn test_record_sample_keys_buckets_by_app_and_minute() {
        let mut buckets = HashMap::new();
        let just_before = 12 * 60 * 60 * 1000 + 59_900;
        let just_after = 12 * 60 * 60 * 1000 + 60_050;

        record_sample(&mut buckets, sample("api:v1", just_before, 10));
        record_sample(&mut buckets, sample("api:v1", just_after, 20));

        assert_eq!(buckets.len(), 2);
        assert!(buckets.contains_key(&("api:v1".to_string(), floor_to_minute(just_before))));
        assert!(buckets.contains_key(&("api:v1".to_string(), floor_to_minute(just_after))));
    }

    #[test]
    fn test_take_completed_buckets_flushes_only_older_minutes() {
        let mut buckets = HashMap::new();
        let previous_minute = 12 * 60 * 60;
        let current_minute = previous_minute + 60;

        buckets.insert(
            ("api:v1".to_string(), previous_minute),
            InProgressBucket::new("api:v1", previous_minute),
        );
        buckets.insert(
            ("api:v1".to_string(), current_minute),
            InProgressBucket::new("api:v1", current_minute),
        );

        let completed = take_completed_buckets(&mut buckets, current_minute);
        assert_eq!(completed.len(), 1);
        assert_eq!(completed[0].minute_ts, previous_minute);
        assert_eq!(buckets.len(), 1);
        assert!(buckets.contains_key(&("api:v1".to_string(), current_minute)));
    }

    #[test]
    fn test_minute_boundary_samples_finalize_into_distinct_buckets() {
        let mut buckets = HashMap::new();
        let just_before = 12 * 60 * 60 * 1000 + 59_900;
        let just_after = 12 * 60 * 60 * 1000 + 60_050;

        record_sample(&mut buckets, sample("api:v1", just_before, 10));
        record_sample(&mut buckets, sample("api:v1", just_after, 200));

        let completed = take_completed_buckets(&mut buckets, floor_to_minute(just_after));
        assert_eq!(completed.len(), 1);
        let finalized = completed.into_iter().next().unwrap().finalize();
        assert_eq!(finalized.minute_ts, floor_to_minute(just_before));
        assert_eq!(finalized.request_count, 1);
        assert_eq!(finalized.latency_p50_ms, 10.0);
        assert_eq!(finalized.latency_p99_ms, 10.0);

        let in_progress = buckets
            .get(&("api:v1".to_string(), floor_to_minute(just_after)))
            .unwrap();
        assert_eq!(in_progress.count, 1);
        assert_eq!(in_progress.percentile(99), 200.0);
    }
}
