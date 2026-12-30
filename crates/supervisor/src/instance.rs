// crates/supervisor/src/instance.rs
use common::error::PlatformError;
use common::types::{AppId, InstanceId, InstanceState};
use runtime::executor::ExecutionStats;
use runtime::policy_tracker::PolicyCounters;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Instant;
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout, Duration};

#[derive(Debug)]
pub enum ShutdownOutcome {
    Exited(ExecutionStats),
    TaskPanicked(String),
    TimedOut,
}

/// Billing info needed for recording fuel consumption on instance exit.
#[derive(Clone, Debug)]
pub struct BillingInfo {
    pub tenant_id: String,
    pub fuel_quota: u64,
    pub ram_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PolicyCounterSnapshot {
    pub egress_bytes: u64,
    pub io_timeouts: [u64; 4],
    pub connection_denied_total: u64,
    pub egress_denied_total: u64,
    pub fd_denied_total: u64,
    pub fs_write_denied_total: u64,
    pub bind_denied_total: u64,
    pub dns_denied_total: u64,
    pub memory_growth_denied_total: u64,
    pub table_growth_denied_total: u64,
    pub active_outbound_connections: u32,
    pub open_fds: u32,
    pub current_memory_bytes: u64,
    pub current_table_elements: u64,
}

impl PolicyCounterSnapshot {
    pub(crate) fn from_counters(counters: &PolicyCounters) -> Self {
        Self {
            egress_bytes: counters.egress_bytes.load(Ordering::Relaxed),
            io_timeouts: [
                counters.io_connect_timeouts.load(Ordering::Relaxed),
                counters.io_read_timeouts.load(Ordering::Relaxed),
                counters.io_write_timeouts.load(Ordering::Relaxed),
                counters.io_http_timeouts.load(Ordering::Relaxed),
            ],
            connection_denied_total: counters.connection_denied_total.load(Ordering::Relaxed),
            egress_denied_total: counters.egress_denied_total.load(Ordering::Relaxed),
            fd_denied_total: counters.fd_denied_total.load(Ordering::Relaxed),
            fs_write_denied_total: counters.fs_write_denied_total.load(Ordering::Relaxed),
            bind_denied_total: counters.bind_denied_total.load(Ordering::Relaxed),
            dns_denied_total: counters.dns_denied_total.load(Ordering::Relaxed),
            memory_growth_denied_total: counters.memory_growth_denied_total.load(Ordering::Relaxed),
            table_growth_denied_total: counters.table_growth_denied_total.load(Ordering::Relaxed),
            active_outbound_connections: counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            open_fds: counters.open_fds.load(Ordering::Relaxed),
            current_memory_bytes: counters.current_memory_bytes.load(Ordering::Relaxed),
            current_table_elements: counters.current_table_elements.load(Ordering::Relaxed),
        }
    }
}

/// A live Wasm instance managed by the Supervisor.
pub struct ManagedInstance {
    pub(crate) trigger_handle: Option<runtime::executor::TriggerHandle>,
    pub id: InstanceId,
    pub app_id: AppId,
    pub addr: SocketAddr,
    pub state: InstanceState,
    pub spawned_at: Instant,
    pub last_request_at: Instant,
    pub request_count: u64,

    /// Handle to the Tokio task running the Wasm module.
    pub task: Option<JoinHandle<ExecutionStats>>,

    /// Send a signal to this handle to begin graceful shutdown.
    pub shutdown_tx: Option<oneshot::Sender<()>>,

    /// Billing info for this instance.
    pub billing_info: BillingInfo,

    /// OS Thread ID for eBPF namespace enforcement.
    /// Set from inside the spawn_blocking closure via gettid().
    /// None if TID registration failed or eBPF is not active.
    pub tid: Option<u32>,

    /// Live runtime policy counters for this instance, if available.
    pub(crate) policy_counters: Option<Arc<PolicyCounters>>,

    /// Last exported snapshot used to publish Prometheus deltas exactly once.
    pub(crate) last_policy_export: PolicyCounterSnapshot,
}

impl ManagedInstance {
    pub(crate) fn is_idle_for(&self, timeout: Duration) -> bool {
        if !matches!(self.state, InstanceState::Ready { .. }) {
            return false;
        }
        if let Some(counters) = self
            .policy_counters
            .as_ref()
            .filter(|counters| counters.http_activity.is_http_serving())
        {
            return counters.http_activity.is_idle(timeout);
        }
        self.last_request_at.elapsed() > timeout
    }

    /// Called under the pool write lock immediately before removing the
    /// candidate. Runtime admission shares the activity lock with this claim.
    pub(crate) fn try_retire_if_idle(&self, timeout: Duration) -> bool {
        if !matches!(self.state, InstanceState::Ready { .. }) {
            return false;
        }
        if let Some(counters) = self
            .policy_counters
            .as_ref()
            .filter(|counters| counters.http_activity.is_http_serving())
        {
            return counters.http_activity.try_retire_if_idle(timeout);
        }
        self.last_request_at.elapsed() > timeout
    }

    /// Initiate graceful shutdown by sending HTTP request to /_platform/shutdown endpoint
    /// (for CLI HTTP/1.1 instances) and the internal shutdown signal channel.
    pub async fn begin_shutdown(&mut self) {
        let id = self.id.clone();
        let addr = self.addr;

        tracing::info!(instance = %id.0, addr = %addr, "initiating graceful shutdown");

        // WASI P2/P3 HTTP instances (`trigger_handle.is_some()`) serve h2c and
        // shut down cleanly via `shutdown_tx` without a legacy HTTP/1.1 POST.
        if self.trigger_handle.is_none() && initiate_http_shutdown(addr).await.is_ok() {
            tracing::debug!(instance = %id.0, "HTTP shutdown signal sent");
        }

        if let Some(shutdown_tx) = self.shutdown_tx.take() {
            let _ = shutdown_tx.send(());
        }
    }

    /// Wait for the instance task to exit without dropping the JoinHandle on timeout.
    pub async fn await_exit(&mut self, grace_timeout: Duration) -> ShutdownOutcome {
        let id = self.id.clone();
        let Some(task) = self.task.as_mut() else {
            return ShutdownOutcome::TimedOut;
        };

        match timeout(grace_timeout, task).await {
            Ok(Ok(stats)) => {
                tracing::info!(
                    instance = %id.0,
                    fuel = stats.fuel_consumed,
                    "instance exited cleanly"
                );
                self.task.take();
                ShutdownOutcome::Exited(stats)
            }
            Ok(Err(e)) => {
                tracing::warn!(instance = %id.0, error = %e, "instance task panicked");
                self.task.take();
                ShutdownOutcome::TaskPanicked(e.to_string())
            }
            Err(_) => {
                tracing::warn!(
                    instance = %id.0,
                    "instance did not exit within {:?}; keeping it fenced until exit is confirmed",
                    grace_timeout
                );
                ShutdownOutcome::TimedOut
            }
        }
    }
}

/// Shared HTTP client for shutdown requests — avoids creating a new client per attempt.
static SHUTDOWN_CLIENT: std::sync::LazyLock<reqwest::Client> =
    std::sync::LazyLock::new(reqwest::Client::new);

/// Send HTTP POST to /_platform/shutdown endpoint.
/// Returns Ok if endpoint responds (even with error status).
async fn initiate_http_shutdown(addr: SocketAddr) -> Result<(), String> {
    let url = format!("http://{}/_platform/shutdown", addr);

    match timeout(Duration::from_secs(2), SHUTDOWN_CLIENT.post(&url).send()).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(format!("HTTP request failed: {}", e)),
        Err(_) => Err("HTTP shutdown timeout".to_string()),
    }
}

/// Wait until the TCP port is accepting connections.
/// Polls every 5ms, gives up after `max_wait`.
pub async fn wait_for_ready(addr: SocketAddr, max_wait: Duration) -> Result<(), PlatformError> {
    let deadline = tokio::time::Instant::now() + max_wait;
    loop {
        if tokio::time::Instant::now() > deadline {
            return Err(PlatformError::runtime(format!(
                "instance at {addr} did not become ready in time"
            )));
        }
        match timeout(Duration::from_millis(5), TcpStream::connect(addr)).await {
            Ok(Ok(_)) => {
                tracing::info!(%addr, "instance is ready");
                return Ok(());
            }
            _ => sleep(Duration::from_millis(5)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::InstanceId;
    use runtime::limits::IoStats;

    fn dummy_stats() -> ExecutionStats {
        ExecutionStats {
            instance_id: InstanceId::new(),
            fuel_limit: 10,
            fuel_consumed: 5,
            ram_bytes: 1024,
            wall_clock_ms: 1,
            trap: None,
            io_stats: IoStats {
                open_fds_peak: 0,
                fs_bytes_written: 0,
                net_egress_bytes: 0,
                outbound_connections: 0,
            },
        }
    }

    #[tokio::test]
    async fn test_await_exit_timeout_keeps_join_handle_for_later_reap() {
        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = shutdown_rx.await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            dummy_stats()
        });

        let mut instance = ManagedInstance {
            id: InstanceId::new(),
            app_id: AppId("test-app:v1".to_string()),
            addr: "127.0.0.1:1".parse().unwrap(),
            state: InstanceState::Ready {
                addr: "127.0.0.1:1".parse().unwrap(),
            },
            spawned_at: Instant::now(),
            last_request_at: Instant::now(),
            request_count: 0,
            task: Some(task),
            shutdown_tx: Some(shutdown_tx),
            billing_info: BillingInfo {
                tenant_id: "tenant-a".to_string(),
                fuel_quota: 100,
                ram_bytes: 2048,
            },
            tid: None,
            policy_counters: None,
            last_policy_export: PolicyCounterSnapshot::default(),
            trigger_handle: None,
        };

        instance.begin_shutdown().await;
        let outcome = instance.await_exit(Duration::from_millis(1)).await;
        assert!(matches!(outcome, ShutdownOutcome::TimedOut));
        assert!(instance.task.is_some());
        assert!(instance.shutdown_tx.is_none());

        tokio::time::sleep(Duration::from_millis(75)).await;
        let outcome = instance.await_exit(Duration::from_secs(1)).await;
        assert!(matches!(outcome, ShutdownOutcome::Exited(_)));
        assert!(instance.task.is_none());
    }
}
