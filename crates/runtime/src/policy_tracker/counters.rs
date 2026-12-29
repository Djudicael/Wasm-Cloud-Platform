use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Default)]
struct HostManagedTcpCloses {
    enabled: bool,
    pending: usize,
    ports: HashMap<(u16, u16), u32>,
}

// Bound retained close-event ownership even when the kernel consumer stalls.
const MAX_PENDING_HOST_TCP_CLOSES: usize = 65_536;

#[derive(Debug, Default)]
struct EgressWindow {
    buckets: VecDeque<(u64, u64)>,
    total: u64,
}

impl EgressWindow {
    fn bucket_ms(window_secs: u64) -> u64 {
        if window_secs <= 10 {
            50
        } else if window_secs <= 600 {
            500
        } else {
            1_000
        }
    }

    fn prune(&mut self, now_ms: u64, window_ms: u64) {
        while let Some(&(ts_ms, bytes)) = self.buckets.front() {
            if ts_ms.saturating_add(window_ms) <= now_ms {
                self.buckets.pop_front();
                self.total = self.total.saturating_sub(bytes);
            } else {
                break;
            }
        }
    }

    fn record(&mut self, now_ms: u64, bucket_ms: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        let slot = (now_ms / bucket_ms) * bucket_ms;
        if let Some((last_slot, last_bytes)) = self.buckets.back_mut() {
            if *last_slot == slot {
                *last_bytes = last_bytes.saturating_add(bytes);
                self.total = self.total.saturating_add(bytes);
                return;
            }
        }
        self.buckets.push_back((slot, bytes));
        self.total = self.total.saturating_add(bytes);
    }
}

struct EgressDrainHook(Mutex<Option<Arc<dyn Fn() + Send + Sync>>>);

impl Default for EgressDrainHook {
    fn default() -> Self {
        Self(Mutex::new(None))
    }
}

impl std::fmt::Debug for EgressDrainHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let installed = self.0.lock().map(|g| g.is_some()).unwrap_or(false);
        f.debug_tuple("EgressDrainHook").field(&installed).finish()
    }
}

/// Atomic counters for a single instance's policy enforcement.
/// Shared between the WASI host functions and the metrics exporter.
#[derive(Debug)]
pub struct PolicyCounters {
    pub http_activity: std::sync::Arc<crate::request_activity::RequestActivity>,
    /// Sum of measured fuel from completed/cancelled HTTP request Stores.
    pub http_fuel_consumed: AtomicU64,
    host_socket_lifecycle: AtomicBool,
    host_tcp_closes: Mutex<HostManagedTcpCloses>,
    // Network counters
    pub outbound_connections_active: AtomicU32,
    pub outbound_connections_total: AtomicU64,
    pub egress_bytes: AtomicU64,
    egress_origin: Instant,
    egress_window: Mutex<EgressWindow>,
    egress_drain_threshold: AtomicU64,
    egress_drain_triggered: AtomicBool,
    egress_drain_hook: EgressDrainHook,
    pub io_connect_timeouts: AtomicU64,
    pub io_read_timeouts: AtomicU64,
    pub io_write_timeouts: AtomicU64,
    pub io_http_timeouts: AtomicU64,
    pub dns_lookups_total: AtomicU64,
    pub inbound_connections_active: AtomicU32,

    // Runtime resource limiter counters
    pub current_memory_bytes: AtomicU64,
    pub memory_bytes_peak: AtomicU64,
    pub current_table_elements: AtomicU64,
    pub table_elements_peak: AtomicU64,

    // Filesystem counters
    pub open_fds: AtomicU32,
    pub open_fds_peak: AtomicU32,
    pub fd_open_total: AtomicU64,
    pub fs_write_bytes: AtomicU64,
    pub fs_read_bytes: AtomicU64,
    pub file_creates_total: AtomicU64,
    pub file_deletes_total: AtomicU64,

    // Violation counters
    pub connection_denied_total: AtomicU64,
    pub egress_denied_total: AtomicU64,
    pub fd_denied_total: AtomicU64,
    pub fs_write_denied_total: AtomicU64,
    pub bind_denied_total: AtomicU64,
    pub dns_denied_total: AtomicU64,
    pub memory_growth_denied_total: AtomicU64,
    pub table_growth_denied_total: AtomicU64,
}

impl Default for PolicyCounters {
    fn default() -> Self {
        Self::new()
    }
}

impl PolicyCounters {
    pub fn new() -> Self {
        PolicyCounters {
            http_activity: std::sync::Arc::default(),
            http_fuel_consumed: AtomicU64::new(0),
            host_socket_lifecycle: AtomicBool::new(false),
            host_tcp_closes: Mutex::new(HostManagedTcpCloses::default()),
            outbound_connections_active: AtomicU32::new(0),
            outbound_connections_total: AtomicU64::new(0),
            egress_bytes: AtomicU64::new(0),
            egress_origin: Instant::now(),
            egress_window: Mutex::new(EgressWindow::default()),
            egress_drain_threshold: AtomicU64::new(0),
            egress_drain_triggered: AtomicBool::new(false),
            egress_drain_hook: EgressDrainHook::default(),
            io_connect_timeouts: AtomicU64::new(0),
            io_read_timeouts: AtomicU64::new(0),
            io_write_timeouts: AtomicU64::new(0),
            io_http_timeouts: AtomicU64::new(0),
            dns_lookups_total: AtomicU64::new(0),
            inbound_connections_active: AtomicU32::new(0),
            current_memory_bytes: AtomicU64::new(0),
            memory_bytes_peak: AtomicU64::new(0),
            current_table_elements: AtomicU64::new(0),
            table_elements_peak: AtomicU64::new(0),
            open_fds: AtomicU32::new(0),
            open_fds_peak: AtomicU32::new(0),
            fd_open_total: AtomicU64::new(0),
            fs_write_bytes: AtomicU64::new(0),
            fs_read_bytes: AtomicU64::new(0),
            file_creates_total: AtomicU64::new(0),
            file_deletes_total: AtomicU64::new(0),
            connection_denied_total: AtomicU64::new(0),
            egress_denied_total: AtomicU64::new(0),
            fd_denied_total: AtomicU64::new(0),
            fs_write_denied_total: AtomicU64::new(0),
            bind_denied_total: AtomicU64::new(0),
            dns_denied_total: AtomicU64::new(0),
            memory_growth_denied_total: AtomicU64::new(0),
            table_growth_denied_total: AtomicU64::new(0),
        }
    }

    pub fn enable_host_socket_lifecycle(&self) {
        self.host_socket_lifecycle.store(true, Ordering::Release);
    }

    pub fn uses_host_socket_lifecycle(&self) -> bool {
        self.host_socket_lifecycle.load(Ordering::Acquire)
    }

    /// Enable before guest execution when a supervisor consumes kernel closes.
    pub fn enable_host_tcp_close_tracking(&self) {
        self.host_tcp_closes
            .lock()
            .expect("TCP close ownership lock")
            .enabled = true;
    }

    /// Legacy raw consumers defer teardown to this observer; platform stores
    /// enable host resource-lifecycle accounting instead.
    pub(crate) fn tcp_close_observation_enabled(&self) -> bool {
        self.host_tcp_closes
            .lock()
            .expect("TCP close ownership lock")
            .enabled
    }

    /// Register before connecting a host-managed socket. Keep the token until
    /// its kernel close event, even after RAII teardown, so delayed events cannot
    /// release another connection's slot. A stalled observer fails closed at a
    /// bounded backlog; no observer requires no retained ownership tokens.
    pub fn track_host_tcp_close(&self, source_port: u16, destination_port: u16) -> bool {
        if self.uses_host_socket_lifecycle() {
            return true;
        }
        let mut state = self
            .host_tcp_closes
            .lock()
            .expect("TCP close ownership lock");
        if !state.enabled {
            return true;
        }
        if state.pending >= MAX_PENDING_HOST_TCP_CLOSES {
            return false;
        }
        *state
            .ports
            .entry((source_port, destination_port))
            .or_default() += 1;
        state.pending += 1;
        true
    }

    /// True means RAII owns this close; kernel accounting must not decrement.
    pub fn consume_host_tcp_close(&self, source_port: u16, destination_port: u16) -> bool {
        let mut state = self
            .host_tcp_closes
            .lock()
            .expect("TCP close ownership lock");
        let key = (source_port, destination_port);
        let Some(count) = state.ports.get_mut(&key) else {
            return false;
        };
        *count -= 1;
        if *count == 0 {
            state.ports.remove(&key);
        }
        state.pending -= 1;
        true
    }

    /// Install a one-shot callback invoked the first time cumulative lifetime
    /// `egress_bytes` reaches or exceeds `threshold_bytes`.
    pub fn set_egress_drain_hook<F>(&self, threshold_bytes: u64, hook: F)
    where
        F: Fn() + Send + Sync + 'static,
    {
        if threshold_bytes == 0 {
            return;
        }
        if let Ok(mut slot) = self.egress_drain_hook.0.lock() {
            *slot = Some(Arc::new(hook));
        }
        self.egress_drain_threshold
            .store(threshold_bytes, Ordering::Release);
        let current = self.egress_bytes.load(Ordering::Acquire);
        if current >= threshold_bytes {
            self.maybe_trigger_egress_drain(current);
        }
    }

    pub fn egress_drain_triggered(&self) -> bool {
        self.egress_drain_triggered.load(Ordering::Acquire)
    }

    pub(super) fn maybe_trigger_egress_drain(&self, current_egress_bytes: u64) {
        let threshold = self.egress_drain_threshold.load(Ordering::Acquire);
        if threshold == 0 || current_egress_bytes < threshold {
            return;
        }
        if self.egress_drain_triggered.swap(true, Ordering::AcqRel) {
            return;
        }
        let hook = self
            .egress_drain_hook
            .0
            .lock()
            .ok()
            .and_then(|slot| slot.clone());
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Current bytes recorded within the rolling `window_secs` window.
    pub fn window_egress_bytes(&self, window_secs: u64) -> u64 {
        if window_secs == 0 {
            return self.egress_bytes.load(Ordering::Acquire);
        }
        let now_ms = self.egress_origin.elapsed().as_millis() as u64;
        let window_ms = window_secs.saturating_mul(1_000);
        if let Ok(mut window) = self.egress_window.lock() {
            window.prune(now_ms, window_ms);
            window.total
        } else {
            0
        }
    }

    /// Reserve egress bytes within a rolling time window.
    /// Always increments cumulative `egress_bytes` on success so lifetime metrics
    /// stay monotonic.
    pub(super) fn reserve_window_egress(
        &self,
        window_secs: u64,
        limit: u64,
        requested: u64,
        allow_partial: bool,
    ) -> Result<u64, u64> {
        let now_ms = self.egress_origin.elapsed().as_millis() as u64;
        let window_ms = window_secs.saturating_mul(1_000);
        let bucket_ms = EgressWindow::bucket_ms(window_secs);
        let mut window = self
            .egress_window
            .lock()
            .expect("egress sliding window lock");
        window.prune(now_ms, window_ms);
        let current = window.total;
        let remaining = limit.saturating_sub(current);
        let grant = if allow_partial {
            if remaining == 0 {
                return Err(current);
            }
            requested.min(remaining)
        } else {
            if requested > remaining {
                return Err(current);
            }
            requested
        };
        window.record(now_ms, bucket_ms, grant);
        drop(window);
        let new_total = self.egress_bytes.fetch_add(grant, Ordering::AcqRel) + grant;
        self.maybe_trigger_egress_drain(new_total);
        Ok(grant)
    }

    /// Refund bytes previously reserved via `reserve_window_egress` that were
    /// not actually written to the kernel socket (e.g. partial write or WouldBlock).
    pub(super) fn refund_window_egress(&self, window_secs: u64, bytes: u64) {
        if bytes == 0 {
            return;
        }
        if window_secs > 0 {
            if let Ok(mut window) = self.egress_window.lock() {
                let mut remaining = bytes;
                while remaining > 0 {
                    let Some((_, slot_bytes)) = window.buckets.back_mut() else {
                        break;
                    };
                    let take = (*slot_bytes).min(remaining);
                    *slot_bytes -= take;
                    let empty = *slot_bytes == 0;
                    window.total = window.total.saturating_sub(take);
                    remaining -= take;
                    if empty {
                        window.buckets.pop_back();
                    }
                }
            }
        }
        let _ = self
            .egress_bytes
            .try_update(Ordering::AcqRel, Ordering::Acquire, |current| {
                Some(current.saturating_sub(bytes))
            });
    }
}

#[cfg(test)]
mod close_tracking_tests {
    use super::*;

    #[test]
    fn stalled_close_observation_is_bounded_and_reused_ports_keep_distinct_tokens() {
        let counters = PolicyCounters::new();
        counters.enable_host_tcp_close_tracking();
        for _ in 0..MAX_PENDING_HOST_TCP_CLOSES {
            assert!(counters.track_host_tcp_close(40_000, 443));
        }
        assert!(!counters.track_host_tcp_close(40_001, 443));
        assert!(counters.consume_host_tcp_close(40_000, 443));
        assert!(counters.track_host_tcp_close(40_001, 443));
        assert!(counters.consume_host_tcp_close(40_001, 443));
        assert!(!counters.consume_host_tcp_close(40_001, 443));
    }
}
