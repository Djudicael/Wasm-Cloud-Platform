// crates/runtime/src/limits.rs
use common::error::PlatformError;
use common::types::{ExtendedLimits, FuelQuota, MemoryPages};
use std::sync::Arc;
use wasmtime::{ResourceLimiter, Store, UpdateDeadline};

use crate::policy_tracker::{PolicyCounters, PolicyEnforcer};

pub const RAW_SOCKET_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
pub const RAW_SOCKET_IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Apply resource limits to a Store before creating an Instance.
///
/// The engine epoch advances every 10 ms. Production requests therefore get a
/// 30-second default coarse wall-clock ceiling while fuel remains the fine-grained CPU
/// limit. A 100 ms deadline interrupted legitimate CPU-heavy work such as
/// Argon2 password verification.
#[cfg(not(test))]
pub const EPOCH_DEADLINE_TICKS: u64 = 3_000;

// Keep interruption tests fast without weakening the production deadline.
#[cfg(test)]
pub const EPOCH_DEADLINE_TICKS: u64 = 10;

pub fn configure_store<T>(store: &mut Store<T>, fuel: FuelQuota) -> Result<(), PlatformError> {
    configure_request_store(store, fuel, None)
}

fn request_epoch_ticks(timeout_ms: Option<u32>) -> Result<u64, PlatformError> {
    let duration = common::types::request_timeout_duration(timeout_ms)
        .map_err(|message| PlatformError::ConfigValidation(message.into()))?;
    Ok(if timeout_ms.is_none() {
        EPOCH_DEADLINE_TICKS
    } else {
        // The shared ticker advances every 10ms. Never round below the budget.
        u64::try_from(duration.as_millis())
            .unwrap_or(u64::MAX)
            .div_ceil(10)
    })
}

pub fn configure_request_store<T>(
    store: &mut Store<T>,
    fuel: FuelQuota,
    timeout_ms: Option<u32>,
) -> Result<(), PlatformError> {
    let ticks = request_epoch_ticks(timeout_ms)?;
    configure_fuel(store, fuel)?;

    // Per-request WASI HTTP stores have a finite wall-clock budget.
    // CLI-style HTTP servers must use `configure_service_store` instead: their
    // entry point intentionally remains active for the service lifetime.
    store.epoch_deadline_trap();
    store.set_epoch_deadline(ticks);

    tracing::debug!(
        fuel = fuel.0,
        epoch_deadline_ticks = ticks,
        "request store fuel and epoch limits configured"
    );
    Ok(())
}

/// Cooperative async yield interval in Wasm instructions (~0.2-0.5 ms per
/// slice). Keeps sub-millisecond preemption on the single-threaded Tokio
/// reactor while avoiding the ~100k/s fiber context-switch overhead of 10k.
const ASYNC_FUEL_YIELD_INTERVAL: u64 = 250_000;

/// Configure a per-request async store with cooperative fuel yielding so
/// CPU-heavy guest code cannot monopolize the single-threaded Tokio reactor.
pub fn configure_async_request_store<T>(
    store: &mut Store<T>,
    fuel: FuelQuota,
    timeout_ms: Option<u32>,
) -> Result<(), PlatformError> {
    configure_request_store(store, fuel, timeout_ms)?;
    store
        .fuel_async_yield_interval(Some(ASYNC_FUEL_YIELD_INTERVAL))
        .map_err(|e| PlatformError::runtime(format!("fuel async yield error: {e}")))?;
    Ok(())
}

/// Configure a scheduled-trigger async store whose wall-clock epoch deadline
/// tracks the validated `ScheduleTrigger::timeout` duration directly (which
/// may be shorter than 1 s in tests or longer than the HTTP request ceiling).
pub fn configure_async_trigger_store<T>(
    store: &mut Store<T>,
    fuel: FuelQuota,
    deadline: std::time::Duration,
) -> Result<(), PlatformError> {
    let ticks = u64::try_from(deadline.as_millis())
        .unwrap_or(u64::MAX)
        .div_ceil(10)
        .max(1);
    configure_fuel(store, fuel)?;
    store.epoch_deadline_trap();
    store.set_epoch_deadline(ticks);
    store
        .fuel_async_yield_interval(Some(ASYNC_FUEL_YIELD_INTERVAL))
        .map_err(|e| PlatformError::runtime(format!("fuel async yield error: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod request_budget_tests {
    use super::*;
    #[test]
    fn optional_budget_rounds_up_and_cannot_disable_interrupts() {
        assert_eq!(request_epoch_ticks(None).unwrap(), EPOCH_DEADLINE_TICKS);
        assert_eq!(request_epoch_ticks(Some(1000)).unwrap(), 100);
        assert_eq!(request_epoch_ticks(Some(1001)).unwrap(), 101);
        assert_eq!(request_epoch_ticks(Some(180000)).unwrap(), 18000);
        assert!(request_epoch_ticks(Some(0)).is_err());
        assert!(request_epoch_ticks(Some(300001)).is_err());
    }
    fn engine() -> wasmtime::Engine {
        let mut config = wasmtime::Config::new();
        config.consume_fuel(true).epoch_interruption(true);
        wasmtime::Engine::new(&config).unwrap()
    }
    #[test]
    fn opted_in_deadline_still_traps_at_its_exact_epoch_budget() {
        let engine = engine();
        let module = wasmtime::Module::new(
            &engine,
            wat::parse_str("(module (func (export \"run\")))").unwrap(),
        )
        .unwrap();
        let mut store = Store::new(&engine, ());
        configure_request_store(&mut store, FuelQuota(10000), Some(1000)).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let run = instance
            .get_typed_func::<(), ()>(&mut store, "run")
            .unwrap();
        for _ in 0..99 {
            engine.increment_epoch();
        }
        run.call(&mut store, ()).unwrap();
        engine.increment_epoch();
        assert_eq!(
            run.call(&mut store, ())
                .unwrap_err()
                .downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::Interrupt)
        );
    }
    #[test]
    fn longer_wall_budget_does_not_bypass_fuel() {
        let engine = engine();
        let module = wasmtime::Module::new(
            &engine,
            wat::parse_str("(module (func (export \"run\") (loop br 0)))").unwrap(),
        )
        .unwrap();
        let mut store = Store::new(&engine, ());
        configure_request_store(&mut store, FuelQuota(100), Some(300000)).unwrap();
        let instance = wasmtime::Instance::new(&mut store, &module, &[]).unwrap();
        let run = instance
            .get_typed_func::<(), ()>(&mut store, "run")
            .unwrap();
        assert_eq!(
            run.call(&mut store, ())
                .unwrap_err()
                .downcast_ref::<wasmtime::Trap>(),
            Some(&wasmtime::Trap::OutOfFuel)
        );
    }
}

/// Apply limits to a long-lived CLI-style service store.
///
/// Epoch checkpoints continue execution rather than imposing a fixed lifetime.
/// Fuel still bounds guest CPU instructions, while shutdown and health policy
/// remain owned by the supervisor.
pub fn configure_service_store<T>(
    store: &mut Store<T>,
    fuel: FuelQuota,
) -> Result<(), PlatformError> {
    configure_fuel(store, fuel)?;
    store.epoch_deadline_callback(|_| Ok(UpdateDeadline::Continue(EPOCH_DEADLINE_TICKS)));
    store.set_epoch_deadline(EPOCH_DEADLINE_TICKS);

    tracing::debug!(
        fuel = fuel.0,
        epoch_deadline_ticks = EPOCH_DEADLINE_TICKS,
        "long-lived service store fuel and epoch checkpoints configured"
    );
    Ok(())
}

fn configure_fuel<T>(store: &mut Store<T>, fuel: FuelQuota) -> Result<(), PlatformError> {
    // Every Wasm instruction decrements this counter.
    store
        .set_fuel(fuel.0)
        .map_err(|e| PlatformError::runtime(format!("fuel error: {e}")))?;
    Ok(())
}

/// Read how much fuel remains after execution.
pub fn read_fuel_remaining<T>(store: &Store<T>) -> u64 {
    store.get_fuel().unwrap_or_else(|e| {
        tracing::debug!("Failed to read fuel: {}", e);
        0
    })
}

/// A simple resource limiter that enforces maximum memory pages.
pub struct MemoryLimiter {
    max_memory: u64,
    memory_used: u64,
    last_memory_growth_delta: u64,
    max_table_elements: u32,
    table_elements: u32,
    last_table_growth_delta: u32,
    policy_counters: Option<Arc<PolicyCounters>>,
}

impl std::fmt::Debug for MemoryLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryLimiter")
            .field("max_memory", &self.max_memory)
            .field("memory_used", &self.memory_used)
            .field("max_table_elements", &self.max_table_elements)
            .field("table_elements", &self.table_elements)
            .field("policy_counters", &self.policy_counters.is_some())
            .finish()
    }
}

impl MemoryLimiter {
    pub fn new(
        limit: MemoryPages,
        extended_limits: ExtendedLimits,
        policy_counters: Option<Arc<PolicyCounters>>,
    ) -> Self {
        Self {
            max_memory: limit.to_bytes(),
            memory_used: 0,
            last_memory_growth_delta: 0,
            max_table_elements: extended_limits.max_table_elements,
            table_elements: 0,
            last_table_growth_delta: 0,
            policy_counters,
        }
    }

    pub fn current_memory(&self) -> u64 {
        self.memory_used
    }

    pub fn current_table_elements(&self) -> u32 {
        self.table_elements
    }

    fn record_memory_growth_denied(&self) {
        if let Some(counters) = self.policy_counters.as_ref() {
            counters
                .memory_growth_denied_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn record_table_growth_denied(&self) {
        if let Some(counters) = self.policy_counters.as_ref() {
            counters
                .table_growth_denied_total
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    fn record_memory_growth(&self, delta: u64) {
        if let Some(counters) = self.policy_counters.as_ref() {
            let total = counters
                .current_memory_bytes
                .fetch_add(delta, std::sync::atomic::Ordering::Relaxed)
                + delta;
            PolicyEnforcer::update_peak_u64(&counters.memory_bytes_peak, total);
        }
    }

    fn record_table_growth(&self, delta: u32) {
        if let Some(counters) = self.policy_counters.as_ref() {
            let delta = u64::from(delta);
            let total = counters
                .current_table_elements
                .fetch_add(delta, std::sync::atomic::Ordering::Relaxed)
                + delta;
            PolicyEnforcer::update_peak_u64(&counters.table_elements_peak, total);
        }
    }
}

impl Drop for MemoryLimiter {
    fn drop(&mut self) {
        if let Some(counters) = &self.policy_counters {
            counters
                .current_memory_bytes
                .fetch_sub(self.memory_used, std::sync::atomic::Ordering::Relaxed);
            counters.current_table_elements.fetch_sub(
                u64::from(self.table_elements),
                std::sync::atomic::Ordering::Relaxed,
            );
        }
    }
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        let delta = (desired as u64).saturating_sub(current as u64);
        let next_total = self.memory_used.saturating_add(delta);
        if maximum.is_some_and(|max| desired > max) || next_total > self.max_memory {
            self.record_memory_growth_denied();
            return Ok(false);
        }
        self.memory_used = next_total;
        self.last_memory_growth_delta = delta;
        self.record_memory_growth(delta);
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> Result<(), wasmtime::Error> {
        let delta = std::mem::take(&mut self.last_memory_growth_delta);
        if delta > 0 {
            self.memory_used = self.memory_used.saturating_sub(delta);
            if let Some(counters) = self.policy_counters.as_ref() {
                counters
                    .current_memory_bytes
                    .fetch_sub(delta, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> Result<bool, wasmtime::Error> {
        let Ok(desired_u32) = u32::try_from(desired) else {
            self.record_table_growth_denied();
            return Ok(false);
        };
        let current_u32 = u32::try_from(current).unwrap_or(u32::MAX);
        let delta = desired_u32.saturating_sub(current_u32);
        if maximum.is_some_and(|max| desired > max)
            || delta > self.max_table_elements - self.table_elements
        {
            self.record_table_growth_denied();
            return Ok(false);
        }
        self.table_elements += delta;
        self.last_table_growth_delta = delta;
        self.record_table_growth(delta);
        Ok(true)
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> Result<(), wasmtime::Error> {
        let delta = std::mem::take(&mut self.last_table_growth_delta);
        if delta > 0 {
            self.table_elements = self.table_elements.saturating_sub(delta);
            if let Some(counters) = self.policy_counters.as_ref() {
                counters
                    .current_table_elements
                    .fetch_sub(u64::from(delta), std::sync::atomic::Ordering::Relaxed);
            }
        }
        Ok(())
    }
}

/// I/O statistics collected during execution.
/// Populated from `PolicyCounters` after the instance finishes running.
#[derive(Debug, Clone)]
pub struct IoStats {
    pub open_fds_peak: u32,
    pub fs_bytes_written: u64,
    pub net_egress_bytes: u64,
    pub outbound_connections: u32,
}

#[cfg(test)]
mod tests {
    use super::MemoryLimiter;
    use crate::policy_tracker::PolicyCounters;
    use common::types::{ExtendedLimits, MemoryPages};
    use std::sync::Arc;
    use wasmtime::ResourceLimiter;

    #[test]
    fn test_memory_limiter_enforces_table_limit() {
        let mut limiter = MemoryLimiter::new(MemoryPages(10), ExtendedLimits::default(), None);
        assert!(limiter.table_growing(0, 1024, None).unwrap());
        assert_eq!(limiter.current_table_elements(), 1024);

        let over_limit = ExtendedLimits {
            max_table_elements: 32,
            ..ExtendedLimits::default()
        };
        let mut limiter = MemoryLimiter::new(MemoryPages(10), over_limit, None);
        assert!(limiter.table_growing(0, 32, None).unwrap());
        assert!(!limiter.table_growing(32, 33, None).unwrap());
        assert_eq!(limiter.current_table_elements(), 32);
    }

    #[test]
    fn test_memory_limiter_updates_policy_counters_authoritatively() {
        let counters = Arc::new(PolicyCounters::new());
        let over_limit = ExtendedLimits {
            max_table_elements: 16,
            ..ExtendedLimits::default()
        };
        let mut limiter = MemoryLimiter::new(MemoryPages(2), over_limit, Some(counters.clone()));

        assert!(limiter.memory_growing(0, 65_536, None).unwrap());
        assert_eq!(
            counters
                .current_memory_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            65_536
        );
        assert_eq!(
            counters
                .memory_bytes_peak
                .load(std::sync::atomic::Ordering::Relaxed),
            65_536
        );

        assert!(!limiter.memory_growing(65_536, 196_608, None).unwrap());
        assert_eq!(
            counters
                .memory_growth_denied_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );

        assert!(limiter.table_growing(0, 8, None).unwrap());
        assert_eq!(
            counters
                .current_table_elements
                .load(std::sync::atomic::Ordering::Relaxed),
            8
        );
        assert_eq!(
            counters
                .table_elements_peak
                .load(std::sync::atomic::Ordering::Relaxed),
            8
        );

        assert!(!limiter.table_growing(8, 17, None).unwrap());
        assert_eq!(
            counters
                .table_growth_denied_total
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
    }

    #[test]
    fn growth_past_declared_maximum_preserves_budget_for_other_resources() {
        let mut limiter = MemoryLimiter::new(MemoryPages(2), ExtendedLimits::default(), None);
        assert!(limiter.memory_growing(0, 65_536, Some(65_536)).unwrap());
        assert!(!limiter
            .memory_growing(65_536, 131_072, Some(65_536))
            .unwrap());
        assert!(limiter.memory_growing(0, 65_536, None).unwrap());
        assert_eq!(limiter.current_memory(), 131_072);

        assert!(limiter.table_growing(0, 1, Some(1)).unwrap());
        assert!(!limiter.table_growing(1, 2, Some(1)).unwrap());
        assert_eq!(limiter.current_table_elements(), 1);
    }

    #[test]
    fn shared_gauges_track_live_stores_and_preserve_the_peak() {
        use std::sync::atomic::Ordering::Relaxed;
        let counters = Arc::new(PolicyCounters::new());
        let make_limiter = || {
            MemoryLimiter::new(
                MemoryPages(2),
                ExtendedLimits::default(),
                Some(counters.clone()),
            )
        };
        let mut first = make_limiter();
        let mut second = make_limiter();
        for limiter in [&mut first, &mut second] {
            assert!(limiter.memory_growing(0, 65536, None).unwrap());
            assert!(limiter.table_growing(0, 8, None).unwrap());
        }
        assert_eq!(counters.current_memory_bytes.load(Relaxed), 131072);
        assert_eq!(counters.current_table_elements.load(Relaxed), 16);
        drop(first);
        assert_eq!(counters.current_memory_bytes.load(Relaxed), 65536);
        assert_eq!(counters.current_table_elements.load(Relaxed), 8);
        drop(second);
        assert_eq!(counters.current_memory_bytes.load(Relaxed), 0);
        assert_eq!(counters.current_table_elements.load(Relaxed), 0);
        assert_eq!(counters.memory_bytes_peak.load(Relaxed), 131072);
        assert_eq!(counters.table_elements_peak.load(Relaxed), 16);
    }

    #[test]
    fn aggregate_table_count_cannot_overflow() {
        let mut limiter = MemoryLimiter::new(
            MemoryPages(1),
            ExtendedLimits {
                max_table_elements: u32::MAX,
                ..ExtendedLimits::default()
            },
            None,
        );
        assert!(limiter.table_growing(0, u32::MAX as usize, None).unwrap());
        assert!(!limiter.table_growing(0, 1, None).unwrap());
    }

    #[test]
    fn test_memory_limiter_accumulates_across_multiple_memories_and_tables() {
        let mut limiter = MemoryLimiter::new(
            MemoryPages(2),
            ExtendedLimits {
                max_table_elements: 16,
                ..ExtendedLimits::default()
            },
            None,
        );
        assert!(limiter.memory_growing(0, 65_536, None).unwrap());
        assert_eq!(limiter.current_memory(), 65_536);
        assert!(limiter.memory_growing(0, 65_536, None).unwrap());
        assert_eq!(limiter.current_memory(), 131_072);
        assert!(!limiter.memory_growing(0, 65_536, None).unwrap());
        assert_eq!(limiter.current_memory(), 131_072);

        assert!(limiter.table_growing(0, 10, None).unwrap());
        assert!(limiter.table_growing(0, 6, None).unwrap());
        assert!(!limiter.table_growing(0, 1, None).unwrap());
        assert_eq!(limiter.current_table_elements(), 16);
    }
}
