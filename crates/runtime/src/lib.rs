pub mod compiler;
pub mod executor;
pub mod limits;
mod policy_boundary;
pub mod policy_tracker;
pub mod request_activity;
pub mod virtual_dns;

#[cfg(test)]
mod tests;

use common::{config::RuntimeSection, error::PlatformError, types::AppConfig};
use executor::PreparedModule;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wasmtime::Engine;

pub use policy_boundary::{
    current_policy_boundary, PolicyBoundaryCapability, PolicyEnforcementLayer,
    POLICY_BOUNDARY_CAPABILITIES,
};

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);

static PREPARED_MODULES_LOADED: AtomicU64 = AtomicU64::new(0);
static P3_WARM_SLOTS_RETAINED: AtomicU64 = AtomicU64::new(0);
static P3_WARM_SLOTS_MEMORY_BYTES: AtomicU64 = AtomicU64::new(0);
static P3_WARM_SLOTS_GLOBAL_LIMIT: AtomicU64 = AtomicU64::new(64);
static MEMORY_PRESSURE_THRESHOLD_BYTES: AtomicU64 = AtomicU64::new(0);
static MEMORY_PRESSURE_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Snapshot of runtime memory-retaining objects for `/readyz`, `/status`, and `/metrics`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RuntimeMemoryTelemetry {
    pub prepared_modules_loaded: u64,
    pub p3_warm_slots_retained: u64,
    pub p3_warm_slots_memory_bytes: u64,
}

pub fn memory_telemetry() -> RuntimeMemoryTelemetry {
    RuntimeMemoryTelemetry {
        prepared_modules_loaded: PREPARED_MODULES_LOADED.load(Ordering::Relaxed),
        p3_warm_slots_retained: P3_WARM_SLOTS_RETAINED.load(Ordering::Relaxed),
        p3_warm_slots_memory_bytes: P3_WARM_SLOTS_MEMORY_BYTES.load(Ordering::Relaxed),
    }
}

pub(crate) fn record_prepared_module_loaded() {
    PREPARED_MODULES_LOADED.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn record_prepared_module_dropped() {
    let _ = PREPARED_MODULES_LOADED.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(1))
    });
}

pub(crate) fn record_p3_warm_slot_retained(bytes: u64) {
    P3_WARM_SLOTS_RETAINED.fetch_add(1, Ordering::Relaxed);
    P3_WARM_SLOTS_MEMORY_BYTES.fetch_add(bytes, Ordering::Relaxed);
}

pub(crate) fn record_p3_warm_slot_released(bytes: u64) {
    let _ = P3_WARM_SLOTS_RETAINED.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(1))
    });
    let _ = P3_WARM_SLOTS_MEMORY_BYTES.try_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
        Some(v.saturating_sub(bytes))
    });
}

/// Configure the RSS threshold (bytes) above which P3 warm pools proactively
/// evict idle slots during background sweeps.
pub fn set_memory_pressure_threshold_bytes(threshold_bytes: u64) {
    MEMORY_PRESSURE_THRESHOLD_BYTES.store(threshold_bytes, Ordering::Relaxed);
    if threshold_bytes == 0 {
        MEMORY_PRESSURE_ACTIVE.store(false, Ordering::Relaxed);
    } else if let Some(m) = common::health::process_memory_breakdown() {
        MEMORY_PRESSURE_ACTIVE.store(m.vm_rss_bytes >= threshold_bytes, Ordering::Relaxed);
    }
}

/// Update the lock-free cached memory pressure flag from the node's periodic
/// metrics sampler so the P3 hot path never reads `/proc/self/status` per request.
pub fn refresh_memory_pressure_state(vm_rss_bytes: u64) {
    let threshold = MEMORY_PRESSURE_THRESHOLD_BYTES.load(Ordering::Relaxed);
    let active = threshold > 0 && vm_rss_bytes >= threshold;
    MEMORY_PRESSURE_ACTIVE.store(active, Ordering::Relaxed);
}

pub(crate) fn is_under_memory_pressure() -> bool {
    MEMORY_PRESSURE_ACTIVE.load(Ordering::Relaxed)
}

pub(crate) fn p3_warm_slots_global_limit() -> u64 {
    P3_WARM_SLOTS_GLOBAL_LIMIT.load(Ordering::Relaxed)
}

pub(crate) fn p3_warm_slots_retained() -> u64 {
    P3_WARM_SLOTS_RETAINED.load(Ordering::Relaxed)
}

/// Bound glibc malloc arena count early at process startup so multi-threaded
/// Cranelift AOT compiles and Tokio/Pingora workers do not scatter permanent
/// heap fragmentation across dozens of per-thread arenas.
pub fn tune_process_allocator() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        // glibc M_ARENA_MAX = -8
        const M_ARENA_MAX: i32 = -8;
        extern "C" {
            fn mallopt(param: i32, value: i32) -> i32;
        }
        unsafe {
            let _ = mallopt(M_ARENA_MAX, 4);
        }
    }
}

/// Minimum interval between process-wide glibc `malloc_trim(0)` calls so
/// concurrent P3 instance sweeps do not contend on global arena locks.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
const HEAP_TRIM_MIN_INTERVAL_SECS: u64 = 10;

#[cfg(all(target_os = "linux", target_env = "gnu"))]
static LAST_HEAP_TRIM_UNIX_SECS: AtomicU64 = AtomicU64::new(0);

/// Return unused heap pages across glibc arenas back to the OS kernel
/// (rate-limited process-wide to prevent arena lock contention across P3 threads).
/// No-op on non-glibc targets.
pub fn trim_process_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let prev = LAST_HEAP_TRIM_UNIX_SECS.load(Ordering::Relaxed);
        if now.saturating_sub(prev) < HEAP_TRIM_MIN_INTERVAL_SECS {
            return;
        }
        if LAST_HEAP_TRIM_UNIX_SECS
            .compare_exchange(prev, now, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        extern "C" {
            fn malloc_trim(pad: usize) -> i32;
        }
        unsafe {
            let _ = malloc_trim(0);
        }
    }
}

fn start_epoch_thread(engine: &Engine) -> Result<(), PlatformError> {
    let weak = engine.weak();
    std::thread::Builder::new()
        .name("wasmtime-epoch-ticker".to_string())
        .spawn(move || {
            while let Some(engine) = weak.upgrade() {
                std::thread::sleep(EPOCH_TICK_INTERVAL);
                engine.increment_epoch();
            }
        })
        .map_err(|e| {
            PlatformError::runtime(format!("failed to spawn Wasmtime epoch ticker: {e}"))
        })?;
    Ok(())
}

#[derive(Clone)]
struct OutOfProcessCompiler {
    helper_bin: PathBuf,
    runtime_config: RuntimeSection,
}

/// High-level runtime handle shared across the node.
#[derive(Clone)]
pub struct WasmRuntime {
    pub engine: Arc<Engine>,
    artifact_hmac_key: Option<[u8; 32]>,
    artifact_mmap_dir: Option<PathBuf>,
    p3_warm_pool: executor::P3WarmPoolConfig,
    out_of_process_compiler: Option<OutOfProcessCompiler>,
    /// Serialize AOT Cranelift compilations so burst deployments of many
    /// components cannot stack multiple 200-400 MiB compiler IR heaps at once.
    compile_lock: Arc<Mutex<()>>,
}

impl WasmRuntime {
    /// Create a new WasmRuntime with a Cranelift-based AOT engine.
    /// Returns an error if the engine fails to initialize.
    pub fn new() -> Result<Self, PlatformError> {
        Self::new_with_runtime_config(None)
    }

    /// Create a new WasmRuntime using optional runtime configuration.
    pub fn new_with_runtime_config(
        runtime: Option<&RuntimeSection>,
    ) -> Result<Self, PlatformError> {
        let engine = compiler::build_engine(runtime)?;
        start_epoch_thread(&engine)?;
        let p3_warm_pool = runtime
            .map(executor::P3WarmPoolConfig::from_runtime_section)
            .unwrap_or_default();
        // Bound total cross-app warm slots to <= 25% of pooling component capacity
        // so idle warm instances across many apps can never exhaust the allocator.
        let total_pool_instances = runtime
            .map(|cfg| cfg.pooling_total_component_instances)
            .unwrap_or(256);
        let global_warm_limit = u64::from((total_pool_instances / 4).max(4));
        P3_WARM_SLOTS_GLOBAL_LIMIT.store(global_warm_limit, Ordering::Relaxed);
        let artifact_mmap_dir = runtime
            .and_then(|cfg| cfg.cache_directory.as_ref())
            .map(|dir| PathBuf::from(dir).join("cwasm-mmap"));
        Ok(WasmRuntime {
            engine: Arc::new(engine),
            artifact_hmac_key: None,
            artifact_mmap_dir,
            p3_warm_pool,
            out_of_process_compiler: None,
            compile_lock: Arc::new(Mutex::new(())),
        })
    }

    /// Bind compiled artifact HMAC-SHA256 authentication to an explicit 32-byte key.
    pub fn with_artifact_hmac_key(mut self, key: [u8; 32]) -> Self {
        self.artifact_hmac_key = Some(key);
        self
    }

    /// Configure the private disk-backed directory used for `Component::deserialize_file`
    /// so compiled `.cwasm` code maps as demand-paged `RssFile` instead of `RssAnon`.
    pub fn with_artifact_mmap_dir(mut self, dir: PathBuf) -> Self {
        self.artifact_mmap_dir = Some(dir);
        self
    }

    /// Enable out-of-process AOT compilation via a short-lived helper binary
    /// (typically `wasm-node --internal-compile-artifact`) so the OS kernel
    /// reclaims 100% of Cranelift IR and glibc arena memory on child exit.
    pub fn with_out_of_process_compiler(
        mut self,
        helper_bin: PathBuf,
        runtime_config: RuntimeSection,
    ) -> Self {
        self.out_of_process_compiler = Some(OutOfProcessCompiler {
            helper_bin,
            runtime_config,
        });
        self
    }

    /// Release resident unused Wasmtime pooling memory and trim glibc arenas.
    pub fn release_idle_memory(&self) -> usize {
        let released = self.engine.release_idle_pool_memory();
        trim_process_heap();
        released
    }

    /// Compile raw `.wasm` bytes to a serializable authenticated artifact.
    /// Run this in `tokio::task::spawn_blocking` — it is CPU-intensive.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<Vec<u8>, PlatformError> {
        let _guard = self.compile_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref oop) = self.out_of_process_compiler {
            let key = self
                .artifact_hmac_key
                .as_ref()
                .unwrap_or_else(|| compiler::default_process_artifact_key_ref());
            return compiler::compile_out_of_process(
                &oop.helper_bin,
                &oop.runtime_config,
                wasm_bytes,
                key,
                self.artifact_mmap_dir.as_deref(),
            );
        }
        match self.artifact_hmac_key.as_ref() {
            Some(key) => compiler::compile_authenticated(&self.engine, wasm_bytes, key),
            None => compiler::compile(&self.engine, wasm_bytes),
        }
    }

    /// Prepare a stored artifact for execution (near-instant) after HMAC verification.
    pub fn prepare(
        &self,
        artifact_bytes: &[u8],
        config: AppConfig,
    ) -> Result<PreparedModule, PlatformError> {
        let prepared = match self.artifact_hmac_key.as_ref() {
            Some(key) => PreparedModule::from_authenticated_artifact_in_dir(
                self.engine.clone(),
                artifact_bytes,
                key,
                config,
                self.artifact_mmap_dir.as_deref(),
            )?,
            None => PreparedModule::from_artifact_in_dir(
                self.engine.clone(),
                artifact_bytes,
                config,
                self.artifact_mmap_dir.as_deref(),
            )?,
        };
        Ok(prepared.with_p3_warm_pool(self.p3_warm_pool))
    }
}
