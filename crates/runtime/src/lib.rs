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
use std::sync::Arc;
use std::time::Duration;
use wasmtime::Engine;

pub use policy_boundary::{
    current_policy_boundary, PolicyBoundaryCapability, PolicyEnforcementLayer,
    POLICY_BOUNDARY_CAPABILITIES,
};

const EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(10);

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

/// High-level runtime handle shared across the node.
#[derive(Clone)]
pub struct WasmRuntime {
    pub engine: Arc<Engine>,
    artifact_hmac_key: Option<[u8; 32]>,
    p3_warm_pool: executor::P3WarmPoolConfig,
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
        Ok(WasmRuntime {
            engine: Arc::new(engine),
            artifact_hmac_key: None,
            p3_warm_pool,
        })
    }

    /// Bind compiled artifact HMAC-SHA256 authentication to an explicit 32-byte key.
    pub fn with_artifact_hmac_key(mut self, key: [u8; 32]) -> Self {
        self.artifact_hmac_key = Some(key);
        self
    }

    /// Compile raw `.wasm` bytes to a serializable authenticated artifact.
    /// Run this in `tokio::task::spawn_blocking` — it is CPU-intensive.
    pub fn compile(&self, wasm_bytes: &[u8]) -> Result<Vec<u8>, PlatformError> {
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
            Some(key) => PreparedModule::from_authenticated_artifact(
                self.engine.clone(),
                artifact_bytes,
                key,
                config,
            )?,
            None => PreparedModule::from_artifact(self.engine.clone(), artifact_bytes, config)?,
        };
        Ok(prepared.with_p3_warm_pool(self.p3_warm_pool))
    }
}
