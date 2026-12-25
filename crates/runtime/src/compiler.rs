use common::{config::RuntimeSection, error::PlatformError};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::path::PathBuf;
use std::sync::OnceLock;
use wasmtime::component::Component;
use wasmtime::{
    Cache, CacheConfig, Config, Engine, InstanceAllocationStrategy, PoolingAllocationConfig,
};

const ARTIFACT_ENVELOPE_MAGIC: &[u8; 4] = b"WCPA";
const ARTIFACT_MAC_LEN: usize = 32;

fn default_process_artifact_key() -> &'static [u8; 32] {
    static KEY: OnceLock<[u8; 32]> = OnceLock::new();
    KEY.get_or_init(|| {
        let mut key = [0u8; 32];
        key[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        key
    })
}

fn compute_artifact_mac(key: &[u8; 32], payload: &[u8]) -> [u8; ARTIFACT_MAC_LEN] {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(ARTIFACT_ENVELOPE_MAGIC);
    mac.update(payload);
    let result = mac.finalize().into_bytes();
    let mut tag = [0u8; ARTIFACT_MAC_LEN];
    tag.copy_from_slice(&result);
    tag
}

pub fn wrap_authenticated_artifact(payload: &[u8], key: &[u8; 32]) -> Vec<u8> {
    let tag = compute_artifact_mac(key, payload);
    let mut out =
        Vec::with_capacity(ARTIFACT_ENVELOPE_MAGIC.len() + ARTIFACT_MAC_LEN + payload.len());
    out.extend_from_slice(ARTIFACT_ENVELOPE_MAGIC);
    out.extend_from_slice(&tag);
    out.extend_from_slice(payload);
    out
}

pub fn unwrap_authenticated_artifact<'a>(
    envelope: &'a [u8],
    key: &[u8; 32],
) -> Result<&'a [u8], PlatformError> {
    let header_len = ARTIFACT_ENVELOPE_MAGIC.len() + ARTIFACT_MAC_LEN;
    if envelope.len() < header_len || &envelope[..4] != ARTIFACT_ENVELOPE_MAGIC {
        return Err(PlatformError::runtime(
            "compiled artifact missing WCPA authentication envelope",
        ));
    }
    let stored_tag = &envelope[4..header_len];
    let payload = &envelope[header_len..];
    let expected_tag = compute_artifact_mac(key, payload);
    if !common::crypto::constant_time_eq(stored_tag, &expected_tag) {
        return Err(PlatformError::runtime(
            "compiled artifact HMAC authentication failed",
        ));
    }
    Ok(payload)
}

fn configure_code_cache(
    config: &mut Config,
    runtime: Option<&RuntimeSection>,
) -> Result<Option<PathBuf>, PlatformError> {
    let Some(cache_dir) = runtime.and_then(|cfg| cfg.cache_directory.as_ref()) else {
        return Ok(None);
    };

    let cache_dir_path = PathBuf::from(cache_dir);
    std::fs::create_dir_all(&cache_dir_path).map_err(|e| {
        PlatformError::runtime(format!(
            "failed to create Wasmtime cache directory {}: {}",
            cache_dir_path.display(),
            e
        ))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&cache_dir_path, std::fs::Permissions::from_mode(0o700)).map_err(
            |e| {
                PlatformError::runtime(format!(
                    "failed to restrict permissions on Wasmtime cache directory {}: {}",
                    cache_dir_path.display(),
                    e
                ))
            },
        )?;
    }

    let mut cache_config = CacheConfig::new();
    cache_config.with_directory(&cache_dir_path);
    let cache = Cache::new(cache_config).map_err(|e| {
        PlatformError::runtime(format!(
            "failed to initialize Wasmtime cache at {}: {e}",
            cache_dir_path.display()
        ))
    })?;
    config.cache(Some(cache));
    Ok(Some(cache_dir_path))
}

/// Default pooling max memory size per slot: 512 MiB (8192 Wasm pages),
/// matching the node ceiling and comfortably covering 4096-page WASI P3 components
/// while avoiding Wasmtime's 4 GiB per-slot virtual reservation.
const DEFAULT_POOLING_MAX_MEMORY_SIZE_BYTES: usize = 512 * 1024 * 1024;
/// Default pooling table element limit: 20_000 elements, covering large WASI P3
/// components (which commonly exceed 11_000 table elements).
const DEFAULT_POOLING_TABLE_ELEMENTS: usize = 20_000;

fn configure_pooling_allocator(config: &mut Config, runtime: Option<&RuntimeSection>) {
    let Some(runtime) = runtime else {
        return;
    };
    if !runtime.pooling_allocator {
        return;
    }

    let instances = runtime.pooling_total_component_instances;
    let total_core_instances = runtime
        .pooling_total_core_instances
        .unwrap_or_else(|| instances.saturating_mul(4));
    let total_memories = runtime
        .pooling_total_memories
        .unwrap_or_else(|| instances.saturating_mul(2));
    let total_tables = runtime
        .pooling_total_tables
        .unwrap_or_else(|| instances.saturating_mul(2));
    let total_stacks = runtime.pooling_total_stacks.unwrap_or(instances);
    let max_memory_size = runtime
        .pooling_max_memory_size_bytes
        .unwrap_or(DEFAULT_POOLING_MAX_MEMORY_SIZE_BYTES);
    let table_elements = runtime
        .pooling_table_elements
        .unwrap_or(DEFAULT_POOLING_TABLE_ELEMENTS);

    let max_unused_warm_slots = runtime
        .pooling_max_unused_warm_slots
        .unwrap_or_else(|| instances.min(32));

    let mut pooling = PoolingAllocationConfig::default();
    pooling.total_component_instances(instances);
    pooling.total_core_instances(total_core_instances);
    pooling.total_memories(total_memories);
    pooling.total_tables(total_tables);
    pooling.total_stacks(total_stacks);
    pooling.max_memory_size(max_memory_size);
    pooling.table_elements(table_elements);
    // Batch madvise(MADV_DONTNEED) decommits to reduce kernel TLB shootdowns
    // during slot recycling and burst traffic without materially increasing RSS.
    pooling.decommit_batch_size(16);
    pooling.max_unused_warm_slots(max_unused_warm_slots);
    if let Some(v) = runtime.pooling_max_core_instances_per_component {
        pooling.max_core_instances_per_component(v);
    }
    if let Some(v) = runtime.pooling_max_memories_per_component {
        pooling.max_memories_per_component(v);
    }
    if let Some(v) = runtime.pooling_max_tables_per_component {
        pooling.max_tables_per_component(v);
    }
    config.allocation_strategy(InstanceAllocationStrategy::Pooling(pooling));
    tracing::info!(
        total_component_instances = instances,
        total_core_instances,
        total_memories,
        total_tables,
        total_stacks,
        max_memory_size,
        table_elements,
        max_unused_warm_slots,
        max_core_instances_per_component = ?runtime.pooling_max_core_instances_per_component,
        max_memories_per_component = ?runtime.pooling_max_memories_per_component,
        max_tables_per_component = ?runtime.pooling_max_tables_per_component,
        "Wasmtime pooling allocator enabled"
    );
}

/// Build a Cranelift-based AOT engine.
/// Call once per process and share via Arc.
pub fn build_engine(runtime: Option<&RuntimeSection>) -> Result<Engine, PlatformError> {
    let mut config = Config::new();

    // Enable fuel metering for execution limits
    config.consume_fuel(true);

    // Enable coarse-grained epoch interruption so long-running guests can be
    // trapped even when fuel settings are generous or disabled in the future.
    config.epoch_interruption(true);

    // Optimize for execution speed (AOT compilation)
    config.cranelift_opt_level(wasmtime::OptLevel::Speed);

    // Enable Component Model
    config.wasm_component_model(true);
    config.wasm_component_model_async(true);

    configure_pooling_allocator(&mut config, runtime);

    let cache_dir = configure_code_cache(&mut config, runtime)?;
    if let Some(path) = cache_dir.as_ref() {
        tracing::info!(path = %path.display(), "Wasmtime code cache enabled");
    }

    Engine::new(&config)
        .map_err(|e| PlatformError::runtime(format!("Failed to create Wasmtime Engine: {}", e)))
}

/// Compile raw `.wasm` bytes into an HMAC-authenticated native artifact.
/// This is CPU-intensive — run on a blocking thread (tokio::task::spawn_blocking).
pub fn compile(engine: &Engine, wasm_bytes: &[u8]) -> Result<Vec<u8>, PlatformError> {
    compile_authenticated(engine, wasm_bytes, default_process_artifact_key())
}

/// Compile raw `.wasm` bytes into an HMAC-authenticated native artifact using an explicit key.
pub fn compile_authenticated(
    engine: &Engine,
    wasm_bytes: &[u8],
    hmac_key: &[u8; 32],
) -> Result<Vec<u8>, PlatformError> {
    let component = Component::new(engine, wasm_bytes)
        .map_err(|e| PlatformError::runtime(format!("compile error: {e}")))?;

    let artifact = component
        .serialize()
        .map_err(|e| PlatformError::runtime(format!("serialize error: {e}")))?;

    Ok(wrap_authenticated_artifact(&artifact, hmac_key))
}

/// Deserialize a stored artifact back to a Component after verifying its HMAC envelope.
///
/// # Safety
/// `artifact_bytes` must be produced by `compile()` with a compatible engine.
pub unsafe fn deserialize(
    engine: &Engine,
    artifact_bytes: &[u8],
) -> Result<Component, PlatformError> {
    deserialize_authenticated(engine, artifact_bytes, default_process_artifact_key())
}

/// Verify the `WCPA` HMAC-SHA256 envelope before deserializing native machine code.
///
/// # Safety
/// `artifact_bytes` must have been produced by `compile_authenticated()` with `hmac_key`
/// and a compatible engine.
pub unsafe fn deserialize_authenticated(
    engine: &Engine,
    artifact_bytes: &[u8],
    hmac_key: &[u8; 32],
) -> Result<Component, PlatformError> {
    let payload = unwrap_authenticated_artifact(artifact_bytes, hmac_key)?;
    Component::deserialize(engine, payload)
        .map_err(|e| PlatformError::runtime(format!("deserialize error: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticated_artifact_rejects_raw_and_tampered_bytes() {
        let key = [0x42u8; 32];
        let payload = b"compiled-elf-bytes";
        let mut envelope = wrap_authenticated_artifact(payload, &key);
        assert_eq!(
            unwrap_authenticated_artifact(&envelope, &key).unwrap(),
            payload
        );

        let last = envelope.len() - 1;
        envelope[last] ^= 0xff;
        assert!(unwrap_authenticated_artifact(&envelope, &key).is_err());

        assert!(unwrap_authenticated_artifact(payload, &key).is_err());

        let valid = wrap_authenticated_artifact(payload, &key);
        assert!(unwrap_authenticated_artifact(&valid, &[0x99u8; 32]).is_err());
    }
}
