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

pub(crate) fn default_process_artifact_key_ref() -> &'static [u8; 32] {
    default_process_artifact_key()
}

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
        .unwrap_or_else(|| instances.saturating_mul(6));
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
        .unwrap_or_else(|| instances.min(4));

    let mut pooling = PoolingAllocationConfig::default();
    pooling.total_component_instances(instances);
    pooling.total_core_instances(total_core_instances);
    pooling.total_memories(total_memories);
    pooling.total_tables(total_tables);
    pooling.total_stacks(total_stacks);
    pooling.max_memory_size(max_memory_size);
    pooling.table_elements(table_elements);
    // Keep decommit batch small so madvise(MADV_DONTNEED) returns unused linear
    // memory pages promptly to the OS instead of retaining dirty RSS slots.
    pooling.decommit_batch_size(4);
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

    // When an explicit pooling memory cap is configured, match linear memory
    // virtual reservation to it in both the parent Engine and the non-pooling
    // compiler subprocess (leaving Wasmtime's default when unset for `.cwasm`
    // backwards compatibility).
    if let Some(memory_reservation) = runtime.and_then(|r| r.pooling_max_memory_size_bytes) {
        config.memory_reservation(memory_reservation as u64);
    }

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

/// Compile a `.wasm` file on disk to a raw serialized `.cwasm` file on disk
/// using an explicit JSON-serialized `RuntimeSection`.
///
/// Designed to run inside a short-lived out-of-process compiler helper
/// (`wasm-node --internal-compile-artifact ...`) so that 100% of Cranelift IR,
/// Rayon worker threads, and glibc malloc arenas are reclaimed by the OS kernel
/// immediately when the child process exits.
pub fn run_compile_artifact_file(
    input_wasm: &std::path::Path,
    output_cwasm: &std::path::Path,
    runtime_config_json: Option<&std::path::Path>,
) -> Result<(), PlatformError> {
    let runtime_section: Option<RuntimeSection> = match runtime_config_json {
        Some(path) => {
            let text = std::fs::read_to_string(path).map_err(|e| {
                PlatformError::runtime(format!(
                    "failed to read compiler runtime config {}: {e}",
                    path.display()
                ))
            })?;
            let mut section: RuntimeSection = serde_json::from_str(&text).map_err(|e| {
                PlatformError::runtime(format!("failed to parse compiler runtime config: {e}"))
            })?;
            // The short-lived compiler subprocess only compiles and serializes
            // the component; it never instantiates it. Disabling the pooling
            // allocator in the child avoids reserving hundreds of GiB of
            // virtual address space on every compile while producing a `.cwasm`
            // fully compatible with a pooling-enabled parent `Engine`.
            section.pooling_allocator = false;
            Some(section)
        }
        None => None,
    };

    let wasm_bytes = std::fs::read(input_wasm).map_err(|e| {
        PlatformError::runtime(format!(
            "failed to read compiler input {}: {e}",
            input_wasm.display()
        ))
    })?;

    let engine = build_engine(runtime_section.as_ref())?;
    let component = Component::new(&engine, &wasm_bytes)
        .map_err(|e| PlatformError::runtime(format!("compile error: {e}")))?;
    drop(wasm_bytes);
    let artifact = component
        .serialize()
        .map_err(|e| PlatformError::runtime(format!("serialize error: {e}")))?;
    drop(component);

    std::fs::write(output_cwasm, &artifact).map_err(|e| {
        PlatformError::runtime(format!(
            "failed to write compiled artifact {}: {e}",
            output_cwasm.display()
        ))
    })?;
    Ok(())
}

/// Spawn the out-of-process compiler helper to compile `wasm_bytes` without
/// touching the parent process's glibc malloc arenas, then HMAC-wrap the
/// resulting `.cwasm` in the parent so the signing key never crosses process
/// boundaries.
pub fn compile_out_of_process(
    helper_bin: &std::path::Path,
    runtime_config: &RuntimeSection,
    wasm_bytes: &[u8],
    hmac_key: &[u8; 32],
    work_dir: Option<&std::path::Path>,
) -> Result<Vec<u8>, PlatformError> {
    use std::io::Write;

    let dir = work_dir.map(PathBuf::from).unwrap_or_else(|| {
        #[cfg(unix)]
        {
            default_artifact_mmap_dir()
        }
        #[cfg(not(unix))]
        {
            std::env::temp_dir().join(format!("wcp-compile-{}", std::process::id()))
        }
    });
    std::fs::create_dir_all(&dir)
        .map_err(|e| PlatformError::runtime(format!("compile work dir create failed: {e}")))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }

    let id = uuid::Uuid::new_v4();
    let input_path = dir.join(format!("compile-in-{id}.wasm"));
    let output_path = dir.join(format!("compile-out-{id}.cwasm"));
    let config_path = dir.join(format!("compile-cfg-{id}.json"));
    let stderr_path = dir.join(format!("compile-err-{id}.log"));

    struct CleanupGuard(Vec<PathBuf>);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            for path in &self.0 {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    let _cleanup = CleanupGuard(vec![
        input_path.clone(),
        output_path.clone(),
        config_path.clone(),
        stderr_path.clone(),
    ]);

    let create_private = |path: &std::path::Path| -> Result<std::fs::File, PlatformError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        opts.open(path).map_err(|e| {
            PlatformError::runtime(format!("failed to create {}: {e}", path.display()))
        })
    };

    let write_private = |path: &std::path::Path, bytes: &[u8]| -> Result<(), PlatformError> {
        let mut file = create_private(path)?;
        file.write_all(bytes).map_err(|e| {
            PlatformError::runtime(format!("failed to write {}: {e}", path.display()))
        })?;
        Ok(())
    };

    write_private(&input_path, wasm_bytes)?;
    let cfg_json = serde_json::to_vec(runtime_config)
        .map_err(|e| PlatformError::runtime(format!("failed to serialize RuntimeSection: {e}")))?;
    write_private(&config_path, &cfg_json)?;
    // Redirect stderr to a private file instead of a 64 KiB OS pipe so verbose
    // diagnostics/panics in the child can never deadlock `try_wait()`.
    let stderr_file = create_private(&stderr_path)?;

    let mut child = std::process::Command::new(helper_bin)
        .arg("--internal-compile-artifact")
        .arg("--compile-input")
        .arg(&input_path)
        .arg("--compile-output")
        .arg(&output_path)
        .arg("--compile-runtime-config")
        .arg(&config_path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::from(stderr_file))
        .spawn()
        .map_err(|e| {
            PlatformError::runtime(format!(
                "failed to spawn out-of-process AOT compiler {}: {e}",
                helper_bin.display()
            ))
        })?;

    const COMPILE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);
    let started = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= COMPILE_TIMEOUT {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(PlatformError::runtime(format!(
                        "out-of-process AOT compilation timed out after {}s",
                        COMPILE_TIMEOUT.as_secs()
                    )));
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(PlatformError::runtime(format!(
                    "failed waiting for out-of-process AOT compiler: {e}"
                )));
            }
        }
    };

    if !status.success() {
        const MAX_STDERR_READ: u64 = 16 * 1024;
        let mut stderr = String::new();
        if let Ok(file) = std::fs::File::open(&stderr_path) {
            use std::io::Read;
            let _ = file.take(MAX_STDERR_READ).read_to_string(&mut stderr);
        }
        return Err(PlatformError::runtime(format!(
            "out-of-process AOT compiler exited with {status}: {}",
            stderr.trim()
        )));
    }

    let artifact = std::fs::read(&output_path).map_err(|e| {
        PlatformError::runtime(format!(
            "failed to read compiled artifact {}: {e}",
            output_path.display()
        ))
    })?;
    let wrapped = wrap_authenticated_artifact(&artifact, hmac_key);
    drop(artifact);
    crate::trim_process_heap();
    Ok(wrapped)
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
    // Drop the live Component mmap before allocating the HMAC-wrapped copy so
    // the two 40-90 MiB buffers never overlap in peak RSS.
    drop(component);

    let wrapped = wrap_authenticated_artifact(&artifact, hmac_key);
    drop(artifact);
    crate::trim_process_heap();
    Ok(wrapped)
}

/// Deserialize a stored artifact back to a Component after verifying its HMAC envelope.
///
/// # Safety
/// `artifact_bytes` must be produced by `compile()` with a compatible engine.
pub unsafe fn deserialize(
    engine: &Engine,
    artifact_bytes: &[u8],
) -> Result<Component, PlatformError> {
    deserialize_authenticated_in_dir(engine, artifact_bytes, default_process_artifact_key(), None)
}

/// Deserialize a stored artifact using an optional disk-backed mmap directory.
///
/// # Safety
/// `artifact_bytes` must be produced by `compile()` with a compatible engine.
pub unsafe fn deserialize_in_dir(
    engine: &Engine,
    artifact_bytes: &[u8],
    mmap_dir: Option<&std::path::Path>,
) -> Result<Component, PlatformError> {
    deserialize_authenticated_in_dir(
        engine,
        artifact_bytes,
        default_process_artifact_key(),
        mmap_dir,
    )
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
    deserialize_authenticated_in_dir(engine, artifact_bytes, hmac_key, None)
}

/// Verify the `WCPA` HMAC-SHA256 envelope and map the compiled `.cwasm` via
/// `Component::deserialize_file` when a private disk directory is available so
/// compiled machine code lives in demand-paged `RssFile` instead of `RssAnon`.
///
/// # Safety
/// `artifact_bytes` must have been produced by `compile_authenticated()` with `hmac_key`
/// and a compatible engine.
pub unsafe fn deserialize_authenticated_in_dir(
    engine: &Engine,
    artifact_bytes: &[u8],
    hmac_key: &[u8; 32],
    mmap_dir: Option<&std::path::Path>,
) -> Result<Component, PlatformError> {
    let payload = unwrap_authenticated_artifact(artifact_bytes, hmac_key)?;
    #[cfg(unix)]
    {
        if let Ok(component) = deserialize_file_backed_unix(engine, payload, mmap_dir) {
            return Ok(component);
        }
    }
    let _ = mmap_dir;
    Component::deserialize(engine, payload)
        .map_err(|e| PlatformError::runtime(format!("deserialize error: {e}")))
}

#[cfg(unix)]
fn default_artifact_mmap_dir() -> PathBuf {
    // Prefer `/var/tmp` on Linux because it is disk-backed (yielding reclaimable
    // `RssFile`), whereas `/tmp` is frequently `tmpfs` (`RssShmem`).
    let base = std::path::Path::new("/var/tmp");
    let root = if base.is_dir() {
        base.to_path_buf()
    } else {
        std::env::temp_dir()
    };
    root.join(format!("wcp-cwasm-mmap-{}", std::process::id()))
}

#[cfg(unix)]
unsafe fn deserialize_file_backed_unix(
    engine: &Engine,
    payload: &[u8],
    mmap_dir: Option<&std::path::Path>,
) -> Result<Component, PlatformError> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

    let dir = mmap_dir
        .map(PathBuf::from)
        .unwrap_or_else(default_artifact_mmap_dir);
    std::fs::create_dir_all(&dir)
        .map_err(|e| PlatformError::runtime(format!("mmap dir create failed: {e}")))?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));

    let path = dir.join(format!("{}.cwasm", uuid::Uuid::new_v4()));
    struct UnlinkGuard(PathBuf);
    impl Drop for UnlinkGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _unlink = UnlinkGuard(path.clone());

    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| PlatformError::runtime(format!("mmap artifact open failed: {e}")))?;
    file.write_all(payload)
        .map_err(|e| PlatformError::runtime(format!("mmap artifact write failed: {e}")))?;
    drop(file);

    // `Component::deserialize_file` establishes a `MAP_PRIVATE` file-backed
    // kernel VMA. Unlinking immediately via `_unlink` prevents any disk leak
    // across crashes while keeping the demand-paged VMA alive until `Component`
    // is dropped.
    Component::deserialize_file(engine, &path)
        .map_err(|e| PlatformError::runtime(format!("deserialize_file error: {e}")))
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

    #[test]
    fn file_backed_deserialize_unlinks_temp_artifact_and_tracks_loaded_modules() {
        let dir = tempfile::tempdir().unwrap();
        let mmap_dir = dir.path().join("cwasm-mmap");
        let wasm_bytes = wat::parse_str(
            r#"
            (component
                (core module $m (func (export "run") nop))
                (core instance $i (instantiate $m))
                (type $run-func (func))
                (func $run (type $run-func) (canon lift (core func $i "run")))
                (instance $cli-run (export "run" (func $run)))
                (export "wasi:cli/run@0.2.6" (instance $cli-run))
            )
            "#,
        )
        .unwrap();

        let runtime = crate::WasmRuntime::new()
            .unwrap()
            .with_artifact_mmap_dir(mmap_dir.clone());
        let artifact = runtime.compile(&wasm_bytes).unwrap();
        let config = common::types::AppConfig::default_for(common::types::AppId::new("mmap", "v1"));

        {
            let _prepared = runtime.prepare(&artifact, config).unwrap();
            assert!(crate::memory_telemetry().prepared_modules_loaded >= 1);
            // Temp .cwasm file is unlinked immediately after mmap so zero files remain on disk.
            let entries: Vec<_> = std::fs::read_dir(&mmap_dir).unwrap().collect();
            assert!(
                entries.is_empty(),
                "expected 0 leftover .cwasm files, found {}",
                entries.len()
            );
        }
    }

    #[test]
    fn run_compile_artifact_file_produces_valid_preparable_artifact() {
        let dir = tempfile::tempdir().unwrap();
        let input_path = dir.path().join("input.wasm");
        let output_path = dir.path().join("output.cwasm");
        let config_path = dir.path().join("runtime.json");

        let wasm_bytes = wat::parse_str(
            r#"
            (component
                (core module $m (func (export "run") nop))
                (core instance $i (instantiate $m))
                (type $run-func (func))
                (func $run (type $run-func) (canon lift (core func $i "run")))
                (instance $cli-run (export "run" (func $run)))
                (export "wasi:cli/run@0.2.6" (instance $cli-run))
            )
            "#,
        )
        .unwrap();
        std::fs::write(&input_path, &wasm_bytes).unwrap();
        let rt_cfg = RuntimeSection {
            pooling_allocator: true,
            ..RuntimeSection::default()
        };
        std::fs::write(&config_path, serde_json::to_vec(&rt_cfg).unwrap()).unwrap();

        run_compile_artifact_file(&input_path, &output_path, Some(&config_path)).unwrap();
        let raw_cwasm = std::fs::read(&output_path).unwrap();
        assert!(!raw_cwasm.is_empty());

        let runtime = crate::WasmRuntime::new_with_runtime_config(Some(&rt_cfg)).unwrap();
        let envelope = wrap_authenticated_artifact(&raw_cwasm, default_process_artifact_key_ref());
        let config =
            common::types::AppConfig::default_for(common::types::AppId::new("oop-test", "v1"));
        let _prepared = runtime.prepare(&envelope, config).unwrap();
    }
}
