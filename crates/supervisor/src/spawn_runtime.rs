//! Instance spawn flow: config checks, namespace-aware environment setup,
//! runtime launch, and registration into routing and local state.

use crate::{
    instance::{BillingInfo, ManagedInstance},
    is_instance_bind_allowed, is_instance_ephemeral_bind_allowed,
    network_interceptor::{ConnectDecision, NetworkInterceptor},
    pool::InstancePool,
    Supervisor,
};
use common::{
    error::PlatformError,
    types::{AppConfig, AppId, InstanceId, InstanceState},
};
use messaging::events::Event;
use runtime::{
    executor::{
        ComponentExecutionModel, ExecutionStats, PreparedModule, SocketAddrCheckFn, SocketAddrUse,
    },
    limits::IoStats,
};
use std::{
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::info;

impl Supervisor {
    /// Prepare a persisted compiled artifact, or transparently recompile it
    /// from its SHA-256 verified `raw_wasm` bytes when the process artifact
    /// HMAC key rotated (for example after a node restart) or the Wasmtime
    /// engine version changed.
    pub(crate) async fn prepare_or_recompile_artifact(
        &self,
        app_id: &AppId,
        artifact: &[u8],
        config: AppConfig,
    ) -> Result<PreparedModule, PlatformError> {
        let runtime = self.runtime.clone();
        let artifact_owned = artifact.to_vec();
        let prepare_config = config.clone();
        let first_attempt =
            tokio::task::spawn_blocking(move || runtime.prepare(&artifact_owned, prepare_config))
                .await
                .map_err(|e| PlatformError::runtime(format!("prepare join error: {e}")))?;
        match first_attempt {
            Ok(prepared) => Ok(prepared),
            Err(prepare_err) => {
                let recompiled = self
                    .store
                    .get_artifact_sha256(app_id)?
                    .and_then(|expected_hash| {
                        self.store
                            .load_raw_wasm(&expected_hash)
                            .ok()
                            .flatten()
                            .map(|raw| (expected_hash, raw))
                    })
                    .and_then(|(expected_hash, raw)| {
                        use sha2::Digest;
                        let actual = hex::encode(sha2::Sha256::digest(&raw));
                        (actual == expected_hash).then_some(raw)
                    });
                if let Some(raw_wasm) = recompiled {
                    tracing::warn!(
                        app = %app_id.0,
                        error = %prepare_err,
                        "Recompiling persisted artifact from SHA-256 verified raw wasm"
                    );
                    let runtime = self.runtime.clone();
                    let fresh_artifact =
                        tokio::task::spawn_blocking(move || runtime.compile(&raw_wasm))
                            .await
                            .map_err(|e| {
                                PlatformError::runtime(format!("recompile join error: {e}"))
                            })??;
                    let _ = self.store.store_artifact(app_id, &fresh_artifact);
                    let runtime = self.runtime.clone();
                    tokio::task::spawn_blocking(move || runtime.prepare(&fresh_artifact, config))
                        .await
                        .map_err(|e| PlatformError::runtime(format!("prepare join error: {e}")))?
                } else {
                    Err(prepare_err)
                }
            }
        }
    }

    /// Shared by cold starts and undeploy. Weak entries cannot keep retired
    /// application identities alive indefinitely or create a second gate while
    /// another caller still owns the first one.
    pub(crate) async fn spawn_gate(&self, app: &AppId) -> Arc<tokio::sync::Mutex<()>> {
        let mut gates = self.spawn_gates.lock().await;
        gates.retain(|_, gate| gate.strong_count() > 0);
        if let Some(gate) = gates.get(&app.0).and_then(std::sync::Weak::upgrade) {
            return gate;
        }
        let gate = Arc::new(tokio::sync::Mutex::new(()));
        gates.insert(app.0.clone(), Arc::downgrade(&gate));
        gate
    }

    /// Enforce node-local ceilings before an app can be admitted to a pool.
    pub fn check_resource_limits(&self, config: &AppConfig) -> Result<(), PlatformError> {
        common::types::request_timeout_duration(config.request_timeout_ms)
            .map_err(|message| PlatformError::ConfigValidation(message.into()))?;
        common::triggers::validate_app_config(config).map_err(PlatformError::ConfigValidation)?;
        self.network_admission
            .validate_app(config)
            .map_err(PlatformError::ConfigValidation)?;
        if config
            .policy
            .as_ref()
            .and_then(|p| p.network.as_ref())
            .and_then(|n| n.profile)
            .is_some_and(|profile| profile != common::policy::NetworkProfile::Isolated)
            && self.internal_gateway_port != common::INTERNAL_GATEWAY_PORT
        {
            return Err(PlatformError::ConfigValidation(
                "restrictive mesh/egress profiles require the canonical internal gateway port 9080"
                    .into(),
            ));
        }
        // Maximum fuel quota: 10 billion units (prevents absurdly long compute)
        if config.fuel_quota.0 > 10_000_000_000 {
            return Err(PlatformError::runtime(
                "fuel_quota exceeds maximum allowed (10B units)",
            ));
        }

        // Maximum memory: 512 MB (8192 pages)
        if config.memory_limit.0 > 8192 {
            return Err(PlatformError::runtime(
                "memory_limit exceeds maximum allowed (512 MB)",
            ));
        }

        // Maximum concurrent instances per app per node: 100
        if config.max_instances > 100 {
            return Err(PlatformError::runtime(
                "max_instances exceeds node limit (100)",
            ));
        }

        let declared_pool_bytes = config
            .memory_limit
            .to_bytes()
            .checked_mul(u64::from(config.max_instances))
            .ok_or_else(|| PlatformError::runtime("declared application memory pool overflows"))?;
        if declared_pool_bytes > self.node_memory_budget_bytes {
            return Err(PlatformError::runtime(format!(
                "declared application memory pool ({} bytes) exceeds node budget ({} bytes)",
                declared_pool_bytes, self.node_memory_budget_bytes
            )));
        }

        Ok(())
    }

    /// Ensure at least one instance is available for the given app.
    pub async fn ensure_instance(&self, app_id: &AppId) -> Result<SocketAddr, PlatformError> {
        let _node_guard = self.node_control_gate.read().await;
        let gate = self.spawn_gate(app_id).await;
        let _guard = gate.lock().await;
        if self.store.is_undeployed(&app_id.0)? {
            return Err(PlatformError::AppNotFound(format!(
                "{} is undeployed",
                app_id.0
            )));
        }
        let existing = {
            let pools = self.pools.read().await;
            pools
                .get(&app_id.0)
                .and_then(|pool| pool.ready_addrs().first().copied())
        };

        if let Some(addr) = existing {
            return Ok(addr);
        }

        self.spawn_inner(app_id).await
    }

    /// Spawn a new instance for the given app.
    /// Returns the SocketAddr where the instance is listening.
    pub async fn spawn(&self, app_id: &AppId) -> Result<SocketAddr, PlatformError> {
        let _node_guard = self.node_control_gate.read().await;
        let gate = self.spawn_gate(app_id).await;
        let _guard = gate.lock().await;
        self.spawn_inner(app_id).await
    }
    pub async fn reconcile_desired_instances(
        &self,
        app: &AppId,
        desired: u32,
    ) -> Result<(), PlatformError> {
        let _node_guard = self.node_control_gate.read().await;
        let gate = self.spawn_gate(app).await;
        let _guard = gate.lock().await;
        let config = self
            .store
            .load_config(app)?
            .ok_or_else(|| PlatformError::AppNotFound(app.0.clone()))?;
        if desired > config.max_instances {
            return Err(PlatformError::runtime(
                "desired instances exceed application ceiling",
            ));
        }
        let count = self
            .pools
            .read()
            .await
            .get(&app.0)
            .map(|p| p.instances.len())
            .unwrap_or(0);
        for _ in count..desired as usize {
            self.spawn_inner(app).await?;
        }
        Ok(())
    }

    pub(crate) async fn spawn_inner(&self, app_id: &AppId) -> Result<SocketAddr, PlatformError> {
        for key in ["control-node-cordoned", "control-node-draining"] {
            if self
                .store
                .load_meta(key)
                .map_err(PlatformError::storage_source)?
                .as_deref()
                == Some("true")
            {
                return Err(PlatformError::runtime(
                    "node is fenced against new execution",
                ));
            }
        }
        if self.store.is_undeployed(&app_id.0)? {
            return Err(PlatformError::AppNotFound(format!(
                "{} is undeployed",
                app_id.0
            )));
        }

        if self
            .store
            .load_meta(&format!("control-desired-instances:{}", app_id.0))
            .map_err(PlatformError::storage_source)?
            .as_deref()
            == Some("0")
        {
            return Err(PlatformError::runtime(
                "application admission paused at zero replicas",
            ));
        }
        let (config, prepared) = {
            let pools = self.pools.read().await;
            if let Some(pool) = pools.get(&app_id.0) {
                (pool.config.clone(), pool.prepared.clone())
            } else {
                drop(pools);
                let config = self
                    .store
                    .load_config(app_id)?
                    .ok_or_else(|| PlatformError::AppNotFound(app_id.0.clone()))?;

                // 1. Load the compiled artifact off the Tokio worker thread
                let artifact_store = self.store.clone();
                let artifact_app_id = app_id.clone();
                let artifact = tokio::task::spawn_blocking(move || {
                    artifact_store.load_artifact(&artifact_app_id)
                })
                .await
                .map_err(|e| PlatformError::runtime(format!("load_artifact task failed: {e}")))??
                .ok_or_else(|| {
                    PlatformError::AppNotFound(format!("no artifact for {}", app_id.0))
                })?;

                // 2. Prepare the module (recompile from SHA-256 verified raw_wasm if MAC rotated)
                let prepared = Arc::new(
                    self.prepare_or_recompile_artifact(app_id, &artifact, config.clone())
                        .await?,
                );
                // Drop the 40-90 MiB serialized buffer immediately after file-backed
                // deserialization and trim the glibc heap so cold starts do not retain it.
                drop(artifact);
                runtime::trim_process_heap();

                (config, prepared)
            }
        };

        // Re-check at the execution boundary so legacy persisted state or a
        // future ingestion path cannot bypass admission policy.
        self.check_resource_limits(&config)?;
        let current = self
            .pools
            .read()
            .await
            .get(&app_id.0)
            .map(|p| p.instances.len())
            .unwrap_or(0);
        if current >= config.max_instances as usize {
            return Err(PlatformError::runtime(
                "application instance admission ceiling reached",
            ));
        }

        for dependency in &config.local_dependencies {
            let dependency_is_available = !self.store.is_undeployed(&dependency.0)?
                && self.store.load_config(dependency)?.is_some()
                && self.store.artifact_exists(dependency)?;
            if !dependency_is_available {
                return Err(PlatformError::AppNotFound(format!(
                    "required node-local dependency {} for {} is unavailable",
                    dependency.0, app_id.0
                )));
            }
        }

        // Build a qualified AppId that includes the namespace from config.
        let version = app_id.bare_name().split(':').nth(1).unwrap_or("v1");
        let qualified_app_id =
            AppId::new_namespaced(&config.namespace, app_id.bare_app_name(), version);

        tracing::info!(
            app_id = %app_id.0,
            config_namespace = %config.namespace,
            qualified_app_id = %qualified_app_id.0,
            "[SPAWN] Building qualified AppId"
        );

        // Resolve before reserving a port or launching guest work. Plaintext is
        // ephemeral and never written into the persisted/public AppConfig.
        let provider = self
            .secret_provider
            .read()
            .map_err(|_| PlatformError::runtime("secret provider unavailable"))?
            .clone();
        let secret_env =
            crate::secret_environment::resolve_declared(&config, provider.as_deref()).await?;
        let outbound_mtls =
            crate::secret_environment::resolve_outbound_mtls(&config, provider.as_deref()).await?;
        let prepared = match outbound_mtls {
            Some(material) => Arc::new(prepared.clone_with_outbound_mtls(material)?),
            None => prepared,
        };

        // 3. Allocate a host port
        let host_port = self.port_alloc.allocate()?;
        let addr = self.port_alloc.socket_addr(host_port);

        // 4. Resolve env vars - note: we pass host_port, not wasm_bind_port
        let mut env_vars = (self.env_resolver)(&config, host_port);
        for (key, value) in secret_env {
            env_vars.retain(|(name, _)| name != &key);
            env_vars.push((key, value));
        }

        // 4b. Inject service discovery env vars for other running apps in the same namespace
        let target_namespace = qualified_app_id.namespace();
        let ns_services = self
            .service_registry
            .get_namespace_services(target_namespace)
            .await;

        tracing::info!(
            target_namespace = %target_namespace,
            ns_services_count = ns_services.len(),
            "[SPAWN] Namespace services query"
        );

        for (bare_app_name, addrs) in &ns_services {
            if bare_app_name == app_id.bare_app_name() {
                continue;
            }
            if let Some(addr) = addrs.first() {
                let key = format!(
                    "{}_SERVICE_URL",
                    bare_app_name.to_uppercase().replace('-', "_")
                );

                let target_id = self.service_registry.resolve_app_by_port(addr.port()).await;
                let gateway_config =
                    target_id.and_then(|id| self.store.load_gateway_config(&id.0).ok().flatten());
                let has_endpoint_rules = gateway_config
                    .map(|cfg| cfg.requires_mesh_gateway())
                    .unwrap_or(false);

                let url = if has_endpoint_rules {
                    format!(
                        "http://{}.{}.internal:{}",
                        bare_app_name,
                        qualified_app_id.namespace(),
                        self.internal_gateway_port
                    )
                } else {
                    format!("http://127.0.0.1:{}", addr.port())
                };

                tracing::info!(
                    key = %key,
                    url = %url,
                    app_id = %app_id.0,
                    has_endpoint_rules,
                    "[SPAWN] Injecting service discovery env var"
                );
                env_vars.retain(|(k, _)| k != &key);
                env_vars.push((key, url));
            }
        }

        let allowed_ports = {
            let mut ports = std::collections::HashSet::new();
            ports.insert(self.internal_gateway_port);
            for addrs in ns_services.values() {
                for addr in addrs {
                    ports.insert(addr.port());
                }
            }
            ports.insert(host_port);
            ports
        };

        let registry = self.service_registry.clone();
        let source_app = qualified_app_id.clone();
        let internal_gateway_port = self.internal_gateway_port;
        let instance_bind_ip = addr.ip();
        let network_admission = self.network_admission.clone();
        let policy_store = self.store.clone();
        let socket_addr_check: SocketAddrCheckFn = Arc::new(
            move |dest: std::net::SocketAddr, use_type: SocketAddrUse| {
                let allowed = allowed_ports.clone();
                let registry = registry.clone();
                let source_app = source_app.clone();
                let instance_bind_ip = instance_bind_ip;
                let network_admission = network_admission.clone();
                let policy_store = policy_store.clone();
                Box::pin(async move {
                    let canonical_ip = dest.ip().to_canonical();
                    let dest = SocketAddr::new(canonical_ip, dest.port());
                    tracing::debug!(
                        source_app = %source_app.0,
                        dest = %dest,
                        use_type = ?use_type,
                        "socket_addr_check called"
                    );
                    match use_type {
                        SocketAddrUse::TcpConnect | SocketAddrUse::UdpSend => {
                            if canonical_ip.is_unspecified()
                                || network_admission.denies(canonical_ip)
                            {
                                return false;
                            }
                            if !canonical_ip.is_loopback() {
                                return matches!(
                                    NetworkInterceptor::new(registry, source_app.clone())
                                        .with_store(policy_store)
                                        .check_connect(SocketAddr::new(instance_bind_ip, 0), dest)
                                        .await,
                                    ConnectDecision::Allow(_)
                                );
                            }

                            if !allowed.contains(&dest.port()) {
                                tracing::warn!(
                                    dest = %dest,
                                    "[SOCKET DEBUG] BLOCKED: unknown loopback port"
                                );
                                return false;
                            }

                            if dest.port() != internal_gateway_port {
                                let interceptor =
                                    NetworkInterceptor::new(registry, source_app.clone())
                                        .with_store(policy_store)
                                        .with_allowed_loopback_ports([host_port]);
                                match interceptor
                                    .check_connect(
                                        std::net::SocketAddr::new(
                                            std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                                                127, 0, 0, 1,
                                            )),
                                            0,
                                        ),
                                        dest,
                                    )
                                    .await
                                {
                                    ConnectDecision::Allow(_) => {
                                        tracing::debug!(dest = %dest, "same-namespace connection - allowed");
                                        true
                                    }
                                    ConnectDecision::Deny { reason } => {
                                        tracing::warn!(dest = %dest, reason, "blocked cross-namespace connection");
                                        false
                                    }
                                }
                            } else {
                                tracing::debug!(dest = %dest, "internal gateway port - allowed");
                                true
                            }
                        }
                        // A client must bind before WASI start-connect. Runtime
                        // policy still checks outbound permission/destination;
                        // TcpListen remains restricted to assigned service ports.
                        SocketAddrUse::TcpBind
                            if is_instance_ephemeral_bind_allowed(dest, instance_bind_ip) =>
                        {
                            true
                        }
                        SocketAddrUse::TcpBind
                        | SocketAddrUse::TcpListen
                        | SocketAddrUse::UdpBind => {
                            let ok = is_instance_bind_allowed(dest, &allowed, instance_bind_ip);
                            tracing::debug!(
                                dest = %dest,
                                expected_bind_ip = %instance_bind_ip,
                                allowed = ok,
                                "socket bind check"
                            );
                            ok
                        }
                        _ => {
                            tracing::debug!(use_type = ?use_type, "other socket use - allowed");
                            true
                        }
                    }
                })
            },
        );

        // INTERNAL_APP_ID is intentionally not injected. The app should not
        // need awareness of its namespace to participate in service isolation.
        let app_id_clone = app_id.clone();
        let instance_id = InstanceId(uuid::Uuid::new_v4());

        let (task, shutdown_tx, instance_tid, instance_policy_counters, trigger_handle) =
            match prepared.execution_model() {
                ComponentExecutionModel::WasiCli => {
                    let (shutdown_tx, _shutdown_rx) = tokio::sync::oneshot::channel::<()>();
                    let prepared_clone = prepared.clone();
                    let (spawn_result_tx, spawn_result_rx) =
                        tokio::sync::oneshot::channel::<Result<(), PlatformError>>();
                    let namespace_map_for_spawn = self.namespace_map();
                    let track_host_tcp_closes = namespace_map_for_spawn.is_some();
                    let (tid_tx, tid_rx) = tokio::sync::oneshot::channel::<u32>();
                    let (policy_counters_tx, policy_counters_rx) = tokio::sync::oneshot::channel();
                    let (registration_tx, registration_rx) = std::sync::mpsc::sync_channel::<()>(0);
                    let (execution_tx, execution_rx) = tokio::sync::oneshot::channel();

                    let instance_thread = match std::thread::Builder::new()
                        .name("wasi-cli-instance".to_string())
                        .spawn(move || {
                            let tid = crate::gettid();
                            let _ = tid_tx.send(tid);
                            let _ = registration_rx.recv();

                            let mut instance = match prepared_clone.spawn_instance(
                                env_vars,
                                host_port,
                                Some(socket_addr_check),
                            ) {
                                Ok(instance) => instance,
                                Err(e) => {
                                    let _ = spawn_result_tx.send(Err(PlatformError::runtime(
                                        format!("Failed to spawn instance: {}", e),
                                    )));
                                    let _ = execution_tx.send(ExecutionStats {
                                        instance_id: InstanceId(uuid::Uuid::nil()),
                                        fuel_limit: 0,
                                        fuel_consumed: 0,
                                        ram_bytes: 0,
                                        wall_clock_ms: 0,
                                        trap: Some("spawn_failed".to_string()),
                                        io_stats: IoStats {
                                            open_fds_peak: 0,
                                            fs_bytes_written: 0,
                                            net_egress_bytes: 0,
                                            outbound_connections: 0,
                                        },
                                    });
                                    return;
                                }
                            };

                            let counters = instance.policy_counters();
                            if track_host_tcp_closes {
                                counters.enable_host_tcp_close_tracking();
                            }
                            let _ = policy_counters_tx.send(counters);
                            let _ = spawn_result_tx.send(Ok(()));
                            let stats = instance.run();

                            if let Some(ref trap) = stats.trap {
                                tracing::error!(
                                    app = %app_id_clone.0,
                                    fuel_consumed = stats.fuel_consumed,
                                    ram_bytes = stats.ram_bytes,
                                    trap = %trap,
                                    "instance crashed with trap"
                                );
                            } else {
                                tracing::info!(
                                    app = %app_id_clone.0,
                                    fuel_consumed = stats.fuel_consumed,
                                    ram_bytes = stats.ram_bytes,
                                    "instance exited"
                                );
                            }
                            let _ = execution_tx.send(stats);
                        }) {
                        Ok(thread) => thread,
                        Err(e) => {
                            self.port_alloc.release(host_port);
                            return Err(PlatformError::runtime(format!(
                                "Failed to create dedicated wasi:cli thread: {e}"
                            )));
                        }
                    };

                    let instance_tid = tid_rx.await.map_err(|_| {
                        PlatformError::runtime("Dedicated wasi:cli thread did not report its TID")
                    })?;
                    if let Some(ref ns_map) = namespace_map_for_spawn {
                        if let Err(e) = ns_map.register_tid_full(
                            instance_tid,
                            qualified_app_id.namespace(),
                            &qualified_app_id.0,
                        ) {
                            tracing::warn!(
                                tid = instance_tid,
                                error = %e,
                                "Failed to register dedicated wasi:cli TID"
                            );
                        }
                    }
                    let _ = registration_tx.send(());

                    match spawn_result_rx.await {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            self.port_alloc.release(host_port);
                            return Err(e);
                        }
                        Err(_) => {
                            self.port_alloc.release(host_port);
                            return Err(PlatformError::runtime(
                                "Spawn result channel closed unexpectedly",
                            ));
                        }
                    }

                    let namespace_map_for_cleanup = namespace_map_for_spawn.clone();
                    let task = tokio::spawn(async move {
                        let stats = execution_rx.await.unwrap_or_else(|_| ExecutionStats {
                            instance_id: InstanceId(uuid::Uuid::nil()),
                            fuel_limit: 0,
                            fuel_consumed: 0,
                            ram_bytes: 0,
                            wall_clock_ms: 0,
                            trap: Some(
                                "dedicated wasi:cli thread terminated unexpectedly".to_string(),
                            ),
                            io_stats: IoStats {
                                open_fds_peak: 0,
                                fs_bytes_written: 0,
                                net_egress_bytes: 0,
                                outbound_connections: 0,
                            },
                        });
                        if let Err(error) =
                            tokio::task::spawn_blocking(move || instance_thread.join()).await
                        {
                            tracing::warn!(%error, tid = instance_tid, "Failed to join dedicated wasi:cli thread");
                        }
                        if let Some(ref ns_map) = namespace_map_for_cleanup {
                            let _ = ns_map.deregister_tid(instance_tid);
                        }
                        stats
                    });

                    (
                        task,
                        shutdown_tx,
                        Some(instance_tid),
                        policy_counters_rx.await.ok(),
                        None,
                    )
                }
                ComponentExecutionModel::WasiHttpIncomingHandler => {
                    let namespace_map_for_registration = self.namespace_map();
                    let (tid_tx, tid_rx) = tokio::sync::oneshot::channel::<u32>();
                    let (registration_tx, registration_rx) = std::sync::mpsc::sync_channel::<()>(0);
                    let thread_start_hook = Box::new(move || {
                        let tid = crate::gettid();
                        let _ = tid_tx.send(tid);
                        let _ = registration_rx.recv();
                    });

                    let observer = self
                        .execution_metrics
                        .read()
                        .ok()
                        .and_then(|m| m.clone())
                        .map(|metrics| {
                            let app_id = qualified_app_id.0.clone();
                            let instance_id = instance_id.0.to_string();
                            Arc::new(move |sample: runtime::executor::HttpExecution| {
                                metrics.record_execution(&metrics::ExecutionSample {
                                    app_id: app_id.clone(),
                                    instance_id: instance_id.clone(),
                                    timestamp_ms: jiff::Timestamp::now().as_millisecond().max(0)
                                        as u64,
                                    fuel_consumed: sample.fuel_consumed,
                                    fuel_limit: sample.fuel_limit,
                                    ram_bytes: sample.ram_bytes,
                                    wall_clock_ms: sample.wall_clock_ms,
                                    status_code: sample.status_code,
                                    is_trap: sample.is_trap,
                                    trap_reason: sample.error.map(str::to_owned),
                                    trace_id: None,
                                });
                            })
                                as runtime::executor::HttpExecutionObserver
                        });
                    let http_server = match prepared.spawn_http_server_observed(
                        env_vars,
                        addr,
                        Some(socket_addr_check),
                        Some(thread_start_hook),
                        observer,
                    ) {
                        Ok(server) => server,
                        Err(e) => {
                            self.port_alloc.release(host_port);
                            return Err(e);
                        }
                    };

                    let instance_tid = tid_rx.await.ok();
                    if namespace_map_for_registration.is_some() {
                        http_server.policy_counters.enable_host_tcp_close_tracking();
                    }
                    if let Some(tid) = instance_tid {
                        if let Some(ref ns_map) = namespace_map_for_registration {
                            let identity = ebpf_monitor::common::TidIdentity::new(
                                qualified_app_id.namespace(),
                                &qualified_app_id.0,
                            );
                            if let Err(e) = ns_map.register_tid(tid, identity) {
                                tracing::warn!(
                                    tid,
                                    error = %e,
                                    "Failed to register dedicated wasi:http TID"
                                );
                            }
                        }
                    }
                    let _ = registration_tx.send(());

                    (
                        http_server.task,
                        http_server.shutdown_tx,
                        instance_tid,
                        Some(http_server.policy_counters),
                        Some(http_server.trigger_handle),
                    )
                }
            };

        if let Err(e) = crate::instance::wait_for_ready(addr, Duration::from_millis(500)).await {
            // Signal shutdown, wait briefly for the listener thread to drop its
            // socket before returning the port, and clean up the registered eBPF TID.
            let _ = shutdown_tx.send(());
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
            if let (Some(tid), Some(ns_map)) = (
                instance_tid,
                self.namespace_map.read().ok().and_then(|g| g.clone()),
            ) {
                let _ = ns_map.deregister_tid(tid);
            }
            self.port_alloc.release(host_port);
            return Err(e);
        }

        if let Some(counters) = &instance_policy_counters {
            let threshold_bytes = self
                .network_admission
                .effective_policy(&config)
                .or_else(|_| config.resolve_instance_policy(config.wasm_bind_port))
                .ok()
                .and_then(|policy| policy.network.egress_drain_threshold_bytes());
            if let Some(threshold_bytes) = threshold_bytes {
                let tx = self.command_tx.clone();
                let drain_app = app_id.clone();
                let drain_instance = instance_id.clone();
                counters.set_egress_drain_hook(threshold_bytes, move || {
                    let _ = tx.try_send(crate::SupervisorCommand::DrainEgressInstance {
                        app_id: drain_app.clone(),
                        instance_id: drain_instance.clone(),
                    });
                });
            }
        }

        self.upstream_registry
            .add(
                app_id,
                proxy::upstream::UpstreamEndpoint {
                    addr,
                    h2c: matches!(
                        prepared.execution_model(),
                        ComponentExecutionModel::WasiHttpIncomingHandler
                    ),
                },
            )
            .await;
        self.upstream_registry
            .set_app_timeout(
                app_id,
                proxy::upstream::app_timeout_from_ms(config.request_timeout_ms),
            )
            .await;

        self.service_registry
            .register_endpoint(
                &qualified_app_id,
                crate::network::RegisteredEndpoint {
                    addr,
                    h2c: matches!(
                        prepared.execution_model(),
                        ComponentExecutionModel::WasiHttpIncomingHandler
                    ),
                    request_timeout_ms: config.request_timeout_ms,
                },
            )
            .await;

        self.service_registry
            .bind_source_port(host_port, qualified_app_id.clone())
            .await;

        let tenant_id = config
            .tenant_id
            .clone()
            .unwrap_or_else(|| app_id.0.split(':').next().unwrap_or(&app_id.0).to_string());
        let fuel_quota = config.fuel_quota.0;
        let ram_bytes = config.memory_limit.to_bytes();

        let managed = ManagedInstance {
            id: instance_id.clone(),
            app_id: app_id.clone(),
            addr,
            state: InstanceState::Ready { addr },
            spawned_at: Instant::now(),
            last_request_at: Instant::now(),
            request_count: 0,
            task: Some(task),
            shutdown_tx: Some(shutdown_tx),
            billing_info: BillingInfo {
                tenant_id: tenant_id.clone(),
                fuel_quota,
                ram_bytes,
            },
            tid: instance_tid,
            policy_counters: instance_policy_counters,
            trigger_handle,
            last_policy_export: crate::instance::PolicyCounterSnapshot::default(),
        };

        {
            let mut pools = self.pools.write().await;
            let pool = pools
                .entry(app_id.0.clone())
                .or_insert_with(|| InstancePool {
                    config,
                    prepared,
                    instances: Vec::new(),
                });
            pool.instances.push(managed);
        }

        let _ = self
            .event_tx
            .send(Event::InstanceReady {
                app_id: app_id.clone(),
                addr,
                node_id: self.node_id().to_string(),
            })
            .await;

        info!(app = %app_id.0, %addr, "instance ready");
        Ok(addr)
    }
}
