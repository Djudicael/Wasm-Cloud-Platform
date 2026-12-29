// crates/runtime/src/executor.rs
use crate::limits::{
    configure_async_request_store, configure_service_store, read_fuel_remaining, IoStats,
    MemoryLimiter,
};
use crate::policy_tracker::{PolicyCounters, PolicyEnforcer};
mod http_policy;
pub use http_policy::OutboundMtlsMaterial;
mod http_resources;
mod observations;
mod p3;
mod triggers;
pub use observations::{HttpExecution, HttpExecutionObserver};
pub use triggers::TriggerHandle;
mod socket_deadlines;
mod socket_egress;
mod socket_policy;
use common::{
    error::PlatformError,
    policy::InstancePolicy,
    types::{AppConfig, InstanceId},
};
use hyper::body::{Body as HyperBodyTrait, Frame, SizeHint};
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
#[cfg(test)]
pub(crate) use socket_policy::compose_socket_addr_check;
pub(crate) use socket_policy::SocketPolicyCheck;
pub use socket_policy::{SocketAddrCheckFn, SocketAddrUse};
use std::collections::HashSet;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use wasmtime::component::{Component, Instance, Linker, ResourceTable};
use wasmtime::{Engine, Store};
use wasmtime_wasi::p2::add_to_linker_async as add_wasi_to_linker_async;
use wasmtime_wasi::p2::add_to_linker_sync as add_wasi_to_linker_sync;
use wasmtime_wasi::{FsPerms, WasiCtx, WasiCtxBuilder, WasiCtxView, WasiView};
use wasmtime_wasi_http::p2::bindings::http::types::Scheme;
use wasmtime_wasi_http::p2::bindings::ProxyPre;
use wasmtime_wasi_http::p2::body::HyperOutgoingBody;
use wasmtime_wasi_http::p2::{add_only_http_to_linker_async, add_only_http_to_linker_sync};
use wasmtime_wasi_http::{WasiHttpCtx, WasiHttpCtxView, WasiHttpView};

const WASI_CLI_RUN_INTERFACES: &[&str] = &[
    "wasi:cli/run@0.2.6",
    "wasi:cli/run@0.2.5",
    "wasi:cli/run@0.2.4",
    "wasi:cli/run@0.2.3",
    "wasi:cli/run@0.2.2",
    "wasi:cli/run@0.2.1",
    "wasi:cli/run@0.2.0",
];
const WASI_HTTP_INCOMING_HANDLER_INTERFACES: &[&str] = &[
    "wasi:http/incoming-handler@0.2.3",
    "wasi:http/incoming-handler@0.2.2",
    "wasi:http/incoming-handler@0.2.1",
    "wasi:http/incoming-handler@0.2.0",
];

const RESOURCE_TABLE_FULL_MESSAGE: &str = "resource table has no free keys";

fn record_resource_table_capacity_denial(message: &str, counters: &PolicyCounters) {
    if message.contains(RESOURCE_TABLE_FULL_MESSAGE) {
        counters
            .fd_denied_total
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
}
const TOP_LEVEL_ENTRY_POINT_FALLBACKS: &[&str] = &["run", "_start"];
pub(crate) fn top_level_entry_point_candidates() -> &'static [&'static str] {
    TOP_LEVEL_ENTRY_POINT_FALLBACKS
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentExecutionModel {
    WasiCli,
    WasiHttpIncomingHandler,
}

fn configure_filesystem_preopens(
    builder: &mut WasiCtxBuilder,
    policy: &common::policy::InstancePolicy,
) -> Result<(), PlatformError> {
    if policy.filesystem.allowed_paths.is_empty() {
        return Ok(());
    }

    let perms = if policy.filesystem.allow_file_create || policy.filesystem.allow_file_delete {
        FsPerms::ReadWrite
    } else {
        FsPerms::ReadOnly
    };

    for path in &policy.filesystem.allowed_paths {
        let host_path = Path::new(path);
        builder.preopened_dir(host_path, path, perms).map_err(|e| {
            PlatformError::runtime(format!("failed to preopen allowed path {}: {}", path, e))
        })?;
    }

    Ok(())
}

fn resolve_instance_policy(config: &AppConfig, port: u16) -> Result<InstancePolicy, PlatformError> {
    config
        .resolve_instance_policy(port)
        .map_err(|e| PlatformError::runtime(format!("invalid policy config: {e}")))
}

fn build_store_state(
    config: &AppConfig,
    env_vars: &[(String, String)],
    port: u16,
    socket_addr_check: Option<SocketAddrCheckFn>,
    shared_policy_counters: Option<Arc<PolicyCounters>>,
    outbound_mtls: Option<Arc<http_policy::OutboundMtlsClient>>,
) -> Result<StoreState, PlatformError> {
    let policy = resolve_instance_policy(config, port)?;

    let mut builder = WasiCtxBuilder::new();
    builder.inherit_stdout();
    builder.inherit_stderr();
    builder.inherit_network();
    let allow_any_tcp = policy.network.allow_outbound_tcp || policy.network.allow_inbound;
    builder.allow_tcp(allow_any_tcp);
    builder.allow_udp(policy.network.allow_outbound_udp);
    builder.allow_ip_name_lookup(policy.network.allow_dns);

    let policy_enforcer = match shared_policy_counters {
        Some(counters) => PolicyEnforcer::with_counters(policy.clone(), counters),
        None => PolicyEnforcer::new(policy.clone()),
    };
    policy_enforcer.counters.enable_host_socket_lifecycle();
    let policy_socket_check = SocketPolicyCheck::from_instance_policy(&policy);
    // HTTP owns its connection reservations until transport close, independently
    // of store teardown; share both aggregate instance counters AND per-request
    // egress accounting with raw sockets so a request cannot bypass the per-request
    // egress ceiling by splitting traffic across HTTP and raw sockets.
    let http_enforcer = PolicyEnforcer::with_counters_and_local_egress(
        policy.clone(),
        policy_enforcer.counters.clone(),
        policy_enforcer.shared_local_egress_counter(),
    );
    let http_hooks = http_policy::PolicyHttpHooks::new(http_enforcer, socket_addr_check.clone())
        .with_outbound_mtls(outbound_mtls)
        .with_request_timeout(config.request_timeout_ms)?;
    let combined_socket_check = socket_policy::compose_resource_socket_addr_check(
        policy_socket_check,
        policy_enforcer.clone(),
        socket_addr_check,
    );
    let p3_socket_check = combined_socket_check.clone();
    builder.socket_addr_check(move |addr, use_type| {
        let use_enum = match use_type {
            wasmtime_wasi::sockets::SocketAddrUse::TcpBind => SocketAddrUse::TcpBind,
            wasmtime_wasi::sockets::SocketAddrUse::TcpListen => SocketAddrUse::TcpListen,
            wasmtime_wasi::sockets::SocketAddrUse::TcpAccept => SocketAddrUse::TcpAccept,
            wasmtime_wasi::sockets::SocketAddrUse::TcpConnect => SocketAddrUse::TcpConnect,
            wasmtime_wasi::sockets::SocketAddrUse::UdpBind => SocketAddrUse::UdpBind,
            wasmtime_wasi::sockets::SocketAddrUse::UdpSend => SocketAddrUse::UdpSend,
            wasmtime_wasi::sockets::SocketAddrUse::UdpReceive => SocketAddrUse::UdpReceive,
        };
        combined_socket_check(addr, use_enum)
    });

    for (k, v) in env_vars {
        builder.env(k, v);
    }
    let port_str = port.to_string();
    builder.env("PORT", &port_str);

    configure_filesystem_preopens(&mut builder, &policy)?;

    let extended_limits = config
        .extended_limits
        .clone()
        .map(|cfg| cfg.to_limits())
        .unwrap_or_default();

    let mut table = ResourceTable::new();
    // WASI Preview 2 descriptors and sockets are handles in the component
    // ResourceTable. The core Wasm `ResourceLimiter::table_growing` hook does
    // not observe these resources, so the filesystem FD policy must also cap
    // this table or an application can exceed its declared descriptor limit.
    table.set_max_capacity(policy.filesystem.max_open_fds as usize);

    Ok(StoreState {
        p3_socket_check,
        raw_connections: HashSet::new(),
        io_deadlines: socket_deadlines::SocketDeadlines::new(policy_enforcer.counters.clone()),
        ctx: builder.build(),
        http: WasiHttpCtx::new(),
        http_hooks,
        table,
        limiter: MemoryLimiter::new(
            config.memory_limit,
            extended_limits,
            Some(policy_enforcer.counters.clone()),
        ),
        policy_enforcer,
    })
}

fn build_runtime_linker(engine: &Engine) -> Result<Linker<StoreState>, PlatformError> {
    let mut linker = Linker::new(engine);
    add_wasi_to_linker_sync(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("wasi linker error: {e}")))?;
    add_only_http_to_linker_sync(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("wasi:http linker error: {e}")))?;
    http_resources::add_to_linker(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("HTTP resource linker error: {e}")))?;
    socket_egress::add_to_linker(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("socket egress linker error: {e}")))?;
    socket_deadlines::add_to_linker(&mut linker, false)
        .map_err(|e| PlatformError::runtime(format!("socket deadline linker error: {e}")))?;
    Ok(linker)
}

fn build_async_http_linker(engine: &Engine) -> Result<Linker<StoreState>, PlatformError> {
    let mut linker = Linker::new(engine);
    add_wasi_to_linker_async(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("wasi linker error: {e}")))?;
    add_only_http_to_linker_async(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("wasi:http linker error: {e}")))?;
    http_resources::add_to_linker(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("HTTP resource linker error: {e}")))?;
    socket_egress::add_to_linker(&mut linker)
        .map_err(|e| PlatformError::runtime(format!("socket egress linker error: {e}")))?;
    socket_deadlines::add_to_linker(&mut linker, true)
        .map_err(|e| PlatformError::runtime(format!("socket deadline linker error: {e}")))?;
    Ok(linker)
}

/// Store state for WASI Preview 2
pub struct StoreState {
    p3_socket_check: SocketAddrCheckFn,
    raw_connections: HashSet<u32>,
    io_deadlines: socket_deadlines::SocketDeadlines,
    pub ctx: WasiCtx,
    pub http: WasiHttpCtx,
    http_hooks: http_policy::PolicyHttpHooks,
    pub table: ResourceTable,
    pub limiter: MemoryLimiter,
    pub policy_enforcer: PolicyEnforcer,
}

impl StoreState {
    /// Reset per-request counters (such as `max_egress_bytes_per_request`)
    /// before reusing a warm P3 `Store` for another HTTP request or trigger.
    /// Instance-level limits (cumulative/windowed egress, open connections,
    /// linear memory ceiling) remain intact across requests.
    pub(crate) fn reset_for_next_request(&mut self) {
        self.policy_enforcer.reset_local_egress_bytes();
        self.http_hooks.reset_per_request_counters();
    }
}

impl Drop for StoreState {
    fn drop(&mut self) {
        self.policy_enforcer.release_tracked_outbound_connections();
    }
}

impl std::fmt::Debug for StoreState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreState")
            .field("limiter", &self.limiter)
            .field("policy_enforcer", &self.policy_enforcer)
            .finish_non_exhaustive()
    }
}

impl WasiView for StoreState {
    fn ctx(&mut self) -> WasiCtxView<'_> {
        WasiCtxView {
            ctx: &mut self.ctx,
            table: &mut self.table,
        }
    }
}

impl WasiHttpView for StoreState {
    fn http(&mut self) -> WasiHttpCtxView<'_> {
        WasiHttpCtxView {
            ctx: &mut self.http,
            table: &mut self.table,
            hooks: &mut self.http_hooks,
        }
    }
}

/// Result of a single Wasm execution.
#[derive(Debug)]
pub struct ExecutionStats {
    pub instance_id: InstanceId,
    pub fuel_limit: u64,
    pub fuel_consumed: u64,
    pub ram_bytes: usize,
    pub wall_clock_ms: u64,
    pub trap: Option<String>,
    pub io_stats: IoStats,
}

/// Configuration for warm WASI P3 `(Store, Service)` reuse per HTTP server instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P3WarmPoolConfig {
    /// Maximum warm `(Store, Service)` slots retained per HTTP server instance (0 disables reuse).
    pub max_warm_instances: usize,
    /// Maximum requests handled by a warm slot before automatic recycling (0 disables limit).
    pub max_requests: u64,
    /// Maximum lifetime of a warm slot before automatic recycling (`Duration::ZERO` disables limit).
    pub max_age: std::time::Duration,
    /// Maximum linear memory bytes a warm slot may retain and still be returned
    /// to the warm pool (0 falls back to the app's execution `memory_limit`).
    pub max_retained_memory_bytes: u64,
    /// Interval for background eviction sweeps of expired/over-cap warm slots.
    pub sweep_interval: std::time::Duration,
}

impl Default for P3WarmPoolConfig {
    fn default() -> Self {
        Self {
            max_warm_instances: 2,
            max_requests: 10_000,
            max_age: std::time::Duration::from_secs(900),
            max_retained_memory_bytes: 64 * 1024 * 1024,
            sweep_interval: std::time::Duration::from_secs(30),
        }
    }
}

impl P3WarmPoolConfig {
    pub fn from_runtime_section(runtime: &common::config::RuntimeSection) -> Self {
        Self {
            max_warm_instances: runtime.p3_warm_instance_pool_size as usize,
            max_requests: runtime.p3_warm_instance_max_requests,
            max_age: std::time::Duration::from_secs(runtime.p3_warm_instance_max_age_secs),
            max_retained_memory_bytes: runtime.p3_warm_instance_max_retained_memory_bytes,
            sweep_interval: std::time::Duration::from_secs(30),
        }
    }
}

struct PreparedModuleCounter;

impl PreparedModuleCounter {
    fn new() -> Self {
        crate::record_prepared_module_loaded();
        Self
    }
}

impl Drop for PreparedModuleCounter {
    fn drop(&mut self) {
        crate::record_prepared_module_dropped();
    }
}

/// A prepared, AOT-compiled module ready for repeated instantiation.
pub struct PreparedModule {
    pub engine: Arc<Engine>,
    pub module: Component,
    pub config: AppConfig,
    pub execution_model: ComponentExecutionModel,
    pub p3_warm_pool: P3WarmPoolConfig,
    outbound_mtls: Option<Arc<http_policy::OutboundMtlsClient>>,
    _telemetry_guard: Arc<PreparedModuleCounter>,
}

struct ManagedOutgoingBody {
    inner: Pin<Box<HyperOutgoingBody>>,
    completion_tx: Option<tokio::sync::oneshot::Sender<()>>,
    activity: Option<crate::request_activity::RequestGuard>,
}

impl ManagedOutgoingBody {
    fn new(inner: HyperOutgoingBody, completion_tx: tokio::sync::oneshot::Sender<()>) -> Self {
        Self {
            inner: Box::pin(inner),
            completion_tx: Some(completion_tx),
            activity: None,
        }
    }

    fn signal_complete(&mut self) {
        self.activity.take();
        if let Some(tx) = self.completion_tx.take() {
            let _ = tx.send(());
        }
    }

    fn with_activity(mut self, activity: crate::request_activity::RequestGuard) -> Self {
        self.activity = Some(activity);
        self
    }
}

impl Drop for ManagedOutgoingBody {
    fn drop(&mut self) {
        self.signal_complete();
    }
}

impl HyperBodyTrait for ManagedOutgoingBody {
    type Data = <HyperOutgoingBody as HyperBodyTrait>::Data;
    type Error = <HyperOutgoingBody as HyperBodyTrait>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.inner.as_mut().poll_frame(cx) {
            Poll::Ready(None) => {
                self.signal_complete();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                self.signal_complete();
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(frame) => {
                if self.inner.is_end_stream() {
                    self.signal_complete();
                }
                Poll::Ready(frame)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod http_activity_tests {
    use super::*;
    use http_body_util::{BodyExt, Full};

    #[tokio::test]
    async fn p2_body_and_guest_keep_lease_until_both_complete() {
        let activity = Arc::new(crate::request_activity::RequestActivity::default());
        let handler = activity.begin().unwrap();
        let (complete, completed) = tokio::sync::oneshot::channel();
        let body = Full::new(bytes::Bytes::from_static(b"result"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let body = ManagedOutgoingBody::new(body, complete).with_activity(handler.clone());
        assert!(!activity.try_retire_if_idle(std::time::Duration::ZERO));
        drop(body);
        completed.await.unwrap();
        assert!(
            !activity.try_retire_if_idle(std::time::Duration::ZERO),
            "guest may still execute after response drop"
        );
        drop(handler);
        assert!(activity.try_retire_if_idle(std::time::Duration::ZERO));
    }

    #[tokio::test]
    async fn p2_body_eof_releases_activity_and_completion_signal() {
        let activity = Arc::new(crate::request_activity::RequestActivity::default());
        let (complete, mut completed) = tokio::sync::oneshot::channel();
        let body = Full::new(bytes::Bytes::from_static(b"result"))
            .map_err(|never| match never {})
            .boxed_unsync();
        let mut body =
            ManagedOutgoingBody::new(body, complete).with_activity(activity.begin().unwrap());
        let frame = body.frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), "result");
        assert!(body.is_end_stream());
        completed
            .try_recv()
            .expect("final frame must release the request");
        assert!(activity.try_retire_if_idle(std::time::Duration::ZERO));
    }
}

impl std::fmt::Debug for PreparedModule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PreparedModule")
            .field("config", &self.config)
            .finish()
    }
}

impl PreparedModule {
    /// Build from an HMAC-authenticated artifact + app config using an explicit key.
    pub fn from_authenticated_artifact(
        engine: Arc<Engine>,
        artifact_bytes: &[u8],
        hmac_key: &[u8; 32],
        config: AppConfig,
    ) -> Result<Self, PlatformError> {
        Self::from_authenticated_artifact_in_dir(engine, artifact_bytes, hmac_key, config, None)
    }

    /// Build from an HMAC-authenticated artifact + app config using an explicit key
    /// and optional private mmap directory for file-backed `RssFile` deserialization.
    pub fn from_authenticated_artifact_in_dir(
        engine: Arc<Engine>,
        artifact_bytes: &[u8],
        hmac_key: &[u8; 32],
        config: AppConfig,
        mmap_dir: Option<&Path>,
    ) -> Result<Self, PlatformError> {
        let module = unsafe {
            crate::compiler::deserialize_authenticated_in_dir(
                &engine,
                artifact_bytes,
                hmac_key,
                mmap_dir,
            )
        }?;
        Self::from_component(engine, module, config)
    }

    /// Build from a deserialized artifact + app config.
    pub fn from_artifact(
        engine: Arc<Engine>,
        artifact_bytes: &[u8],
        config: AppConfig,
    ) -> Result<Self, PlatformError> {
        Self::from_artifact_in_dir(engine, artifact_bytes, config, None)
    }

    /// Build from a deserialized artifact + app config using an optional private mmap dir.
    pub fn from_artifact_in_dir(
        engine: Arc<Engine>,
        artifact_bytes: &[u8],
        config: AppConfig,
        mmap_dir: Option<&Path>,
    ) -> Result<Self, PlatformError> {
        let module =
            unsafe { crate::compiler::deserialize_in_dir(&engine, artifact_bytes, mmap_dir) }?;
        Self::from_component(engine, module, config)
    }

    fn from_component(
        engine: Arc<Engine>,
        module: Component,
        config: AppConfig,
    ) -> Result<Self, PlatformError> {
        common::triggers::validate(&config.triggers).map_err(PlatformError::ConfigValidation)?;
        let execution_model = detect_component_execution_model(&engine, &module, &config)?;
        if !config.triggers.is_empty()
            && execution_model != ComponentExecutionModel::WasiHttpIncomingHandler
        {
            return Err(PlatformError::ConfigValidation(
                "schedule triggers require wasi:http".into(),
            ));
        }
        Ok(PreparedModule {
            engine,
            module,
            config,
            execution_model,
            p3_warm_pool: P3WarmPoolConfig::default(),
            outbound_mtls: None,
            _telemetry_guard: Arc::new(PreparedModuleCounter::new()),
        })
    }

    pub fn with_p3_warm_pool(mut self, p3_warm_pool: P3WarmPoolConfig) -> Self {
        self.p3_warm_pool = p3_warm_pool;
        self
    }

    /// Configure host-managed outbound mTLS identity for HTTPS calls made by this module.
    pub fn with_outbound_mtls(
        mut self,
        material: OutboundMtlsMaterial,
    ) -> Result<Self, PlatformError> {
        self.outbound_mtls = Some(Arc::new(http_policy::OutboundMtlsClient::from_material(
            &material,
        )?));
        Ok(self)
    }

    /// Create a lightweight handle clone sharing the compiled module while
    /// attaching fresh per-spawn host-managed outbound mTLS material.
    pub fn clone_with_outbound_mtls(
        &self,
        material: OutboundMtlsMaterial,
    ) -> Result<Self, PlatformError> {
        Ok(PreparedModule {
            engine: self.engine.clone(),
            module: self.module.clone(),
            config: self.config.clone(),
            execution_model: self.execution_model,
            p3_warm_pool: self.p3_warm_pool,
            outbound_mtls: Some(Arc::new(http_policy::OutboundMtlsClient::from_material(
                &material,
            )?)),
            _telemetry_guard: self._telemetry_guard.clone(),
        })
    }

    /// Instantiate and run the module.
    ///
    /// `socket_addr_check` is an optional async callback invoked by wasmtime-wasi
    /// for every outbound socket operation. It receives the destination address
    /// and the operation type (connect, bind, etc.). Return `true` to allow,
    /// `false` to deny (the Wasm module receives a permission-denied error).
    pub fn spawn_instance(
        &self,
        env_vars: Vec<(String, String)>,
        port: u16,
        socket_addr_check: Option<SocketAddrCheckFn>,
    ) -> Result<RunningInstance, PlatformError> {
        if self.execution_model != ComponentExecutionModel::WasiCli {
            return Err(PlatformError::runtime(
                "spawn_instance called for non-CLI component; use wasi:http hosting path instead",
            ));
        }
        tracing::info!(app = %self.config.id.0, "spawn_instance called");
        let id = InstanceId::new();
        tracing::info!(instance_id = %id.0, "instance ID created");

        let state = build_store_state(
            &self.config,
            &env_vars,
            port,
            socket_addr_check,
            None,
            self.outbound_mtls.clone(),
        )?;
        let mut store = Store::new(&self.engine, state);

        // Hook up the resource limiter for memory bounds
        store.limiter(|s| &mut s.limiter);

        // Apply CPU/fuel limits
        configure_service_store(&mut store, self.config.fuel_quota)?;

        // Link WASI host functions (Component Model Preview 2)
        let linker = build_runtime_linker(&self.engine)?;

        tracing::debug!("instantiating component");
        let instance = linker.instantiate(&mut store, &self.module).map_err(|e| {
            tracing::warn!(error = %e, "instantiation failed");
            PlatformError::runtime(format!("instantiation error: {e}"))
        })?;

        tracing::debug!("component instantiated");

        Ok(RunningInstance {
            id,
            instance,
            store,
            config: self.config.clone(),
        })
    }

    pub fn execution_model(&self) -> ComponentExecutionModel {
        self.execution_model
    }

    pub fn spawn_http_server(
        &self,
        env_vars: Vec<(String, String)>,
        addr: SocketAddr,
        socket_addr_check: Option<SocketAddrCheckFn>,
        thread_start_hook: Option<HttpServerThreadStartHook>,
    ) -> Result<HttpServerInstance, PlatformError> {
        self.spawn_http_server_observed(env_vars, addr, socket_addr_check, thread_start_hook, None)
    }

    /// Observe actual guest executions; admission rejections do not emit samples.
    pub fn spawn_http_server_observed(
        &self,
        env_vars: Vec<(String, String)>,
        addr: SocketAddr,
        socket_addr_check: Option<SocketAddrCheckFn>,
        thread_start_hook: Option<HttpServerThreadStartHook>,
        observer: Option<HttpExecutionObserver>,
    ) -> Result<HttpServerInstance, PlatformError> {
        if p3::is_service(&self.engine, &self.module) {
            return p3::spawn(
                self,
                env_vars,
                addr,
                socket_addr_check,
                thread_start_hook,
                observer,
            );
        }
        common::triggers::validate(&self.config.triggers)
            .map_err(PlatformError::ConfigValidation)?;
        if self.execution_model != ComponentExecutionModel::WasiHttpIncomingHandler {
            return Err(PlatformError::runtime(
                "spawn_http_server called for non-wasi:http component",
            ));
        }

        let app_id = self.config.id.clone();
        let config = Arc::new(self.config.clone());
        let engine = self.engine.clone();
        let module = self.module.clone();
        let env_vars = Arc::new(env_vars);
        let outbound_mtls = self.outbound_mtls.clone();
        let socket_addr_check = socket_addr_check.clone();
        let policy = resolve_instance_policy(&self.config, addr.port())?;
        let policy_counters = Arc::new(PolicyCounters::new());
        policy_counters.http_activity.enable_http_serving();
        let observer = Some(observations::accounting(observer, policy_counters.clone()));
        let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let task_policy_counters = policy_counters.clone();
        let (trigger_tx, mut trigger_rx) = tokio::sync::mpsc::channel::<triggers::Invocation>(32);

        let runtime_error_config = config.clone();
        let task = spawn_dedicated_current_thread(
            thread_start_hook,
            move || async move {
                let started_at = Instant::now();
                let listener = match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => listener,
                    Err(err) => {
                        return ExecutionStats {
                            instance_id: InstanceId::new(),
                            fuel_limit: config.fuel_quota.0,
                            fuel_consumed: 0,
                            ram_bytes: 0,
                            wall_clock_ms: 0,
                            trap: Some(format!("failed to bind wasi:http adapter listener: {err}")),
                            io_stats: IoStats {
                                open_fds_peak: 0,
                                fs_bytes_written: 0,
                                net_egress_bytes: 0,
                                outbound_connections: 0,
                            },
                        };
                    }
                };

                let linker = match build_async_http_linker(&engine) {
                    Ok(linker) => linker,
                    Err(err) => {
                        return ExecutionStats {
                            instance_id: InstanceId::new(),
                            fuel_limit: config.fuel_quota.0,
                            fuel_consumed: 0,
                            ram_bytes: 0,
                            wall_clock_ms: started_at.elapsed().as_millis() as u64,
                            trap: Some(err.to_string()),
                            io_stats: IoStats {
                                open_fds_peak: 0,
                                fs_bytes_written: 0,
                                net_egress_bytes: 0,
                                outbound_connections: 0,
                            },
                        };
                    }
                };

                let instance_pre = match linker.instantiate_pre(&module) {
                    Ok(pre) => pre,
                    Err(err) => {
                        return ExecutionStats {
                            instance_id: InstanceId::new(),
                            fuel_limit: config.fuel_quota.0,
                            fuel_consumed: 0,
                            ram_bytes: 0,
                            wall_clock_ms: started_at.elapsed().as_millis() as u64,
                            trap: Some(format!(
                                "failed to pre-instantiate wasi:http component: {err}"
                            )),
                            io_stats: IoStats {
                                open_fds_peak: 0,
                                fs_bytes_written: 0,
                                net_egress_bytes: 0,
                                outbound_connections: 0,
                            },
                        };
                    }
                };
                let pre = match ProxyPre::new(instance_pre) {
                    Ok(pre) => pre,
                    Err(err) => {
                        return ExecutionStats {
                            instance_id: InstanceId::new(),
                            fuel_limit: config.fuel_quota.0,
                            fuel_consumed: 0,
                            ram_bytes: 0,
                            wall_clock_ms: started_at.elapsed().as_millis() as u64,
                            trap: Some(format!(
                                "component does not implement wasi:http/proxy world: {err}"
                            )),
                            io_stats: IoStats {
                                open_fds_peak: 0,
                                fs_bytes_written: 0,
                                net_egress_bytes: 0,
                                outbound_connections: 0,
                            },
                        };
                    }
                };
                let pre = Arc::new(pre);
                let trigger_context = Arc::new(triggers::Context {
                    observer: observer.clone(),
                    config: config.clone(),
                    engine: engine.clone(),
                    pre: pre.clone(),
                    env: env_vars.clone(),
                    socket_check: socket_addr_check.clone(),
                    counters: task_policy_counters.clone(),
                    outbound_mtls: outbound_mtls.clone(),
                    port: addr.port(),
                    limits: config
                        .triggers
                        .iter()
                        .map(|t| {
                            Arc::new(tokio::sync::Semaphore::new(
                                t.schedule().max_concurrency as usize,
                            ))
                        })
                        .collect(),
                });
                let mut trigger_tasks = tokio::task::JoinSet::new();
                let request_tasks: observations::RequestTasks =
                    Arc::new(std::sync::Mutex::new(Some(tokio::task::JoinSet::new())));
                let mut trap: Option<String> = None;

                loop {
                    tokio::select! {
                        _ = &mut shutdown_rx => {
                            break;
                        }
                        Some(invocation) = trigger_rx.recv() => {
                            trigger_tasks.spawn(triggers::invoke(trigger_context.clone(), invocation));
                        }
                        _ = trigger_tasks.join_next(), if !trigger_tasks.is_empty() => {}
                        accept = listener.accept() => {
                            match accept {
                                Ok((client, _peer_addr)) => {
                                    let pre = pre.clone();
                                    let engine = engine.clone();
                                    let config = config.clone();
                                    let env_vars = env_vars.clone();
                                    let outbound_mtls = outbound_mtls.clone();
                                    let socket_addr_check = socket_addr_check.clone();
                                    let request_policy_counters = task_policy_counters.clone();
                                    let app_id = app_id.clone();
                                    let observer = observer.clone();
                                    let request_tasks = request_tasks.clone();
                                    tokio::spawn(async move {
                                        let app_id_for_service = app_id.clone();
                                        let service = service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
                                            let pre = pre.clone();
                                            let engine = engine.clone();
                                            let config = config.clone();
                                            let env_vars = env_vars.clone();
                                            let outbound_mtls = outbound_mtls.clone();
                                            let socket_addr_check = socket_addr_check.clone();
                                            let request_policy_counters = request_policy_counters.clone();
                                            let app_id_for_request = app_id.clone();
                                            let observer = observer.clone();
                                            let request_tasks = request_tasks.clone();
                                            async move {
                                                let Some(activity) = request_policy_counters.http_activity.begin() else {
                                                    let mut response = triggers::denied_response();
                                                    *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                                                    return Ok(response);
                                                };
                                                let mut req = req;
                                                if common::triggers::reserved_network_path(req.uri().path()) {
                                                    return Ok(triggers::denied_response().map(|body| body.with_activity(activity)));
                                                }
                                                let names: Vec<_> = req.headers().keys().filter(|n| n.as_str().starts_with("x-trigger-")).cloned().collect();
                                                for name in names { req.headers_mut().remove(name); }
                                                let (sender, receiver) = tokio::sync::oneshot::channel();
                                                let (response_started_tx, response_started_rx) =
                                                    tokio::sync::oneshot::channel::<Option<u16>>();
                                                let (body_complete_tx, body_complete_rx) =
                                                    tokio::sync::oneshot::channel::<()>();
                                                let response_status = Arc::new(std::sync::atomic::AtomicU16::new(0));
                                                let handler_status = response_status.clone();

                                                let app_id_for_handle = app_id_for_request.clone();
                                                let request_error_counters =
                                                    request_policy_counters.clone();
                                                let handler_activity = activity.clone();
                                                let handle = observations::spawn_request(&request_tasks, async move {
                                                    let _handler_activity = handler_activity;
                                                    let mut report = observations::DeferredReport::new(observer, handler_status);
                                                        let state = build_store_state(
                                                            &config,
                                                            &env_vars,
                                                            addr.port(),
                                                            socket_addr_check.clone(),
                                                            Some(request_policy_counters),
                                                            outbound_mtls.clone(),
                                                        )
                                                        .map_err(|e| std::io::Error::other(e.to_string()))?;
                                                        let mut store = Store::new(&engine, state);
                                                        store.limiter(|s| &mut s.limiter);
                                                        configure_async_request_store(&mut store, config.fuel_quota, config.request_timeout_ms)
                                                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                                                    let mut store = observations::ObservedStore::new(store, Some(report.capture()), config.fuel_quota.0);

                                                    let mut is_trap = false;
                                                    let request_timeout = common::types::request_timeout_duration(config.request_timeout_ms)
                                                        .map_err(std::io::Error::other)?;
                                                    let result = tokio::time::timeout(request_timeout, async {
                                                        let req = req;
                                                        let req = store
                                                            .data_mut()
                                                            .http()
                                                            .new_incoming_request(Scheme::Http, req)
                                                            .map_err(|e| std::io::Error::other(e.to_string()))?;
                                                        let out = store
                                                            .data_mut()
                                                            .http()
                                                            .new_response_outparam(sender)
                                                            .map_err(|e| std::io::Error::other(e.to_string()))?;

                                                        let proxy = pre
                                                            .instantiate_async(&mut store)
                                                            .await
                                                            .map_err(|e| { is_trap = e.downcast_ref::<wasmtime::Trap>().is_some(); std::io::Error::other(e.to_string()) })?;
                                                        proxy
                                                            .wasi_http_incoming_handler()
                                                            .call_handle(&mut store, req, out)
                                                            .await
                                                            .map_err(|e| {
                                                                is_trap = e.downcast_ref::<wasmtime::Trap>().is_some();
                                                                let message = format!("{e:#}");
                                                                record_resource_table_capacity_denial(
                                                                    &message,
                                                                    &request_error_counters,
                                                                );
                                                                std::io::Error::other(message)
                                                            })?;

                                                        Ok::<(), std::io::Error>(())
                                                    })
                                                    .await.unwrap_or_else(|_| Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "application request deadline exceeded")));

                                                    store.finish(result.is_err(), is_trap);
                                                    drop(store);
                                                    match response_started_rx.await {
                                                        Ok(Some(_)) => {
                                                            let _ = body_complete_rx.await;
                                                            report.finish(None);
                                                        }
                                                        Ok(None) => report.finish(Some("http_execution_error")),
                                                        Err(_) => report.finish(Some("http_execution_cancelled")),
                                                    }

                                                    if let Err(err) = &result {
                                                        tracing::warn!(
                                                            app = %app_id_for_handle.0,
                                                            error = %err,
                                                            "wasi:http request bridge failed"
                                                        );
                                                    }
                                                    result
                                                });

                                                let response =
                                                    match receiver.await {
                                                        Ok(Ok(resp)) => {
                                                            response_status.store(resp.status().as_u16(), std::sync::atomic::Ordering::Relaxed);
                                                            let _ = response_started_tx.send(Some(resp.status().as_u16()));
                                                            let (parts, body) = resp.into_parts();
                                                            Ok(hyper::Response::from_parts(
                                                                parts,
                                                                ManagedOutgoingBody::new(body, body_complete_tx).with_activity(activity),
                                                            ))
                                                        }
                                                        Ok(Err(err)) => {
                                                            let _ = response_started_tx.send(None);
                                                            Err(std::io::Error::other(err.to_string()))
                                                        }
                                                        Err(_) => {
                                                            let _ = response_started_tx.send(None);
                                                            match handle.await {
                                                                Ok(Ok(())) => Err(std::io::Error::other(
                                                                    "guest never invoked response-outparam::set",
                                                                )),
                                                                Ok(Err(err)) => Err(err),
                                                                Err(err) => Err(std::io::Error::other(err.to_string())),
                                                            }
                                                        }
                                                    };

                                                if let Err(err) = &response {
                                                    tracing::warn!(app = %app_id_for_request.0, error = %err, "wasi:http response bridge failed");
                                                }

                                                response
                                            }
                                        });

                                        let io = TokioIo::new(client);
                                        let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                                        h2_builder
                                            .max_concurrent_streams(256)
                                            .max_header_list_size(64 * 1024);
                                        let result = h2_builder
                                            .serve_connection(io, service)
                                            .await;

                                        if let Err(err) = result {
                                            if p3::is_benign_h2_disconnect(&err) {
                                                tracing::debug!(
                                                    app = %app_id_for_service.0,
                                                    error = %err,
                                                    "wasi:http adapter connection closed"
                                                );
                                            } else {
                                                tracing::warn!(
                                                    app = %app_id_for_service.0,
                                                    error = %err,
                                                    "wasi:http adapter connection failed"
                                                );
                                            }
                                        }
                                    });
                                }
                                Err(err) => {
                                    trap = Some(format!("wasi:http adapter accept failed: {err}"));
                                    break;
                                }
                            }
                        }
                    }
                }

                trigger_tasks.abort_all();
                while trigger_tasks.join_next().await.is_some() {}
                observations::stop_requests(&request_tasks).await;
                ExecutionStats {
                    instance_id: InstanceId::new(),
                    fuel_limit: config.fuel_quota.0,
                    fuel_consumed: task_policy_counters
                        .http_fuel_consumed
                        .load(std::sync::atomic::Ordering::Relaxed),
                    ram_bytes: task_policy_counters
                        .memory_bytes_peak
                        .load(std::sync::atomic::Ordering::Relaxed)
                        as usize,
                    wall_clock_ms: started_at.elapsed().as_millis() as u64,
                    trap,
                    io_stats: IoStats {
                        open_fds_peak: task_policy_counters
                            .open_fds_peak
                            .load(std::sync::atomic::Ordering::Relaxed),
                        fs_bytes_written: task_policy_counters
                            .fs_write_bytes
                            .load(std::sync::atomic::Ordering::Relaxed),
                        net_egress_bytes: task_policy_counters
                            .egress_bytes
                            .load(std::sync::atomic::Ordering::Relaxed),
                        outbound_connections: task_policy_counters
                            .outbound_connections_total
                            .load(std::sync::atomic::Ordering::Relaxed)
                            as u32,
                    },
                }
            },
            move |err| ExecutionStats {
                instance_id: InstanceId::new(),
                fuel_limit: runtime_error_config.fuel_quota.0,
                fuel_consumed: 0,
                ram_bytes: 0,
                wall_clock_ms: 0,
                trap: Some(format!(
                    "failed to create dedicated wasi:http executor: {err}"
                )),
                io_stats: IoStats {
                    open_fds_peak: 0,
                    fs_bytes_written: 0,
                    net_egress_bytes: 0,
                    outbound_connections: 0,
                },
            },
        );

        Ok(HttpServerInstance {
            task,
            shutdown_tx,
            policy_counters,
            trigger_handle: TriggerHandle(trigger_tx),
            policy,
        })
    }
}

/// Callback invoked once from the dedicated OS thread before its Tokio runtime starts.
///
/// The supervisor uses this point to register the thread's Linux TID in the eBPF
/// identity maps before any application code or network I/O can execute.
pub type HttpServerThreadStartHook = Box<dyn FnOnce() + Send + 'static>;

pub(crate) fn spawn_dedicated_current_thread<T, Factory, Task, OnRuntimeError>(
    thread_start_hook: Option<HttpServerThreadStartHook>,
    task_factory: Factory,
    on_runtime_error: OnRuntimeError,
) -> tokio::task::JoinHandle<T>
where
    T: Send + 'static,
    Factory: FnOnce() -> Task + Send + 'static,
    Task: Future<Output = T> + 'static,
    OnRuntimeError: FnOnce(std::io::Error) -> T + Send + 'static,
{
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel::<()>();
    let spawn_result = std::thread::Builder::new()
        .name("wasi-http-instance".to_string())
        .spawn(move || -> Result<T, std::io::Error> {
            // Closing the channel on return or unwind wakes the joiner.
            let _finished = finished_tx;
            if let Some(hook) = thread_start_hook {
                hook();
            }

            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            Ok(runtime.block_on(task_factory()))
        });

    match spawn_result {
        Ok(thread) => tokio::spawn(async move {
            let _ = finished_rx.await;
            let result = match tokio::task::spawn_blocking(move || thread.join()).await {
                Ok(Ok(result)) => result,
                Ok(Err(_)) => Err(std::io::Error::other("dedicated wasi:http thread panicked")),
                Err(error) => Err(std::io::Error::other(format!(
                    "failed to join dedicated wasi:http thread: {error}"
                ))),
            };
            match result {
                Ok(result) => result,
                Err(error) => on_runtime_error(error),
            }
        }),
        Err(err) => tokio::spawn(async move { on_runtime_error(err) }),
    }
}

pub struct HttpServerInstance {
    pub trigger_handle: TriggerHandle,
    pub task: tokio::task::JoinHandle<ExecutionStats>,
    pub shutdown_tx: tokio::sync::oneshot::Sender<()>,
    pub policy_counters: Arc<PolicyCounters>,
    pub policy: InstancePolicy,
}

/// An instantiated, running Wasm module.
pub struct RunningInstance {
    pub id: InstanceId,
    instance: Instance,
    store: Store<StoreState>,
    config: AppConfig,
}

#[derive(Debug, Clone)]
struct ResolvedEntryPoint {
    name: String,
    func: wasmtime::component::Func,
}

#[derive(Debug, Clone)]
enum ResolvedExecutionModel {
    WasiCliRun(ResolvedEntryPoint),
    TopLevelEntryPoint(ResolvedEntryPoint),
    WasiHttpIncomingHandler { interface_name: String },
    Unknown,
}

fn detect_execution_model_from_instance(
    store: &mut Store<StoreState>,
    instance: &Instance,
) -> ResolvedExecutionModel {
    for interface_name in WASI_CLI_RUN_INTERFACES {
        let interface_idx = instance.get_export_index(&mut *store, None, interface_name);
        let Some(interface_idx) = interface_idx else {
            continue;
        };
        let func_idx = instance.get_export_index(&mut *store, Some(&interface_idx), "run");
        let Some(func_idx) = func_idx else {
            continue;
        };
        if let Some(func) = instance.get_func(&mut *store, func_idx) {
            return ResolvedExecutionModel::WasiCliRun(ResolvedEntryPoint {
                name: format!("{interface_name}#run"),
                func,
            });
        }
    }

    for export_name in top_level_entry_point_candidates() {
        let func_idx = instance.get_export_index(&mut *store, None, export_name);
        let Some(func_idx) = func_idx else {
            continue;
        };
        if let Some(func) = instance.get_func(&mut *store, func_idx) {
            return ResolvedExecutionModel::TopLevelEntryPoint(ResolvedEntryPoint {
                name: export_name.to_string(),
                func,
            });
        }
    }

    for interface_name in WASI_HTTP_INCOMING_HANDLER_INTERFACES {
        let interface_idx = instance.get_export_index(&mut *store, None, interface_name);
        let Some(interface_idx) = interface_idx else {
            continue;
        };
        let func_idx = instance.get_export_index(&mut *store, Some(&interface_idx), "handle");
        if func_idx.is_some() {
            return ResolvedExecutionModel::WasiHttpIncomingHandler {
                interface_name: interface_name.to_string(),
            };
        }
    }

    ResolvedExecutionModel::Unknown
}

fn detect_component_execution_model(
    engine: &Arc<Engine>,
    module: &Component,
    config: &AppConfig,
) -> Result<ComponentExecutionModel, PlatformError> {
    if p3::is_service(engine, module) {
        common::triggers::validate(&config.triggers).map_err(PlatformError::ConfigValidation)?;
        let linker = p3::linker(engine)?;
        let pre = linker
            .instantiate_pre(module)
            .map_err(|e| PlatformError::runtime(format!("P3 pre-instantiation error: {e}")))?;
        wasmtime_wasi_http::p3::bindings::ServicePre::new(pre)
            .map_err(|e| PlatformError::runtime(format!("P3 service contract error: {e}")))?;
        return Ok(ComponentExecutionModel::WasiHttpIncomingHandler);
    }
    // Classification must not execute component start functions or allocate its
    // memories/tables. Actual instance creation applies the application's limits.
    let linker = build_runtime_linker(engine)?;
    linker.instantiate_pre(module).map_err(|e| {
        PlatformError::runtime(format!(
            "pre-instantiation error during model detection: {e}"
        ))
    })?;
    use wasmtime::component::types::ComponentItem;
    // Component lookup preserves Wasmtime's semver-aware interface resolution,
    // just like Instance::get_export_index; ComponentType lookup is exact only.
    let has_interface_function = |interface: &str, function: &str| {
        let Some((ComponentItem::ComponentInstance(_), index)) = module.get_export(None, interface)
        else {
            return false;
        };
        module
            .get_export(Some(&index), function)
            .is_some_and(|(item, _)| matches!(item, ComponentItem::ComponentFunc(_)))
    };
    if WASI_CLI_RUN_INTERFACES
        .iter()
        .any(|name| has_interface_function(name, "run"))
        || top_level_entry_point_candidates().iter().any(|name| {
            module
                .get_export(None, *name)
                .is_some_and(|(item, _)| matches!(item, ComponentItem::ComponentFunc(_)))
        })
    {
        return Ok(ComponentExecutionModel::WasiCli);
    }
    if WASI_HTTP_INCOMING_HANDLER_INTERFACES
        .iter()
        .any(|name| has_interface_function(name, "handle"))
    {
        return Ok(ComponentExecutionModel::WasiHttpIncomingHandler);
    }
    Err(PlatformError::runtime(
        "component export not supported: expected wasi:cli/run, run, _start, or wasi:http/incoming-handler",
    ))
}

impl Drop for RunningInstance {
    fn drop(&mut self) {
        self.store.data().policy_enforcer.reset_active_counters();
        tracing::debug!(instance_id = %self.id.0, "Dropping RunningInstance");
    }
}

impl RunningInstance {
    pub fn policy_counters(&self) -> Arc<PolicyCounters> {
        self.store.data().policy_enforcer.counters.clone()
    }

    fn detect_execution_model(&mut self) -> ResolvedExecutionModel {
        detect_execution_model_from_instance(&mut self.store, &self.instance)
    }

    fn invoke_entry_point(&mut self, entry_point: &ResolvedEntryPoint) -> Option<String> {
        tracing::debug!(entry_point = %entry_point.name, "calling entry point");

        // Preferred WASI Preview 2 signature: run() -> result<(), ()>
        if let Ok(typed) = entry_point.func.typed::<(), (Result<(), ()>,)>(&self.store) {
            return match typed.call(&mut self.store, ()) {
                Ok((result,)) => match result {
                    Ok(()) => {
                        tracing::debug!(entry_point = %entry_point.name, "entry point completed successfully");
                        None
                    }
                    Err(()) => {
                        tracing::error!(instance_id = %self.id.0, entry_point = %entry_point.name, "WASM app exited with error");
                        Some("WASM app exited with error".to_string())
                    }
                },
                Err(e) => {
                    let err_msg = format!("{e:#}");
                    tracing::error!(instance_id = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM trap");
                    tracing::error!(instance = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM function call failed");
                    Some(err_msg)
                }
            };
        }

        // Compatibility fallback: minimal components often export a top-level `run` or `_start`
        // with no result payload.
        if let Ok(typed) = entry_point.func.typed::<(), ()>(&self.store) {
            return match typed.call(&mut self.store, ()) {
                Ok(()) => {
                    tracing::debug!(entry_point = %entry_point.name, "entry point completed successfully via no-result fallback");
                    None
                }
                Err(e) => {
                    let err_msg = format!("{e:#}");
                    tracing::error!(instance_id = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM trap");
                    tracing::error!(instance = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM function call failed");
                    Some(err_msg)
                }
            };
        }

        tracing::debug!(entry_point = %entry_point.name, "typed entry point invocation failed, trying untyped fallback");
        if let Err(e) = entry_point.func.call(&mut self.store, &[], &mut []) {
            let err_msg = format!("{e:#}");
            tracing::error!(instance_id = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM trap");
            tracing::error!(instance = %self.id.0, entry_point = %entry_point.name, error = %err_msg, "WASM function call failed");
            Some(err_msg)
        } else {
            tracing::debug!(entry_point = %entry_point.name, "entry point called successfully via untyped fallback");
            None
        }
    }

    /// Call `_start` (the WASI entry point). This blocks until the Wasm app exits.
    /// For a server like Axum, this runs indefinitely until the Supervisor kills it.
    pub fn run(&mut self) -> ExecutionStats {
        tracing::info!(instance_id = %self.id.0, "RunningInstance::run() called");
        let fuel_limit = self.config.fuel_quota.0;
        let start = Instant::now();

        let execution_model = self.detect_execution_model();
        let trap_msg = match execution_model {
            ResolvedExecutionModel::WasiCliRun(entry_point)
            | ResolvedExecutionModel::TopLevelEntryPoint(entry_point) => {
                tracing::info!(entry_point = %entry_point.name, "WASI entry point found and callable");
                tracing::debug!(entry_point = %entry_point.name, "entry point lookup complete");
                tracing::info!(entry_point = %entry_point.name, "entry point lookup result");
                self.invoke_entry_point(&entry_point)
            }
            ResolvedExecutionModel::WasiHttpIncomingHandler { interface_name } => {
                let message = format!(
                    "unsupported component model: {interface_name}#handle detected; current runtime only hosts CLI-style components"
                );
                tracing::error!(instance_id = %self.id.0, interface = %interface_name, "wasi:http component detected but runtime does not host incoming-handler components");
                Some(message)
            }
            ResolvedExecutionModel::Unknown => {
                tracing::error!(instance_id = %self.id.0, "No WASI entry point found");
                tracing::error!(instance = %self.id.0, "No entry point found (wasi:cli/run@0.2.x#run, run, or _start)");
                Some("export not found".to_string())
            }
        };

        let fuel_remaining = read_fuel_remaining(&self.store);
        let fuel_consumed = fuel_limit.saturating_sub(fuel_remaining);
        let ram_bytes = self.read_memory_usage();
        let wall_clock_ms = start.elapsed().as_millis() as u64;

        if self.store.data().io_deadlines.tripped() {
            // A host deadline terminates this invocation. Drop all socket
            // resources now, including abort-on-drop native I/O tasks, even if
            // a caller keeps the RunningInstance to inspect its statistics.
            let state = self.store.data_mut();
            let mut empty = ResourceTable::new();
            empty.set_max_capacity(state.table.max_capacity());
            state.table = empty;
            state.policy_enforcer.release_tracked_outbound_connections();
            state.raw_connections.clear();
        }

        // Populate io_stats from policy counters
        let counters = &self.store.data().policy_enforcer.counters;
        let io_stats = IoStats {
            open_fds_peak: counters
                .open_fds_peak
                .load(std::sync::atomic::Ordering::Relaxed),
            fs_bytes_written: counters
                .fs_write_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            net_egress_bytes: counters
                .egress_bytes
                .load(std::sync::atomic::Ordering::Relaxed),
            outbound_connections: counters
                .outbound_connections_total
                .load(std::sync::atomic::Ordering::Relaxed)
                as u32,
        };

        ExecutionStats {
            instance_id: self.id.clone(),
            fuel_limit,
            fuel_consumed,
            ram_bytes,
            wall_clock_ms,
            trap: trap_msg,
            io_stats,
        }
    }

    fn read_memory_usage(&mut self) -> usize {
        self.store.data().limiter.current_memory() as usize
    }
}
