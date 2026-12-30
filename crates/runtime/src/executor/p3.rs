//! P3 HTTP services run on the same dedicated identity thread as P2 services.
use super::*;
#[cfg(test)]
use http_body_util::Full;
use http_body_util::{BodyExt, Limited};
use std::collections::VecDeque;
use std::sync::Mutex;
use wasmtime_wasi_http::p3::{
    bindings::{Service, ServicePre},
    Request,
};
mod sockets;

const MAX_BODY: usize = 16 * 1024 * 1024;

/// HTTP response body that preserves optional HTTP/2 trailers (e.g. gRPC
/// `grpc-status` / `grpc-message`) after collecting a bounded WASI P3 response.
struct BufferedBodyWithTrailers {
    data: Option<bytes::Bytes>,
    trailers: Option<hyper::HeaderMap>,
}

impl BufferedBodyWithTrailers {
    fn empty() -> Self {
        Self {
            data: None,
            trailers: None,
        }
    }

    fn new(data: bytes::Bytes, trailers: Option<hyper::HeaderMap>) -> Self {
        Self {
            data: (!data.is_empty()).then_some(data),
            trailers: trailers.filter(|t| !t.is_empty()),
        }
    }
}

impl hyper::body::Body for BufferedBodyWithTrailers {
    type Data = bytes::Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(hyper::body::Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }

    fn is_end_stream(&self) -> bool {
        self.data.is_none() && self.trailers.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        if self.trailers.is_none() {
            let len = self.data.as_ref().map(|b| b.len() as u64).unwrap_or(0);
            hyper::body::SizeHint::with_exact(len)
        } else {
            let mut hint = hyper::body::SizeHint::new();
            hint.set_lower(self.data.as_ref().map(|b| b.len() as u64).unwrap_or(0));
            hint
        }
    }
}

struct WarmSlotTelemetryGuard(u64);

impl Drop for WarmSlotTelemetryGuard {
    fn drop(&mut self) {
        crate::record_p3_warm_slot_released(self.0);
    }
}

pub(super) struct WarmP3Slot {
    pub(super) store: Store<StoreState>,
    pub(super) service: Service,
    pub(super) created_at: Instant,
    pub(super) request_count: u64,
    retained_guard: Option<WarmSlotTelemetryGuard>,
}

impl WarmP3Slot {
    pub(super) fn new(
        store: Store<StoreState>,
        service: Service,
        created_at: Instant,
        request_count: u64,
    ) -> Self {
        Self {
            store,
            service,
            created_at,
            request_count,
            retained_guard: None,
        }
    }

    fn effective_retention_limit(cfg: P3WarmPoolConfig, execution_memory_limit_bytes: u64) -> u64 {
        if cfg.max_retained_memory_bytes > 0 {
            cfg.max_retained_memory_bytes
                .min(execution_memory_limit_bytes)
        } else {
            execution_memory_limit_bytes
        }
    }

    fn is_reusable(&self, cfg: P3WarmPoolConfig, execution_memory_limit_bytes: u64) -> bool {
        if cfg.max_warm_instances == 0 {
            return false;
        }
        if cfg.max_requests > 0 && self.request_count >= cfg.max_requests {
            return false;
        }
        if !cfg.max_age.is_zero() && self.created_at.elapsed() >= cfg.max_age {
            return false;
        }
        let max_retained = Self::effective_retention_limit(cfg, execution_memory_limit_bytes);
        if self.store.data().limiter.current_memory() > max_retained {
            return false;
        }
        // Never re-pool a Store that leaked active outbound connections across requests.
        self.store
            .data()
            .policy_enforcer
            .active_outbound_connections()
            == 0
    }

    fn mark_retained(&mut self) {
        if self.retained_guard.is_none() {
            let bytes = self.store.data().limiter.current_memory();
            crate::record_p3_warm_slot_retained(bytes);
            self.retained_guard = Some(WarmSlotTelemetryGuard(bytes));
        }
    }

    fn clear_retained(&mut self) {
        self.retained_guard.take();
    }
}

pub(super) fn pop_warm_slot(
    pool: &Mutex<VecDeque<WarmP3Slot>>,
    cfg: P3WarmPoolConfig,
    memory_limit_bytes: u64,
) -> Option<WarmP3Slot> {
    if cfg.max_warm_instances == 0 {
        return None;
    }
    let mut guard = pool.lock().ok()?;
    while let Some(mut slot) = guard.pop_back() {
        slot.clear_retained();
        if slot.is_reusable(cfg, memory_limit_bytes) {
            return Some(slot);
        }
        // Expired or over-limit slot is dropped here.
    }
    None
}

pub(super) fn push_warm_slot(
    pool: &Mutex<VecDeque<WarmP3Slot>>,
    mut slot: WarmP3Slot,
    cfg: P3WarmPoolConfig,
    memory_limit_bytes: u64,
) {
    if !slot.is_reusable(cfg, memory_limit_bytes) || crate::is_under_memory_pressure() {
        return;
    }
    if crate::p3_warm_slots_retained() >= crate::p3_warm_slots_global_limit() {
        return;
    }
    if let Ok(mut guard) = pool.lock() {
        if guard.len() < cfg.max_warm_instances {
            slot.mark_retained();
            guard.push_back(slot);
        }
    }
}

fn sweep_warm_pool(
    pool: &Mutex<VecDeque<WarmP3Slot>>,
    cfg: P3WarmPoolConfig,
    memory_limit_bytes: u64,
    under_pressure: bool,
) -> usize {
    let Ok(mut guard) = pool.lock() else {
        return 0;
    };
    let before = guard.len();
    if under_pressure || cfg.max_warm_instances == 0 {
        guard.clear();
        return before;
    }
    guard.retain(|slot| slot.is_reusable(cfg, memory_limit_bytes));
    while guard.len() > cfg.max_warm_instances {
        let _ = guard.pop_front();
    }
    before.saturating_sub(guard.len())
}

pub(super) fn is_benign_h2_disconnect(error: &hyper::Error) -> bool {
    if error.is_closed() || error.is_canceled() || error.is_incomplete_message() {
        return true;
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(err) = current {
        if let Some(io_err) = err.downcast_ref::<std::io::Error>() {
            if matches!(
                io_err.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            ) {
                return true;
            }
        }
        let msg = err.to_string().to_ascii_lowercase();
        if msg.contains("connection closed before reading preface")
            || msg.contains("connection reset")
            || msg.contains("broken pipe")
            || msg.contains("unexpected eof")
            || msg.contains("early eof")
            || msg.contains("not a result of an error")
        {
            return true;
        }
        current = err.source();
    }
    false
}

pub(super) fn is_service(engine: &Engine, module: &Component) -> bool {
    module
        .component_type()
        .exports(engine)
        .any(|(name, _)| name.starts_with("wasi:http/handler@0.3."))
}

pub(super) fn linker(engine: &Engine) -> Result<Linker<StoreState>, PlatformError> {
    let mut linker = build_async_http_linker(engine)?;
    wasmtime_wasi::p3::add_to_linker(&mut linker)
        .and_then(|()| wasmtime_wasi_http::p3::add_to_linker(&mut linker))
        .and_then(|()| sockets::add_to_linker(&mut linker))
        .map_err(|e| PlatformError::runtime(format!("P3 linker error: {e}")))?;
    Ok(linker)
}

pub(super) fn spawn(
    prepared: &PreparedModule,
    env: Vec<(String, String)>,
    addr: SocketAddr,
    check: Option<SocketAddrCheckFn>,
    hook: Option<HttpServerThreadStartHook>,
    observer: Option<HttpExecutionObserver>,
) -> Result<HttpServerInstance, PlatformError> {
    common::triggers::validate(&prepared.config.triggers)
        .map_err(PlatformError::ConfigValidation)?;
    let pre = linker(&prepared.engine)?
        .instantiate_pre(&prepared.module)
        .and_then(ServicePre::new)
        .map_err(|e| PlatformError::runtime(format!("P3 service contract error: {e}")))?;
    let pre = Arc::new(pre);
    let engine = prepared.engine.clone();
    let config = Arc::new(prepared.config.clone());
    let env = Arc::new(env);
    let outbound_mtls = prepared.outbound_mtls.clone();
    let warm_pool_cfg = prepared.p3_warm_pool;
    let warm_pool: Arc<Mutex<VecDeque<WarmP3Slot>>> = Arc::new(Mutex::new(VecDeque::new()));
    let policy = resolve_instance_policy(&config, addr.port())?;
    let counters = Arc::new(PolicyCounters::new());
    counters.http_activity.enable_http_serving();
    let observer = Some(observations::accounting(observer, counters.clone()));
    let task_counters = counters.clone();
    let error_config = config.clone();
    let (shutdown_tx, mut shutdown_rx) = tokio::sync::oneshot::channel();
    let (trigger_tx, mut trigger_rx) = tokio::sync::mpsc::channel::<triggers::Invocation>(32);
    let task = spawn_dedicated_current_thread(
        hook,
        move || async move {
            let start = Instant::now();
            let result = async {
            let listener = tokio::net::TcpListener::bind(addr).await?;
            let trigger_context = Arc::new(triggers::P3Context {
                observer: observer.clone(),
                config: config.clone(),
                engine: engine.clone(),
                pre: pre.clone(),
                env: env.clone(),
                socket_check: check.clone(),
                counters: task_counters.clone(),
                outbound_mtls: outbound_mtls.clone(),
                port: addr.port(),
                warm_pool: warm_pool.clone(),
                warm_pool_cfg,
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
            let mut connections = tokio::task::JoinSet::new();
            let sweep_period = warm_pool_cfg
                .sweep_interval
                .max(std::time::Duration::from_millis(50));
            let mut sweep_interval = tokio::time::interval(sweep_period);
            sweep_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip immediate first tick at startup.
            sweep_interval.tick().await;
            let memory_limit_bytes = config.memory_limit.to_bytes();
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Some(invocation) = trigger_rx.recv() => {
                        trigger_tasks.spawn(triggers::invoke_p3(trigger_context.clone(), invocation));
                    }
                    _ = trigger_tasks.join_next(), if !trigger_tasks.is_empty() => {},
                    _ = connections.join_next(), if !connections.is_empty() => {},
                    _ = sweep_interval.tick() => {
                        let under_pressure = crate::is_under_memory_pressure();
                        let evicted = sweep_warm_pool(
                            &warm_pool,
                            warm_pool_cfg,
                            memory_limit_bytes,
                            under_pressure,
                        );
                        if evicted > 0 || under_pressure {
                            let released = engine.release_idle_pool_memory();
                            if evicted > 0 || released > 0 {
                                crate::trim_process_heap();
                                tracing::debug!(
                                    app_id = %config.id.0,
                                    evicted,
                                    released_pool_bytes = released,
                                    under_pressure,
                                    "P3 warm pool background sweep reclaimed idle memory"
                                );
                            }
                        }
                    }
                    accepted = listener.accept() => {
                        let (client, _) = accepted?;
                        let _ = client.set_nodelay(true);
                        let (pre, engine, config, env, check, counters, outbound_mtls) =
                            (pre.clone(), engine.clone(), config.clone(), env.clone(), check.clone(), task_counters.clone(), outbound_mtls.clone());
                        let observer = observer.clone();
                        let warm_pool = warm_pool.clone();
                        let conn_app_id = config.id.0.clone();
                        connections.spawn(async move {
                            let service = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                                let (pre, engine, config, env, check, counters, outbound_mtls) =
                                    (pre.clone(), engine.clone(), config.clone(), env.clone(), check.clone(), counters.clone(), outbound_mtls.clone());
                                let observer = observer.clone();
                                let warm_pool = warm_pool.clone();
                                async move {
                                    let Some(activity) = counters.http_activity.begin() else {
                                        return Ok::<_, wasmtime::Error>(hyper::Response::builder().status(503).body(crate::request_activity::ActivityBody::new(BufferedBodyWithTrailers::empty(), None))?);
                                    };
                                    if common::triggers::reserved_network_path(req.uri().path()) {
                                        return Ok::<_, wasmtime::Error>(hyper::Response::builder().status(403).body(crate::request_activity::ActivityBody::new(BufferedBodyWithTrailers::empty(), Some(activity)))?);
                                    }
                                    let names: Vec<_> = req.headers().keys().filter(|n| n.as_str().starts_with("x-trigger-")).cloned().collect(); for name in names { req.headers_mut().remove(name); }
                                    let memory_limit_bytes = config.memory_limit.to_bytes();
                                    let reused_slot = pop_warm_slot(&warm_pool, warm_pool_cfg, memory_limit_bytes);
                                    let (mut store, existing_service, slot_created_at, slot_requests) = match reused_slot {
                                        Some(mut slot) => {
                                            slot.store.data_mut().reset_for_next_request();
                                            (slot.store, Some(slot.service), slot.created_at, slot.request_count)
                                        }
                                        None => {
                                            let state = build_store_state(&config, &env, addr.port(), check, Some(counters), outbound_mtls)?;
                                            let mut store = Store::new(&engine, state);
                                            store.limiter(|s| &mut s.limiter);
                                            (store, None, Instant::now(), 0)
                                        }
                                    };
                                    configure_async_request_store(&mut store, config.fuel_quota, config.request_timeout_ms)?;
                                    let mut store = observations::ObservedStore::new(store, observer, config.fuel_quota.0);
                                    let response_status = store.status.clone();
                                    let request_timeout = common::types::request_timeout_duration(config.request_timeout_ms).map_err(wasmtime::Error::msg)?;
                                    let mut active_service = existing_service;
                                    let result = tokio::time::timeout(request_timeout, async {
                                        let service = match active_service.as_ref() {
                                            Some(service) => service,
                                            None => {
                                                let created = pre.instantiate_async(&mut store).await?;
                                                active_service.insert(created)
                                            }
                                        };
                                        let req = req.map(|b| Limited::new(b, MAX_BODY).map_err(|_| wasmtime_wasi_http::Error::HttpRequestBodySize(None)));
                                        let (req, io) = Request::from_http(&mut store.data_mut().http_hooks, req);
                                        let response = store.run_concurrent(async |accessor| {
                                            let (response, ()) = tokio::try_join!(async {
                                                let response = service.handle(accessor, req).await?
                                                    .map_err(|e| wasmtime::format_err!("P3 HTTP handler failed: {e:?}"))?;
                                                let response = accessor.with(|s| response.into_http(s, async { Ok(()) }))?;
                                                response_status.store(response.status().as_u16(), std::sync::atomic::Ordering::Relaxed);
                                                let (parts, body) = response.into_parts();
                                                let collected = Limited::new(body, MAX_BODY)
                                                    .collect()
                                                    .await
                                                    .map_err(|e| wasmtime::format_err!("P3 response body error: {e}"))?;
                                                let trailers = collected.trailers().cloned();
                                                let body = BufferedBodyWithTrailers::new(collected.to_bytes(), trailers);
                                                wasmtime::error::Ok(hyper::Response::from_parts(parts, body))
                                            }, async { io.await.map_err(wasmtime::Error::from) })?;
                                            wasmtime::error::Ok(response)
                                        }).await??;
                                        Ok::<_, wasmtime::Error>(response)
                                    }).await.unwrap_or_else(|_| Err(wasmtime::format_err!("application request deadline exceeded")));
                                    let failed = result.is_err();
                                    let is_trap = result.as_ref().err().is_some_and(|e| e.downcast_ref::<wasmtime::Trap>().is_some());
                                    let store = store.into_store(failed, is_trap);
                                    if !failed && !is_trap {
                                        if let Some(service) = active_service {
                                            push_warm_slot(
                                                &warm_pool,
                                                WarmP3Slot::new(
                                                    store,
                                                    service,
                                                    slot_created_at,
                                                    slot_requests.saturating_add(1),
                                                ),
                                                warm_pool_cfg,
                                                memory_limit_bytes,
                                            );
                                        }
                                    }
                                    match result {
                                        Ok(response) => Ok(response.map(|body| crate::request_activity::ActivityBody::new(body, Some(activity)))),
                                        Err(err) if err.downcast_ref::<wasmtime_wasi_http::Error>().is_some_and(|e| matches!(e, wasmtime_wasi_http::Error::HttpRequestBodySize(_))) => {
                                            Ok(hyper::Response::builder().status(413).body(crate::request_activity::ActivityBody::new(BufferedBodyWithTrailers::empty(), Some(activity)))?)
                                        }
                                        Err(err) => Err(err),
                                    }
                                }
                            });
                            let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                            h2_builder
                                .max_concurrent_streams(256)
                                .max_header_list_size(64 * 1024)
                                .initial_stream_window_size(1024 * 1024)
                                .initial_connection_window_size(8 * 1024 * 1024);
                            if let Err(error) = h2_builder.serve_connection(TokioIo::new(client), service).await {
                                if is_benign_h2_disconnect(&error) {
                                    tracing::debug!(app_id = %conn_app_id, %error, "P3 HTTP adapter connection closed");
                                } else {
                                    tracing::warn!(app_id = %conn_app_id, %error, "P3 HTTP adapter connection failed");
                                }
                            }
                        });
                    }
                }
            }
            trigger_tasks.abort_all();
            while trigger_tasks.join_next().await.is_some() {}
            connections.abort_all();
            while connections.join_next().await.is_some() {}
            if let Ok(mut guard) = warm_pool.lock() {
                guard.clear();
            }
            let _ = engine.release_idle_pool_memory();
            Ok::<(), std::io::Error>(())
        }.await;
            stats(
                &config,
                &task_counters,
                start.elapsed().as_millis() as u64,
                result.err().map(|e| e.to_string()),
            )
        },
        move |e| {
            stats(
                &error_config,
                &PolicyCounters::new(),
                0,
                Some(e.to_string()),
            )
        },
    );
    Ok(HttpServerInstance {
        task,
        shutdown_tx,
        policy_counters: counters,
        trigger_handle: TriggerHandle(trigger_tx),
        policy,
    })
}

fn stats(
    config: &AppConfig,
    counters: &PolicyCounters,
    wall_clock_ms: u64,
    trap: Option<String>,
) -> ExecutionStats {
    ExecutionStats {
        instance_id: InstanceId::new(),
        fuel_limit: config.fuel_quota.0,
        fuel_consumed: counters
            .http_fuel_consumed
            .load(std::sync::atomic::Ordering::Relaxed),
        ram_bytes: counters
            .memory_bytes_peak
            .load(std::sync::atomic::Ordering::Relaxed) as usize,
        wall_clock_ms,
        trap,
        io_stats: IoStats {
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
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn empty_tcp_probe_disconnect_before_h2_preface_is_classified_benign() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let probe = tokio::spawn(async move {
            let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            drop(stream);
        });

        let (client, _) = listener.accept().await.unwrap();
        let service = service_fn(|_req: hyper::Request<hyper::body::Incoming>| async {
            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(bytes::Bytes::new())))
        });
        let err = http2::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(client), service)
            .await
            .expect_err("empty TCP probe should fail HTTP/2 preface");
        probe.await.unwrap();

        assert!(
            is_benign_h2_disconnect(&err),
            "expected benign classification for empty TCP probe error: {err:?} (display: {err})"
        );
    }
}
