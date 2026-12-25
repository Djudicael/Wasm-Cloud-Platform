//! P3 HTTP services run on the same dedicated identity thread as P2 services.
use super::*;
use http_body_util::{BodyExt, Full, Limited};
use std::collections::VecDeque;
use std::sync::Mutex;
use wasmtime_wasi_http::p3::{
    bindings::{Service, ServicePre},
    Request,
};
mod sockets;

const MAX_BODY: usize = 16 * 1024 * 1024;

pub(super) struct WarmP3Slot {
    pub(super) store: Store<StoreState>,
    pub(super) service: Service,
    pub(super) created_at: Instant,
    pub(super) request_count: u64,
}

impl WarmP3Slot {
    fn is_reusable(&self, cfg: P3WarmPoolConfig, memory_limit_bytes: u64) -> bool {
        if cfg.max_warm_instances == 0 {
            return false;
        }
        if cfg.max_requests > 0 && self.request_count >= cfg.max_requests {
            return false;
        }
        if !cfg.max_age.is_zero() && self.created_at.elapsed() >= cfg.max_age {
            return false;
        }
        self.store.data().limiter.current_memory() <= memory_limit_bytes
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
    while let Some(slot) = guard.pop_back() {
        if slot.is_reusable(cfg, memory_limit_bytes) {
            return Some(slot);
        }
        // Expired or over-limit slot is dropped here.
    }
    None
}

pub(super) fn push_warm_slot(
    pool: &Mutex<VecDeque<WarmP3Slot>>,
    slot: WarmP3Slot,
    cfg: P3WarmPoolConfig,
    memory_limit_bytes: u64,
) {
    if !slot.is_reusable(cfg, memory_limit_bytes) {
        return;
    }
    if let Ok(mut guard) = pool.lock() {
        if guard.len() < cfg.max_warm_instances {
            guard.push_back(slot);
        }
    }
}

fn is_benign_h2_disconnect(error: &hyper::Error) -> bool {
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
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    Some(invocation) = trigger_rx.recv() => {
                        trigger_tasks.spawn(triggers::invoke_p3(trigger_context.clone(), invocation));
                    }
                    _ = trigger_tasks.join_next(), if !trigger_tasks.is_empty() => {},
                    _ = connections.join_next(), if !connections.is_empty() => {},
                    accepted = listener.accept() => {
                        let (client, _) = accepted?;
                        let _ = client.set_nodelay(true);
                        let (pre, engine, config, env, check, counters) =
                            (pre.clone(), engine.clone(), config.clone(), env.clone(), check.clone(), task_counters.clone());
                        let observer = observer.clone();
                        let warm_pool = warm_pool.clone();
                        let conn_app_id = config.id.0.clone();
                        connections.spawn(async move {
                            let service = service_fn(move |mut req: hyper::Request<hyper::body::Incoming>| {
                                let (pre, engine, config, env, check, counters) =
                                    (pre.clone(), engine.clone(), config.clone(), env.clone(), check.clone(), counters.clone());
                                let observer = observer.clone();
                                let warm_pool = warm_pool.clone();
                                async move {
                                    let Some(activity) = counters.http_activity.begin() else {
                                        return Ok::<_, wasmtime::Error>(hyper::Response::builder().status(503).body(crate::request_activity::ActivityBody::new(Full::new(bytes::Bytes::new()), None))?);
                                    };
                                    if common::triggers::reserved_network_path(req.uri().path()) {
                                        return Ok::<_, wasmtime::Error>(hyper::Response::builder().status(403).body(crate::request_activity::ActivityBody::new(Full::new(bytes::Bytes::new()), Some(activity)))?);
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
                                            let state = build_store_state(&config, &env, addr.port(), check, Some(counters))?;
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
                                                let body = Limited::new(body, MAX_BODY).collect().await.map_err(|e| wasmtime::format_err!("P3 response body error: {e}"))?.to_bytes();
                                                wasmtime::error::Ok(hyper::Response::from_parts(parts, Full::new(body)))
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
                                                WarmP3Slot {
                                                    store,
                                                    service,
                                                    created_at: slot_created_at,
                                                    request_count: slot_requests.saturating_add(1),
                                                },
                                                warm_pool_cfg,
                                                memory_limit_bytes,
                                            );
                                        }
                                    }
                                    result.map(|response| response.map(|body| crate::request_activity::ActivityBody::new(body, Some(activity))))
                                }
                            });
                            let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                            h2_builder
                                .max_concurrent_streams(256)
                                .max_header_list_size(64 * 1024);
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
