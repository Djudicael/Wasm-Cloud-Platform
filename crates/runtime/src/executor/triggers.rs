//! Native-only invocation on the instance's dedicated, eBPF-registered thread.
use super::*;
use common::triggers::{NatsTrigger, ScheduleTrigger, Trigger};
use http_body_util::{BodyExt, Empty, Full};
use tokio::sync::{mpsc, oneshot, Semaphore};

pub(super) fn denied_response() -> hyper::Response<ManagedOutgoingBody> {
    let body = Empty::<bytes::Bytes>::new()
        .map_err(|never| match never {})
        .boxed_unsync();
    let (complete, _) = oneshot::channel();
    hyper::Response::builder()
        .status(403)
        .body(ManagedOutgoingBody::new(body, complete))
        .expect("fixed denial response")
}

pub enum InvocationKind {
    Schedule {
        declaration: ScheduleTrigger,
        scheduled_at_ms: u64,
    },
    Nats {
        declaration: NatsTrigger,
        message_id: String,
        subject: String,
        payload: bytes::Bytes,
        content_type: Option<String>,
    },
}

pub struct Invocation {
    pub kind: InvocationKind,
    pub node: String,
    pub reply: oneshot::Sender<Result<u16, String>>,
}

/// This capability never crosses the HTTP or guest boundary.
#[derive(Clone)]
pub struct TriggerHandle(pub(crate) mpsc::Sender<Invocation>);

impl TriggerHandle {
    pub async fn invoke(
        &self,
        declaration: ScheduleTrigger,
        scheduled_at_ms: u64,
        node: String,
    ) -> Result<u16, String> {
        let (reply, result) = oneshot::channel();
        self.0
            .try_send(Invocation {
                kind: InvocationKind::Schedule {
                    declaration,
                    scheduled_at_ms,
                },
                node,
                reply,
            })
            .map_err(|_| "trigger adapter unavailable or saturated".to_string())?;
        result
            .await
            .map_err(|_| "trigger instance stopped".to_string())?
    }

    pub async fn invoke_nats(
        &self,
        declaration: NatsTrigger,
        message_id: String,
        subject: String,
        payload: bytes::Bytes,
        content_type: Option<String>,
        node: String,
    ) -> Result<u16, String> {
        let (reply, result) = oneshot::channel();
        self.0
            .try_send(Invocation {
                kind: InvocationKind::Nats {
                    declaration,
                    message_id,
                    subject,
                    payload,
                    content_type,
                },
                node,
                reply,
            })
            .map_err(|_| "trigger adapter unavailable or saturated".to_string())?;
        result
            .await
            .map_err(|_| "trigger instance stopped".to_string())?
    }
}

fn match_trigger_index(triggers: &[Trigger], kind: &InvocationKind) -> Result<usize, String> {
    let matched = match kind {
        InvocationKind::Schedule { declaration, .. } => triggers
            .iter()
            .position(|t| t.as_schedule() == Some(declaration)),
        InvocationKind::Nats {
            declaration,
            payload,
            ..
        } => {
            if payload.len() > declaration.max_payload_bytes {
                return Err(format!(
                    "NATS trigger payload ({} bytes) exceeds max_payload_bytes ({})",
                    payload.len(),
                    declaration.max_payload_bytes
                ));
            }
            triggers
                .iter()
                .position(|t| t.as_nats() == Some(declaration))
        }
    };
    matched.ok_or_else(|| {
        "trigger declaration differs from running instance; redeploy required".to_string()
    })
}

fn invocation_timeout_str(kind: &InvocationKind) -> &str {
    match kind {
        InvocationKind::Schedule { declaration, .. } => &declaration.timeout,
        InvocationKind::Nats { declaration, .. } => &declaration.timeout,
    }
}

fn build_trigger_request<B>(
    app_id: &str,
    kind: &InvocationKind,
    node: &str,
    body: B,
) -> Result<hyper::Request<B>, String> {
    match kind {
        InvocationKind::Schedule {
            declaration,
            scheduled_at_ms,
        } => hyper::Request::builder()
            .method(declaration.method.as_str())
            .uri(format!("http://localhost{}", declaration.route))
            .header(
                "x-trigger-id",
                format!("{}:{}:{}", app_id, declaration.id, scheduled_at_ms),
            )
            .header("x-trigger-name", &declaration.id)
            .header("x-trigger-scheduled-at-ms", scheduled_at_ms.to_string())
            .header("x-trigger-node", node)
            .body(body)
            .map_err(|e| e.to_string()),
        InvocationKind::Nats {
            declaration,
            message_id,
            subject,
            payload,
            content_type,
        } => {
            let ct = content_type
                .as_deref()
                .filter(|v| {
                    !v.is_empty() && v.len() <= 128 && v.bytes().all(|b| (0x20..=0x7E).contains(&b))
                })
                .unwrap_or("application/octet-stream");
            hyper::Request::builder()
                .method(declaration.method.as_str())
                .uri(format!("http://localhost{}", declaration.route))
                .header("x-trigger-id", message_id.as_str())
                .header("x-trigger-name", &declaration.id)
                .header("x-trigger-node", node)
                .header("x-trigger-subject", subject.as_str())
                .header("content-type", ct)
                .header("content-length", payload.len().to_string())
                .body(body)
                .map_err(|e| e.to_string())
        }
    }
}

fn invocation_payload(kind: &InvocationKind) -> bytes::Bytes {
    match kind {
        InvocationKind::Schedule { .. } => bytes::Bytes::new(),
        InvocationKind::Nats { payload, .. } => payload.clone(),
    }
}

pub(super) struct Context {
    pub observer: Option<HttpExecutionObserver>,
    pub config: Arc<AppConfig>,
    pub engine: Arc<Engine>,
    pub pre: Arc<ProxyPre<StoreState>>,
    pub env: Arc<Vec<(String, String)>>,
    pub socket_check: Option<SocketAddrCheckFn>,
    pub counters: Arc<PolicyCounters>,
    pub outbound_mtls: Option<Arc<http_policy::OutboundMtlsClient>>,
    pub port: u16,
    pub limits: Vec<Arc<Semaphore>>,
}

pub(super) async fn invoke(context: Arc<Context>, invocation: Invocation) {
    let Invocation {
        kind,
        node,
        mut reply,
    } = invocation;
    let result = async {
        let _activity = context
            .counters
            .http_activity
            .begin()
            .ok_or("trigger instance retiring")?;
        let index = match_trigger_index(&context.config.triggers, &kind)?;
        let _permit = context.limits[index]
            .clone()
            .try_acquire_owned()
            .map_err(|_| "trigger concurrency exceeded".to_string())?;
        let deadline = common::triggers::duration(invocation_timeout_str(&kind))?;
        tokio::time::timeout(deadline, execute(&context, &kind, &node))
            .await
            .map_err(|_| "trigger execution timeout".to_string())?
    };
    tokio::select! {
        biased;
        _ = reply.closed() => {},
        result = result => { let _ = reply.send(result); }
    }
}

async fn execute(context: &Context, kind: &InvocationKind, node: &str) -> Result<u16, String> {
    let state = build_store_state(
        &context.config,
        &context.env,
        context.port,
        context.socket_check.clone(),
        Some(context.counters.clone()),
        context.outbound_mtls.clone(),
    )
    .map_err(|e| e.to_string())?;
    let mut store = Store::new(&context.engine, state);
    store.limiter(|s| &mut s.limiter);
    let deadline =
        common::triggers::duration(invocation_timeout_str(kind)).map_err(|e| e.to_string())?;
    crate::limits::configure_async_trigger_store(&mut store, context.config.fuel_quota, deadline)
        .map_err(|e| e.to_string())?;
    let mut store = observations::ObservedStore::new(
        store,
        context.observer.clone(),
        context.config.fuel_quota.0,
    );
    let response_status = store.status.clone();
    let mut is_trap = false;
    let result = async {
        let request = build_trigger_request(
            &context.config.id.0,
            kind,
            node,
            Full::new(invocation_payload(kind)),
        )?;
        let request = store
            .data_mut()
            .http()
            .new_incoming_request(Scheme::Http, request)
            .map_err(|e| e.to_string())?;
        let (sender, receiver) = oneshot::channel();
        let out = store
            .data_mut()
            .http()
            .new_response_outparam(sender)
            .map_err(|e| e.to_string())?;
        let proxy = context
            .pre
            .instantiate_async(&mut store)
            .await
            .map_err(|e| {
                is_trap = e.downcast_ref::<wasmtime::Trap>().is_some();
                e.to_string()
            })?;
        // Drain concurrently: a streaming guest can wait for its response body to be read.
        // Both futures and the Store are dropped on deadline; no detached guest task.
        let handle = async {
            proxy
                .wasi_http_incoming_handler()
                .call_handle(&mut store, request, out)
                .await
                .map_err(|e| {
                    is_trap = e.downcast_ref::<wasmtime::Trap>().is_some();
                    format!("{e:#}")
                })
        };
        let response = async {
            let response = receiver
                .await
                .map_err(|_| "trigger did not produce a response".to_string())?
                .map_err(|e| e.to_string())?;
            let status = response.status().as_u16();
            response_status.store(status, std::sync::atomic::Ordering::Relaxed);
            let mut body = response.into_body();
            let mut bytes = 0_usize;
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(|e| e.to_string())?;
                if let Some(data) = frame.data_ref() {
                    bytes = bytes.saturating_add(data.len());
                    if bytes > 1_048_576 {
                        return Err("trigger response exceeds 1 MiB".to_string());
                    }
                }
            }
            Ok(status)
        };
        let (_, status) = tokio::try_join!(handle, response)?;
        Ok(status)
    }
    .await;
    store.finish(result.is_err(), is_trap);
    result
}

pub(super) struct P3Context {
    pub observer: Option<HttpExecutionObserver>,
    pub config: Arc<AppConfig>,
    pub engine: Arc<Engine>,
    pub pre: Arc<wasmtime_wasi_http::p3::bindings::ServicePre<StoreState>>,
    pub env: Arc<Vec<(String, String)>>,
    pub socket_check: Option<SocketAddrCheckFn>,
    pub counters: Arc<PolicyCounters>,
    pub outbound_mtls: Option<Arc<http_policy::OutboundMtlsClient>>,
    pub port: u16,
    pub warm_pool: Arc<std::sync::Mutex<std::collections::VecDeque<p3::WarmP3Slot>>>,
    pub warm_pool_cfg: P3WarmPoolConfig,
    pub limits: Vec<Arc<Semaphore>>,
}

pub(super) async fn invoke_p3(context: Arc<P3Context>, invocation: Invocation) {
    let Invocation {
        kind,
        node,
        mut reply,
    } = invocation;
    let result = async {
        let _activity = context
            .counters
            .http_activity
            .begin()
            .ok_or("trigger instance retiring")?;
        let index = match_trigger_index(&context.config.triggers, &kind)?;
        let _permit = context.limits[index]
            .clone()
            .try_acquire_owned()
            .map_err(|_| "trigger concurrency exceeded".to_string())?;
        let deadline = common::triggers::duration(invocation_timeout_str(&kind))?;
        tokio::time::timeout(deadline, execute_p3(&context, &kind, &node))
            .await
            .map_err(|_| "trigger execution timeout".to_string())?
    };
    tokio::select! {
        biased;
        _ = reply.closed() => {},
        result = result => { let _ = reply.send(result); }
    }
}

async fn execute_p3(context: &P3Context, kind: &InvocationKind, node: &str) -> Result<u16, String> {
    let memory_limit_bytes = context.config.memory_limit.to_bytes();
    let reused_slot = p3::pop_warm_slot(
        &context.warm_pool,
        context.warm_pool_cfg,
        memory_limit_bytes,
    );
    let (mut store, mut active_service, slot_created_at, slot_requests) = match reused_slot {
        Some(mut slot) => {
            slot.store.data_mut().reset_for_next_request();
            (
                slot.store,
                Some(slot.service),
                slot.created_at,
                slot.request_count,
            )
        }
        None => {
            let state = build_store_state(
                &context.config,
                &context.env,
                context.port,
                context.socket_check.clone(),
                Some(context.counters.clone()),
                context.outbound_mtls.clone(),
            )
            .map_err(|e| e.to_string())?;
            let mut store = Store::new(&context.engine, state);
            store.limiter(|s| &mut s.limiter);
            (store, None, Instant::now(), 0)
        }
    };
    let deadline =
        common::triggers::duration(invocation_timeout_str(kind)).map_err(|e| e.to_string())?;
    crate::limits::configure_async_trigger_store(&mut store, context.config.fuel_quota, deadline)
        .map_err(|e| e.to_string())?;
    let mut store = observations::ObservedStore::new(
        store,
        context.observer.clone(),
        context.config.fuel_quota.0,
    );
    let response_status = store.status.clone();
    let mut is_trap = false;
    let result = async {
        let request = build_trigger_request(
            &context.config.id.0,
            kind,
            node,
            Full::new(invocation_payload(kind))
                .map_err(|never| -> wasmtime_wasi_http::Error { match never {} }),
        )?;
        let service = match active_service.as_ref() {
            Some(service) => service,
            None => {
                let created = context
                    .pre
                    .instantiate_async(&mut store)
                    .await
                    .map_err(|e| {
                        is_trap = e.downcast_ref::<wasmtime::Trap>().is_some();
                        e.to_string()
                    })?;
                active_service.insert(created)
            }
        };
        let (req, io) =
            wasmtime_wasi_http::p3::Request::from_http(&mut store.data_mut().http_hooks, request);
        let status = store
            .run_concurrent(async |accessor| {
                let (status, ()) = tokio::try_join!(
                    async {
                        let response = service.handle(accessor, req).await?.map_err(|e| {
                            wasmtime::format_err!("P3 trigger handler failed: {e:?}")
                        })?;
                        let response =
                            accessor.with(|s| response.into_http(s, async { Ok(()) }))?;
                        let status = response.status().as_u16();
                        response_status.store(status, std::sync::atomic::Ordering::Relaxed);
                        let mut body = response.into_body();
                        let mut bytes = 0_usize;
                        while let Some(frame) = body.frame().await {
                            let frame = frame.map_err(|e| wasmtime::format_err!("{e}"))?;
                            if let Some(data) = frame.data_ref() {
                                bytes = bytes.saturating_add(data.len());
                                if bytes > 1_048_576 {
                                    return Err(wasmtime::format_err!(
                                        "trigger response exceeds 1 MiB"
                                    ));
                                }
                            }
                        }
                        wasmtime::error::Ok(status)
                    },
                    async { io.await.map_err(wasmtime::Error::from) }
                )?;
                wasmtime::error::Ok(status)
            })
            .await
            .and_then(|res| res)
            .map_err(|e| {
                is_trap = e.downcast_ref::<wasmtime::Trap>().is_some();
                format!("{e:#}")
            })?;
        Ok(status)
    }
    .await;
    let failed = result.is_err();
    let store = store.into_store(failed, is_trap);
    if !failed && !is_trap {
        if let Some(service) = active_service {
            p3::push_warm_slot(
                &context.warm_pool,
                p3::WarmP3Slot::new(
                    store,
                    service,
                    slot_created_at,
                    slot_requests.saturating_add(1),
                ),
                context.warm_pool_cfg,
                memory_limit_bytes,
            );
        }
    }
    result
}
