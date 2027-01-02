use axum::{
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderName, Request, StatusCode, Uri},
    response::Response,
    routing::any,
    Router,
};
use futures::future::BoxFuture;
use hyper::body::Incoming;
use hyper::client::conn::{http1, http2};
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::gateway::path::{
    find_most_specific_endpoint_rule, normalize_request_path, path_with_query,
};
use proxy::service::DEFAULT_MAX_BODY_SIZE_BYTES;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use std::time::Instant;
use supervisor::audit::{write_audit_event, AuditEvent, AuditEventType};
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http::trace::TraceLayer;

#[cfg(test)]
mod budget_tests;
#[cfg(test)]
mod tests;
pub mod workload_identity;

/// Default request timeout for forwarded requests (30 seconds).
const FORWARDING_TIMEOUT: Duration = Duration::from_secs(30);

fn cached_audit_log_path() -> &'static str {
    static PATH: OnceLock<String> = OnceLock::new();
    PATH.get_or_init(|| {
        std::env::var("WASM_NODE_AUDIT_LOG")
            .unwrap_or_else(|_| "/var/log/wasm-node/audit.jsonl".to_string())
    })
}

fn cached_node_id() -> &'static str {
    static NODE_ID: OnceLock<String> = OnceLock::new();
    NODE_ID.get_or_init(|| std::env::var("NODE_ID").unwrap_or_else(|_| "unknown".to_string()))
}

/// Remove RFC 9110 §7.6.1 hop-by-hop headers (plus any headers listed in the
/// `Connection` header) before forwarding upstream, including over h2c where
/// hop-by-hop headers are protocol errors.
fn strip_hop_by_hop_headers(headers: &mut HeaderMap) {
    let mut connection_tokens: Vec<HeaderName> = Vec::new();
    for val in headers.get_all(http::header::CONNECTION) {
        if let Ok(s) = val.to_str() {
            for token in s.split(',') {
                let trimmed = token.trim();
                if let Ok(name) = HeaderName::from_bytes(trimmed.as_bytes()) {
                    connection_tokens.push(name);
                }
            }
        }
    }
    for name in connection_tokens {
        headers.remove(&name);
    }
    for header in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(header);
    }
    if let Some(te) = headers.get(http::header::TE) {
        if !te
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("trailers"))
        {
            headers.remove(http::header::TE);
        }
    }
}

#[derive(Clone)]
struct GatewayConnectInfo {
    peer: SocketAddr,
    snapshot: Option<ebpf_monitor::namespace_map::ConnectionSnapshot>,
}

impl std::fmt::Debug for GatewayConnectInfo {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GatewayConnectInfo")
            .field("peer", &self.peer)
            .field("identified", &self.snapshot.is_some())
            .finish()
    }
}

struct IdentityListener {
    listener: TcpListener,
    namespace_map: Option<Arc<ebpf_monitor::NamespaceMap>>,
}

impl axum::serve::Listener for IdentityListener {
    type Io = tokio::net::TcpStream;
    type Addr = GatewayConnectInfo;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, peer) = axum::serve::Listener::accept(&mut self.listener).await;
        let _ = stream.set_nodelay(true);
        let snapshot = self
            .namespace_map
            .as_ref()
            .and_then(|map| map.snapshot_connection(peer));
        (stream, GatewayConnectInfo { peer, snapshot })
    }

    fn local_addr(&self) -> std::io::Result<Self::Addr> {
        Ok(GatewayConnectInfo {
            peer: self.listener.local_addr()?,
            snapshot: None,
        })
    }
}

impl axum::extract::connect_info::Connected<axum::serve::IncomingStream<'_, IdentityListener>>
    for GatewayConnectInfo
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, IdentityListener>) -> Self {
        stream.remote_addr().clone()
    }
}

type ColdStartFn =
    dyn Fn(common::types::AppId) -> BoxFuture<'static, Option<SocketAddr>> + Send + Sync;

#[derive(Debug)]
struct LocalRouteBucket {
    tokens: f64,
    max_tokens: f64,
    refill_rate: f64,
    last_refill: Instant,
}

impl LocalRouteBucket {
    fn new(rate_per_second: u32, burst_capacity: u32) -> Self {
        Self {
            tokens: burst_capacity as f64,
            max_tokens: burst_capacity as f64,
            refill_rate: rate_per_second as f64,
            last_refill: Instant::now(),
        }
    }

    fn try_acquire(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.refill_rate).min(self.max_tokens);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Identity of a caller, resolved from the NamespaceMap.
#[derive(Debug, Clone)]
struct CallerIdentity {
    namespace: String,
    app_id: String,
    #[allow(dead_code)]
    tid: u32,
}

/// The transparent internal gateway.
///
/// Listens on a single loopback port (9080) for East-West traffic between
/// apps on the same node. Applies policies (rate limiting, circuit breaker,
/// auth) and forwards requests to the target app.
///
/// Namespace enforcement snapshots the kernel socket owner at TCP accept and
/// revalidates its live connection and registered TID generation per request.
/// Ring-buffer telemetry is not an authorization source. Cross-namespace calls
/// are denied by default, and caller identity headers are stripped.
pub struct InternalGateway {
    /// Registry for namespace-scoped app resolution.
    pub registry: Arc<supervisor::network::NamespaceRegistry>,

    /// Policy state shared with the external Pingora gateway.
    pub rate_limiter: Arc<proxy::rate_limiter::RateLimiter>,
    pub circuit_breaker: Arc<proxy::gateway::circuit_breaker::CircuitBreakerManager>,
    pub gateway_config: Arc<proxy::gateway::Gateway>,

    /// Trusted connection ownership and registered TID generations.
    pub namespace_map: Option<Arc<ebpf_monitor::NamespaceMap>>,

    /// Whether eBPF namespace enforcement is active.
    pub ebpf_active: bool,

    /// Loopback TCP port to bind for east-west traffic.
    pub bind_port: u16,

    /// Maximum accepted request body size, enforced via both `Content-Length`
    /// and bounded streaming reads.
    pub max_body_size_bytes: usize,

    /// Callback to trigger a cold-start when the target app has no running instances.
    pub cold_start: Option<Arc<ColdStartFn>>,

    /// Optional Prometheus counter for rate-limit rejections on internal mesh traffic.
    pub rate_limit_metrics: Option<Arc<proxy::metrics::RateLimitMetrics>>,

    /// Local token buckets for route- and endpoint-level rate limiting.
    route_rate_buckets: Arc<std::sync::Mutex<HashMap<String, LocalRouteBucket>>>,

    /// Pooled HTTP/2 (h2c) upstream senders keyed by local instance address,
    /// tagged with a monotonic connection generation ID so a retiring connection
    /// driver never evicts a newer connection bound to the same port.
    h2_pool: H2Pool,

    /// Per-address connect locks to coalesce concurrent cold h2c handshakes
    /// onto a single multiplexed connection instead of opening N connections.
    h2_connect_locks: H2ConnectLocks,

    /// Host-managed ephemeral CA minting X.509 workload identities for
    /// RFC 8705 / RFC 9440 forwarding on internal mesh routes.
    workload_identity: Arc<workload_identity::WorkloadCertAuthority>,
}

impl InternalGateway {
    pub fn new(
        registry: Arc<supervisor::network::NamespaceRegistry>,
        rate_limiter: Arc<proxy::rate_limiter::RateLimiter>,
        circuit_breaker: Arc<proxy::gateway::circuit_breaker::CircuitBreakerManager>,
        gateway_config: Arc<proxy::gateway::Gateway>,
    ) -> Self {
        InternalGateway {
            registry,
            rate_limiter,
            circuit_breaker,
            gateway_config,
            namespace_map: None,
            ebpf_active: false,
            bind_port: common::INTERNAL_GATEWAY_PORT,
            max_body_size_bytes: DEFAULT_MAX_BODY_SIZE_BYTES,
            cold_start: None,
            rate_limit_metrics: None,
            route_rate_buckets: Arc::new(std::sync::Mutex::new(HashMap::new())),
            h2_pool: Arc::new(tokio::sync::Mutex::new(HashMap::new())),
            h2_connect_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            workload_identity: Arc::new(
                workload_identity::WorkloadCertAuthority::new("cluster.local")
                    .expect("internal workload CA initialization must succeed"),
            ),
        }
    }

    /// Set the namespace map for eBPF identity resolution.
    pub fn with_namespace_map(mut self, namespace_map: Arc<ebpf_monitor::NamespaceMap>) -> Self {
        self.namespace_map = Some(namespace_map);
        self
    }

    /// Set whether eBPF namespace enforcement is active.
    pub fn with_ebpf_active(mut self, active: bool) -> Self {
        self.ebpf_active = active;
        self
    }

    /// Set the loopback port the internal gateway binds to.
    pub fn with_bind_port(mut self, bind_port: u16) -> Self {
        self.bind_port = bind_port;
        self
    }

    pub fn with_max_body_size_bytes(mut self, max_body_size_bytes: usize) -> Self {
        self.max_body_size_bytes = max_body_size_bytes;
        self
    }

    pub fn with_cold_start(mut self, cold_start: Arc<ColdStartFn>) -> Self {
        self.cold_start = Some(cold_start);
        self
    }

    pub fn with_rate_limit_metrics(
        mut self,
        metrics: Arc<proxy::metrics::RateLimitMetrics>,
    ) -> Self {
        self.rate_limit_metrics = Some(metrics);
        self
    }

    /// Access the host-managed workload CA (for inspection or testing).
    pub fn workload_identity(&self) -> &Arc<workload_identity::WorkloadCertAuthority> {
        &self.workload_identity
    }

    /// Override the SPIFFE trust domain for host-managed workload X.509 certificates.
    pub fn with_workload_trust_domain(mut self, trust_domain: &str) -> Result<Self, String> {
        self.workload_identity =
            Arc::new(workload_identity::WorkloadCertAuthority::new(trust_domain)?);
        Ok(self)
    }

    /// Start the internal gateway.
    ///
    /// Binds a single TcpListener on the loopback interface and routes
    /// incoming requests through the proxy handler.
    pub async fn run(self) -> Result<(), std::io::Error> {
        let state = Arc::new(self);

        let bind_addr = SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            state.bind_port,
        );

        let app = Router::new()
            .route("/{*path}", any(proxy_handler))
            .layer(ServiceBuilder::new().layer(TraceLayer::new_for_http()))
            .with_state(state.clone());

        let listener = TcpListener::bind(bind_addr).await?;
        tracing::info!(%bind_addr, "internal gateway listening");

        axum::serve(
            IdentityListener {
                listener,
                namespace_map: state.namespace_map.clone(),
            },
            app.into_make_service_with_connect_info::<GatewayConnectInfo>(),
        )
        .await?;

        Ok(())
    }
}

fn check_route_rate_limit(
    buckets: &std::sync::Mutex<HashMap<String, LocalRouteBucket>>,
    key: &str,
    rate_limit: &common::types::RouteRateLimit,
) -> bool {
    let mut buckets = buckets.lock().unwrap();
    if buckets.len() > 1024 {
        let now = Instant::now();
        buckets.retain(|_, b| now.duration_since(b.last_refill) < Duration::from_secs(300));
    }
    let bucket = if let Some(existing) = buckets.get_mut(key) {
        existing
    } else {
        buckets.entry(key.to_string()).or_insert_with(|| {
            LocalRouteBucket::new(rate_limit.requests_per_second, rate_limit.burst_capacity)
        })
    };
    if (bucket.refill_rate - rate_limit.requests_per_second as f64).abs() > f64::EPSILON
        || (bucket.max_tokens - rate_limit.burst_capacity as f64).abs() > f64::EPSILON
    {
        *bucket = LocalRouteBucket::new(rate_limit.requests_per_second, rate_limit.burst_capacity);
    }
    bucket.try_acquire()
}

/// Remove caller-supplied identity before workload attribution or authentication.
fn strip_internal_identity_headers(headers: &mut HeaderMap) {
    proxy::gateway::identity::strip_identity_headers(headers);
}

/// Invalid workload metadata must fail closed, rather than omit caller identity.
fn write_caller_identity(
    headers: &mut HeaderMap,
    caller: &CallerIdentity,
) -> Result<(), StatusCode> {
    let app = http::HeaderValue::from_str(&caller.app_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let namespace = http::HeaderValue::from_str(&caller.namespace)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    headers.insert("x-source-app", app);
    headers.insert("x-source-namespace", namespace);
    Ok(())
}

fn endpoint_auth_policy(
    route_auth: &common::types::AuthPolicy,
    endpoint_auth: &common::types::EndpointAuth,
) -> Option<proxy::gateway::config::AuthPolicy> {
    match endpoint_auth {
        common::types::EndpointAuth::Inherit => Some(route_auth.clone()),
        common::types::EndpointAuth::None => Some(proxy::gateway::config::AuthPolicy::None),
        common::types::EndpointAuth::Authenticated => {
            Some(proxy::gateway::config::AuthPolicy::Authenticated)
        }
        common::types::EndpointAuth::Roles {
            allowed_roles,
            client_id,
        } => Some(proxy::gateway::config::AuthPolicy::Roles {
            allowed_roles: allowed_roles.clone(),
            client_id: client_id.clone(),
        }),
        common::types::EndpointAuth::ApiKey => None,
    }
}

async fn registered_after_cold_start(
    registry: &supervisor::network::NamespaceRegistry,
    namespace: &str,
    name: &str,
    returned_addr: SocketAddr,
) -> Result<supervisor::network::RegisteredEndpoint, StatusCode> {
    // The successful spawn registers trusted metadata before returning. Never
    // synthesize a default budget when the registration is absent or changed.
    registry
        .resolve_endpoint(namespace, name)
        .await
        .filter(|endpoint| endpoint.addr == returned_addr)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)
}

fn forwarding_budget(
    endpoint: &supervisor::network::RegisteredEndpoint,
) -> Result<Duration, StatusCode> {
    common::types::request_timeout_duration(endpoint.request_timeout_ms)
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

/// Abort a connection driver if forwarding fails before response headers. Once
/// headers are accepted the existing response body owns its transport lifetime.
struct PendingForwardConnection(Option<tokio::task::JoinHandle<()>>);
impl Drop for PendingForwardConnection {
    fn drop(&mut self) {
        if let Some(task) = self.0.take() {
            task.abort();
        }
    }
}
impl PendingForwardConnection {
    fn keep_for_response_body(&mut self) {
        // Dropping a JoinHandle detaches it, preserving the streaming body path.
        let _ = self.0.take();
    }
}

static NEXT_H2_CONN_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

type H2Pool =
    Arc<tokio::sync::Mutex<HashMap<SocketAddr, (u64, http2::SendRequest<axum::body::Body>)>>>;

type H2ConnectLocks = Arc<std::sync::Mutex<HashMap<SocketAddr, Arc<tokio::sync::Mutex<()>>>>>;

fn h2_connect_lock_for(locks: &H2ConnectLocks, addr: SocketAddr) -> Arc<tokio::sync::Mutex<()>> {
    let mut guard = locks.lock().unwrap();
    if guard.len() > 1024 {
        guard.retain(|_, lock| Arc::strong_count(lock) > 1);
    }
    guard
        .entry(addr)
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone()
}

enum ForwardBody {
    Bytes(axum::body::Bytes),
    #[cfg(test)]
    Stream(axum::body::Body),
}

impl ForwardBody {
    fn into_axum_body(self) -> axum::body::Body {
        match self {
            ForwardBody::Bytes(b) => axum::body::Body::from(b),
            #[cfg(test)]
            ForwardBody::Stream(b) => b,
        }
    }

    fn try_clone_body(&self) -> Option<axum::body::Body> {
        match self {
            ForwardBody::Bytes(b) => Some(axum::body::Body::from(b.clone())),
            #[cfg(test)]
            ForwardBody::Stream(_) => None,
        }
    }
}

async fn evict_h2_conn_if_matching(pool: &H2Pool, addr: SocketAddr, conn_id: u64) {
    let mut guard = pool.lock().await;
    if guard.get(&addr).is_some_and(|(id, _)| *id == conn_id) {
        guard.remove(&addr);
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_request(
    h2_pool: &H2Pool,
    h2_connect_locks: &H2ConnectLocks,
    endpoint: supervisor::network::RegisteredEndpoint,
    method: http::Method,
    path_and_query: String,
    headers: HeaderMap,
    body_bytes: axum::body::Bytes,
    target_app_name: &str,
) -> Result<Response<axum::body::Body>, StatusCode> {
    // Only supervisor-registered target metadata can select a larger budget.
    let budget = forwarding_budget(&endpoint)?;
    forward_with_budget_pooled(
        Some(h2_pool),
        Some(h2_connect_locks),
        endpoint,
        method,
        path_and_query,
        headers,
        ForwardBody::Bytes(body_bytes),
        target_app_name,
        budget,
    )
    .await
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn forward_with_budget(
    endpoint: supervisor::network::RegisteredEndpoint,
    method: http::Method,
    path_and_query: String,
    headers: HeaderMap,
    body: axum::body::Body,
    target_app_name: &str,
    budget: Duration,
) -> Result<Response<axum::body::Body>, StatusCode> {
    forward_with_budget_pooled(
        None,
        None,
        endpoint,
        method,
        path_and_query,
        headers,
        ForwardBody::Stream(body),
        target_app_name,
        budget,
    )
    .await
}

/// Strip HTTP/1.1 connection-specific (hop-by-hop) headers forbidden by
/// RFC 9113 §8.2.2 before forwarding over an HTTP/2 (`h2c`) connection.
///
/// Deliberately does NOT honor arbitrary `Connection` header nominations after
/// platform identity injection so callers cannot trick the gateway into
/// stripping `X-Source-*`, `X-User-*`, or `Client-Cert` headers.
fn sanitize_h2c_request_headers(headers: &mut HeaderMap) {
    for hop in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(hop);
    }
    if let Some(te) = headers.get(http::header::TE) {
        if !te
            .to_str()
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("trailers"))
        {
            headers.remove(http::header::TE);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn forward_with_budget_pooled(
    h2_pool: Option<&H2Pool>,
    h2_connect_locks: Option<&H2ConnectLocks>,
    endpoint: supervisor::network::RegisteredEndpoint,
    method: http::Method,
    path_and_query: String,
    mut headers: HeaderMap,
    body: ForwardBody,
    target_app_name: &str,
    budget: Duration,
) -> Result<Response<axum::body::Body>, StatusCode> {
    // One absolute deadline spans connect, handshake, request and first response
    // headers. It is never reset between phases. The caller can cancel earlier.
    let deadline = tokio::time::Instant::now() + budget;
    tokio::time::timeout_at(deadline, async {
        let real_host = format!("{}:{}", target_app_name, endpoint.addr.port());
        let uri: Uri = if endpoint.h2c {
            // RFC 9113 §8.2.2 / §8.3.1: strip hop-by-hop headers and supply
            // `:scheme` + `:authority` via the HTTP/2 request URI instead of `Host`.
            sanitize_h2c_request_headers(&mut headers);
            headers.remove(http::header::HOST);
            let pq = if path_and_query.is_empty() {
                "/"
            } else {
                path_and_query.as_str()
            };
            format!("http://{real_host}{pq}")
                .parse()
                .map_err(|_| StatusCode::BAD_REQUEST)?
        } else {
            headers.insert(
                http::header::HOST,
                real_host
                    .parse()
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
            );
            path_and_query
                .parse()
                .map_err(|_| StatusCode::BAD_REQUEST)?
        };

        let build_req = |req_body: axum::body::Body| -> Result<Request<axum::body::Body>, StatusCode> {
            let mut req = Request::builder()
                .method(method.clone())
                .uri(uri.clone())
                .body(req_body)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            *req.headers_mut() = headers.clone();
            Ok(req)
        };

        let response = if endpoint.h2c {
            let mut pooled_entry = if let Some(pool) = h2_pool {
                pool.lock().await.get(&endpoint.addr).cloned()
            } else {
                None
            };

            if let Some((conn_id, ref mut sender)) = pooled_entry {
                if sender.ready().await.is_err() {
                    if let Some(pool) = h2_pool {
                        evict_h2_conn_if_matching(pool, endpoint.addr, conn_id).await;
                    }
                    pooled_entry = None;
                }
            }

            let mut body = Some(body);
            let mut retry_needed = false;
            if let Some((conn_id, mut sender)) = pooled_entry {
                let is_idempotent = matches!(
                    method,
                    http::Method::GET
                        | http::Method::HEAD
                        | http::Method::OPTIONS
                        | http::Method::PUT
                        | http::Method::DELETE
                );
                let (first_body, can_retry) = if is_idempotent {
                    match body.as_ref().and_then(|b| b.try_clone_body()) {
                        Some(cloned) => (cloned, true),
                        None => (body.take().unwrap().into_axum_body(), false),
                    }
                } else {
                    (body.take().unwrap().into_axum_body(), false)
                };
                let forward_req = build_req(first_body)?;
                match sender.send_request(forward_req).await {
                    Ok(resp) => return Ok(map_hyper_response(resp)),
                    Err(err) => {
                        if let Some(pool) = h2_pool {
                            evict_h2_conn_if_matching(pool, endpoint.addr, conn_id).await;
                        }
                        if (err.is_closed() || err.is_canceled()) && can_retry {
                            tracing::debug!(
                                error = %err,
                                addr = %endpoint.addr,
                                "[INTERNAL-GW] stale pooled h2 connection closed; retrying once on fresh connection"
                            );
                            retry_needed = true;
                        } else {
                            return Err(StatusCode::BAD_GATEWAY);
                        }
                    }
                }
            }

            // Coalesce concurrent cold h2c handshakes to the same target address.
            let _connect_guard = if let Some(locks) = h2_connect_locks {
                let lock = h2_connect_lock_for(locks, endpoint.addr);
                Some(lock.lock_owned().await)
            } else {
                None
            };

            // Re-check pool after acquiring the connect lock in case a sibling
            // request just established a fresh pooled connection.
            let coalesced = if !retry_needed {
                if let Some(pool) = h2_pool {
                    let mut entry = pool.lock().await.get(&endpoint.addr).cloned();
                    if let Some((conn_id, ref mut sender)) = entry {
                        if sender.ready().await.is_err() {
                            evict_h2_conn_if_matching(pool, endpoint.addr, conn_id).await;
                            entry = None;
                        }
                    }
                    entry
                } else {
                    None
                }
            } else {
                None
            };

            if let Some((conn_id, mut sender)) = coalesced {
                drop(_connect_guard);
                let forward_req = build_req(body.take().unwrap().into_axum_body())?;
                match sender.send_request(forward_req).await {
                    Ok(resp) => resp,
                    Err(_) => {
                        if let Some(pool) = h2_pool {
                            evict_h2_conn_if_matching(pool, endpoint.addr, conn_id).await;
                        }
                        return Err(StatusCode::BAD_GATEWAY);
                    }
                }
            } else {
                let connect_deadline = deadline.min(tokio::time::Instant::now() + FORWARDING_TIMEOUT);
                let stream = tokio::time::timeout_at(connect_deadline, tokio::net::TcpStream::connect(endpoint.addr))
                    .await.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let _ = stream.set_nodelay(true);
                let io = TokioIo::new(stream);
                let mut h2_builder = http2::Builder::new(TokioExecutor::new());
                h2_builder
                    .initial_stream_window_size(1024 * 1024)
                    .initial_connection_window_size(8 * 1024 * 1024);
                let (mut sender, conn) = h2_builder.handshake(io).await
                    .map_err(|_| StatusCode::BAD_GATEWAY)?;
                let conn_id = NEXT_H2_CONN_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let evict_pool = h2_pool.cloned();
                let evict_addr = endpoint.addr;
                let mut connection = PendingForwardConnection(Some(tokio::spawn(async move {
                    if let Err(error) = conn.await {
                        if error.is_closed() || error.is_canceled() {
                            tracing::debug!(error = %error, addr = %evict_addr, "[INTERNAL-GW] h2 upstream connection closed");
                        } else {
                            tracing::warn!(error = %error, addr = %evict_addr, "[INTERNAL-GW] h2 upstream connection ended with error");
                        }
                    }
                    if let Some(pool) = evict_pool {
                        evict_h2_conn_if_matching(&pool, evict_addr, conn_id).await;
                    }
                })));
                if let Some(pool) = h2_pool {
                    // Detach the shared h2c driver BEFORE publishing to `h2_pool`
                    // so a timeout/cancellation on this initiating request cannot
                    // abort sibling multiplexed streams or skip driver-exit eviction.
                    connection.keep_for_response_body();
                    pool.lock().await.insert(endpoint.addr, (conn_id, sender.clone()));
                }
                // Release connect lock BEFORE awaiting response so waiting
                // sibling requests can immediately multiplex over this h2 conn.
                drop(_connect_guard);
                let forward_req = build_req(body.take().unwrap().into_axum_body())?;
                let response = sender.send_request(forward_req).await.map_err(|_| {
                    StatusCode::BAD_GATEWAY
                })?;
                connection.keep_for_response_body();
                response
            }
        } else {
            let forward_req = build_req(body.into_axum_body())?;
            let connect_deadline = deadline.min(tokio::time::Instant::now() + FORWARDING_TIMEOUT);
            let stream = tokio::time::timeout_at(connect_deadline, tokio::net::TcpStream::connect(endpoint.addr))
                .await.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            let _ = stream.set_nodelay(true);
            let io = TokioIo::new(stream);
            let (mut sender, conn) = http1::Builder::new().handshake(io).await
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
            let mut connection = PendingForwardConnection(Some(tokio::spawn(async move {
                if let Err(error) = conn.await {
                    tracing::warn!(error = %error, "[INTERNAL-GW] h1 upstream connection ended with error");
                }
            })));
            let response = sender.send_request(forward_req).await.map_err(|_| StatusCode::BAD_GATEWAY)?;
            connection.keep_for_response_body();
            response
        };
        Ok(map_hyper_response(response))
    }).await.map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
}

fn map_hyper_response(response: http::Response<Incoming>) -> Response<axum::body::Body> {
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop_headers(&mut parts.headers);
    Response::from_parts(parts, axum::body::Body::new(body))
}

/// Parse a hostname in the format `<app>.<namespace>.internal[:port]`.
/// Returns (app_name, namespace) if the format matches.
///
/// Handles app names that contain dots (e.g., "my.api-service.production.internal")
/// by taking the last segment before ".internal" as the namespace and everything
/// before it as the app name.
fn parse_internal_host(host: &str) -> Option<(&str, &str)> {
    let hostname = match host.split_once(':') {
        Some((hostname, port)) => {
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            port.parse::<u16>().ok()?;
            hostname
        }
        None => host,
    };
    let name = hostname.strip_suffix(".internal")?;
    if name.split('.').any(|label| {
        label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    }) {
        return None;
    }
    Some(name.rsplit_once('.').unwrap_or((name, "default")))
}

async fn proxy_handler(
    State(gw): State<Arc<InternalGateway>>,
    ConnectInfo(connection): ConnectInfo<GatewayConnectInfo>,
    req: Request<axum::body::Body>,
) -> Result<Response<axum::body::Body>, StatusCode> {
    let start_time = std::time::Instant::now();
    let peer_addr = connection.peer;
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let raw_path = parts.uri.path();
    let path = normalize_request_path(raw_path).map_err(|reason| {
        tracing::warn!(
            raw_path,
            reason,
            "[INTERNAL-GW] rejecting malformed request path"
        );
        StatusCode::BAD_REQUEST
    })?;
    if common::triggers::reserved_network_path(raw_path)
        || common::triggers::reserved_network_path(&path)
    {
        tracing::warn!(
            raw_path,
            path,
            "[INTERNAL-GW] rejecting mesh access to reserved trigger path"
        );
        return Err(StatusCode::FORBIDDEN);
    }
    let req_method_str = method.as_str();

    if let Some(content_length) = parts
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if content_length > gw.max_body_size_bytes {
            tracing::warn!(
                content_length,
                max = gw.max_body_size_bytes,
                "[INTERNAL-GW] request body too large"
            );
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }

    let mut sanitized_headers = parts.headers;
    strip_internal_identity_headers(&mut sanitized_headers);

    let caller_identity: CallerIdentity = if peer_addr.ip().is_loopback() {
        if !gw.ebpf_active {
            tracing::warn!(
                source_port = peer_addr.port(),
                "[INTERNAL-GW] eBPF identity enforcement inactive - denying request"
            );
            return Err(StatusCode::UNAUTHORIZED);
        }

        let Some(ref ns_map) = gw.namespace_map else {
            tracing::warn!(
                source_port = peer_addr.port(),
                "[INTERNAL-GW] namespace map unavailable while eBPF enforcement is required"
            );
            return Err(StatusCode::UNAUTHORIZED);
        };

        match connection
            .snapshot
            .as_ref()
            .and_then(|snapshot| ns_map.resolve_connection(snapshot))
        {
            Some(identity) => {
                tracing::debug!(
                    source_port = peer_addr.port(),
                    namespace = %identity.namespace,
                    app_id = %identity.app_id,
                    tid = identity.tid,
                    "[INTERNAL-GW] caller identity resolved"
                );
                CallerIdentity {
                    namespace: identity.namespace,
                    app_id: identity.app_id,
                    tid: identity.tid,
                }
            }
            None => {
                tracing::warn!(
                    source_port = peer_addr.port(),
                    "[INTERNAL-GW] unresolved caller identity - denying request"
                );
                return Err(StatusCode::UNAUTHORIZED);
            }
        }
    } else {
        tracing::warn!(
            peer_addr = %peer_addr,
            "[INTERNAL-GW] non-loopback connection rejected"
        );
        return Err(StatusCode::FORBIDDEN);
    };

    // RFC 9112 §3.2 / RFC 9113 §8.3.1: reject duplicate Host headers or
    // mismatched Host vs URI :authority, and fall back to URI authority for HTTP/2.
    let mut host_values = sanitized_headers.get_all(http::header::HOST).iter();
    let explicit_host = match host_values.next() {
        Some(first) => {
            if host_values.next().is_some() {
                tracing::warn!("[INTERNAL-GW] rejecting request with duplicate Host headers");
                return Err(StatusCode::BAD_REQUEST);
            }
            let s = first.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
            Some(s.to_string())
        }
        None => None,
    };
    let uri_authority = parts.uri.authority().map(|a| a.as_str().to_string());
    if let (Some(ref host), Some(ref authority)) = (&explicit_host, &uri_authority) {
        if !host.is_empty() && !host.eq_ignore_ascii_case(authority) {
            tracing::warn!(
                host,
                authority,
                "[INTERNAL-GW] rejecting request with mismatched Host and URI authority"
            );
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let host_header = explicit_host
        .as_deref()
        .filter(|h| !h.is_empty())
        .or(uri_authority.as_deref())
        .unwrap_or("");

    let (target_app_name, target_namespace) =
        parse_internal_host(host_header).ok_or_else(|| {
            tracing::warn!(host = %host_header, "[INTERNAL-GW] invalid internal host format");
            StatusCode::BAD_REQUEST
        })?;

    tracing::debug!(
        target_app = %target_app_name,
        target_namespace = %target_namespace,
        method = %method,
        path = %path,
        caller_ns = %caller_identity.namespace,
        caller_app = %caller_identity.app_id,
        "[INTERNAL-GW] request received"
    );

    if caller_identity.namespace != target_namespace {
        if !gw
            .gateway_config
            .is_cross_namespace_allowed(&caller_identity.namespace, target_namespace)
            .await
        {
            tracing::warn!(
                caller_ns = %caller_identity.namespace,
                target_ns = %target_namespace,
                caller_app = %caller_identity.app_id,
                "[INTERNAL-GW] cross-namespace call DENIED"
            );
            return Err(StatusCode::FORBIDDEN);
        }
        tracing::info!(
            caller_ns = %caller_identity.namespace,
            target_ns = %target_namespace,
            "[INTERNAL-GW] cross-namespace call ALLOWED (allowlist)"
        );
    }

    if let Err(e) = gw.rate_limiter.check_app_request(&caller_identity.app_id) {
        if let Some(ref metrics) = gw.rate_limit_metrics {
            let reason = match &e {
                proxy::rate_limiter::RateLimitDenied::AppLimitExceeded { .. } => "app_limit",
                proxy::rate_limiter::RateLimitDenied::IpLimitExceeded { .. } => "ip_limit",
            };
            metrics.record_rejection(&caller_identity.app_id, reason);
        }
        tracing::warn!(
            caller_app = %caller_identity.app_id,
            error = %e,
            "[INTERNAL-GW] rate limit exceeded"
        );
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    let existing_endpoint = gw
        .registry
        .resolve_endpoint(target_namespace, target_app_name)
        .await;
    let target_app_id = if let Some(endpoint) = existing_endpoint {
        gw.registry
            .resolve_app_by_port(endpoint.addr.port())
            .await
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?
    } else {
        let configs = gw.gateway_config.route_configs.read().await;
        let mut candidates = configs
            .keys()
            .map(|id| common::types::AppId(id.clone()))
            .filter(|id| {
                id.namespace() == target_namespace && id.bare_app_name() == target_app_name
            });
        let candidate = candidates.next();
        if candidates.next().is_some() {
            return Err(StatusCode::CONFLICT);
        }
        match candidate {
            Some(id) => id,
            None => common::types::AppId::new_validate(&format!(
                "{target_namespace}/{target_app_name}:v1"
            ))
            .map_err(|_| StatusCode::BAD_REQUEST)?,
        }
    };

    if target_app_id.namespace() != target_namespace
        || target_app_id.bare_app_name() != target_app_name
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let route_config = gw.gateway_config.get_route_config(&target_app_id).await;
    if route_config
        .as_ref()
        .is_some_and(|cfg| !cfg.caller_allowed(Some(&caller_identity.app_id)))
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let target_endpoint = match existing_endpoint {
        Some(endpoint) => endpoint,
        None => {
            if let Some(ref cold_start) = gw.cold_start {
                tracing::info!(
                    target_ns = %target_namespace,
                    target_app = %target_app_name,
                    "[INTERNAL-GW] target not found, attempting cold start"
                );
                match cold_start(target_app_id.clone()).await {
                    Some(addr) => {
                        tracing::info!(%addr, "[INTERNAL-GW] cold start succeeded");
                        registered_after_cold_start(
                            &gw.registry,
                            target_namespace,
                            target_app_name,
                            addr,
                        )
                        .await?
                    }
                    None => {
                        tracing::warn!(
                            target_ns = %target_namespace,
                            target_app = %target_app_name,
                            "[INTERNAL-GW] cold start failed"
                        );
                        return Err(StatusCode::BAD_GATEWAY);
                    }
                }
            } else {
                return Err(StatusCode::BAD_GATEWAY);
            }
        }
    };

    tracing::debug!(
        target_addr = %target_endpoint.addr,
        h2c = target_endpoint.h2c,
        "[INTERNAL-GW] resolved target address"
    );

    let route_auth = route_config
        .as_ref()
        .map(|cfg| cfg.auth.clone())
        .unwrap_or(proxy::gateway::config::AuthPolicy::None);

    let endpoint_rule = route_config
        .as_ref()
        .and_then(|cfg| find_most_specific_endpoint_rule(&cfg.endpoints, &path, req_method_str));

    // Lazy host-managed workload certificate for the eBPF-authenticated caller.
    // Only minted when mTLS policy, RFC 8705 cnf.x5t#S256 JWT binding, or
    // forward_workload_mtls requires it; cached per app_id afterwards.
    let mut cached_caller_cert: Option<workload_identity::WorkloadCert> = None;
    let mut ensure_caller_cert = || -> Result<workload_identity::WorkloadCert, StatusCode> {
        if let Some(ref cert) = cached_caller_cert {
            return Ok(cert.clone());
        }
        let cert = gw
            .workload_identity
            .cert_for_app(&caller_identity.app_id)
            .map_err(|err| {
                tracing::error!(
                    caller_app = %caller_identity.app_id,
                    error = %err,
                    "[INTERNAL-GW] failed to mint workload X.509 certificate"
                );
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
        cached_caller_cert = Some(cert.clone());
        Ok(cert)
    };

    // Enforce route/endpoint mTLS policy: on InternalGateway, the eBPF-verified
    // caller receives a host-signed workload X.509 certificate (verified = true).
    let effective_mtls = endpoint_rule
        .and_then(|rule| rule.mtls)
        .or_else(|| route_config.as_ref().map(|cfg| cfg.mtls))
        .unwrap_or(common::types::MtlsRequirement::None);
    if effective_mtls != common::types::MtlsRequirement::None {
        let _ = ensure_caller_cert()?;
    }

    let mut user_identity: Option<proxy::gateway::oidc::UserIdentity> = None;

    if let Some(rule) = endpoint_rule {
        match &rule.auth {
            common::types::EndpointAuth::ApiKey => {
                if !rule.required_scopes.is_empty() {
                    tracing::warn!(
                        path = %path,
                        "[INTERNAL-GW] endpoint requires JWT scopes but uses ApiKey auth - failing closed"
                    );
                    return Err(StatusCode::FORBIDDEN);
                }
                let api_key = sanitized_headers
                    .get("x-api-key")
                    .and_then(|v| v.to_str().ok());
                if let Some(key) = api_key {
                    if !gw
                        .gateway_config
                        .validate_api_key(&target_app_id.0, key, &path)
                        .await
                    {
                        return Err(StatusCode::UNAUTHORIZED);
                    }
                } else {
                    return Err(StatusCode::UNAUTHORIZED);
                }
            }
            _ => {
                if let Some(policy) = endpoint_auth_policy(&route_auth, &rule.auth) {
                    if policy != proxy::gateway::config::AuthPolicy::None {
                        let caller_x5t = ensure_caller_cert()?.x5t_s256.clone();
                        let identity = gw
                            .gateway_config
                            .authenticate_header_map_with_policy_and_mtls(
                                &sanitized_headers,
                                &policy,
                                Some(&caller_x5t),
                            )
                            .await
                            .map_err(|_| StatusCode::UNAUTHORIZED)?;

                        let roles_ok = proxy::gateway::authz::authorize(&identity, &policy);
                        let scopes_ok = proxy::gateway::authz::authorize_scopes(
                            &identity,
                            &rule.required_scopes,
                        );
                        if !roles_ok || !scopes_ok {
                            return Err(StatusCode::FORBIDDEN);
                        }
                        user_identity = Some(identity);
                    } else if !rule.required_scopes.is_empty() {
                        tracing::warn!(
                            path = %path,
                            "[INTERNAL-GW] endpoint requires JWT scopes with AuthPolicy::None - failing closed"
                        );
                        return Err(StatusCode::FORBIDDEN);
                    }
                }
            }
        }
    } else if route_auth != proxy::gateway::config::AuthPolicy::None {
        let caller_x5t = ensure_caller_cert()?.x5t_s256.clone();
        let identity = gw
            .gateway_config
            .authenticate_header_map_with_policy_and_mtls(
                &sanitized_headers,
                &route_auth,
                Some(&caller_x5t),
            )
            .await
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        if !proxy::gateway::authz::authorize(&identity, &route_auth) {
            return Err(StatusCode::FORBIDDEN);
        }
        user_identity = Some(identity);
    }
    let effective_rate_limit = endpoint_rule
        .and_then(|rule| {
            rule.rate_limit
                .as_ref()
                .map(|rl| (Some(rule.path.as_str()), rl))
        })
        .or_else(|| {
            route_config
                .as_ref()
                .and_then(|cfg| cfg.rate_limit.as_ref().map(|rl| (None, rl)))
        });

    if let Some((endpoint_path, rl)) = effective_rate_limit {
        let rate_limit_key = match endpoint_path {
            Some(endpoint_path) => {
                format!("{}#{}#{}", target_app_id.0, req_method_str, endpoint_path)
            }
            None => format!("{}#route", target_app_id.0),
        };

        if !check_route_rate_limit(&gw.route_rate_buckets, &rate_limit_key, rl) {
            if let Some(ref metrics) = gw.rate_limit_metrics {
                metrics.record_rejection(&target_app_id.0, "route_limit");
            }
            tracing::warn!(
                app_id = %target_app_id.0,
                key = %rate_limit_key,
                requests_per_second = rl.requests_per_second,
                burst_capacity = rl.burst_capacity,
                "[INTERNAL-GW] route rate limit exceeded"
            );
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }

        if rl.distributed {
            let limiters = gw.gateway_config.distributed_limiters.read().await;
            if let Some(limiter) = limiters.get(&target_app_id.0) {
                if !limiter.check_request().await {
                    if let Some(ref metrics) = gw.rate_limit_metrics {
                        metrics.record_rejection(&target_app_id.0, "distributed_route_limit");
                    }
                    tracing::warn!(
                        app_id = %target_app_id.0,
                        requests_per_second = rl.requests_per_second,
                        "[INTERNAL-GW] distributed route rate limit exceeded"
                    );
                    return Err(StatusCode::TOO_MANY_REQUESTS);
                }
            }
        }
    }

    // Enforce max_body_size_bytes and a bounded read deadline even for chunked /
    // HTTP/2 streaming requests that omit Content-Length or stall mid-body.
    let bounded_body_bytes = tokio::time::timeout(
        FORWARDING_TIMEOUT,
        axum::body::to_bytes(body, gw.max_body_size_bytes),
    )
    .await
    .map_err(|_| {
        tracing::warn!(
            timeout_secs = FORWARDING_TIMEOUT.as_secs(),
            "[INTERNAL-GW] timed out reading request body"
        );
        StatusCode::REQUEST_TIMEOUT
    })?
    .map_err(|err| {
        tracing::warn!(
            error = %err,
            max = gw.max_body_size_bytes,
            "[INTERNAL-GW] request body exceeded limit or failed to read"
        );
        StatusCode::PAYLOAD_TOO_LARGE
    })?;

    let path_and_query = path_with_query(&path, parts.uri.query());

    let mut forwarded_headers = sanitized_headers;
    strip_hop_by_hop_headers(&mut forwarded_headers);
    proxy::gateway::identity::write_user_identity(&mut forwarded_headers, user_identity.as_ref());
    write_caller_identity(&mut forwarded_headers, &caller_identity)?;

    if route_config
        .as_ref()
        .is_some_and(|cfg| cfg.forward_workload_mtls)
    {
        let cert = ensure_caller_cert()?;
        let cert_val = http::HeaderValue::from_str(&cert.rfc9440_header)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        forwarded_headers.insert(
            HeaderName::from_static(proxy::tls::DEFAULT_CLIENT_CERT_HEADER),
            cert_val,
        );
        forwarded_headers.insert(
            HeaderName::from_static(proxy::tls::DEFAULT_CLIENT_VERIFY_HEADER),
            http::HeaderValue::from_static("SUCCESS"),
        );
    }

    // Authentication/rate checks can await I/O. Revalidate after those waits
    // so a stale selected endpoint cannot use another revision's admission.
    if gw
        .registry
        .resolve_app_by_port(target_endpoint.addr.port())
        .await
        .as_ref()
        != Some(&target_app_id)
    {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    let admission = gw
        .circuit_breaker
        .admit(&target_app_id.0)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let result: Result<Response<axum::body::Body>, StatusCode> = match forward_request(
        &gw.h2_pool,
        &gw.h2_connect_locks,
        target_endpoint,
        method.clone(),
        path_and_query,
        forwarded_headers,
        bounded_body_bytes,
        target_app_name,
    )
    .await
    {
        Ok(resp) => {
            gw.rate_limiter
                .record_success(&caller_identity.app_id, peer_addr.ip());
            admission.response(resp.status().as_u16());
            Ok(resp)
        }
        Err(e) => {
            tracing::warn!(status = %e, "[INTERNAL-GW] upstream error");
            admission.complete(false);
            Err(e)
        }
    };

    let latency_ms = start_time.elapsed().as_millis() as u64;
    let status_code = result.as_ref().map(|r| r.status().as_u16()).unwrap_or(0);
    let is_cross_ns = caller_identity.namespace != target_namespace;
    let is_error_or_5xx = result.is_err() || status_code >= 500;

    if is_error_or_5xx || is_cross_ns {
        let audit_path = cached_audit_log_path();
        let event_type = if result.is_err() && is_cross_ns {
            AuditEventType::CrossNamespaceDenied
        } else {
            AuditEventType::InternalGatewayRequest
        };

        let event = AuditEvent {
            timestamp: jiff::Timestamp::now().as_millisecond() as u64,
            node_id: cached_node_id().to_string(),
            event_type,
            actor: caller_identity.app_id.clone(),
            app_id: format!("{}/{}", target_namespace, target_app_name),
            details: serde_json::json!({
                "caller_namespace": &caller_identity.namespace,
                "caller_app_id": &caller_identity.app_id,
                "caller_tid": caller_identity.tid,
                "target_namespace": target_namespace,
                "target_app": target_app_name,
                "path": path,
                "method": req_method_str,
                "latency_ms": latency_ms,
                "source_port": peer_addr.port(),
                "allowed": result.is_ok(),
                "status_code": status_code,
            }),
        };
        drop(tokio::task::spawn_blocking(move || {
            write_audit_event(audit_path, &event);
        }));
    } else {
        tracing::debug!(
            caller_app = %caller_identity.app_id,
            target_app = %target_app_name,
            target_namespace = %target_namespace,
            method = %req_method_str,
            path = %path,
            status_code,
            latency_ms,
            "[INTERNAL-GW] request completed"
        );
    }

    result
}
