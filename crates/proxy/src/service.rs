//! Pingora-facing proxy service implementation.
//!
//! The hot request path stays in this file. Pure request/host helpers and unit
//! tests live in submodules so the runtime behavior is easier to read.

mod forwarding;
mod helpers;
mod request_filter;
#[cfg(test)]
mod tests;
mod upstream_selection;

use super::{
    backpressure::BackpressureSignal, gateway::Gateway, metrics::RateLimitMetrics,
    node_table::NodeLoadTable, rate_limiter::RateLimiter, router::HostRouter,
    upstream::UpstreamRegistry,
};
use async_trait::async_trait;
use axum::body::Bytes;
use common::types::AppId;
#[cfg(test)]
use helpers::canonical_host;
pub(crate) use helpers::replace_uri_path_and_query;
use helpers::{extract_raw_authority, extract_request_host, strip_uri_prefix};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result as PingoraResult;
use pingora_proxy::{ProxyHttp, Session};
use std::sync::Arc;

/// Default maximum request body size in bytes (10 MB).
/// Requests exceeding this limit via `Content-Length` or streaming body chunks
/// are rejected with 413.
pub const DEFAULT_MAX_BODY_SIZE_BYTES: usize = 10 * 1024 * 1024;
const REMOTE_STEER_FUEL_THRESHOLD_PERCENT: f32 = 80.0;

/// Context passed through the Pingora request pipeline.
pub struct RequestCtx {
    pub app_id: Option<AppId>,
    pub upstream_addr: Option<std::net::SocketAddr>,
    pub start: std::time::Instant,
    /// Whether to strip the matched path prefix before forwarding.
    pub strip_prefix: bool,
    /// The path prefix that was matched by the router.
    pub matched_prefix: Option<String>,
    /// RFC 3986 normalized request path used for routing, ACLs, and forwarding.
    pub normalized_path: Option<String>,
    /// Cumulative request body bytes observed across streaming chunks.
    pub body_bytes_received: usize,
    /// Timestamp when upstream forwarding began reading the client body
    /// (excludes auth, JWKS, and cold-start latency).
    pub body_read_started: Option<std::time::Instant>,
    /// Trace ID extracted from the incoming `traceparent` header, or generated.
    pub trace_id: Option<String>,
    /// Server span covering the complete Pingora request lifecycle.
    pub request_span: tracing::Span,

    // ── New gateway fields ──────────────────────────────────────
    /// Gateway configuration for the matched route.
    pub route_config: Option<crate::gateway::config::GatewayRouteConfig>,

    pub(crate) circuit_admission: Option<crate::gateway::circuit_breaker::CircuitAdmission>,
    pub(crate) circuit_response_status: Option<u16>,
    /// Authenticated user identity (set by auth middleware).
    pub user_identity: Option<crate::gateway::oidc::UserIdentity>,
    /// Upstream addresses that failed TCP connect during this request (for retry exclusion).
    pub(crate) failed_upstreams: Vec<std::net::SocketAddr>,
    /// Incoming inter-node steering hop count (`X-Wasm-Steer-Hops`) to prevent routing loops.
    pub(crate) steer_hops: u8,
    /// Whether the selected upstream is a remote sibling node rather than a local instance.
    pub(crate) steered_remote: bool,
}

/// The main Pingora proxy service — now with gateway capabilities.
#[derive(Clone)]
pub struct WasmProxy {
    pub router: Arc<HostRouter>,
    pub upstream: Arc<UpstreamRegistry>,
    pub rate_limiter: Arc<RateLimiter>,
    pub backpressure: BackpressureSignal,
    pub node_table: Arc<NodeLoadTable>,
    pub local_node_id: String,
    pub metrics: Option<Arc<RateLimitMetrics>>,

    // ── New gateway field ───────────────────────────────────────
    /// The API gateway (auth, CORS, circuit breaker, transforms).
    pub gateway: Arc<Gateway>,

    /// Callback to trigger a cold-start when no instances are running.
    /// Returns the address of the newly spawned instance.
    pub cold_start: Arc<
        dyn Fn(AppId) -> futures::future::BoxFuture<'static, Option<std::net::SocketAddr>>
            + Send
            + Sync,
    >,

    /// Maximum request body size in bytes. Requests exceeding this limit via
    /// `Content-Length` or streaming body chunks are rejected with 413.
    /// Default: 10 MB (10 * 1024 * 1024 = 10_485_760).
    pub max_body_size_bytes: usize,

    /// Per-listener RFC 9440 `Client-Cert` / `X-Ssl-Client-Verify` sanitization
    /// and forwarding policy.
    pub mtls_forwarding: crate::tls::MtlsForwardingPolicy,

    /// Transport-level header size, keepalive, and upstream timeout limits.
    pub timeouts: crate::config::ProxyTimeouts,

    /// Trusted reverse-proxy CIDRs allowed to supply `X-Forwarded-For` / `X-Real-IP`
    /// for edge per-IP rate limiting (e.g., host HAProxy front door).
    pub trusted_proxies: Vec<common::auth::TrustedProxyNet>,
}

impl WasmProxy {
    #[cfg(test)]
    async fn select_upstream(
        &self,
        app_id: &AppId,
    ) -> Result<crate::upstream::UpstreamEndpoint, upstream_selection::SelectionError> {
        self.select_upstream_with_context(app_id, &[], 0)
            .await
            .map(|selected| selected.endpoint)
    }

    async fn select_upstream_with_context(
        &self,
        app_id: &AppId,
        exclude: &[std::net::SocketAddr],
        steer_hops: u8,
    ) -> Result<upstream_selection::SelectedUpstream, upstream_selection::SelectionError> {
        upstream_selection::select_upstream(self, app_id, exclude, steer_hops).await
    }
}

#[async_trait]
impl ProxyHttp for WasmProxy {
    type CTX = RequestCtx;

    fn new_ctx(&self) -> Self::CTX {
        RequestCtx {
            app_id: None,
            upstream_addr: None,
            start: std::time::Instant::now(),
            strip_prefix: false,
            matched_prefix: None,
            normalized_path: None,
            body_bytes_received: 0,
            body_read_started: None,
            trace_id: None,
            request_span: tracing::Span::none(),
            route_config: None,
            user_identity: None,
            circuit_admission: None,
            circuit_response_status: None,
            failed_upstreams: Vec::new(),
            steer_hops: 0,
            steered_remote: false,
        }
    }

    /// Step 1: Resolve the app from the Host header.
    async fn request_filter(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<bool> {
        request_filter::request_filter(self, session, ctx).await
    }

    /// Enforce maximum request body size and total upload read duration on
    /// chunked / HTTP/2 streaming bodies (defense against slow-POST trickle).
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        // Upgraded connections (e.g. HTTP 101 WebSocket) stream frames for the
        // lifetime of the session and are not bounded by request upload timeouts.
        if session.was_upgraded() {
            return Ok(());
        }
        let bodyless_eof = body.is_none() && end_of_stream && ctx.body_bytes_received == 0;
        if !bodyless_eof {
            let started = *ctx
                .body_read_started
                .get_or_insert_with(std::time::Instant::now);
            if started.elapsed() > self.timeouts.request_body_read_timeout {
                tracing::warn!(
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    timeout_ms = self.timeouts.request_body_read_timeout.as_millis() as u64,
                    "request body upload exceeded request_body_read_timeout, rejecting with 408"
                );
                return Err(pingora_core::Error::new(
                    pingora_core::ErrorType::HTTPStatus(408),
                ));
            }
        }
        if let Some(chunk) = body.as_ref() {
            ctx.body_bytes_received = ctx.body_bytes_received.saturating_add(chunk.len());
            if ctx.body_bytes_received > self.max_body_size_bytes {
                tracing::warn!(
                    received = ctx.body_bytes_received,
                    max = self.max_body_size_bytes,
                    "streaming request body exceeded maximum size, rejecting with 413"
                );
                return Err(pingora_core::Error::new(
                    pingora_core::ErrorType::HTTPStatus(413),
                ));
            }
        }
        Ok(())
    }

    /// Step 2: Select the upstream (with cold-start if needed).
    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<Box<HttpPeer>> {
        let _ = _session;
        forwarding::upstream_peer(self, ctx).await
    }

    /// Step 3 (optional): Modify request headers before forwarding.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut pingora::http::RequestHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        // Mark the start of request-body streaming AFTER auth/JWKS/cold-start/connect
        // so cold-start latency is never charged against `request_body_read_timeout`.
        ctx.body_read_started = Some(std::time::Instant::now());
        let ssl_digest = session
            .digest()
            .and_then(|digest| digest.ssl_digest.as_ref());
        let peer_cert =
            ssl_digest.and_then(|ssl| ssl.extension.get::<crate::tls::PeerClientCert>());
        let downstream = forwarding::DownstreamForwardMeta {
            is_tls: ssl_digest.is_some(),
            client_ip: session
                .client_addr()
                .and_then(|addr| addr.as_inet().map(|inet| inet.ip())),
            forwarded_host: extract_raw_authority(session),
        };
        forwarding::upstream_request_filter(
            upstream_request,
            ctx,
            &self.mtls_forwarding,
            peer_cert,
            Some(&downstream),
        )
    }

    /// Step 4 (optional): Modify response headers from upstream.
    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut pingora::http::ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> PingoraResult<()> {
        forwarding::upstream_response_filter(self, _session, upstream_response, ctx).await
    }

    /// Retry connect failures up to 2 times on alternate healthy upstream instances.
    fn fail_to_connect(
        &self,
        _session: &mut Session,
        peer: &HttpPeer,
        ctx: &mut Self::CTX,
        mut e: Box<pingora_core::Error>,
    ) -> Box<pingora_core::Error> {
        if let Some(inet) = peer._address.as_inet() {
            if !ctx.failed_upstreams.contains(inet) {
                ctx.failed_upstreams.push(*inet);
            }
        }
        if ctx.failed_upstreams.len() <= 2 {
            e.set_retry(true);
        }
        e
    }

    /// Step 5 (optional): Log after the response is sent.
    async fn logging(
        &self,
        session: &mut Session,
        error: Option<&pingora_core::Error>,
        ctx: &mut Self::CTX,
    ) {
        forwarding::logging(self, session, ctx, error).await;
    }
}
