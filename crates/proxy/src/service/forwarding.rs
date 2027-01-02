//! Upstream selection and request/response adaptation.
//!
//! These helpers run after `request_filter` accepts the request. They choose an
//! upstream, shape the forwarded request, adjust the response, and emit the
//! final request log record.

use opentelemetry::global;
use opentelemetry::propagation::Injector;
use opentelemetry::trace::TraceContextExt as _;
use pingora::http::{RequestHeader, ResponseHeader};
use pingora_core::upstreams::peer::HttpPeer;
use pingora_core::Result as PingoraResult;
use pingora_proxy::Session;

use super::{replace_uri_path_and_query, strip_uri_prefix, RequestCtx, WasmProxy};
use crate::gateway::path::path_with_query;
use tracing_opentelemetry::OpenTelemetrySpanExt as _;

struct RequestHeaderInjector<'a>(&'a mut RequestHeader);

impl Injector for RequestHeaderInjector<'_> {
    fn set(&mut self, key: &str, value: String) {
        let Ok(name) = http::HeaderName::from_bytes(key.as_bytes()) else {
            return;
        };
        let Ok(value) = http::HeaderValue::from_str(&value) else {
            return;
        };
        let _ = self.0.insert_header(name, value);
    }
}

/// Remove caller-controlled platform identity, trace, and forwarding headers
/// before the proxy writes authoritative values. This also prevents duplicate
/// header values from surviving `insert_header` implementation changes.
pub(super) fn remove_untrusted_platform_headers(request: &mut RequestHeader) {
    crate::gateway::identity::strip_identity_headers_req(request);
    for header in [
        "x-app-id",
        "x-trace-id",
        "traceparent",
        "tracestate",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-prefix",
        "x-real-ip",
        "x-original-uri",
        "x-wasm-steer-hops",
    ] {
        request.remove_header(header);
    }
}

pub(super) async fn upstream_peer(
    proxy: &WasmProxy,
    ctx: &mut RequestCtx,
) -> PingoraResult<Box<HttpPeer>> {
    let app_id = ctx
        .app_id
        .as_ref()
        .ok_or_else(|| pingora_core::Error::new_str("no app for this host"))?;

    let selected = proxy
        .select_upstream_with_context(app_id, &ctx.failed_upstreams, ctx.steer_hops)
        .await
        .map_err(selection_error)?;
    let endpoint = selected.endpoint;
    ctx.steered_remote = selected.steered_remote;
    ctx.upstream_addr = Some(endpoint.addr);
    let mut peer = HttpPeer::new(endpoint.addr, false, app_id.0.clone());
    peer.options.connection_timeout = Some(std::time::Duration::from_secs(5));
    peer.options.total_connection_timeout = Some(std::time::Duration::from_secs(10));
    let app_timeout = proxy.upstream.app_timeout(app_id).await;
    let read_timeout = proxy
        .timeouts
        .effective_upstream_read_timeout_for_peer(app_timeout, selected.steered_remote);
    peer.options.read_timeout = Some(read_timeout);
    peer.options.write_timeout = Some(read_timeout.max(proxy.timeouts.request_body_read_timeout));
    peer.options.idle_timeout = Some(proxy.timeouts.keepalive_idle_timeout);
    if endpoint.h2c {
        peer.options.set_http_version(2, 2);
        peer.options.h2_ping_interval = Some(std::time::Duration::from_secs(30));
    }
    Ok(Box::new(peer))
}

fn selection_error(error: super::upstream_selection::SelectionError) -> Box<pingora_core::Error> {
    match error {
        super::upstream_selection::SelectionError::AdmissionFenced => {
            pingora_core::Error::new(pingora_core::ErrorType::HTTPStatus(503))
        }
        super::upstream_selection::SelectionError::NoUpstream => {
            pingora_core::Error::new_str("failed to select upstream")
        }
    }
}

/// Verified downstream connection metadata used to inject authoritative
/// `X-Forwarded-Proto`, `X-Forwarded-Host`, `X-Forwarded-For`, and `X-Real-IP`
/// headers after untrusted caller values have been stripped.
pub(super) struct DownstreamForwardMeta {
    pub is_tls: bool,
    pub client_ip: Option<std::net::IpAddr>,
    pub forwarded_host: Option<String>,
}

pub(super) fn upstream_request_filter(
    upstream_request: &mut RequestHeader,
    ctx: &mut RequestCtx,
    mtls_forwarding: &crate::tls::MtlsForwardingPolicy,
    peer_cert: Option<&crate::tls::PeerClientCert>,
    downstream: Option<&DownstreamForwardMeta>,
) -> PingoraResult<()> {
    remove_untrusted_platform_headers(upstream_request);
    if ctx.steered_remote {
        let next_hops = ctx.steer_hops.saturating_add(1);
        let _ = upstream_request.insert_header("X-Wasm-Steer-Hops", next_hops.to_string());
        let _ = upstream_request.append_header("Via", "1.1 wasm-cloud-platform");
    }

    upstream_request.remove_header(&mtls_forwarding.cert_header_name);
    upstream_request.remove_header(&mtls_forwarding.verify_header_name);

    // Ensure the upstream receives the exact normalized path evaluated by the
    // router and gateway auth/authz rules while preserving the raw query string
    // as well as any HTTP/2 URI scheme and authority.
    if let Some(ref normalized_path) = ctx.normalized_path {
        let query = upstream_request.uri.query().map(str::to_string);
        let canonical_uri = path_with_query(normalized_path, query.as_deref());
        replace_uri_path_and_query(upstream_request, &canonical_uri);
    }

    if let Some(id) = &ctx.app_id {
        let _ = upstream_request.insert_header("X-App-Id", &id.0);
    }

    if let Some(ref tid) = ctx.trace_id {
        let _ = upstream_request.insert_header("X-Trace-Id", tid.as_str());
    }
    let telemetry_context = ctx.request_span.context();
    if telemetry_context.span().span_context().is_valid() {
        global::get_text_map_propagator(|propagator| {
            propagator.inject_context(
                &telemetry_context,
                &mut RequestHeaderInjector(upstream_request),
            );
        });
    }

    if ctx.strip_prefix {
        if let Some(ref prefix) = ctx.matched_prefix {
            let original_uri = upstream_request
                .uri
                .path_and_query()
                .map(|pq| pq.as_str().to_string())
                .unwrap_or_else(|| "/".to_string());
            let path = upstream_request.uri.path().to_string();
            let query = upstream_request.uri.query().map(str::to_string);
            if let Some(new_uri) = strip_uri_prefix(&path, query.as_deref(), prefix) {
                let _ = upstream_request
                    .insert_header("X-Forwarded-Prefix", prefix.as_str())
                    .map(|_| ());
                let _ = upstream_request
                    .insert_header("X-Original-Uri", &original_uri)
                    .map(|_| ());
                replace_uri_path_and_query(upstream_request, &new_uri);
            }
        }
    }

    if let Some(ref cfg) = ctx.route_config {
        if let Some(ref transform) = cfg.transform {
            crate::gateway::transform::apply_request_transform(
                upstream_request,
                transform,
                ctx.user_identity.as_ref(),
            );
        }
    }

    // Authentication is independent of whether a route has a transform.
    crate::gateway::identity::write_user_identity_req(upstream_request, ctx.user_identity.as_ref());

    // Defense-in-depth: strip untrusted forwarding and custom mTLS header names
    // again after route transforms so a transform rule can never spoof them.
    for header in [
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    ] {
        upstream_request.remove_header(header);
    }
    if let Some(meta) = downstream {
        let proto = if meta.is_tls { "https" } else { "http" };
        let _ = upstream_request.insert_header("X-Forwarded-Proto", proto);
        if let Some(ref host) = meta.forwarded_host {
            let _ = upstream_request.insert_header("X-Forwarded-Host", host.as_str());
        }
        if let Some(ip) = meta.client_ip {
            let ip_str = ip.to_string();
            let _ = upstream_request.insert_header("X-Forwarded-For", ip_str.as_str());
            let _ = upstream_request.insert_header("X-Real-IP", ip_str.as_str());
        }
    }

    if ctx.steered_remote {
        let next_hops = ctx.steer_hops.saturating_add(1);
        let _ = upstream_request.insert_header("X-Wasm-Steer-Hops", next_hops.to_string());
        let _ = upstream_request.append_header("Via", "1.1 wasm-cloud-platform");
    }

    upstream_request.remove_header(&mtls_forwarding.cert_header_name);
    upstream_request.remove_header(&mtls_forwarding.verify_header_name);

    // Inject RFC 9440 Client-Cert + X-Ssl-Client-Verify strictly from the TLS
    // layer when mTLS forwarding is enabled for this listener and the leaf has
    // not expired over a long-lived HTTP/2 connection.
    if mtls_forwarding.forward_client_cert_header {
        if let Some(cert) = peer_cert.filter(|c| !c.is_expired()) {
            if let Some(rfc9440_value) = cert.rfc9440_header_value() {
                let _ = upstream_request
                    .insert_header(mtls_forwarding.cert_header_name.clone(), rfc9440_value);
                let _ = upstream_request.insert_header(
                    mtls_forwarding.verify_header_name.clone(),
                    cert.verify_header_value(),
                );
            }
        }
    }

    Ok(())
}

pub(super) async fn upstream_response_filter(
    _proxy: &WasmProxy,
    session: &mut Session,
    upstream_response: &mut ResponseHeader,
    ctx: &mut RequestCtx,
) -> PingoraResult<()> {
    if let Some(ref cfg) = ctx.route_config {
        if cfg.cors.is_some() {
            let origin = session
                .req_header()
                .headers
                .get("origin")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            crate::gateway::cors::add_cors_headers(upstream_response, cfg, origin);
        }
    }

    if upstream_response.status == http::StatusCode::SWITCHING_PROTOCOLS {
        // Clear the HTTP request-body read timeout once the connection upgrades
        // (e.g. WebSocket) so idle upgraded sessions are not prematurely closed.
        session.set_read_timeout(None);
    }

    ctx.circuit_response_status = Some(upstream_response.status.as_u16());

    Ok(())
}

pub(super) async fn logging(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &mut RequestCtx,
    error: Option<&pingora_core::Error>,
) {
    if let Some(admission) = ctx.circuit_admission.take() {
        if let Some(status) = ctx.circuit_response_status.take() {
            // Upstream returned response headers; classify strictly by status
            // even if the downstream client later disconnected mid-stream.
            admission.response(status);
        } else if let Some(err) = error {
            match err.esource {
                pingora_core::ErrorSource::Upstream | pingora_core::ErrorSource::Internal => {
                    admission.complete(false);
                }
                pingora_core::ErrorSource::Downstream | pingora_core::ErrorSource::Unset => {
                    // Downstream abort/413 before upstream response: do not
                    // penalize a healthy upstream or strand a HalfOpen probe.
                    admission.cancel_without_upstream_fault();
                }
            }
        } else {
            admission.complete(true);
        }
    }
    let latency_ms = ctx.start.elapsed().as_millis();
    let status = session
        .response_written()
        .map(|r| r.status.as_u16())
        .unwrap_or(0);
    common::logging::record_http_response_status(&ctx.request_span, status);

    proxy
        .gateway
        .metrics
        .circuits_open
        .set(proxy.gateway.circuit_breaker.open_circuit_count());

    ctx.request_span.in_scope(|| {
        tracing::info!(
            app_id = ctx
                .app_id
                .as_ref()
                .map(|a| a.0.as_str())
                .unwrap_or("unknown"),
            trace_id = ctx.trace_id.as_deref().unwrap_or("unknown"),
            status,
            latency_ms,
            "request completed"
        );
    });
}

#[cfg(test)]
mod admission_error_tests {
    use super::*;
    #[test]
    fn known_admission_fence_has_503_but_unknown_failure_retains_internal_error() {
        let fenced =
            selection_error(super::super::upstream_selection::SelectionError::AdmissionFenced);
        assert_eq!(fenced.etype, pingora_core::ErrorType::HTTPStatus(503));
        let unknown = selection_error(super::super::upstream_selection::SelectionError::NoUpstream);
        assert_eq!(
            unknown.etype,
            pingora_core::ErrorType::Custom("failed to select upstream")
        );
    }

    #[test]
    fn strips_untrusted_forwarding_and_identity_headers() {
        let mut req = RequestHeader::build(http::Method::GET, b"/api", None).unwrap();
        for (k, v) in [
            ("X-Forwarded-For", "1.2.3.4"),
            ("X-Forwarded-Proto", "https"),
            ("X-Forwarded-Host", "evil.example"),
            ("X-Real-IP", "1.2.3.4"),
            ("Forwarded", "for=1.2.3.4"),
            ("X-User-Id", "forged"),
            ("X-App-Id", "forged"),
            ("Accept", "application/json"),
        ] {
            let _ = req.insert_header(k, v);
        }
        remove_untrusted_platform_headers(&mut req);
        for stripped in [
            "x-forwarded-for",
            "x-forwarded-proto",
            "x-forwarded-host",
            "x-real-ip",
            "forwarded",
            "x-user-id",
            "x-app-id",
        ] {
            assert!(
                !req.headers.contains_key(stripped),
                "{stripped} should be stripped"
            );
        }
        assert_eq!(req.headers["accept"], "application/json");
    }

    #[test]
    fn anti_spoofing_strips_forged_client_cert_and_injects_verified_rfc9440() {
        let mut ctx = RequestCtx {
            app_id: Some(common::types::AppId("agents/oidc-hub:v1".into())),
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
            circuit_admission: None,
            circuit_response_status: None,
            user_identity: None,
            failed_upstreams: Vec::new(),
            steer_hops: 0,
            steered_remote: false,
        };

        // 1. Without mTLS forwarding enabled (e.g. HTTP or plain HTTPS), forged headers are stripped.
        let mut req = RequestHeader::build(http::Method::POST, b"/token", None).unwrap();
        let _ = req.insert_header("Client-Cert", ":Zm9yZ2Vk:");
        let _ = req.insert_header("Client-Cert-Chain", ":Zm9yZ2Vk:");
        let _ = req.insert_header("X-Ssl-Client-Verify", "SUCCESS");
        let _ = req.insert_header("X-Custom-Cert", ":Zm9yZ2Vk:");
        let policy_off =
            crate::tls::MtlsForwardingPolicy::new(false, "x-custom-cert", "x-ssl-client-verify")
                .unwrap();
        upstream_request_filter(&mut req, &mut ctx, &policy_off, None, None).unwrap();
        for stripped in [
            "client-cert",
            "client-cert-chain",
            "x-ssl-client-verify",
            "x-custom-cert",
        ] {
            assert!(
                !req.headers.contains_key(stripped),
                "{stripped} must be stripped"
            );
        }

        // 2. With mTLS forwarding enabled + verified TLS peer cert: forged values are replaced.
        let mut req = RequestHeader::build(http::Method::POST, b"/token", None).unwrap();
        let _ = req.insert_header("Client-Cert", ":Zm9yZ2Vk:");
        let _ = req.insert_header("Client-Cert-Chain", ":Zm9yZ2Vk:");
        let _ = req.insert_header("X-Ssl-Client-Verify", "SUCCESS");
        let peer = crate::tls::PeerClientCert::new(b"real-der-bytes".to_vec(), false);
        let policy_on = crate::tls::MtlsForwardingPolicy {
            forward_client_cert_header: true,
            ..Default::default()
        };
        upstream_request_filter(&mut req, &mut ctx, &policy_on, Some(&peer), None).unwrap();
        assert!(!req.headers.contains_key("client-cert-chain"));
        let forwarded_cert = req.headers["client-cert"].to_str().unwrap();
        assert_eq!(
            crate::tls::parse_rfc9440_client_cert(forwarded_cert).unwrap(),
            b"real-der-bytes"
        );
        assert_eq!(req.headers["x-ssl-client-verify"], "NONE");
    }

    #[test]
    fn h2_uri_scheme_and_authority_preserved_across_normalization_and_strip_prefix() {
        let mut ctx = RequestCtx {
            app_id: Some(common::types::AppId("agents/oidc-hub:v1".into())),
            upstream_addr: None,
            start: std::time::Instant::now(),
            strip_prefix: true,
            matched_prefix: Some("/api".into()),
            normalized_path: Some("/api/token".into()),
            body_bytes_received: 0,
            body_read_started: None,
            trace_id: None,
            request_span: tracing::Span::none(),
            route_config: None,
            circuit_admission: None,
            circuit_response_status: None,
            user_identity: None,
            failed_upstreams: Vec::new(),
            steer_hops: 0,
            steered_remote: false,
        };

        // Simulate an HTTP/2 downstream request: URI has scheme+authority, NO Host header.
        let mut req =
            RequestHeader::build(http::Method::POST, b"/api/foo/../token?a=1", None).unwrap();
        req.set_version(http::Version::HTTP_2);
        req.set_uri(
            "https://hub.example.com:8443/api/foo/../token?a=1"
                .parse()
                .unwrap(),
        );
        assert!(req.headers.get(http::header::HOST).is_none());

        upstream_request_filter(
            &mut req,
            &mut ctx,
            &crate::tls::MtlsForwardingPolicy::default(),
            None,
            None,
        )
        .unwrap();

        assert_eq!(req.uri.scheme_str(), Some("https"));
        assert_eq!(
            req.uri.authority().map(|a| a.as_str()),
            Some("hub.example.com:8443")
        );
        assert_eq!(
            req.uri.path_and_query().map(|pq| pq.as_str()),
            Some("/token?a=1")
        );
        assert_eq!(req.headers["x-forwarded-prefix"], "/api");
        assert_eq!(req.headers["x-original-uri"], "/api/token?a=1");

        // Exact prefix match (/api -> /) must still preserve scheme and authority.
        ctx.normalized_path = Some("/api".into());
        let mut exact_req = RequestHeader::build(http::Method::GET, b"/api?x=1", None).unwrap();
        exact_req.set_version(http::Version::HTTP_2);
        exact_req.set_uri("https://hub.example.com/api?x=1".parse().unwrap());
        upstream_request_filter(
            &mut exact_req,
            &mut ctx,
            &crate::tls::MtlsForwardingPolicy::default(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(exact_req.uri.scheme_str(), Some("https"));
        assert_eq!(
            exact_req.uri.authority().map(|a| a.as_str()),
            Some("hub.example.com")
        );
        assert_eq!(
            exact_req.uri.path_and_query().map(|pq| pq.as_str()),
            Some("/?x=1")
        );
    }
}
