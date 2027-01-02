//! Request admission and gateway policy evaluation.
//!
//! Pingora calls this stage before upstream selection. It resolves the route,
//! applies gateway auth/authz/CORS/rate-limit policy, and decides whether the
//! request should continue down the proxy pipeline.

mod auth;
mod routing;
mod throttling;

use pingora_core::Result as PingoraResult;
use pingora_proxy::Session;

use super::{RequestCtx, WasmProxy};
use crate::gateway::path::normalize_request_path;
use auth::{authenticate_request, authorize_request, resolve_effective_auth};
use routing::{find_endpoint_rule, handle_cors_preflight, initialize_request_span, resolve_route};
use throttling::{apply_rate_limits, enforce_backpressure, enforce_circuit_breaker};

pub(super) async fn request_filter(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &mut RequestCtx,
) -> PingoraResult<bool> {
    // Enforce configured keepalive idle timeout, downstream upload read timeout,
    // and header size ceiling.
    session.set_keepalive(Some(proxy.timeouts.keepalive_idle_timeout.as_secs()));
    session.set_read_timeout(Some(proxy.timeouts.request_body_read_timeout));
    if proxy.timeouts.max_header_size > 0 {
        let header_bytes: usize = session
            .req_header()
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
            .sum();
        if header_bytes > proxy.timeouts.max_header_size {
            tracing::warn!(
                header_bytes,
                max_header_size = proxy.timeouts.max_header_size,
                "request headers exceeded max_header_size, rejecting with 431"
            );
            session.respond_error(431).await?;
            return Ok(true);
        }
    }

    // Reject HTTP CONNECT tunneling attempts on the reverse-proxy edge.
    if session.req_header().method == http::Method::CONNECT {
        tracing::warn!("rejecting HTTP CONNECT method on reverse-proxy edge");
        session.respond_error(405).await?;
        return Ok(true);
    }

    // Capture inter-node steering hop count before stripping untrusted headers
    // so remote-node steering cannot loop endlessly across overloaded nodes.
    ctx.steer_hops = session
        .req_header()
        .headers
        .get("x-wasm-steer-hops")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u8>().ok())
        .unwrap_or(0);

    // Fail-closed anti-spoofing: strip any caller-supplied client certificate
    // headers immediately before routing or gateway auth evaluates the request.
    {
        let req = session.req_header_mut();
        req.remove_header("client-cert");
        req.remove_header("client-cert-chain");
        req.remove_header("x-ssl-client-verify");
        req.remove_header(&proxy.mtls_forwarding.cert_header_name);
        req.remove_header(&proxy.mtls_forwarding.verify_header_name);
    }

    // RFC 9112 §3.2 / RFC 9113 §8.3.1: reject duplicate Host headers or
    // mismatched Host vs URI :authority to prevent request-routing smuggling.
    let mut host_values = session.req_header().headers.get_all("host").iter();
    let host = match host_values.next() {
        Some(first) => {
            if host_values.next().is_some() {
                tracing::warn!("rejecting request with duplicate Host headers");
                session.respond_error(400).await?;
                return Ok(true);
            }
            match first.to_str() {
                Ok(s) => s.to_string(),
                Err(_) => {
                    tracing::warn!("rejecting request with non-ASCII Host header");
                    session.respond_error(400).await?;
                    return Ok(true);
                }
            }
        }
        None => String::new(),
    };
    if !host.is_empty() {
        if let Some(authority) = session.req_header().uri.authority() {
            if !host.eq_ignore_ascii_case(authority.as_str()) {
                tracing::warn!(
                    host,
                    authority = authority.as_str(),
                    "rejecting request with mismatched Host and URI authority"
                );
                session.respond_error(400).await?;
                return Ok(true);
            }
        }
    }

    let normalized_host = super::extract_request_host(session);
    let raw_path = session.req_header().uri.path();
    let path = match normalize_request_path(raw_path) {
        Ok(normalized) => normalized,
        Err(reason) => {
            tracing::warn!(raw_path, reason, "rejecting malformed request path");
            session.respond_error(400).await?;
            return Ok(true);
        }
    };
    ctx.normalized_path = Some(path.clone());

    // Fail-closed edge block: reject external calls to `/_platform/triggers/*`
    // before route resolution or cold-start (defense-in-depth alongside runtime 403).
    if common::triggers::reserved_network_path(raw_path)
        || common::triggers::reserved_network_path(&path)
    {
        tracing::warn!(
            raw_path,
            path,
            "rejecting external access to reserved trigger path"
        );
        session.respond_error(403).await?;
        return Ok(true);
    }

    if path == "/_platform/health" {
        let (status, body): (u16, &'static [u8]) = if proxy.backpressure.is_accepting() {
            (200, b"ok")
        } else {
            (503, b"draining")
        };
        let mut resp = pingora::http::ResponseHeader::build(status, None).map_err(|e| {
            pingora_core::Error::because(
                pingora_core::ErrorType::InternalError,
                "health response build",
                e,
            )
        })?;
        let _ = resp.insert_header("Content-Type", "text/plain; charset=utf-8");
        let _ = resp.insert_header("Content-Length", body.len().to_string());
        session.write_response_header(Box::new(resp), false).await?;
        session.write_response_body(Some(body.into()), true).await?;
        return Ok(true);
    }
    if normalized_host.is_empty() {
        tracing::warn!(path, "rejecting request without Host or :authority");
        session.respond_error(400).await?;
        return Ok(true);
    }

    initialize_request_span(session, &normalized_host, &path, ctx);

    if let Some(content_length) = session
        .req_header()
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok())
    {
        if content_length > proxy.max_body_size_bytes {
            tracing::warn!(
                content_length,
                max = proxy.max_body_size_bytes,
                "request body too large, rejecting"
            );
            session.respond_error(413).await?;
            return Ok(true);
        }
    }

    resolve_route(proxy, &normalized_host, &path, ctx).await;

    if ctx.app_id.is_none() {
        tracing::warn!(host, normalized_host, path, "no route found for host+path");
        session.respond_error(502).await?;
        return Ok(true);
    }

    // Also verify post-`strip_prefix` and post-transform `path_prefix` paths
    // cannot reach `/_platform/triggers/*` before triggering cold-start.
    let mut effective_upstream_path = path.clone();
    if ctx.strip_prefix {
        if let Some(prefix) = ctx.matched_prefix.as_deref() {
            let trimmed_prefix = prefix.trim_end_matches('/');
            if !trimmed_prefix.is_empty() {
                if let Some(stripped) = effective_upstream_path.strip_prefix(trimmed_prefix) {
                    effective_upstream_path = if stripped.is_empty() {
                        "/".to_string()
                    } else {
                        stripped.to_string()
                    };
                }
            }
        }
    }
    if let Some(transform_prefix) = ctx
        .route_config
        .as_ref()
        .and_then(|cfg| cfg.transform.as_ref())
        .and_then(|t| t.path_prefix.as_deref())
    {
        let prefix = transform_prefix.trim_end_matches('/');
        if !prefix.is_empty() {
            effective_upstream_path = format!("{prefix}{effective_upstream_path}");
        }
    }
    if common::triggers::reserved_network_path(&effective_upstream_path) {
        tracing::warn!(
            path,
            effective_upstream_path,
            "rejecting route rewrite alias to reserved trigger path"
        );
        session.respond_error(403).await?;
        return Ok(true);
    }

    if ctx
        .route_config
        .as_ref()
        .is_some_and(|cfg| !cfg.caller_allowed(None))
    {
        session.respond_error(403).await?;
        return Ok(true);
    }

    if handle_cors_preflight(proxy, session, ctx).await? {
        return Ok(true);
    }

    let endpoint_rule =
        find_endpoint_rule(ctx, &path, session.req_header().method.as_str()).cloned();
    if auth::enforce_mtls_policy(proxy, session, ctx, endpoint_rule.as_ref()).await? {
        return Ok(true);
    }
    let Some(effective_auth) =
        resolve_effective_auth(proxy, session, ctx, endpoint_rule.as_ref()).await?
    else {
        return Ok(true);
    };
    if authenticate_request(proxy, session, ctx, &effective_auth).await? {
        return Ok(true);
    }
    if authorize_request(proxy, session, ctx, &effective_auth, endpoint_rule.as_ref()).await? {
        return Ok(true);
    }
    if apply_rate_limits(proxy, session, ctx, endpoint_rule.as_ref()).await? {
        return Ok(true);
    }
    if enforce_backpressure(proxy, session).await? {
        return Ok(true);
    }
    if enforce_circuit_breaker(proxy, session, ctx).await? {
        return Ok(true);
    }

    Ok(false)
}
