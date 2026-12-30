use pingora_core::Result as PingoraResult;
use pingora_proxy::Session;
use std::net::IpAddr;

use crate::service::{RequestCtx, WasmProxy};

fn resolve_client_ip(proxy: &WasmProxy, session: &Session) -> IpAddr {
    let direct_ip = session
        .client_addr()
        .and_then(|addr| addr.as_inet().map(|inet| inet.ip()))
        .unwrap_or_else(|| IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)));

    if proxy.trusted_proxies.is_empty()
        || !proxy
            .trusted_proxies
            .iter()
            .any(|net| net.contains(&direct_ip))
    {
        return direct_ip;
    }

    // Walk X-Forwarded-For from right to left and return the right-most IP
    // that is NOT itself a trusted proxy.
    if let Some(xff) = session
        .req_header()
        .headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
    {
        for raw in xff.rsplit(',') {
            if let Ok(ip) = raw.trim().parse::<IpAddr>() {
                if !proxy.trusted_proxies.iter().any(|net| net.contains(&ip)) {
                    return ip;
                }
            }
        }
    }

    if let Some(real_ip) = session
        .req_header()
        .headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
    {
        return real_ip;
    }

    direct_ip
}

pub(super) async fn apply_rate_limits(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &RequestCtx,
    endpoint_rule: Option<&common::types::EndpointRule>,
) -> PingoraResult<bool> {
    let effective_rate_limit = endpoint_rule
        .and_then(|e| {
            e.rate_limit
                .as_ref()
                .map(|rl| (Some(e.path.as_str()), rl.clone()))
        })
        .or_else(|| {
            ctx.route_config
                .as_ref()
                .and_then(|c| c.rate_limit.as_ref().map(|rl| (None, rl.clone())))
        });

    let Some(app_id) = &ctx.app_id else {
        return Ok(false);
    };

    let source_ip = resolve_client_ip(proxy, session);

    match proxy.rate_limiter.check_request(&app_id.0, source_ip) {
        Ok(()) => {}
        Err(e) => {
            let reason = match e {
                crate::rate_limiter::RateLimitDenied::AppLimitExceeded { .. } => "app_limit",
                crate::rate_limiter::RateLimitDenied::IpLimitExceeded { .. } => "ip_limit",
            };
            tracing::warn!(app_id = %app_id.0, %source_ip, reason = %e, "rate limit exceeded");
            if let Some(ref metrics) = proxy.metrics {
                metrics.record_rejection(&app_id.0, reason);
            }
            session.set_keepalive(None);
            session.respond_error(429).await?;
            return Ok(true);
        }
    }

    if let Some((endpoint_path, ref route_rl)) = effective_rate_limit {
        let bucket_key = match endpoint_path {
            Some(path) => format!(
                "{}#{}#{}",
                app_id.0,
                session.req_header().method.as_str(),
                path
            ),
            None => app_id.0.clone(),
        };
        if !route_rl.distributed
            && !proxy.rate_limiter.check_route_request(
                &bucket_key,
                route_rl.requests_per_second,
                route_rl.burst_capacity,
            )
        {
            if let Some(ref metrics) = proxy.metrics {
                metrics.record_rejection(&app_id.0, "route_limit");
            }
            session.set_keepalive(None);
            session.respond_error(429).await?;
            return Ok(true);
        }
        if route_rl.distributed {
            let limiters = proxy.gateway.distributed_limiters.read().await;
            if let Some(limiter) = limiters.get(&app_id.0) {
                if !limiter.check_request().await {
                    proxy
                        .rate_limiter
                        .record_rejection(&app_id.0, "distributed_limit");
                    proxy.gateway.metrics.rate_limit_denied_total.inc();
                    crate::gateway::errors::send_gateway_error(
                        session,
                        429,
                        "rate_limit_exceeded",
                        &format!("app rate limit: {} req/s", route_rl.requests_per_second),
                    )
                    .await?;
                    return Ok(true);
                }
            }
        }
    }

    Ok(false)
}

pub(super) async fn enforce_circuit_breaker(
    proxy: &WasmProxy,
    session: &mut Session,
    ctx: &mut RequestCtx,
) -> PingoraResult<bool> {
    if let Some(ref app_id) = ctx.app_id {
        ctx.circuit_admission = proxy.gateway.circuit_breaker.admit(&app_id.0);
        if ctx.circuit_admission.is_none() {
            proxy.gateway.metrics.circuit_breaker_rejected_total.inc();
            crate::gateway::errors::send_gateway_error(
                session,
                503,
                "circuit_open",
                "upstream is unhealthy, retry later",
            )
            .await?;
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) async fn enforce_backpressure(
    proxy: &WasmProxy,
    session: &mut Session,
) -> PingoraResult<bool> {
    if !proxy.backpressure.is_accepting() {
        tracing::warn!("node at capacity, rejecting request");
        if let Some(ref metrics) = proxy.metrics {
            metrics.record_rejection("*", "backpressure");
        }
        session.set_keepalive(None);
        session.respond_error(503).await?;
        return Ok(true);
    }
    Ok(false)
}
