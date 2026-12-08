use std::net::{IpAddr, SocketAddr};

use axum::http::HeaderMap;
use common::auth::TrustedProxyNet;

fn peer_is_trusted(peer_ip: IpAddr, trusted_proxies: &[TrustedProxyNet]) -> bool {
    trusted_proxies.iter().any(|net| net.contains(&peer_ip))
}

/// Extract the client IP from forwarded headers when the immediate peer is trusted.
///
/// For `X-Forwarded-For`, evaluates entries from **right to left** and selects
/// the rightmost IP that is not itself a trusted proxy. Evaluating leftmost
/// allows any client to spoof its IP (bypassing admin rate limiting) by
/// prepending an arbitrary `X-Forwarded-For` header.
fn extract_forwarded_client_ip(
    headers: &HeaderMap,
    trusted_proxies: &[TrustedProxyNet],
) -> Option<IpAddr> {
    let mut xff_ips: Vec<IpAddr> = Vec::new();
    for xff in headers.get_all("X-Forwarded-For") {
        if let Ok(val) = xff.to_str() {
            for part in val.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    xff_ips.push(ip);
                }
            }
        }
    }
    if !xff_ips.is_empty() {
        for ip in xff_ips.iter().rev() {
            if !peer_is_trusted(*ip, trusted_proxies) {
                return Some(*ip);
            }
        }
        return xff_ips.first().copied();
    }

    if let Some(xri) = headers.get("X-Real-IP") {
        if let Ok(val) = xri.to_str() {
            if let Ok(ip) = val.trim().parse() {
                return Some(ip);
            }
        }
    }

    None
}

/// Extract the client IP for admin API auth/rate limiting.
///
/// Forwarded headers are only honored when the immediate peer socket address
/// is in `trusted_proxies`. Otherwise the direct peer IP is used and spoofed
/// `X-Forwarded-For` / `X-Real-IP` headers are ignored.
pub fn extract_client_ip(
    headers: &HeaderMap,
    peer_addr: Option<SocketAddr>,
    trusted_proxies: &[TrustedProxyNet],
) -> Option<IpAddr> {
    let peer_ip = peer_addr.map(|addr| addr.ip());

    match peer_ip {
        Some(ip) if peer_is_trusted(ip, trusted_proxies) => {
            extract_forwarded_client_ip(headers, trusted_proxies).or(Some(ip))
        }
        Some(ip) => {
            if headers.contains_key("X-Forwarded-For") || headers.contains_key("X-Real-IP") {
                tracing::debug!(peer = %ip, "ignoring forwarded client IP headers from untrusted admin peer");
            }
            Some(ip)
        }
        None => None,
    }
}
