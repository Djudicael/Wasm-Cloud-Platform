use super::config::{CorsPolicy, GatewayRouteConfig};
use pingora_core::Result as PingoraResult;
use pingora_proxy::Session;

fn parse_valid_origin(origin: &str) -> Option<reqwest::Url> {
    if origin.is_empty() || origin != origin.trim() {
        return None;
    }
    let url = reqwest::Url::parse(origin).ok()?;
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    url.host_str()?;
    // Reject any explicit path component (including trailing '/').
    let after_scheme = origin.get(url.scheme().len() + 3..)?;
    if after_scheme.contains(['/', '?', '#']) {
        return None;
    }
    Some(url)
}

fn host_matches_wildcard_suffix(host: &str, suffix: &str) -> bool {
    if suffix.is_empty() || suffix.contains(['/', ':', '*', ' ']) {
        return false;
    }
    host.len() > suffix.len() + 1
        && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

fn append_vary_headers(resp: &mut pingora::http::ResponseHeader, required: &[&str]) {
    let mut existing: Vec<String> = resp
        .headers
        .get_all("vary")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();

    for &token in required {
        if !existing.iter().any(|e| e.eq_ignore_ascii_case(token)) {
            existing.push(token.to_string());
        }
    }

    if !existing.is_empty() {
        let _ = resp.insert_header("Vary", existing.join(", "));
    }
}

/// Handle a CORS preflight (OPTIONS) request.
/// Returns true to abort the request (we send the response ourselves).
pub async fn handle_cors_preflight(
    session: &mut Session,
    route_config: &GatewayRouteConfig,
) -> PingoraResult<bool> {
    let cors = match &route_config.cors {
        Some(c) => c,
        None => return Ok(false), // no CORS config, pass through
    };

    let origin = session
        .req_header()
        .headers
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Check if the origin is allowed
    if !is_origin_allowed(origin, cors) {
        session.respond_error(403).await?;
        return Ok(true);
    }

    // Build CORS response headers
    let mut resp = pingora::http::ResponseHeader::build(200, None).map_err(|e| {
        pingora_core::Error::because(
            pingora_core::ErrorType::InternalError,
            "CORS response build",
            e,
        )
    })?;
    // Wildcard '*' is only emitted when credentials are disabled.
    // Wildcard '*' with allow_credentials == true is rejected fail-closed in
    // `is_origin_allowed` so arbitrary origins are never reflected with cookies.
    if !cors.allow_credentials && cors.allowed_origins.iter().any(|o| o == "*") {
        let _ = resp.insert_header("Access-Control-Allow-Origin", "*");
    } else {
        let _ = resp.insert_header("Access-Control-Allow-Origin", origin);
        append_vary_headers(
            &mut resp,
            &[
                "Origin",
                "Access-Control-Request-Method",
                "Access-Control-Request-Headers",
            ],
        );
    }
    let _ = resp.insert_header(
        "Access-Control-Allow-Methods",
        cors.allowed_methods.join(", "),
    );
    let _ = resp.insert_header(
        "Access-Control-Allow-Headers",
        cors.allowed_headers.join(", "),
    );
    let _ = resp.insert_header("Access-Control-Max-Age", cors.max_age_secs.to_string());

    if cors.allow_credentials {
        let _ = resp.insert_header("Access-Control-Allow-Credentials", "true");
    }

    if !cors.expose_headers.is_empty() {
        let _ = resp.insert_header(
            "Access-Control-Expose-Headers",
            cors.expose_headers.join(", "),
        );
    }
    let _ = resp.insert_header("Content-Length", "0");

    // Send the preflight response
    session.write_response_header(Box::new(resp), true).await?;

    Ok(true) // abort — we've sent the response
}

/// Add CORS headers to a normal (non-preflight) response.
pub fn add_cors_headers(
    upstream_response: &mut pingora::http::ResponseHeader,
    route_config: &GatewayRouteConfig,
    origin: &str,
) {
    let cors = match &route_config.cors {
        Some(c) => c,
        None => return,
    };

    if !is_origin_allowed(origin, cors) {
        return;
    }

    if !cors.allow_credentials && cors.allowed_origins.iter().any(|o| o == "*") {
        let _ = upstream_response.insert_header("Access-Control-Allow-Origin", "*");
    } else {
        let _ = upstream_response.insert_header("Access-Control-Allow-Origin", origin);
        append_vary_headers(upstream_response, &["Origin"]);
    }
    let _ = upstream_response.insert_header(
        "Access-Control-Allow-Methods",
        cors.allowed_methods.join(", "),
    );
    let _ = upstream_response.insert_header(
        "Access-Control-Allow-Headers",
        cors.allowed_headers.join(", "),
    );

    if cors.allow_credentials {
        let _ = upstream_response.insert_header("Access-Control-Allow-Credentials", "true");
    }

    if !cors.expose_headers.is_empty() {
        let _ = upstream_response.insert_header(
            "Access-Control-Expose-Headers",
            cors.expose_headers.join(", "),
        );
    }
}

pub fn is_origin_allowed(origin: &str, cors: &CorsPolicy) -> bool {
    let Some(parsed_origin) = parse_valid_origin(origin) else {
        return false;
    };
    let Some(origin_host) = parsed_origin.host_str() else {
        return false;
    };

    for allowed in &cors.allowed_origins {
        if allowed == "*" {
            // Never reflect arbitrary origins when credentials are enabled (CSRF/data exfil).
            if cors.allow_credentials {
                tracing::warn!(
                    "CORS policy combines allow_credentials=true with wildcard '*' origin; denying fail-closed"
                );
                continue;
            }
            return true;
        }

        if let Some(suffix) = allowed.strip_prefix("*.") {
            if host_matches_wildcard_suffix(origin_host, suffix) {
                return true;
            }
            continue;
        }

        if let Some((scheme_pat, suffix)) = allowed.split_once("://*.") {
            if parsed_origin.scheme().eq_ignore_ascii_case(scheme_pat)
                && host_matches_wildcard_suffix(origin_host, suffix)
            {
                return true;
            }
            continue;
        }

        if let Some(parsed_allowed) = parse_valid_origin(allowed) {
            if parsed_origin.scheme() == parsed_allowed.scheme()
                && parsed_origin.port_or_known_default() == parsed_allowed.port_or_known_default()
                && parsed_allowed
                    .host_str()
                    .is_some_and(|h| h.eq_ignore_ascii_case(origin_host))
            {
                return true;
            }
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::CorsPolicy;

    #[test]
    fn test_is_origin_allowed_wildcard() {
        let cors = CorsPolicy {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: CorsPolicy::default_methods(),
            allowed_headers: CorsPolicy::default_headers(),
            expose_headers: vec![],
            allow_credentials: false,
            max_age_secs: 86400,
        };
        assert!(is_origin_allowed("https://any.com", &cors));
        assert!(is_origin_allowed("http://evil.com", &cors));
        assert!(!is_origin_allowed("", &cors));
        assert!(!is_origin_allowed("javascript:alert(1)", &cors));
        assert!(!is_origin_allowed("https://any.com/path", &cors));
        assert!(!is_origin_allowed("https://user:pass@any.com", &cors));
    }

    #[test]
    fn test_wildcard_with_credentials_fails_closed() {
        let cors = CorsPolicy {
            allowed_origins: vec!["*".to_string()],
            allowed_methods: CorsPolicy::default_methods(),
            allowed_headers: CorsPolicy::default_headers(),
            expose_headers: vec![],
            allow_credentials: true,
            max_age_secs: 86400,
        };
        assert!(!is_origin_allowed("https://evil.com", &cors));
    }

    #[test]
    fn test_is_origin_allowed_subdomain() {
        let cors = CorsPolicy {
            allowed_origins: vec!["*.example.com".to_string()],
            allowed_methods: CorsPolicy::default_methods(),
            allowed_headers: CorsPolicy::default_headers(),
            expose_headers: vec![],
            allow_credentials: false,
            max_age_secs: 86400,
        };
        assert!(is_origin_allowed("https://app.example.com", &cors));
        assert!(is_origin_allowed("https://api.example.com", &cors));
        assert!(!is_origin_allowed("https://example.com", &cors));
        assert!(!is_origin_allowed("https://evilexample.com", &cors));
        assert!(!is_origin_allowed(
            "https://app.example.com.evil.com",
            &cors
        ));
        assert!(!is_origin_allowed("https://evil.com", &cors));
    }

    #[test]
    fn test_is_origin_allowed_exact() {
        let cors = CorsPolicy {
            allowed_origins: vec!["https://app.example.com".to_string()],
            allowed_methods: CorsPolicy::default_methods(),
            allowed_headers: CorsPolicy::default_headers(),
            expose_headers: vec![],
            allow_credentials: false,
            max_age_secs: 86400,
        };
        assert!(is_origin_allowed("https://app.example.com", &cors));
        assert!(is_origin_allowed("https://APP.EXAMPLE.COM", &cors));
        assert!(!is_origin_allowed("http://app.example.com", &cors));
        assert!(!is_origin_allowed("https://api.example.com", &cors));
    }

    #[test]
    fn test_add_cors_headers_sets_vary_origin_when_not_wildcard() {
        let route_config = GatewayRouteConfig {
            cors: Some(CorsPolicy {
                allowed_origins: vec!["https://app.example.com".to_string()],
                allowed_methods: CorsPolicy::default_methods(),
                allowed_headers: CorsPolicy::default_headers(),
                expose_headers: vec![],
                allow_credentials: true,
                max_age_secs: 3600,
            }),
            ..Default::default()
        };
        let mut resp = pingora::http::ResponseHeader::build(200, None).unwrap();
        resp.insert_header("Vary", "Accept-Encoding").unwrap();
        add_cors_headers(&mut resp, &route_config, "https://app.example.com");
        assert_eq!(
            resp.headers.get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert_eq!(resp.headers.get("vary").unwrap(), "Accept-Encoding, Origin");
    }
}
