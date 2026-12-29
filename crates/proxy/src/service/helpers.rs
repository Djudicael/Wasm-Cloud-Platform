use pingora::http::RequestHeader;
use pingora_proxy::Session;
use std::borrow::Cow;

/// Replace only the path and query of `request.uri` while preserving any
/// existing `scheme` and `authority` (for example, HTTP/2 `:scheme` /
/// `:authority` pseudo-headers when `Host` is absent).
pub(crate) fn replace_uri_path_and_query(request: &mut RequestHeader, path_and_query: &str) {
    let normalized = if path_and_query.is_empty() {
        Cow::Borrowed("/")
    } else if path_and_query.starts_with('?') {
        Cow::Owned(format!("/{path_and_query}"))
    } else {
        Cow::Borrowed(path_and_query)
    };
    let Ok(pq) = normalized.parse::<http::uri::PathAndQuery>() else {
        return;
    };
    let mut parts = request.uri.clone().into_parts();
    parts.path_and_query = Some(pq);
    if parts.authority.is_some() && parts.scheme.is_none() {
        parts.scheme = Some(http::uri::Scheme::HTTP);
    }
    if let Ok(uri) = http::Uri::from_parts(parts) {
        request.set_uri(uri);
    }
}

pub(super) fn strip_uri_prefix(path: &str, query: Option<&str>, prefix: &str) -> Option<String> {
    let stripped = path.strip_prefix(prefix)?;
    let new_path = if stripped.starts_with('/') || stripped.is_empty() {
        stripped.to_string()
    } else {
        format!("/{}", stripped)
    };

    Some(match query {
        Some(query) => format!("{new_path}?{query}"),
        None => new_path,
    })
}

pub(super) fn canonical_host(host: &str) -> &str {
    if let Some(stripped) = host.strip_prefix('[') {
        if let Some(end) = stripped.find(']') {
            return &stripped[..end];
        }
    }

    if let Some((name, port)) = host.rsplit_once(':') {
        if !name.contains(':') && !port.is_empty() && port.chars().all(|ch| ch.is_ascii_digit()) {
            return name;
        }
    }

    host
}

pub(super) fn extract_raw_authority(session: &Session) -> Option<String> {
    session
        .req_header()
        .headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_string)
        .or_else(|| {
            session
                .req_header()
                .uri
                .authority()
                .map(|authority| authority.as_str().to_string())
        })
}

pub(super) fn extract_request_host(session: &Session) -> String {
    let raw_host = extract_raw_authority(session).unwrap_or_default();
    canonical_host(&raw_host).to_ascii_lowercase()
}
