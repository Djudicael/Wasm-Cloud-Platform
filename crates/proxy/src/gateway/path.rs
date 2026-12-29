//! RFC 3986 path normalization, segment-boundary prefix matching, and
//! deterministic endpoint-rule specificity resolution shared by the external
//! Pingora proxy and the internal east-west gateway.

use common::types::EndpointRule;

/// Normalize an HTTP request path before routing, authentication, and
/// authorization decisions.
///
/// Rejects malformed or ambiguous paths that could cause parser differentials
/// between the gateway and downstream WASI applications:
/// - Paths not starting with `/`
/// - Raw backslashes (`\`) or ASCII control characters
/// - Invalid `%` escapes
/// - Percent-encoded path separators (`%2F`, `%5C`), dots (`%2E`), NUL (`%00`),
///   or control characters
///
/// Normalizes:
/// - Percent-encoded RFC 3986 unreserved characters (`A-Za-z0-9-_~`) are decoded
///   to their literal ASCII form so `/%61dmin` is evaluated as `/admin`.
/// - Repeated slashes (`//`) are collapsed.
/// - Dot segments (`.` and `..`) are resolved per RFC 3986 Section 5.2.4.
pub fn normalize_request_path(raw: &str) -> Result<String, &'static str> {
    if !raw.starts_with('/') {
        return Err("request path must start with '/'");
    }

    let bytes = raw.as_bytes();
    let mut decoded = String::with_capacity(raw.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == 0x7f {
            return Err("request path contains ASCII control character");
        }
        if b == b'\\' {
            return Err("request path contains backslash");
        }
        if b == b'%' {
            if i + 2 >= bytes.len() {
                return Err("request path contains truncated percent-encoding");
            }
            let hi = hex_nibble(bytes[i + 1]).ok_or("invalid percent-encoding hex digit")?;
            let lo = hex_nibble(bytes[i + 2]).ok_or("invalid percent-encoding hex digit")?;
            let value = (hi << 4) | lo;
            if value == 0x00 || value < 0x20 || value == 0x7f {
                return Err("request path contains encoded control or NUL byte");
            }
            if matches!(value, b'/' | b'\\' | b'.') {
                return Err("request path contains encoded path separator or dot segment");
            }
            if value.is_ascii_alphanumeric() || matches!(value, b'-' | b'_' | b'~') {
                decoded.push(value as char);
            } else {
                decoded.push('%');
                decoded.push(upper_hex_char(hi));
                decoded.push(upper_hex_char(lo));
            }
            i += 3;
            continue;
        }
        // Raw UTF-8 characters remain intact; non-ASCII bytes are valid UTF-8
        // because `raw` is a `&str`.
        let ch = raw[i..].chars().next().unwrap();
        decoded.push(ch);
        i += ch.len_utf8();
    }

    let preserve_trailing_slash =
        decoded.ends_with('/') || decoded.ends_with("/.") || decoded.ends_with("/..");

    let mut segments: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }

    if segments.is_empty() {
        return Ok("/".to_string());
    }

    let mut normalized = String::with_capacity(decoded.len() + 1);
    for seg in &segments {
        normalized.push('/');
        normalized.push_str(seg);
    }
    if preserve_trailing_slash {
        normalized.push('/');
    }
    Ok(normalized)
}

/// Canonicalize a configured route or endpoint prefix for boundary matching.
pub fn canonical_prefix(prefix: &str) -> &str {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/";
    }
    let without_trailing = trimmed.trim_end_matches('/');
    if without_trailing.is_empty() {
        "/"
    } else {
        without_trailing
    }
}

/// Match a normalized request path against a route/endpoint/scope prefix on
/// strict path-segment boundaries.
///
/// - Prefix `"/"` matches any path starting with `'/'`.
/// - Prefix `"/api/public"` matches `"/api/public"`, `"/api/public/"`, and
///   `"/api/public/users"`, but NEVER `"/api/publicity"`.
pub fn path_matches_prefix(normalized_path: &str, prefix: &str) -> bool {
    if !normalized_path.starts_with('/') {
        return false;
    }
    let p = canonical_prefix(prefix);
    if p == "/" {
        return true;
    }
    if normalized_path == p {
        return true;
    }
    normalized_path
        .strip_prefix(p)
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Select the most specific matching [`EndpointRule`] for a normalized request
/// path and HTTP method.
///
/// Ranking order (highest priority first):
/// 1. Longest canonical rule path prefix matching on a segment boundary.
/// 2. Method-restricted rule (`!methods.is_empty()`) over wildcard-method rule.
/// 3. Earlier rule in configuration order on an exact tie.
pub fn find_most_specific_endpoint_rule<'a>(
    rules: &'a [EndpointRule],
    normalized_path: &str,
    method: &str,
) -> Option<&'a EndpointRule> {
    let mut best: Option<((usize, bool), &'a EndpointRule)> = None;
    for rule in rules {
        if !path_matches_prefix(normalized_path, &rule.path) {
            continue;
        }
        let method_matches =
            rule.methods.is_empty() || rule.methods.iter().any(|m| m.eq_ignore_ascii_case(method));
        if !method_matches {
            continue;
        }
        let key = (canonical_prefix(&rule.path).len(), !rule.methods.is_empty());
        if best.is_none_or(|(best_key, _)| key > best_key) {
            best = Some((key, rule));
        }
    }
    best.map(|(_, rule)| rule)
}

/// Rebuild a request URI string from a normalized path and an optional raw query.
pub fn path_with_query(normalized_path: &str, query: Option<&str>) -> String {
    match query {
        Some(q) => format!("{normalized_path}?{q}"),
        None => normalized_path.to_string(),
    }
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn upper_hex_char(nibble: u8) -> char {
    match nibble {
        0..=9 => (b'0' + nibble) as char,
        10..=15 => (b'A' + (nibble - 10)) as char,
        _ => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::EndpointAuth;

    fn make_rule(path: &str, methods: Vec<&str>, auth: EndpointAuth) -> EndpointRule {
        EndpointRule {
            path: path.to_string(),
            methods: methods.into_iter().map(String::from).collect(),
            auth,
            required_scopes: vec![],
            rate_limit: None,
            mtls: None,
        }
    }

    #[test]
    fn normalizes_slashes_dots_and_unreserved_percent_encoding() {
        assert_eq!(normalize_request_path("//admin").unwrap(), "/admin");
        assert_eq!(normalize_request_path("/./admin").unwrap(), "/admin");
        assert_eq!(normalize_request_path("/%61dmin").unwrap(), "/admin");
        assert_eq!(normalize_request_path("/x/../admin").unwrap(), "/admin");
        assert_eq!(normalize_request_path("/../../admin").unwrap(), "/admin");
        assert_eq!(normalize_request_path("/a/b/..").unwrap(), "/a/");
        assert_eq!(normalize_request_path("/").unwrap(), "/");
        assert_eq!(normalize_request_path("/a/b%20c").unwrap(), "/a/b%20c");
    }

    #[test]
    fn rejects_ambiguous_encoded_separators_dots_and_control_bytes() {
        assert!(normalize_request_path("/%2fadmin").is_err());
        assert!(normalize_request_path("/%2Fadmin").is_err());
        assert!(normalize_request_path("/%2e%2e/admin").is_err());
        assert!(normalize_request_path("/%5cadmin").is_err());
        assert!(normalize_request_path("/\\admin").is_err());
        assert!(normalize_request_path("/admin%00").is_err());
        assert!(normalize_request_path("/admin%2").is_err());
        assert!(normalize_request_path("admin").is_err());
    }

    #[test]
    fn prefix_matching_enforces_segment_boundaries() {
        assert!(path_matches_prefix("/api/public", "/api/public"));
        assert!(path_matches_prefix("/api/public/", "/api/public"));
        assert!(path_matches_prefix("/api/public/users", "/api/public"));
        assert!(path_matches_prefix("/api/public", "/api/public/"));
        assert!(!path_matches_prefix("/api/publicity", "/api/public"));
        assert!(!path_matches_prefix("/api/public-2", "/api/public"));
        assert!(path_matches_prefix("/anything", "/"));
    }

    #[test]
    fn endpoint_rule_selection_prefers_most_specific_path_then_method() {
        let rules = vec![
            make_rule("/", vec![], EndpointAuth::None),
            make_rule("/api", vec![], EndpointAuth::Authenticated),
            make_rule(
                "/api/admin",
                vec![],
                EndpointAuth::Roles {
                    allowed_roles: vec!["admin".to_string()],
                    client_id: None,
                },
            ),
            make_rule(
                "/api/admin",
                vec!["POST"],
                EndpointAuth::Roles {
                    allowed_roles: vec!["superadmin".to_string()],
                    client_id: None,
                },
            ),
        ];

        // Even though "/" is listed first, "/api/admin" must win for "/api/admin/users".
        let get_admin =
            find_most_specific_endpoint_rule(&rules, "/api/admin/users", "GET").unwrap();
        assert_eq!(get_admin.path, "/api/admin");
        assert!(get_admin.methods.is_empty());

        // Method-specific POST rule beats wildcard method on same path.
        let post_admin =
            find_most_specific_endpoint_rule(&rules, "/api/admin/users", "POST").unwrap();
        assert_eq!(post_admin.path, "/api/admin");
        assert_eq!(post_admin.methods, vec!["POST"]);

        // Segment boundary prevents "/api/administrator" from matching "/api/admin".
        let other = find_most_specific_endpoint_rule(&rules, "/api/administrator", "GET").unwrap();
        assert_eq!(other.path, "/api");
    }
}
