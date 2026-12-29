use super::config::RequestTransform;
use super::oidc::UserIdentity;
use pingora::http::RequestHeader;

/// Apply request transformations before forwarding to upstream.
pub fn apply_request_transform(
    request: &mut RequestHeader,
    transform: &RequestTransform,
    user_identity: Option<&UserIdentity>,
) {
    // Add custom headers from route config
    for (key, value) in &transform.add_headers {
        if super::identity::is_identity_header(key) {
            continue;
        }
        if let Ok(name) = http::header::HeaderName::from_bytes(key.as_bytes()) {
            let val = http::header::HeaderValue::from_str(value)
                .unwrap_or_else(|_| http::header::HeaderValue::from_static(""));
            let _ = request.insert_header(name, val);
        }
    }

    // Remove headers from route config (never allow stripping Host, which
    // would break upstream HTTP/1.1 and HTTP/2 authority framing).
    for key in &transform.remove_headers {
        if let Ok(name) = http::header::HeaderName::from_bytes(key.as_bytes()) {
            if name == http::header::HOST {
                continue;
            }
            request.remove_header(&name);
        }
    }

    // Path prefix injection (preserving any HTTP/2 scheme and authority)
    if let Some(ref prefix) = transform.path_prefix {
        let original = request
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let new_path = format!("{}{}", prefix.trim_end_matches('/'), original);
        crate::service::replace_uri_path_and_query(request, &new_path);
    }

    // Strip query parameters (preserving any HTTP/2 scheme and authority)
    if !transform.strip_query_params.is_empty() {
        if let Some(query) = request.uri.query() {
            let path = request.uri.path();
            let remaining: Vec<&str> = query
                .split('&')
                .filter(|pair| {
                    let key = pair.split('=').next().unwrap_or("");
                    !transform.strip_query_params.iter().any(|s| s == key)
                })
                .collect();
            let new_uri = if remaining.is_empty() {
                path.to_string()
            } else {
                format!("{}?{}", path, remaining.join("&"))
            };
            crate::service::replace_uri_path_and_query(request, &new_uri);
        }
    }
    super::identity::write_user_identity_req(request, user_identity);
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::RequestTransform;

    #[test]
    fn test_request_transform_add_headers() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let transform = RequestTransform {
            add_headers: vec![("X-Api-Version".to_string(), "2".to_string())],
            ..Default::default()
        };
        apply_request_transform(&mut req, &transform, None);
        assert_eq!(
            req.headers.get("X-Api-Version").unwrap().to_str().unwrap(),
            "2"
        );
    }

    #[test]
    fn test_request_transform_remove_headers() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let _ = req.insert_header("X-Internal-Token", "secret");
        let transform = RequestTransform {
            remove_headers: vec!["X-Internal-Token".to_string()],
            ..Default::default()
        };
        apply_request_transform(&mut req, &transform, None);
        assert!(req.headers.get("X-Internal-Token").is_none());
    }

    #[test]
    fn test_request_transform_path_prefix() {
        let mut req = RequestHeader::build(http::Method::GET, b"/users", None).unwrap();
        let transform = RequestTransform {
            path_prefix: Some("/api/v2".to_string()),
            ..Default::default()
        };
        apply_request_transform(&mut req, &transform, None);
        assert_eq!(req.uri.path(), "/api/v2/users");
    }

    #[test]
    fn test_request_transform_strip_query() {
        let mut req =
            RequestHeader::build(http::Method::GET, b"/search?q=rust&tracking=123", None).unwrap();
        let transform = RequestTransform {
            strip_query_params: vec!["tracking".to_string()],
            ..Default::default()
        };
        apply_request_transform(&mut req, &transform, None);
        assert_eq!(req.uri.query(), Some("q=rust"));
    }

    #[test]
    fn test_user_identity_headers() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let identity = UserIdentity {
            sub: "user-123".to_string(),
            email: Some("test@example.com".to_string()),
            roles: vec!["admin".to_string(), "user".to_string()],
            raw_claims: serde_json::json!({}),
        };
        apply_request_transform(&mut req, &RequestTransform::default(), Some(&identity));
        assert_eq!(
            req.headers.get("X-User-Id").unwrap().to_str().unwrap(),
            "user-123"
        );
        assert_eq!(
            req.headers.get("X-User-Email").unwrap().to_str().unwrap(),
            "test@example.com"
        );
        assert_eq!(
            req.headers.get("X-User-Roles").unwrap().to_str().unwrap(),
            "admin,user"
        );
    }

    #[test]
    fn route_transform_cannot_override_authenticated_identity() {
        let mut req = RequestHeader::build(http::Method::GET, b"/", None).unwrap();
        let transform = RequestTransform {
            add_headers: vec![
                ("X-User-Roles".into(), "admin".into()),
                ("X-Source-App".into(), "forged-app".into()),
            ],
            remove_headers: vec!["X-User-Id".into()],
            ..Default::default()
        };
        let identity = UserIdentity {
            sub: "verified-user".into(),
            email: None,
            roles: vec![],
            raw_claims: serde_json::json!({}),
        };
        apply_request_transform(&mut req, &transform, Some(&identity));
        assert_eq!(req.headers["x-user-id"], "verified-user");
        assert!(!req.headers.contains_key("x-user-roles"));
        assert!(!req.headers.contains_key("x-source-app"));
    }

    #[test]
    fn h2_transform_preserves_scheme_authority_and_never_removes_host() {
        let mut req =
            RequestHeader::build(http::Method::GET, b"/users?q=rust&drop=1", None).unwrap();
        req.set_version(http::Version::HTTP_2);
        req.set_uri(
            "https://hub.example.com:8443/users?q=rust&drop=1"
                .parse()
                .unwrap(),
        );
        let _ = req.insert_header("Host", "hub.example.com:8443");

        let transform = RequestTransform {
            remove_headers: vec!["Host".into(), "X-Drop".into()],
            path_prefix: Some("/api/v2".into()),
            strip_query_params: vec!["drop".into()],
            ..Default::default()
        };
        let _ = req.insert_header("X-Drop", "bye");
        apply_request_transform(&mut req, &transform, None);

        assert_eq!(req.uri.scheme_str(), Some("https"));
        assert_eq!(
            req.uri.authority().map(|a| a.as_str()),
            Some("hub.example.com:8443")
        );
        assert_eq!(
            req.uri.path_and_query().map(|pq| pq.as_str()),
            Some("/api/v2/users?q=rust")
        );
        assert_eq!(req.headers["host"], "hub.example.com:8443");
        assert!(!req.headers.contains_key("x-drop"));
    }
}
