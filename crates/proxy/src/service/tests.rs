use super::*;
use crate::rate_limiter::RateLimiter;
use std::sync::atomic::{AtomicBool, Ordering};

fn admission_proxy(called: Arc<AtomicBool>, fence_during_start: bool) -> WasmProxy {
    let signal = crate::backpressure::BackpressureSignal::new();
    let cold_signal = signal.clone();
    WasmProxy {
        router: Arc::new(HostRouter::default()),
        upstream: Arc::new(UpstreamRegistry::default()),
        rate_limiter: Arc::new(RateLimiter::new(Default::default())),
        backpressure: signal,
        node_table: Arc::new(NodeLoadTable::default()),
        local_node_id: "admission-test".into(),
        metrics: None,
        gateway: Arc::new(Gateway::new(None)),
        cold_start: Arc::new(move |_| {
            let called = called.clone();
            let signal = cold_signal.clone();
            Box::pin(async move {
                called.store(true, Ordering::SeqCst);
                if fence_during_start {
                    signal.set_operator_cordoned(true);
                }
                None
            })
        }),
        max_body_size_bytes: DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: crate::tls::MtlsForwardingPolicy::default(),
        timeouts: crate::config::ProxyTimeouts::default(),
        trusted_proxies: Vec::new(),
    }
}

#[tokio::test]
async fn cordon_preserves_warm_upstream_but_blocks_cold_admission() {
    let called = Arc::new(AtomicBool::new(false));
    let proxy = admission_proxy(called.clone(), false);
    proxy.backpressure.set_operator_cordoned(true);
    let app = AppId("agents/probe:v1".into());
    assert_eq!(
        proxy.select_upstream(&app).await.unwrap_err(),
        upstream_selection::SelectionError::AdmissionFenced
    );
    assert!(!called.load(Ordering::SeqCst));
    let endpoint = crate::upstream::UpstreamEndpoint {
        addr: "127.0.0.1:18001".parse().unwrap(),
        h2c: false,
    };
    proxy.upstream.add(&app, endpoint).await;
    assert_eq!(proxy.select_upstream(&app).await.unwrap(), endpoint);
    assert!(!called.load(Ordering::SeqCst));
}

#[tokio::test]
async fn unknown_cold_failure_and_concurrent_cordon_remain_distinct() {
    let app = AppId("agents/probe:v1".into());
    let called = Arc::new(AtomicBool::new(false));
    let proxy = admission_proxy(called.clone(), false);
    assert_eq!(
        proxy.select_upstream(&app).await.unwrap_err(),
        upstream_selection::SelectionError::NoUpstream
    );
    assert!(called.load(Ordering::SeqCst));
    let proxy = admission_proxy(Arc::new(AtomicBool::new(false)), true);
    assert_eq!(
        proxy.select_upstream(&app).await.unwrap_err(),
        upstream_selection::SelectionError::AdmissionFenced
    );
}

#[test]
fn strip_uri_prefix_handles_path_and_query_independently() {
    let cases = [
        ("/api", "/api/health", None, Some("/health")),
        ("/api", "/api/health", Some("x=1"), Some("/health?x=1")),
        (
            "/api",
            "/api/health",
            Some("x=1&y=2"),
            Some("/health?x=1&y=2"),
        ),
        ("/api", "/api", None, Some("")),
        ("/api", "/api", Some("x=1"), Some("?x=1")),
        ("/api", "/other", Some("x=1"), None),
    ];

    for (prefix, path, query, expected) in cases {
        let actual = strip_uri_prefix(path, query, prefix);
        assert_eq!(actual.as_deref(), expected);
    }
}

#[tokio::test]
async fn test_unknown_host_returns_502_behavior() {
    let router = Arc::new(HostRouter::default());
    let resolved = router.resolve("unknown.com", "/").await;
    assert!(
        resolved.is_none(),
        "Unknown host should not resolve, leading to 502"
    );
}

#[test]
fn test_canonical_host_strips_port_suffix() {
    assert_eq!(canonical_host("wasi-grpc.local:8380"), "wasi-grpc.local");
    assert_eq!(canonical_host("example.com"), "example.com");
    assert_eq!(canonical_host("[::1]:8443"), "::1");
}

#[test]
fn test_extract_request_host_prefers_host_header_value() {
    use pingora::http::RequestHeader;

    let mut req = RequestHeader::build("GET", b"/", None).unwrap();
    req.insert_header("host", "wasi-grpc.local:8380").unwrap();
    assert_eq!(
        canonical_host(
            req.headers
                .get("host")
                .and_then(|v| v.to_str().ok())
                .unwrap()
        ),
        "wasi-grpc.local"
    );
}

#[test]
fn untrusted_platform_identity_and_trace_headers_are_removed() {
    use pingora::http::RequestHeader;

    let mut request = RequestHeader::build("GET", b"/", None).unwrap();
    for (name, value) in [
        ("x-app-id", "attacker-app"),
        ("x-source-app", "attacker-source"),
        ("x-source-namespace", "attacker-namespace"),
        ("x-user-id", "attacker-user"),
        ("x-user-email", "attacker@example.com"),
        ("x-user-roles", "admin"),
        ("x-user-custom", "attacker-extension"),
        ("x-trace-id", "attacker-trace"),
        (
            "traceparent",
            "00-11111111111111111111111111111111-2222222222222222-01",
        ),
        ("tracestate", "vendor=attacker"),
        ("authorization", "Bearer must-remain-forwardable"),
        ("cookie", "session=must-remain-forwardable"),
    ] {
        request.insert_header(name, value).unwrap();
    }

    super::forwarding::remove_untrusted_platform_headers(&mut request);

    for name in [
        "x-app-id",
        "x-trace-id",
        "traceparent",
        "tracestate",
        "x-source-app",
        "x-source-namespace",
        "x-user-id",
        "x-user-email",
        "x-user-roles",
        "x-user-custom",
    ] {
        assert!(
            request.headers.get(name).is_none(),
            "{name} must be removed"
        );
    }
    assert_eq!(
        request.headers.get("authorization").unwrap(),
        "Bearer must-remain-forwardable"
    );
    assert_eq!(
        request.headers.get("cookie").unwrap(),
        "session=must-remain-forwardable"
    );
}

#[tokio::test]
async fn test_wasm_proxy_cold_start() {
    use crate::rate_limiter::RateLimitConfig;

    let router = Arc::new(HostRouter::default());
    let upstream = Arc::new(UpstreamRegistry::default());
    let rate_limiter = Arc::new(RateLimiter::new(RateLimitConfig::default()));

    let cold_start_triggered = Arc::new(AtomicBool::new(false));
    let cold_start_triggered_clone = cold_start_triggered.clone();

    let cold_start = Arc::new(move |_app_id: AppId| {
        let trigger = cold_start_triggered_clone.clone();
        Box::pin(async move {
            trigger.store(true, Ordering::SeqCst);
            Some("127.0.0.1:8080".parse().unwrap())
        }) as futures::future::BoxFuture<'static, Option<std::net::SocketAddr>>
    });

    let proxy = WasmProxy {
        router,
        upstream,
        rate_limiter,
        backpressure: crate::backpressure::BackpressureSignal::new(),
        node_table: Arc::new(crate::node_table::NodeLoadTable::default()),
        local_node_id: "node-0".to_string(),
        metrics: None,
        gateway: Arc::new(Gateway::new(None)),
        cold_start,
        max_body_size_bytes: super::DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: crate::tls::MtlsForwardingPolicy::default(),
        timeouts: crate::config::ProxyTimeouts::default(),
        trusted_proxies: Vec::new(),
    };

    let app_id = AppId("test-app".to_string());

    let addr = proxy.upstream.next(&app_id).await;
    assert!(addr.is_none());

    let result = (proxy.cold_start)(app_id.clone()).await;
    assert!(result.is_some());
    assert!(
        cold_start_triggered.load(Ordering::SeqCst),
        "Cold start should be triggered when the pool is empty"
    );
}

#[tokio::test]
async fn test_select_upstream_prefers_remote_proxy_when_local_node_is_overloaded() {
    use crate::node_table::NodeEntry;
    use crate::rate_limiter::RateLimitConfig;
    use std::time::{SystemTime, UNIX_EPOCH};

    let router = Arc::new(HostRouter::default());
    let upstream = Arc::new(UpstreamRegistry::default());
    let rate_limiter = Arc::new(RateLimiter::new(RateLimitConfig::default()));
    let node_table = Arc::new(crate::node_table::NodeLoadTable::default());
    let cold_start_triggered = Arc::new(AtomicBool::new(false));
    let cold_start_triggered_clone = cold_start_triggered.clone();

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    node_table
        .update(NodeEntry {
            node_id: "node-local".to_string(),
            proxy_address: "127.0.0.1:18080".to_string(),
            fuel_used_percent: 95.0,
            active_instances: 0,
            last_seen: now,
            health_status: common::health::NodeHealthStatus::Healthy,
        })
        .await;
    node_table
        .update(NodeEntry {
            node_id: "node-remote".to_string(),
            proxy_address: "127.0.0.1:28080".to_string(),
            fuel_used_percent: 10.0,
            active_instances: 0,
            last_seen: now,
            health_status: common::health::NodeHealthStatus::Healthy,
        })
        .await;

    let cold_start = Arc::new(move |_app_id: AppId| {
        let trigger = cold_start_triggered_clone.clone();
        Box::pin(async move {
            trigger.store(true, Ordering::SeqCst);
            Some("127.0.0.1:8080".parse().unwrap())
        }) as futures::future::BoxFuture<'static, Option<std::net::SocketAddr>>
    });

    let proxy = WasmProxy {
        router,
        upstream,
        rate_limiter,
        backpressure: crate::backpressure::BackpressureSignal::new(),
        node_table,
        local_node_id: "node-local".to_string(),
        metrics: None,
        gateway: Arc::new(Gateway::new(None)),
        cold_start,
        max_body_size_bytes: super::DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: crate::tls::MtlsForwardingPolicy::default(),
        timeouts: crate::config::ProxyTimeouts::default(),
        trusted_proxies: Vec::new(),
    };

    let app_id = AppId("test-app".to_string());
    let endpoint = proxy.select_upstream(&app_id).await.unwrap();
    assert_eq!(endpoint.addr, "127.0.0.1:28080".parse().unwrap());
    assert!(!endpoint.h2c);
    assert!(
        !cold_start_triggered.load(Ordering::SeqCst),
        "local cold start should not run when an eligible remote node exists"
    );
}

#[test]
fn edge_forwards_verified_identity_without_a_route_transform() {
    use pingora::http::RequestHeader;
    for authenticated in [false, true] {
        let mut ctx = RequestCtx {
            app_id: Some(AppId("target:v1".into())),
            upstream_addr: None,
            start: std::time::Instant::now(),
            strip_prefix: false,
            matched_prefix: None,
            normalized_path: None,
            body_bytes_received: 0,
            body_read_started: None,
            trace_id: None,
            request_span: tracing::Span::none(),
            route_config: Some(crate::gateway::config::GatewayRouteConfig::default()),
            circuit_admission: None,
            circuit_response_status: None,
            user_identity: authenticated.then(|| crate::gateway::oidc::UserIdentity {
                sub: "verified-user".into(),
                email: None,
                roles: vec![],
                raw_claims: serde_json::json!({}),
            }),
            failed_upstreams: Vec::new(),
            steer_hops: 0,
            steered_remote: false,
        };
        let mut request = RequestHeader::build("GET", b"/", None).unwrap();
        for name in ["X-User-Id", "X-User-Email", "X-User-Roles", "X-Source-App"] {
            request.append_header(name, "forged").unwrap();
            request.append_header(name, "duplicate").unwrap();
        }
        super::forwarding::upstream_request_filter(
            &mut request,
            &mut ctx,
            &crate::tls::MtlsForwardingPolicy::default(),
            None,
            None,
        )
        .unwrap();
        assert_eq!(request.headers["x-app-id"], "target:v1");
        assert_eq!(
            request.headers.get_all("x-user-id").iter().count(),
            usize::from(authenticated)
        );
        if authenticated {
            assert_eq!(request.headers["x-user-id"], "verified-user");
        }
        for name in ["x-user-email", "x-user-roles", "x-source-app"] {
            assert!(!request.headers.contains_key(name));
        }
    }
}
