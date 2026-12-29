use super::*;

fn test_connect_info(
    gateway: &InternalGateway,
    peer: SocketAddr,
) -> ConnectInfo<GatewayConnectInfo> {
    ConnectInfo(GatewayConnectInfo {
        peer,
        snapshot: gateway
            .namespace_map
            .as_ref()
            .and_then(|map| map.snapshot_connection(peer)),
    })
}
use axum::body::Body;
use http::HeaderValue;
use hyper::service::service_fn;
use jsonwebtoken::{DecodingKey, EncodingKey};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use tokio::net::TcpListener;

#[tokio::test]
async fn accept_captures_connection_proof_once() {
    let map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());
    map.register_tid(
        42,
        ebpf_monitor::common::TidIdentity::new("default", "caller:v1"),
    )
    .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = listener.local_addr().unwrap();
    let mut listener = IdentityListener {
        listener,
        namespace_map: Some(map.clone()),
    };
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = socket.local_addr().unwrap();
    map.bind_port(peer.port(), 42);
    let _client = socket.connect(target).await.unwrap();
    let (_server, captured) = axum::serve::Listener::accept(&mut listener).await;
    assert_eq!(captured.peer, peer);
    let proof = captured.snapshot.as_ref().unwrap();
    assert!(map.resolve_connection(proof).is_some());
    map.bind_port(peer.port(), 42);
    assert!(map.resolve_connection(proof).is_none());

    let client = tokio::net::TcpStream::connect(target).await.unwrap();
    let (_server, absent) = axum::serve::Listener::accept(&mut listener).await;
    assert!(absent.snapshot.is_none());
    map.bind_port(client.local_addr().unwrap().port(), 42);
    assert!(
        absent.snapshot.is_none(),
        "late binding must not change accepted proof"
    );
}

#[tokio::test]
async fn handler_rejects_retired_connection_even_if_port_is_rebound() {
    let (gw, _) = setup_gateway_with(
        Arc::new(proxy::gateway::Gateway::new(None)),
        supervisor::network::RegisteredEndpoint {
            addr: "127.0.0.1:9".parse().unwrap(),
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;
    let connection = test_connect_info(&gw, "127.0.0.1:54321".parse().unwrap());
    assert!(connection.0.snapshot.is_some());
    gw.namespace_map.as_ref().unwrap().bind_port(54321, 42);
    let request = Request::builder()
        .uri("/")
        .header("host", "target.default.internal")
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        proxy_handler(State(gw), connection, request)
            .await
            .unwrap_err(),
        StatusCode::UNAUTHORIZED
    );
}

#[path = "../../proxy/testdata/jwt_test_key.rs"]
mod jwt_test_key;

async fn setup_gateway() -> (Arc<InternalGateway>, common::types::AppId) {
    let registry = Arc::new(supervisor::network::NamespaceRegistry::default());
    let app_id = common::types::AppId::new_namespaced("default", "target", "v1");

    registry
        .register(
            &app_id,
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10101),
        )
        .await;

    let gw = Arc::new(InternalGateway::new(
        registry,
        Arc::new(proxy::rate_limiter::RateLimiter::new(
            proxy::rate_limiter::RateLimitConfig::default(),
        )),
        Arc::new(proxy::gateway::circuit_breaker::CircuitBreakerManager::new()),
        Arc::new(proxy::gateway::Gateway::new(None)),
    ));

    (gw, app_id)
}

async fn setup_gateway_with(
    gateway_config: Arc<proxy::gateway::Gateway>,
    endpoint: supervisor::network::RegisteredEndpoint,
) -> (Arc<InternalGateway>, common::types::AppId) {
    let registry = Arc::new(supervisor::network::NamespaceRegistry::default());
    let app_id = common::types::AppId::new_namespaced("default", "target", "v1");
    let namespace_map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());

    registry.register_endpoint(&app_id, endpoint).await;
    namespace_map
        .register_tid(
            4242,
            ebpf_monitor::common::TidIdentity::new("default", "default/caller:v1"),
        )
        .unwrap();
    namespace_map.bind_port(54321, 4242);

    let gw = Arc::new(
        InternalGateway::new(
            registry,
            Arc::new(proxy::rate_limiter::RateLimiter::new(
                proxy::rate_limiter::RateLimitConfig::default(),
            )),
            Arc::new(proxy::gateway::circuit_breaker::CircuitBreakerManager::new()),
            gateway_config,
        )
        .with_namespace_map(namespace_map)
        .with_ebpf_active(true),
    );

    (gw, app_id)
}

async fn test_gateway_with_provider() -> (Arc<proxy::gateway::Gateway>, String, String) {
    let jwt_test_key::GeneratedRsaKey {
        encoding_key,
        modulus,
        exponent,
    } = jwt_test_key::generate_rsa_key();

    let provider = Arc::new(proxy::gateway::oidc::OidcProvider::new(
        common::types::OidcConfig {
            issuer_url: "https://test-issuer.example.com".to_string(),
            audience: "test-audience".to_string(),
            jwks_url: None,
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        },
    ));

    provider
        .inject_jwks_key(
            "test-key-1".to_string(),
            DecodingKey::from_rsa_components(&modulus, &exponent).unwrap(),
        )
        .await;

    let gateway = Arc::new(proxy::gateway::Gateway::new(Some(provider)));

    let with_scope = create_test_jwt(
        &serde_json::json!({
            "sub": "user-123",
            "iss": "https://test-issuer.example.com",
            "aud": "test-audience",
            "exp": (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).as_second(),
            "iat": jiff::Timestamp::now().as_second(),
            "realm_access": { "roles": ["admin"] },
            "scope": "admin:users read:users",
        }),
        "test-key-1",
        &encoding_key,
    );

    let missing_scope = create_test_jwt(
        &serde_json::json!({
            "sub": "user-123",
            "iss": "https://test-issuer.example.com",
            "aud": "test-audience",
            "exp": (jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)).as_second(),
            "iat": jiff::Timestamp::now().as_second(),
            "realm_access": { "roles": ["admin"] },
            "scope": "read:users",
        }),
        "test-key-1",
        &encoding_key,
    );

    (gateway, with_scope, missing_scope)
}

fn create_test_jwt(claims: &serde_json::Value, kid: &str, encoding_key: &EncodingKey) -> String {
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.to_string());
    jsonwebtoken::encode(&header, claims, encoding_key).unwrap()
}

async fn spawn_h2c_test_server() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let io = TokioIo::new(stream);
        let service = service_fn(|req: Request<Incoming>| async move {
            assert_eq!(
                req.headers()
                    .get("x-user-id")
                    .and_then(|value| value.to_str().ok()),
                Some("user-123")
            );
            assert_eq!(req.headers()["x-source-app"], "default/caller:v1");
            assert_eq!(req.headers()["x-source-namespace"], "default");
            assert_eq!(req.headers()["x-user-roles"], "admin");
            assert_eq!(req.headers().get_all("x-user-id").iter().count(), 1);
            assert!(!req.headers().contains_key("x-user-email"));
            assert!(!req.headers().contains_key("x-user-custom"));
            Ok::<_, std::convert::Infallible>(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(axum::body::Body::from("ok"))
                    .unwrap(),
            )
        });

        hyper::server::conn::http2::Builder::new(TokioExecutor::new())
            .serve_connection(io, service)
            .await
            .unwrap();
    });

    addr
}

async fn spawn_h1_test_server(max_requests: usize) -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        for _ in 0..max_requests {
            let (stream, _) = listener.accept().await.unwrap();
            let io = TokioIo::new(stream);
            let service = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, std::convert::Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(axum::body::Body::from("ok"))
                        .unwrap(),
                )
            });

            tokio::spawn(async move {
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, service)
                    .await
                    .unwrap();
            });
        }
    });

    addr
}

#[test]
fn test_parse_internal_host() {
    assert_eq!(
        parse_internal_host("echo-service.default.internal"),
        Some(("echo-service", "default"))
    );
    assert_eq!(
        parse_internal_host("api.production.internal"),
        Some(("api", "production"))
    );
    assert_eq!(
        parse_internal_host("bare-app.internal"),
        Some(("bare-app", "default"))
    );
    assert_eq!(parse_internal_host("invalid"), None);
    assert_eq!(
        parse_internal_host("api.internal.internal"),
        Some(("api", "internal"))
    );
    for invalid in [
        ".internal",
        "api..internal",
        "api.default.internal:text",
        "api.default.internal:65536",
    ] {
        assert_eq!(parse_internal_host(invalid), None);
    }

    // With port number
    assert_eq!(
        parse_internal_host("echo-service.default.internal:9080"),
        Some(("echo-service", "default"))
    );
    assert_eq!(
        parse_internal_host("api.production.internal:9082"),
        Some(("api", "production"))
    );

    // App names with dots
    assert_eq!(
        parse_internal_host("my.api-service.production.internal"),
        Some(("my.api-service", "production"))
    );
    assert_eq!(
        parse_internal_host("a.b.c.staging.internal:9080"),
        Some(("a.b.c", "staging"))
    );
}

#[tokio::test]
async fn test_internal_gateway_creation() {
    let (gw, _app_id) = setup_gateway().await;
    assert!(!gw.circuit_breaker.is_circuit_open("test"));
}

#[test]
fn test_strip_internal_identity_headers_removes_forged_values() {
    let mut headers = HeaderMap::new();
    headers.insert("x-namespace", HeaderValue::from_static("forged"));
    headers.insert("x-source-app", HeaderValue::from_static("evil-app"));
    headers.insert("x-source-tid", HeaderValue::from_static("999"));
    headers.insert("host", HeaderValue::from_static("target.default.internal"));

    strip_internal_identity_headers(&mut headers);

    assert!(headers.get("x-namespace").is_none());
    assert!(headers.get("x-source-app").is_none());
    assert!(headers.get("x-source-tid").is_none());
    assert_eq!(
        headers.get("host").and_then(|v| v.to_str().ok()),
        Some("target.default.internal")
    );
}

#[tokio::test]
async fn test_proxy_handler_rejects_forged_internal_identity_headers() {
    let (base_gw, _app_id) = setup_gateway().await;
    let namespace_map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());
    namespace_map
        .register_tid(
            4242,
            ebpf_monitor::common::TidIdentity::new("staging", "caller:v1"),
        )
        .unwrap();
    namespace_map.bind_port(54321, 4242);

    let gw = Arc::new(
        InternalGateway::new(
            base_gw.registry.clone(),
            base_gw.rate_limiter.clone(),
            base_gw.circuit_breaker.clone(),
            base_gw.gateway_config.clone(),
        )
        .with_namespace_map(namespace_map)
        .with_ebpf_active(true),
    );

    let req = Request::builder()
        .method("GET")
        .uri("/health")
        .header("host", "target.default.internal")
        .header("x-namespace", "default")
        .header("x-source-app", "forged:v1")
        .header("x-source-tid", "99999")
        .body(Body::empty())
        .unwrap();

    let result = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await;

    assert_eq!(result.unwrap_err(), StatusCode::FORBIDDEN);
}

#[test]
fn test_endpoint_auth_policy_inherits_route_default() {
    assert_eq!(
        endpoint_auth_policy(
            &common::types::AuthPolicy::Authenticated,
            &common::types::EndpointAuth::Inherit,
        ),
        Some(common::types::AuthPolicy::Authenticated)
    );
}

#[tokio::test]
async fn test_internal_gateway_rejects_missing_bearer_token_for_route_auth() {
    let gateway = Arc::new(proxy::gateway::Gateway::new(None));
    gateway
        .set_route_config(
            "default/target:v1",
            common::types::GatewayRouteConfig {
                auth: common::types::AuthPolicy::Authenticated,
                ..Default::default()
            },
        )
        .await;

    let (gw, _app_id) = setup_gateway_with(
        gateway,
        supervisor::network::RegisteredEndpoint {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10101),
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;

    let req = Request::builder()
        .method("GET")
        .uri("/users")
        .header("host", "target.default.internal")
        .body(Body::empty())
        .unwrap();

    let result = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await;

    assert_eq!(result.unwrap_err(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn test_internal_gateway_enforces_endpoint_scopes() {
    let (gateway, _good_token, missing_scope_token) = test_gateway_with_provider().await;
    gateway
        .set_route_config(
            "default/target:v1",
            common::types::GatewayRouteConfig {
                endpoints: vec![common::types::EndpointRule {
                    path: "/api/admin".to_string(),
                    methods: vec!["POST".to_string()],
                    auth: common::types::EndpointAuth::Roles {
                        allowed_roles: vec!["admin".to_string()],
                        client_id: None,
                    },
                    required_scopes: vec!["admin:users".to_string()],
                    rate_limit: None,
                    mtls: None,
                }],
                ..Default::default()
            },
        )
        .await;

    let (gw, _app_id) = setup_gateway_with(
        gateway,
        supervisor::network::RegisteredEndpoint {
            addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 10101),
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;

    let req = Request::builder()
        .method("POST")
        .uri("/api/admin")
        .header("host", "target.default.internal")
        .header("authorization", format!("Bearer {missing_scope_token}"))
        .body(Body::empty())
        .unwrap();

    let result = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await;

    assert_eq!(result.unwrap_err(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_internal_gateway_forwards_h2c_with_identity_headers() {
    let upstream_addr = spawn_h2c_test_server().await;
    let (gateway, good_token, _missing_scope_token) = test_gateway_with_provider().await;
    gateway
        .set_route_config(
            "default/target:v1",
            common::types::GatewayRouteConfig {
                allowed_callers: Some(vec!["default/caller:v1".into()]),
                auth: common::types::AuthPolicy::Authenticated,
                ..Default::default()
            },
        )
        .await;

    let (gw, _app_id) = setup_gateway_with(
        gateway,
        supervisor::network::RegisteredEndpoint {
            addr: upstream_addr,
            h2c: true,
            request_timeout_ms: None,
        },
    )
    .await;

    assert_eq!(
        endpoint_auth_policy(
            &common::types::AuthPolicy::Authenticated,
            &common::types::EndpointAuth::ApiKey,
        ),
        None
    );

    let req = Request::builder()
        .method("GET")
        .uri("/grpc")
        .header("host", "target.default.internal")
        .header("X-User-Id", "forged")
        .header("x-user-id", "duplicate")
        .header("X-User-Email", "forged@example.com")
        .header("X-User-Custom", "forged")
        .header("X-Source-App", "forged")
        .header("X-Source-Namespace", "forged")
        .header("authorization", format!("Bearer {good_token}"))
        .body(Body::empty())
        .unwrap();

    let resp = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await
    .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(&body[..], b"ok");
}

#[tokio::test]
async fn mesh_caller_allowlist_cannot_be_forged_or_bypassed_by_target_version() {
    for version in ["v1", "v2"] {
        for callers in [vec![], vec!["default/trusted:v1".to_string()]] {
            let gateway = Arc::new(proxy::gateway::Gateway::new(None));
            let endpoint = supervisor::network::RegisteredEndpoint {
                addr: "127.0.0.1:9".parse().unwrap(),
                h2c: false,
                request_timeout_ms: None,
            };
            let (gw, original) = setup_gateway_with(gateway.clone(), endpoint).await;
            if version != "v1" {
                gw.registry.deregister(&original, &endpoint.addr).await;
                gw.registry
                    .register_endpoint(
                        &common::types::AppId::new_namespaced("default", "target", version),
                        endpoint,
                    )
                    .await;
            }
            gateway
                .set_route_config(
                    &format!("default/target:{version}"),
                    common::types::GatewayRouteConfig {
                        allowed_callers: Some(callers),
                        ..Default::default()
                    },
                )
                .await;
            let request = Request::builder()
                .uri("/")
                .header("host", "target.default.internal")
                .header("x-source-app", "default/trusted:v1")
                .header("X-Source-App", "default/trusted:v1")
                .body(Body::empty())
                .unwrap();
            let result = proxy_handler(
                State(gw.clone()),
                test_connect_info(&gw, "127.0.0.1:54321".parse().unwrap()),
                request,
            )
            .await;
            assert_eq!(
                result.unwrap_err(),
                StatusCode::FORBIDDEN,
                "target revision {version}"
            );
        }
    }
}

#[tokio::test]
async fn denied_caller_does_not_trigger_cold_start() {
    let (base, _) = setup_gateway().await;
    base.gateway_config
        .set_route_config(
            "default/cold:v3",
            common::types::GatewayRouteConfig {
                allowed_callers: Some(vec!["default/trusted:v1".into()]),
                ..Default::default()
            },
        )
        .await;
    let map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());
    map.register_tid(
        42,
        ebpf_monitor::common::TidIdentity::new("default", "default/untrusted:v1"),
    )
    .unwrap();
    map.bind_port(54321, 42);
    let gateway = InternalGateway::new(
        base.registry.clone(),
        base.rate_limiter.clone(),
        base.circuit_breaker.clone(),
        base.gateway_config.clone(),
    )
    .with_namespace_map(map)
    .with_ebpf_active(true)
    .with_cold_start(Arc::new(|_| {
        Box::pin(async { panic!("denied caller must not cold start the target") })
    }));
    let request = Request::builder()
        .uri("/")
        .header("host", "cold.default.internal")
        .body(Body::empty())
        .unwrap();
    let connection = test_connect_info(&gateway, "127.0.0.1:54321".parse().unwrap());
    let result = proxy_handler(State(Arc::new(gateway)), connection, request).await;
    assert_eq!(result.unwrap_err(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn stale_endpoint_owner_in_another_namespace_fails_closed() {
    let endpoint = supervisor::network::RegisteredEndpoint {
        addr: "127.0.0.1:9".parse().unwrap(),
        h2c: false,
        request_timeout_ms: None,
    };
    let (gateway, _) =
        setup_gateway_with(Arc::new(proxy::gateway::Gateway::new(None)), endpoint).await;
    // The selected address remains under the old name, while ownership has
    // changed. Do not authorize against the replacement's unrelated policy.
    gateway
        .registry
        .register_endpoint(
            &common::types::AppId::new_namespaced("other", "replacement", "v2"),
            endpoint,
        )
        .await;
    let request = Request::builder()
        .uri("/")
        .header("host", "target.default.internal")
        .body(Body::empty())
        .unwrap();
    let result = proxy_handler(
        State(gateway.clone()),
        test_connect_info(&gateway, "127.0.0.1:54321".parse().unwrap()),
        request,
    )
    .await;
    assert_eq!(result.unwrap_err(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn test_internal_gateway_rejects_oversized_request_body_from_content_length() {
    let (gw, _app_id) = setup_gateway().await;
    let namespace_map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());
    namespace_map
        .register_tid(
            4242,
            ebpf_monitor::common::TidIdentity::new("default", "caller:v1"),
        )
        .unwrap();
    namespace_map.bind_port(54321, 4242);
    let gw = Arc::new(
        InternalGateway::new(
            gw.registry.clone(),
            gw.rate_limiter.clone(),
            gw.circuit_breaker.clone(),
            gw.gateway_config.clone(),
        )
        .with_namespace_map(namespace_map)
        .with_ebpf_active(true)
        .with_max_body_size_bytes(16),
    );

    let req = Request::builder()
        .method("POST")
        .uri("/upload")
        .header("host", "target.default.internal")
        .header("content-length", "32")
        .body(Body::empty())
        .unwrap();

    let result = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await;

    assert_eq!(result.unwrap_err(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn test_internal_gateway_enforces_endpoint_rate_limit() {
    let upstream_addr = spawn_h1_test_server(2).await;
    let gateway = Arc::new(proxy::gateway::Gateway::new(None));
    gateway
        .set_route_config(
            "default/target:v1",
            common::types::GatewayRouteConfig {
                endpoints: vec![common::types::EndpointRule {
                    path: "/echo".to_string(),
                    methods: vec!["GET".to_string()],
                    auth: common::types::EndpointAuth::None,
                    required_scopes: vec![],
                    rate_limit: Some(common::types::RouteRateLimit {
                        requests_per_second: 1,
                        burst_capacity: 1,
                        distributed: false,
                    }),
                    mtls: None,
                }],
                ..Default::default()
            },
        )
        .await;

    let (gw, _app_id) = setup_gateway_with(
        gateway,
        supervisor::network::RegisteredEndpoint {
            addr: upstream_addr,
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;

    let req1 = Request::builder()
        .method("GET")
        .uri("/echo")
        .header("host", "target.default.internal")
        .body(Body::empty())
        .unwrap();
    let resp1 = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req1,
    )
    .await
    .unwrap();
    assert_eq!(resp1.status(), StatusCode::OK);

    let req2 = Request::builder()
        .method("GET")
        .uri("/echo")
        .header("host", "target.default.internal")
        .body(Body::empty())
        .unwrap();
    let resp2 = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req2,
    )
    .await;

    assert_eq!(resp2.unwrap_err(), StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn anonymous_mesh_request_has_only_kernel_derived_caller_identity() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        hyper::server::conn::http1::Builder::new()
            .serve_connection(
                TokioIo::new(stream),
                service_fn(|req: Request<Incoming>| async move {
                    assert_eq!(req.headers()["x-source-app"], "default/caller:v1");
                    assert_eq!(req.headers()["x-source-namespace"], "default");
                    assert_eq!(req.headers().get_all("x-source-app").iter().count(), 1);
                    for name in [
                        "x-user-id",
                        "x-user-email",
                        "x-user-roles",
                        "x-user-custom",
                        "x-namespace",
                        "x-source-tid",
                    ] {
                        assert!(!req.headers().contains_key(name), "{name}");
                    }
                    Ok::<_, std::convert::Infallible>(Response::new(Body::from("verified")))
                }),
            )
            .await
            .unwrap();
    });
    let (gw, _) = setup_gateway_with(
        Arc::new(proxy::gateway::Gateway::new(None)),
        supervisor::network::RegisteredEndpoint {
            addr,
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;
    let mut req = Request::builder()
        .uri("/")
        .header("host", "target.default.internal")
        .header("connection", "x-source-app, x-namespace")
        .body(Body::empty())
        .unwrap();
    for name in [
        "X-User-Id",
        "X-User-Email",
        "X-User-Roles",
        "X-User-Custom",
        "X-Source-App",
        "X-Source-Namespace",
        "X-Namespace",
        "X-Source-Tid",
    ] {
        let name = http::HeaderName::from_bytes(name.as_bytes()).unwrap();
        req.headers_mut()
            .append(name.clone(), HeaderValue::from_static("forged"));
        req.headers_mut()
            .append(name, HeaderValue::from_static("duplicate"));
    }
    let resp = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        req,
    )
    .await
    .unwrap();
    let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
    assert_eq!(&body[..], b"verified");
    server.abort();
}

#[tokio::test]
async fn internal_gateway_strips_forged_client_cert_and_injects_workload_mtls_when_enabled() {
    for forward_workload_mtls in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_headers = Arc::new(tokio::sync::Mutex::new(HeaderMap::new()));
        let seen_headers_server = seen_headers.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(move |req: Request<Incoming>| {
                        let seen = seen_headers_server.clone();
                        async move {
                            *seen.lock().await = req.headers().clone();
                            Ok::<_, std::convert::Infallible>(Response::new(Body::from("ok")))
                        }
                    }),
                )
                .await
                .unwrap();
        });

        let gateway_cfg = Arc::new(proxy::gateway::Gateway::new(None));
        gateway_cfg
            .set_route_config(
                "default/target:v1",
                common::types::GatewayRouteConfig {
                    forward_workload_mtls,
                    ..Default::default()
                },
            )
            .await;

        let (gw, _) = setup_gateway_with(
            gateway_cfg,
            supervisor::network::RegisteredEndpoint {
                addr,
                h2c: false,
                request_timeout_ms: None,
            },
        )
        .await;

        let req = Request::builder()
            .uri("/v1/secrets")
            .header("host", "target.default.internal")
            .header("Client-Cert", ":Zm9yZ2VkLWNlcnQ=:")
            .header("Client-Cert-Chain", ":Zm9yZ2VkLWNoYWlu:")
            .header("X-Ssl-Client-Verify", "SUCCESS")
            .body(Body::empty())
            .unwrap();

        let resp = proxy_handler(
            State(gw.clone()),
            test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
            req,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();

        let received = seen_headers.lock().await.clone();
        assert!(!received.contains_key("client-cert-chain"));

        if !forward_workload_mtls {
            assert!(
                !received.contains_key("client-cert"),
                "forged Client-Cert must be stripped when forward_workload_mtls is false"
            );
            assert!(
                !received.contains_key("x-ssl-client-verify"),
                "forged X-Ssl-Client-Verify must be stripped when forward_workload_mtls is false"
            );
        } else {
            let expected = gw
                .workload_identity()
                .cert_for_app("default/caller:v1")
                .unwrap();
            let got_cert = received["client-cert"].to_str().unwrap();
            assert_eq!(got_cert, expected.rfc9440_header);
            assert_ne!(got_cert, ":Zm9yZ2VkLWNlcnQ=:");
            assert_eq!(received["x-ssl-client-verify"], "SUCCESS");
            let der = proxy::tls::parse_rfc9440_client_cert(got_cert).unwrap();
            assert_eq!(proxy::tls::compute_x5t_s256(&der), expected.x5t_s256);
        }
        server.abort();
    }
}

#[tokio::test]
async fn internal_gateway_enforces_rfc8705_cnf_x5t_s256_against_caller_workload_cert() {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;

    let upstream_addr = spawn_h1_test_server(1).await;

    // Mint an ES256 signing key (matching OIDC Hub ES256 signing).
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let pub_bytes = kp.public_key().as_ref();
    let x = URL_SAFE_NO_PAD.encode(&pub_bytes[1..33]);
    let y = URL_SAFE_NO_PAD.encode(&pub_bytes[33..65]);

    let oidc = Arc::new(proxy::gateway::oidc::OidcProvider::new(
        common::types::OidcConfig {
            issuer_url: "https://oidc-hub.internal".into(),
            audience: "orders-api".into(),
            jwks_url: None,
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        },
    ));
    oidc.inject_jwks_key_with_algs(
        "oidc-ec-1".into(),
        jsonwebtoken::DecodingKey::from_ec_components(&x, &y).unwrap(),
        vec![jsonwebtoken::Algorithm::ES256],
    )
    .await;

    let gateway_cfg = Arc::new(proxy::gateway::Gateway::new(Some(oidc)));
    gateway_cfg
        .set_route_config(
            "default/target:v1",
            common::types::GatewayRouteConfig {
                auth: common::types::AuthPolicy::Authenticated,
                mtls: common::types::MtlsRequirement::Verified,
                ..Default::default()
            },
        )
        .await;

    let (gw, _) = setup_gateway_with(
        gateway_cfg.clone(),
        supervisor::network::RegisteredEndpoint {
            addr: upstream_addr,
            h2c: false,
            request_timeout_ms: None,
        },
    )
    .await;

    // Bind JWT to default/caller:v1's host-managed X.509 workload certificate thumbprint.
    let caller_cert = gw
        .workload_identity()
        .cert_for_app("default/caller:v1")
        .unwrap();
    let exp = (jiff::Timestamp::now().as_second() + 600) as u64;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
    header.kid = Some("oidc-ec-1".into());
    let bound_jwt = jsonwebtoken::encode(
        &header,
        &serde_json::json!({
            "iss": "https://oidc-hub.internal",
            "aud": "orders-api",
            "sub": caller_cert.spiffe_id,
            "exp": exp,
            "cnf": { "x5t#S256": caller_cert.x5t_s256 }
        }),
        &jsonwebtoken::EncodingKey::from_ec_der(pkcs8.as_ref()),
    )
    .unwrap();

    // 1. Legitimate caller presenting its own certificate-bound JWT -> 200 OK.
    let ok_req = Request::builder()
        .method("GET")
        .uri("/orders")
        .header("host", "target.default.internal")
        .header("authorization", format!("Bearer {bound_jwt}"))
        .body(Body::empty())
        .unwrap();
    let ok_resp = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54321)),
        ok_req,
    )
    .await
    .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);

    // 2. Stolen token replayed by another workload (different eBPF identity) -> 401 Unauthorized.
    let ns_map = gw.namespace_map.as_ref().unwrap();
    ns_map
        .register_tid(
            9999,
            ebpf_monitor::common::TidIdentity::new("default", "default/thief:v1"),
        )
        .unwrap();
    ns_map.bind_port(54322, 9999);
    let replay_req = Request::builder()
        .method("GET")
        .uri("/orders")
        .header("host", "target.default.internal")
        .header("authorization", format!("Bearer {bound_jwt}"))
        .body(Body::empty())
        .unwrap();
    let replay_err = proxy_handler(
        State(gw.clone()),
        test_connect_info(&gw, SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 54322)),
        replay_req,
    )
    .await
    .unwrap_err();
    assert_eq!(replay_err, StatusCode::UNAUTHORIZED);

    // 3. Stolen token replayed on Edge without mTLS client cert -> 401 Unauthorized.
    let mut edge_headers = HeaderMap::new();
    edge_headers.insert(
        http::header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {bound_jwt}")).unwrap(),
    );
    assert!(gateway_cfg
        .authenticate_header_map_with_policy(
            &edge_headers,
            &common::types::AuthPolicy::Authenticated,
        )
        .await
        .is_err());
}

#[test]
fn h2c_header_sanitization_strips_hop_by_hop_and_preserves_identity_and_te_trailers() {
    let mut headers = HeaderMap::new();
    headers.insert(
        "connection",
        HeaderValue::from_static("keep-alive, x-source-app"),
    );
    headers.insert("keep-alive", HeaderValue::from_static("timeout=5"));
    headers.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
    headers.insert("transfer-encoding", HeaderValue::from_static("chunked"));
    headers.insert("upgrade", HeaderValue::from_static("h2c"));
    headers.insert("te", HeaderValue::from_static("gzip"));
    headers.insert(
        "x-source-app",
        HeaderValue::from_static("default/caller:v1"),
    );
    headers.insert("client-cert", HeaderValue::from_static(":AQID:"));

    sanitize_h2c_request_headers(&mut headers);

    for stripped in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        assert!(
            !headers.contains_key(stripped),
            "{stripped} must be stripped for h2c"
        );
    }
    assert_eq!(headers["x-source-app"], "default/caller:v1");
    assert_eq!(headers["client-cert"], ":AQID:");

    // RFC 9113 §8.2.2: `te: trailers` is explicitly permitted in HTTP/2.
    headers.insert("te", HeaderValue::from_static("trailers"));
    sanitize_h2c_request_headers(&mut headers);
    assert_eq!(headers["te"], "trailers");
}
