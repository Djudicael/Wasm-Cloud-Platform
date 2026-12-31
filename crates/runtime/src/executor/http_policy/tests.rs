use super::*;
use common::policy::InstancePolicy;
use http_body_util::Empty;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn hooks() -> PolicyHttpHooks {
    PolicyHttpHooks::new(PolicyEnforcer::new(InstancePolicy::default()), None)
}

#[test]
fn per_application_http_budgets_preserve_defaults_and_guest_reductions() {
    let legacy = hooks().with_request_timeout(None).unwrap();
    assert_eq!(legacy.limits.first_byte, Duration::from_secs(30));
    assert_eq!(legacy.limits.total, Duration::from_secs(120));
    let longer = hooks().with_request_timeout(Some(180_000)).unwrap();
    assert_eq!(longer.limits.first_byte, Duration::from_secs(180));
    assert_eq!(longer.limits.total, Duration::from_secs(180));
    assert_eq!(longer.limits.connect, Duration::from_secs(10));
    assert_eq!(longer.limits.between_bytes, Duration::from_secs(30));
    // RequestOptions continues to use min(app ceiling, guest deadline).
    assert_eq!(
        Duration::from_secs(7).min(longer.limits.first_byte),
        Duration::from_secs(7)
    );
    let shorter = hooks().with_request_timeout(Some(1000)).unwrap();
    assert_eq!(shorter.limits.first_byte, Duration::from_secs(1));
    assert_eq!(shorter.limits.total, Duration::from_secs(1));
    assert_eq!(shorter.limits.connect, Duration::from_secs(1));
    assert_eq!(shorter.limits.between_bytes, Duration::from_secs(1));
    assert!(hooks().with_request_timeout(Some(0)).is_err());
    assert!(hooks().with_request_timeout(Some(300001)).is_err());
}

#[tokio::test]
async fn opted_in_request_budget_keeps_the_guest_shorter_first_byte_deadline() {
    let server = spawn_server(OK, Duration::from_millis(100), false).await;
    let mut hooks = hooks().with_request_timeout(Some(180000)).unwrap();
    let options = RequestOptions {
        first_byte_timeout: Some(Duration::from_millis(20)),
        ..Default::default()
    };
    let future = hooks.send_request(
        request(&format!("http://{}/", server.addr)),
        Some(options),
        Box::new(async { Ok(()) }),
    );
    assert!(matches!(
        Pin::from(future).await,
        Err(Error::ConnectionReadTimeout)
    ));
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn store_extended_limits_bound_http_wire_writes_and_raw_connects() {
    use common::types::{AppConfig, AppId, ExtendedLimitsConfig};
    for connections in [0, 1] {
        let server = spawn_server(OK, Duration::ZERO, false).await;
        let mut config = AppConfig::default_for(AppId::new("extended-limits", "v1"));
        config.extended_limits = Some(ExtendedLimitsConfig {
            max_net_egress_bytes: Some(1),
            max_outbound_connections: Some(connections),
            max_open_fds: None,
            max_fs_write_bytes: None,
            max_table_elements: None,
        });
        let mut state =
            super::super::build_store_state(&config, &[], 8080, None, None, None).unwrap();
        let enforcer = state.policy_enforcer.clone();
        // A raw socket reservation competes with HTTP for the same ceiling.
        let raw = enforcer.check_outbound_tcp_connect(server.addr.ip(), server.addr.port());
        assert_eq!(raw.is_ok(), connections == 1);
        assert!(
            send(&mut state.http_hooks, &format!("http://{}/", server.addr))
                .await
                .is_err()
        );
        assert_eq!(enforcer.counters.egress_bytes.load(Ordering::Relaxed), 0);
        if connections == 1 {
            enforcer.record_outbound_disconnect();
            // Once the slot is free, the HTTP request hits the one-byte ceiling.
            assert!(
                send(&mut state.http_hooks, &format!("http://{}/", server.addr))
                    .await
                    .is_err()
            );
            assert_eq!(enforcer.counters.egress_bytes.load(Ordering::Relaxed), 1);
            assert!(
                enforcer
                    .counters
                    .egress_denied_total
                    .load(Ordering::Relaxed)
                    > 0
            );
        }
        assert_eq!(
            enforcer
                .counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            0
        );
        assert!(
            enforcer
                .counters
                .connection_denied_total
                .load(Ordering::Relaxed)
                > 0
        );
    }
}

#[tokio::test]
async fn extended_wire_budget_is_shared_between_request_stores() {
    use common::types::{AppConfig, AppId, ExtendedLimitsConfig};
    let mut config = AppConfig::default_for(AppId::new("shared-limits", "v1"));
    config.extended_limits = Some(ExtendedLimitsConfig {
        max_net_egress_bytes: Some(1),
        max_outbound_connections: Some(1),
        max_open_fds: None,
        max_fs_write_bytes: None,
        max_table_elements: None,
    });
    let counters = Arc::new(crate::policy_tracker::PolicyCounters::new());
    for _ in 0..2 {
        let server = spawn_server(OK, Duration::ZERO, false).await;
        let mut state =
            super::super::build_store_state(&config, &[], 8080, None, Some(counters.clone()), None)
                .unwrap();
        assert!(
            send(&mut state.http_hooks, &format!("http://{}/", server.addr))
                .await
                .is_err()
        );
        assert_eq!(counters.egress_bytes.load(Ordering::Relaxed), 1);
        assert_eq!(
            counters.outbound_connections_active.load(Ordering::Relaxed),
            0
        );
    }
    assert!(counters.egress_denied_total.load(Ordering::Relaxed) >= 2);
}

fn request(uri: &str) -> Request<WasiBody> {
    Request::builder()
        .uri(uri)
        .body(Empty::<Bytes>::new().map_err(Error::from).boxed_unsync())
        .unwrap()
}

async fn send(
    hooks: &mut PolicyHttpHooks,
    uri: &str,
) -> Result<(Response<WasiBody>, IoFuture), Error> {
    Pin::from(hooks.send_request(request(uri), None, Box::new(async { Ok(()) }))).await
}

fn resolve_to(
    hooks: &mut PolicyHttpHooks,
    addresses: Vec<SocketAddr>,
) -> Arc<std::sync::atomic::AtomicUsize> {
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = calls.clone();
    hooks.resolver = Arc::new(move |_, _| {
        count.fetch_add(1, Ordering::Relaxed);
        let addresses = addresses.clone();
        Box::pin(async move { Ok(addresses) })
    });
    calls
}

struct Server {
    addr: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_server(response: &'static [u8], pause: Duration, tls: bool) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream: Box<dyn HttpStream> = if tls {
            let cert = rustls::pki_types::CertificateDer::from(
                include_bytes!("../../../testdata/http-policy-cert.der").to_vec(),
            );
            let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
                include_bytes!("../../../testdata/http-policy-key.der").to_vec(),
            );
            let config = rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap();
            match tokio_rustls::TlsAcceptor::from(Arc::new(config))
                .accept(stream)
                .await
            {
                Ok(stream) => Box::new(stream),
                Err(_) => return,
            }
        } else {
            Box::new(stream)
        };
        let mut headers = Vec::new();
        while !headers.ends_with(b"\r\n\r\n") {
            let mut byte = [0];
            if stream.read_exact(&mut byte).await.is_err() {
                return;
            }
            headers.push(byte[0]);
        }
        if tls {
            let text = String::from_utf8(headers).unwrap();
            assert!(text.to_ascii_lowercase().contains("host: allowed.test:"));
        }
        tokio::time::sleep(pause).await;
        let _ = stream.write_all(response).await;
        // Incomplete bodies remain open so tests exercise real host deadlines.
        if !response.ends_with(b"ok") {
            std::future::pending::<()>().await;
        }
    });
    Server { addr, task }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

async fn collect(response: Response<WasiBody>, io: IoFuture) -> Result<Bytes, Error> {
    let task = tokio::spawn(Pin::from(io));
    let body = tokio::time::timeout(Duration::from_secs(2), response.into_body().collect())
        .await
        .expect("transport must finish within test deadline");
    task.abort();
    let _ = task.await;
    body.map(|body| body.to_bytes())
}

#[tokio::test]
async fn outgoing_http_uses_store_policy_including_ipv4_ipv6_and_mapped_addresses() {
    for target in [
        "http://127.0.0.1:1/",
        "http://[::1]:1/",
        "http://[::ffff:127.0.0.1]:1/",
    ] {
        let mut config =
            common::types::AppConfig::default_for(common::types::AppId::new("restricted", "v1"));
        config.policy = Some(common::policy::PolicyConfig {
            network: Some(common::policy::NetworkPolicyConfig {
                allow_outbound_tcp: Some(false),
                ..Default::default()
            }),
            ..Default::default()
        });
        let mut state =
            super::super::build_store_state(&config, &[], 8080, None, None, None).unwrap();
        use wasmtime_wasi_http::WasiHttpView;
        let future =
            state
                .http()
                .hooks
                .send_request(request(target), None, Box::new(async { Ok(()) }));
        assert!(matches!(
            Pin::from(future).await,
            Err(Error::DestinationIpProhibited)
        ));
        assert_eq!(
            state
                .policy_enforcer
                .counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            0
        );
    }
}

#[tokio::test]
async fn cidr_denials_cover_metadata_ipv6_and_mapped_ipv4() {
    let mut policy = InstancePolicy::default();
    policy.network.denied_cidrs = vec![
        "169.254.0.0/16".into(),
        "127.0.0.0/8".into(),
        "::1/128".into(),
    ];
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    for target in [
        "http://169.254.169.254/",
        "http://127.0.0.1:4222/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
    ] {
        assert!(matches!(
            send(&mut hooks, target).await,
            Err(Error::DestinationIpProhibited)
        ));
    }
}

#[tokio::test]
async fn dns_disabled_does_not_invoke_resolver_but_ip_literals_work() {
    let server = spawn_server(OK, Duration::ZERO, false).await;
    let mut policy = InstancePolicy::default();
    policy.network.allow_dns = false;
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    let calls = resolve_to(&mut hooks, vec![server.addr]);
    assert!(matches!(
        send(&mut hooks, "http://allowed.test/").await,
        Err(Error::HttpRequestDenied)
    ));
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    let (response, io) = send(&mut hooks, &format!("http://{}/", server.addr))
        .await
        .unwrap();
    assert_eq!(collect(response, io).await.unwrap(), "ok");
    assert_eq!(calls.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn resolves_once_and_connects_only_to_allowed_result() {
    let server = spawn_server(OK, Duration::ZERO, false).await;
    let mut policy = InstancePolicy::default();
    policy.network.allowed_cidrs = vec!["127.0.0.1/32".into()];
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    let calls = resolve_to(
        &mut hooks,
        vec!["169.254.169.254:80".parse().unwrap(), server.addr],
    );
    let (response, io) = send(&mut hooks, "http://allowed.test/").await.unwrap();
    assert_eq!(collect(response, io).await.unwrap(), "ok");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        hooks
            .enforcer
            .counters
            .connection_denied_total
            .load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
    assert!(hooks.enforcer.counters.egress_bytes.load(Ordering::Relaxed) > 0);
}

#[tokio::test]
async fn supervisor_denial_and_cancelled_check_release_slots() {
    for pending in [false, true] {
        let check: SocketAddrCheckFn = Arc::new(move |_, _| {
            Box::pin(async move {
                if pending {
                    std::future::pending::<()>().await;
                }
                false
            })
        });
        let mut hooks =
            PolicyHttpHooks::new(PolicyEnforcer::new(InstancePolicy::default()), Some(check));
        hooks.limits.connect = Duration::from_millis(20);
        let error = send(&mut hooks, "http://127.0.0.1:4222/")
            .await
            .err()
            .unwrap();
        if pending {
            assert!(matches!(error, Error::ConnectionTimeout));
        } else {
            assert!(matches!(error, Error::DestinationIpProhibited));
        }
        assert_eq!(
            hooks
                .enforcer
                .counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            0
        );
    }
}

#[tokio::test]
async fn denied_name_and_failed_connect_leave_no_reservations() {
    let mut hooks = hooks();
    let mut policy = hooks.enforcer.policy.clone();
    policy.network.denied_cidrs = vec!["169.254.0.0/16".into()];
    hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    resolve_to(&mut hooks, vec!["169.254.169.254:80".parse().unwrap()]);
    assert!(matches!(
        send(&mut hooks, "http://metadata.test/").await,
        Err(Error::DestinationIpProhibited)
    ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert!(send(&mut hooks, &format!("http://{addr}/")).await.is_err());
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn transport_slot_lasts_until_connection_drop() {
    let server = spawn_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n",
        Duration::ZERO,
        false,
    )
    .await;
    let mut policy = InstancePolicy::default();
    policy.network.max_outbound_connections = 1;
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    let uri = format!("http://{}/", server.addr);
    let (response, io) = send(&mut hooks, &uri).await.unwrap();
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        1
    );
    assert!(send(&mut hooks, &uri).await.is_err());
    drop(response);
    drop(io);
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn host_transport_close_is_marked_before_kernel_observation() {
    let server = spawn_server(OK, Duration::ZERO, false).await;
    let hooks = hooks();
    hooks.enforcer.counters.enable_host_tcp_close_tracking();
    let stream = hooks
        .connect("127.0.0.1", server.addr.port(), false)
        .await
        .unwrap();
    let port = stream.stream.local_addr().unwrap().port();
    drop(stream);
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
    assert!(hooks
        .enforcer
        .counters
        .consume_host_tcp_close(port, server.addr.port()));
    assert!(!hooks
        .enforcer
        .counters
        .consume_host_tcp_close(port, server.addr.port()));
}

#[tokio::test]
async fn stalled_headers_and_body_are_bounded_by_host_timeouts() {
    for headers in [false, true] {
        let server = spawn_server(
            if headers {
                b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n"
            } else {
                OK
            },
            if headers {
                Duration::ZERO
            } else {
                Duration::from_secs(5)
            },
            false,
        )
        .await;
        let mut hooks = hooks();
        hooks.limits.first_byte = Duration::from_millis(25);
        hooks.limits.between_bytes = Duration::from_millis(25);
        let result = send(&mut hooks, &format!("http://{}/", server.addr)).await;
        if headers {
            let (response, io) = result.unwrap();
            assert!(matches!(
                collect(response, io).await,
                Err(Error::ConnectionReadTimeout)
            ));
        } else {
            assert!(matches!(result, Err(Error::ConnectionReadTimeout)));
        }
        assert_eq!(
            hooks
                .enforcer
                .counters
                .io_http_timeouts
                .load(Ordering::Acquire),
            1
        );
    }
}

#[tokio::test]
async fn oversized_response_and_wire_egress_quota_are_enforced() {
    let server = spawn_server(OK, Duration::ZERO, false).await;
    let mut hooks = hooks();
    hooks.limits.response_bytes = 1;
    assert!(matches!(
        send(&mut hooks, &format!("http://{}/", server.addr)).await,
        Err(Error::HttpResponseBodySize(_))
    ));
    let server = spawn_server(OK, Duration::ZERO, false).await;
    let mut policy = InstancePolicy::default();
    policy.network.max_egress_bytes = 1;
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    assert!(send(&mut hooks, &format!("http://{}/", server.addr))
        .await
        .is_err());
    assert_eq!(
        hooks.enforcer.counters.egress_bytes.load(Ordering::Relaxed),
        1
    );
    assert!(
        hooks
            .enforcer
            .counters
            .egress_denied_total
            .load(Ordering::Relaxed)
            > 0
    );
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn https_validates_original_hostname_and_rejects_mismatch_and_untrusted_roots() {
    for (host, trusted) in [
        ("allowed.test", true),
        ("wrong.test", true),
        ("allowed.test", false),
    ] {
        let server = spawn_server(OK, Duration::ZERO, true).await;
        let mut hooks = hooks();
        resolve_to(&mut hooks, vec![server.addr]);
        if trusted {
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(
                    include_bytes!("../../../testdata/http-policy-cert.der").to_vec(),
                ))
                .unwrap();
            hooks.tls = Arc::new(
                rustls::ClientConfig::builder_with_provider(Arc::new(
                    rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
            );
        }
        let result = send(
            &mut hooks,
            &format!("https://{host}:{}/", server.addr.port()),
        )
        .await;
        if trusted && host == "allowed.test" {
            let (response, io) = result.unwrap();
            assert_eq!(collect(response, io).await.unwrap(), "ok");
        } else {
            assert!(matches!(result, Err(Error::Tls(_))));
        }
        assert_eq!(
            hooks
                .enforcer
                .counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            0
        );
    }
}

#[tokio::test]
async fn chunked_response_size_and_total_body_deadline_are_enforced() {
    let server = spawn_server(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        Duration::ZERO,
        false,
    )
    .await;
    let mut hooks = hooks();
    hooks.limits.response_bytes = 1;
    let (response, io) = send(&mut hooks, &format!("http://{}/", server.addr))
        .await
        .unwrap();
    assert!(matches!(
        collect(response, io).await,
        Err(Error::HttpResponseBodySize(_))
    ));
    let server = spawn_server(
        b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n",
        Duration::ZERO,
        false,
    )
    .await;
    hooks.limits.total = Duration::from_millis(150);
    hooks.limits.response_bytes = 100;
    hooks.limits.between_bytes = Duration::from_secs(2);
    let (response, io) = send(&mut hooks, &format!("http://{}/", server.addr))
        .await
        .unwrap();
    assert!(matches!(
        collect(response, io).await,
        Err(Error::HttpResponseTimeout)
    ));
}

#[tokio::test]
async fn guest_options_cannot_extend_host_caps_and_dns_wait_is_bounded() {
    let server = spawn_server(OK, Duration::from_secs(5), false).await;
    let mut hooks = hooks();
    hooks.limits.first_byte = Duration::from_millis(20);
    let options = RequestOptions {
        first_byte_timeout: Some(Duration::from_secs(600)),
        ..Default::default()
    };
    let future = hooks.send_request(
        request(&format!("http://{}/", server.addr)),
        Some(options),
        Box::new(async { Ok(()) }),
    );
    assert!(matches!(
        Pin::from(future).await,
        Err(Error::ConnectionReadTimeout)
    ));
    hooks.limits.connect = Duration::from_millis(20);
    hooks.resolver = Arc::new(|_, _| Box::pin(std::future::pending()));
    assert!(matches!(
        send(&mut hooks, "http://never-resolves.test/").await,
        Err(Error::ConnectionTimeout)
    ));
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn redirects_are_returned_and_each_next_hop_is_checked() {
    let server = spawn_server(
        b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/\r\nContent-Length: 0\r\n\r\n",
        Duration::ZERO,
        false,
    )
    .await;
    let mut policy = InstancePolicy::default();
    policy.network.denied_cidrs = vec!["169.254.0.0/16".into()];
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    let (response, io) = send(&mut hooks, &format!("http://{}/", server.addr))
        .await
        .unwrap();
    assert_eq!(response.status(), hyper::StatusCode::FOUND);
    let target = response.headers()[hyper::header::LOCATION]
        .to_str()
        .unwrap()
        .to_owned();
    collect(response, io).await.unwrap();
    assert!(matches!(
        send(&mut hooks, &target).await,
        Err(Error::DestinationIpProhibited)
    ));
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_total
            .load(Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn mapped_ipv4_still_reaches_supervisor_loopback_gate() {
    let check: SocketAddrCheckFn = Arc::new(|addr, _| {
        Box::pin(async move {
            assert_eq!(addr, "127.0.0.1:4222".parse::<SocketAddr>().unwrap());
            false
        })
    });
    let mut hooks =
        PolicyHttpHooks::new(PolicyEnforcer::new(InstancePolicy::default()), Some(check));
    assert!(matches!(
        send(&mut hooks, "http://[::ffff:127.0.0.1]:4222/").await,
        Err(Error::DestinationIpProhibited)
    ));
}

#[tokio::test]
async fn invalid_authority_port_cannot_fall_back_to_a_default_port() {
    let mut hooks = hooks();
    assert!(matches!(
        send(&mut hooks, "http://127.0.0.1:65536/").await,
        Err(Error::HttpRequestUriInvalid)
    ));
}

fn profiled_hooks(profile: NetworkProfile, gate: Option<SocketAddrCheckFn>) -> PolicyHttpHooks {
    let cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(profile),
            allowed_cidrs: (profile == NetworkProfile::EgressAllowlist)
                .then(|| vec!["203.0.113.0/24".into()]),
            allowed_http_hosts: (profile == NetworkProfile::EgressAllowlist)
                .then(|| vec!["models.example.com".into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    PolicyHttpHooks::new(PolicyEnforcer::new(cfg.resolve(8080).unwrap()), gate)
}

#[tokio::test]
async fn restrictive_mesh_names_use_only_the_local_gateway_without_dns() {
    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = observed.clone();
    let gate: SocketAddrCheckFn = Arc::new(move |addr, _| {
        let seen = seen.clone();
        Box::pin(async move {
            assert_eq!(addr, "127.0.0.1:9080".parse::<SocketAddr>().unwrap());
            seen.store(true, Ordering::Relaxed);
            false
        })
    });
    let mut hooks = profiled_hooks(NetworkProfile::MeshOnly, Some(gate));
    let dns = resolve_to(&mut hooks, vec!["203.0.113.4:80".parse().unwrap()]);
    assert!(send(&mut hooks, "http://broker.agents.internal:9080/")
        .await
        .is_err());
    assert!(observed.load(Ordering::Relaxed));
    observed.store(false, Ordering::Relaxed);
    for url in [
        "http://broker.agents.internal:4222/",
        "http://example.com/",
        "http://127.0.0.1:4222/",
        "http://[::1]:9080/",
    ] {
        assert!(send(&mut hooks, url).await.is_err());
    }
    assert!(!observed.load(Ordering::Relaxed));
    assert_eq!(dns.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn egress_hostname_cidr_and_raw_socket_checks_cannot_bypass_each_other() {
    let observed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = observed.clone();
    let gate: SocketAddrCheckFn = Arc::new(move |_, _| {
        let seen = seen.clone();
        Box::pin(async move {
            seen.store(true, Ordering::Relaxed);
            false
        })
    });
    let mut hooks = profiled_hooks(NetworkProfile::EgressAllowlist, Some(gate));
    let dns = resolve_to(&mut hooks, vec!["203.0.113.4:443".parse().unwrap()]);
    for url in [
        "https://evil.example.com/",
        "https://models.example.com.evil.test/",
        "http://203.0.113.4/",
    ] {
        assert!(matches!(
            send(&mut hooks, url).await,
            Err(Error::HttpRequestDenied)
        ));
    }
    assert_eq!(dns.load(Ordering::Relaxed), 0);
    assert!(send(&mut hooks, "https://MODELS.EXAMPLE.COM./")
        .await
        .is_err());
    assert!(observed.load(Ordering::Relaxed));
    assert_eq!(dns.load(Ordering::Relaxed), 1);
    observed.store(false, Ordering::Relaxed);
    resolve_to(&mut hooks, vec!["169.254.169.254:443".parse().unwrap()]);
    assert!(send(&mut hooks, "https://models.example.com/")
        .await
        .is_err());
    assert!(!observed.load(Ordering::Relaxed));
    assert!(hooks
        .enforcer
        .check_outbound_tcp_connect("203.0.113.4".parse().unwrap(), 443)
        .is_err());
}

#[tokio::test]
async fn raw_database_exception_does_not_authorize_arbitrary_http_names() {
    let mut policy = profiled_hooks(NetworkProfile::EgressAllowlist, None)
        .enforcer
        .policy;
    policy.network.allowed_http_hosts.clear();
    policy.network.allowed_tcp_endpoints = vec!["203.0.113.4:5432".parse().unwrap()];
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(policy), None);
    let dns = resolve_to(&mut hooks, vec!["203.0.113.4:443".parse().unwrap()]);
    assert!(matches!(
        send(&mut hooks, "https://models.example.com/").await,
        Err(Error::HttpRequestDenied)
    ));
    assert_eq!(dns.load(Ordering::Relaxed), 0);
    hooks
        .enforcer
        .check_outbound_tcp_connect("203.0.113.4".parse().unwrap(), 5432)
        .unwrap();
    hooks.enforcer.record_outbound_disconnect();
}

#[tokio::test]
async fn outbound_mtls_presents_host_managed_client_cert_only_to_allowed_hosts() {
    fn to_pem(label: &str, der: &[u8]) -> Vec<u8> {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
        for chunk in der.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            b64.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            b64.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            b64.push(if chunk.len() > 1 {
                TABLE[((n >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            b64.push(if chunk.len() > 2 {
                TABLE[(n & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        let mut out = format!("-----BEGIN {label}-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push('\n');
        }
        out.push_str(&format!("-----END {label}-----\n"));
        out.into_bytes()
    }

    #[derive(Debug)]
    struct RequireExactClientCert {
        expected_der: Vec<u8>,
        seen: Arc<AtomicBool>,
        algs: rustls::crypto::WebPkiSupportedAlgorithms,
    }
    impl rustls::server::danger::ClientCertVerifier for RequireExactClientCert {
        fn offer_client_auth(&self) -> bool {
            true
        }
        fn client_auth_mandatory(&self) -> bool {
            true
        }
        fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
            &[]
        }
        fn verify_client_cert(
            &self,
            end_entity: &rustls::pki_types::CertificateDer<'_>,
            _: &[rustls::pki_types::CertificateDer<'_>],
            _: rustls::pki_types::UnixTime,
        ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
            if end_entity.as_ref() == self.expected_der.as_slice() {
                self.seen.store(true, Ordering::SeqCst);
                Ok(rustls::server::danger::ClientCertVerified::assertion())
            } else {
                Err(rustls::Error::InvalidCertificate(
                    rustls::CertificateError::UnknownIssuer,
                ))
            }
        }
        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
        }
        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.algs.supported_schemes()
        }
    }

    let cert_der = include_bytes!("../../../testdata/http-policy-cert.der").to_vec();
    let key_der = include_bytes!("../../../testdata/http-policy-key.der").to_vec();
    let cert_pem = to_pem("CERTIFICATE", &cert_der);
    let key_pem = to_pem("PRIVATE KEY", &key_der);

    for (allowed_hosts, should_succeed) in [
        (vec!["allowed.test".to_string()], true),
        (vec!["other.test".to_string()], false),
        (vec![], false),
    ] {
        let seen_client_cert = Arc::new(AtomicBool::new(false));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = Arc::new(RequireExactClientCert {
            expected_der: cert_der.clone(),
            seen: seen_client_cert.clone(),
            algs: provider.signature_verification_algorithms,
        });
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert_der.clone())],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(key_der.clone()),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                if let Ok(mut tls) = acceptor.accept(stream).await {
                    let mut buf = [0u8; 512];
                    let _ = tls.read(&mut buf).await;
                    let _ = tls.write_all(OK).await;
                    let _ = tls.shutdown().await;
                }
            }
        });

        let material = OutboundMtlsMaterial {
            client_cert_pem: cert_pem.clone(),
            client_key_pem: key_pem.clone(),
            server_ca_pem: Some(cert_pem.clone()),
            allowed_hosts,
        };
        let mtls_client = Arc::new(OutboundMtlsClient::from_material(&material).unwrap());

        let mut hooks = hooks().with_outbound_mtls(Some(mtls_client));
        resolve_to(&mut hooks, vec![addr]);

        let result = send(&mut hooks, "https://allowed.test/").await;
        if should_succeed {
            let (resp, io) = result.expect("allowed host must succeed with outbound mTLS");
            assert_eq!(resp.status(), 200);
            let _ = collect(resp, io).await.unwrap();
            assert!(
                seen_client_cert.load(Ordering::SeqCst),
                "mTLS server must observe exact client leaf certificate"
            );
        } else {
            assert!(
                result.is_err(),
                "unlisted host must not receive outbound mTLS client certificate"
            );
            assert!(
                !seen_client_cert.load(Ordering::SeqCst),
                "client cert must never be presented to unlisted host"
            );
        }
        server_task.abort();
    }
}

fn test_tls_client_config() -> Arc<rustls::ClientConfig> {
    let cert = rustls::pki_types::CertificateDer::from(
        include_bytes!("../../../testdata/http-policy-cert.der").to_vec(),
    );
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert).unwrap();
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

async fn spawn_tls_public_test_server(response: &'static [u8]) -> Server {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let cert = rustls::pki_types::CertificateDer::from(
            include_bytes!("../../../testdata/http-policy-cert.der").to_vec(),
        );
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(
            include_bytes!("../../../testdata/http-policy-key.der").to_vec(),
        );
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key.into())
            .unwrap(),
        );
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls_stream) = acceptor.accept(stream).await else {
                    return;
                };
                // Verify TLS SNI matches the original DNS hostname (never the IP).
                assert_eq!(tls_stream.get_ref().1.server_name(), Some("allowed.test"));
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if tls_stream.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    headers.push(byte[0]);
                }
                let text = String::from_utf8(headers).unwrap();
                assert!(text.to_ascii_lowercase().contains("host: allowed.test"));
                let _ = tls_stream.write_all(response).await;
                let _ = tls_stream.shutdown().await;
            });
        }
    });
    Server { addr, task }
}

fn public_https_hooks(
    profile: Option<NetworkProfile>,
    gate: Option<SocketAddrCheckFn>,
) -> PolicyHttpHooks {
    let cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile,
            allow_public_https: Some(true),
            max_egress_bytes: Some(1024 * 1024),
            max_outbound_connections: Some(4),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut hooks = PolicyHttpHooks::new(PolicyEnforcer::new(cfg.resolve(8080).unwrap()), gate);
    hooks.tls = test_tls_client_config();
    hooks
}

#[tokio::test]
async fn allow_public_https_permits_public_https_443_and_prevents_dns_rebinding() {
    let server = spawn_tls_public_test_server(OK).await;
    let public_ip: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let gate_addrs = Arc::new(std::sync::Mutex::new(Vec::<SocketAddr>::new()));
    let seen_gate = gate_addrs.clone();
    let gate: SocketAddrCheckFn = Arc::new(move |addr, _| {
        seen_gate.lock().unwrap().push(addr);
        Box::pin(async { true })
    });

    let mut hooks = public_https_hooks(Some(NetworkProfile::EgressAllowlist), Some(gate));
    let dialed = Arc::new(std::sync::Mutex::new(Vec::<SocketAddr>::new()));
    let dialed_ref = dialed.clone();
    let local_addr = server.addr;
    hooks.dial_override = Some(Arc::new(move |validated| {
        dialed_ref.lock().unwrap().push(validated);
        local_addr
    }));

    // Simulate DNS rebinding: 1st resolution returns strictly public IP,
    // 2nd resolution flips to loopback 127.0.0.1.
    let dns_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dns_ref = dns_calls.clone();
    hooks.resolver = Arc::new(move |host, port| {
        assert_eq!(host, "allowed.test");
        assert_eq!(port, 443);
        let call = dns_ref.fetch_add(1, Ordering::SeqCst);
        let addrs = if call == 0 {
            vec![public_ip]
        } else {
            vec!["127.0.0.1:443".parse().unwrap()]
        };
        Box::pin(async move { Ok(addrs) })
    });

    // Request 1: https://allowed.test/ succeeds with a single DNS resolution,
    // dials the validated public IP directly, and verifies SNI = allowed.test.
    let (resp, io) = send(&mut hooks, "https://allowed.test/")
        .await
        .expect("public HTTPS:443 request must succeed");
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    assert_eq!(collect(resp, io).await.unwrap(), Bytes::from_static(b"ok"));
    assert_eq!(dns_calls.load(Ordering::SeqCst), 1);
    assert_eq!(*gate_addrs.lock().unwrap(), vec![public_ip]);
    assert_eq!(*dialed.lock().unwrap(), vec![public_ip]);
    assert_eq!(
        hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );
    assert!(
        hooks.enforcer.counters.egress_bytes.load(Ordering::Relaxed) > 0,
        "egress bytes must still be metered under allow_public_https"
    );

    // Request 2: DNS rebinds to 127.0.0.1 -> rejected BEFORE gate or TCP dial.
    assert!(matches!(
        send(&mut hooks, "https://allowed.test/").await,
        Err(Error::DestinationIpProhibited)
    ));
    assert_eq!(dns_calls.load(Ordering::SeqCst), 2);
    assert_eq!(gate_addrs.lock().unwrap().len(), 1);
    assert_eq!(dialed.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn allow_public_https_rejects_plaintext_non443_ip_literals_reserved_domains_and_private_dns()
{
    for profile in [Some(NetworkProfile::EgressAllowlist), None] {
        let gate_called = Arc::new(AtomicBool::new(false));
        let seen = gate_called.clone();
        let gate: SocketAddrCheckFn = Arc::new(move |_, _| {
            seen.store(true, Ordering::SeqCst);
            Box::pin(async { true })
        });
        let mut hooks = public_https_hooks(profile, Some(gate));
        let dns = resolve_to(&mut hooks, vec!["93.184.216.34:443".parse().unwrap()]);

        // Plaintext HTTP, non-443 ports, IP literals, and reserved local/internal domains
        // must all fail immediately before DNS or TCP.
        for blocked_url in [
            "http://example.com/",
            "http://example.com:443/",
            "https://example.com:8443/",
            "https://example.com:80/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://10.0.0.1/",
            "https://[::1]/",
            "https://1.1.1.1/",
            "https://93.184.216.34/",
            "https://localhost/",
            "https://api.localhost/",
            "https://printer.local/",
            "https://svc.agents.internal/",
            "https://foo.internal/",
            "https://box.lan/",
            "https://router.home.arpa/",
            "https://home.arpa/",
            "http://svc.agents.internal:9080/",
            "http://127.0.0.1:9080/",
        ] {
            assert!(
                send(&mut hooks, blocked_url).await.is_err(),
                "profile={profile:?} must reject {blocked_url}"
            );
        }
        assert_eq!(
            dns.load(Ordering::Relaxed),
            0,
            "profile={profile:?} must not resolve DNS for pre-rejected URLs"
        );
        assert!(
            !gate_called.load(Ordering::SeqCst),
            "profile={profile:?} must never reach socket gate for pre-rejected URLs"
        );

        // Public-looking DNS hostname resolving to any non-public IP must be rejected
        // immediately before socket gate / TCP connect.
        for private_ip in [
            "127.0.0.1:443",
            "[::1]:443",
            "10.0.0.1:443",
            "172.16.0.1:443",
            "192.168.1.1:443",
            "100.64.0.1:443",
            "100.100.100.200:443",
            "169.254.169.254:443",
            "[fe80::1]:443",
            "[fc00::1]:443",
            "[fd00:ec2::254]:443",
            "224.0.0.1:443",
            "[ff02::1]:443",
            "0.0.0.0:443",
            "[::]:443",
            "[::ffff:127.0.0.1]:443",
            "[::ffff:10.0.0.1]:443",
            "[::ffff:169.254.169.254]:443",
        ] {
            resolve_to(&mut hooks, vec![private_ip.parse().unwrap()]);
            assert!(
                matches!(
                    send(&mut hooks, "https://ssrf.example.com/").await,
                    Err(Error::DestinationIpProhibited)
                ),
                "profile={profile:?} must reject DNS resolving to {private_ip}"
            );
            assert!(
                !gate_called.load(Ordering::SeqCst),
                "profile={profile:?} must not dial or invoke gate for {private_ip}"
            );
        }
    }
}

#[tokio::test]
async fn allow_public_https_rejects_302_redirects_to_private_ip_plaintext_or_rebound_dns() {
    let cases: &[(&'static [u8], Option<&str>)] = &[
        (
            b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            None,
        ),
        (
            b"HTTP/1.1 302 Found\r\nLocation: https://10.0.0.1/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            None,
        ),
        (
            b"HTTP/1.1 302 Found\r\nLocation: http://allowed.test/downgrade\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            None,
        ),
        (
            b"HTTP/1.1 302 Found\r\nLocation: https://rebind.example.com/internal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            Some("10.0.0.1:443"),
        ),
    ];

    let public_ip: SocketAddr = "93.184.216.34:443".parse().unwrap();
    for &(redirect_response, rebind_ip) in cases {
        let server = spawn_tls_public_test_server(redirect_response).await;
        let mut hooks = public_https_hooks(Some(NetworkProfile::EgressAllowlist), None);
        let local_addr = server.addr;
        hooks.dial_override = Some(Arc::new(move |_| local_addr));
        let rebind = rebind_ip.map(|s| s.parse::<SocketAddr>().unwrap());
        hooks.resolver = Arc::new(move |host, _| {
            let addrs = if host == "allowed.test" {
                vec![public_ip]
            } else if let Some(ip) = rebind {
                vec![ip]
            } else {
                vec![]
            };
            Box::pin(async move { Ok(addrs) })
        });

        let (resp, io) = send(&mut hooks, "https://allowed.test/")
            .await
            .expect("initial public HTTPS:443 request must return 302");
        assert_eq!(resp.status(), hyper::StatusCode::FOUND);
        let location = resp.headers()[hyper::header::LOCATION]
            .to_str()
            .unwrap()
            .to_owned();
        let _ = collect(resp, io).await.unwrap();

        assert!(
            send(&mut hooks, &location).await.is_err(),
            "302 redirect target {location} must be rejected"
        );
        assert_eq!(
            hooks
                .enforcer
                .counters
                .outbound_connections_total
                .load(Ordering::Relaxed),
            1,
            "redirect target {location} must never open a second TCP connection"
        );
    }
}

#[tokio::test]
async fn allow_public_https_coexists_with_explicit_allowlist_mesh_and_preserves_default_false() {
    let server = spawn_tls_public_test_server(OK).await;
    let public_ip: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let gate_addrs = Arc::new(std::sync::Mutex::new(Vec::<SocketAddr>::new()));
    let seen = gate_addrs.clone();
    let gate: SocketAddrCheckFn = Arc::new(move |addr, _| {
        seen.lock().unwrap().push(addr);
        // Allow public IP so TLS completes; deny internal targets after recording
        // so we prove policy admitted them up to the supervisor gate.
        Box::pin(async move { addr == public_ip })
    });

    let cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(NetworkProfile::EgressAllowlist),
            allow_public_https: Some(true),
            allowed_http_hosts: Some(vec!["internal.corp.test".into()]),
            allowed_cidrs: Some(vec!["10.20.0.5/32".into(), "127.0.0.1/32".into()]),
            denied_cidrs: Some(vec!["1.1.1.1/32".into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut hooks =
        PolicyHttpHooks::new(PolicyEnforcer::new(cfg.resolve(8080).unwrap()), Some(gate));
    hooks.tls = test_tls_client_config();
    let local_addr = server.addr;
    hooks.dial_override = Some(Arc::new(move |_| local_addr));
    hooks.resolver = Arc::new(move |host, port| {
        let addrs = match host.as_str() {
            "allowed.test" => vec![public_ip],
            "internal.corp.test" => vec![SocketAddr::new("10.20.0.5".parse().unwrap(), port)],
            "unlisted-internal.example" => {
                vec![SocketAddr::new("10.20.0.5".parse().unwrap(), port)]
            }
            "denied-public.example" => vec![SocketAddr::new("1.1.1.1".parse().unwrap(), port)],
            _ => vec![],
        };
        Box::pin(async move { Ok(addrs) })
    });

    // 1. Public HTTPS:443 succeeds even though public IP is not in allowed_cidrs.
    let (resp, io) = send(&mut hooks, "https://allowed.test/").await.unwrap();
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    assert_eq!(collect(resp, io).await.unwrap(), Bytes::from_static(b"ok"));

    // 2. Explicit allowed_http_hosts + allowed_cidrs is still honored (even plaintext HTTP:8080).
    gate_addrs.lock().unwrap().clear();
    assert!(send(&mut hooks, "http://internal.corp.test:8080/")
        .await
        .is_err());
    assert_eq!(
        *gate_addrs.lock().unwrap(),
        vec!["10.20.0.5:8080".parse::<SocketAddr>().unwrap()]
    );

    // 3. Local mesh is honored when 127.0.0.1/32 is in allowed_cidrs.
    gate_addrs.lock().unwrap().clear();
    assert!(send(&mut hooks, "http://svc.agents.internal:9080/")
        .await
        .is_err());
    assert_eq!(
        *gate_addrs.lock().unwrap(),
        vec!["127.0.0.1:9080".parse::<SocketAddr>().unwrap()]
    );

    // 4. Unlisted domain resolving to allowed_cidrs private IP is STILL blocked by allow_public_https.
    gate_addrs.lock().unwrap().clear();
    assert!(matches!(
        send(&mut hooks, "https://unlisted-internal.example/").await,
        Err(Error::DestinationIpProhibited)
    ));
    assert!(gate_addrs.lock().unwrap().is_empty());

    // 5. Operator denied_cidrs still blocks matching public IPs.
    assert!(matches!(
        send(&mut hooks, "https://denied-public.example/").await,
        Err(Error::DestinationIpProhibited)
    ));
    assert!(gate_addrs.lock().unwrap().is_empty());

    // 6. Default allow_public_https = false preserves strict allowlist behavior with zero regression.
    let strict_cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(NetworkProfile::EgressAllowlist),
            allowed_http_hosts: Some(vec!["models.example.com".into()]),
            allowed_cidrs: Some(vec!["93.184.216.0/24".into()]),
            ..Default::default()
        }),
        ..Default::default()
    };
    let strict_policy = strict_cfg.resolve(8080).unwrap();
    assert!(!strict_policy.network.allow_public_https);
    let mut strict_hooks = PolicyHttpHooks::new(PolicyEnforcer::new(strict_policy), None);
    let strict_dns = resolve_to(&mut strict_hooks, vec![public_ip]);
    assert!(matches!(
        send(&mut strict_hooks, "https://allowed.test/").await,
        Err(Error::HttpRequestDenied)
    ));
    assert_eq!(strict_dns.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn allow_public_https_enforces_egress_concurrency_obfuscated_ip_and_trailing_dot_sni() {
    let server = spawn_tls_public_test_server(OK).await;
    let public_ip: SocketAddr = "93.184.216.34:443".parse().unwrap();

    // 1. Trailing-dot and explicit :443 normalize cleanly for SNI & Host.
    let mut hooks = public_https_hooks(Some(NetworkProfile::EgressAllowlist), None);
    let local_addr = server.addr;
    hooks.dial_override = Some(Arc::new(move |_| local_addr));
    let dns = resolve_to(&mut hooks, vec![public_ip]);
    for url in ["https://ALLOWED.TEST./", "https://allowed.test:443/"] {
        let (resp, io) = send(&mut hooks, url).await.expect(url);
        assert_eq!(resp.status(), hyper::StatusCode::OK);
        assert_eq!(collect(resp, io).await.unwrap(), Bytes::from_static(b"ok"));
    }
    assert_eq!(dns.load(Ordering::Relaxed), 2);

    // 2. Octal, hex, and shorthand IPv4 literals are rejected BEFORE DNS.
    for obfuscated in [
        "https://0177.0.0.1/",
        "https://127.1/",
        "https://10.1/",
        "https://0x7f.0.0.1/",
        "https://0x01.0x01.0x01.0x01/",
        "https://1.1/",
    ] {
        assert!(
            matches!(
                send(&mut hooks, obfuscated).await,
                Err(Error::HttpRequestDenied)
            ),
            "obfuscated IP literal {obfuscated} must be rejected before DNS"
        );
    }
    assert_eq!(dns.load(Ordering::Relaxed), 2);

    // 3. Egress byte ceiling (1 byte) is enforced on allow_public_https TLS wire writes.
    let tight_egress_cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(NetworkProfile::EgressAllowlist),
            allow_public_https: Some(true),
            max_egress_bytes: Some(1),
            max_outbound_connections: Some(2),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut tight_hooks = PolicyHttpHooks::new(
        PolicyEnforcer::new(tight_egress_cfg.resolve(8080).unwrap()),
        None,
    );
    tight_hooks.tls = test_tls_client_config();
    tight_hooks.dial_override = Some(Arc::new(move |_| local_addr));
    resolve_to(&mut tight_hooks, vec![public_ip]);
    assert!(send(&mut tight_hooks, "https://allowed.test/")
        .await
        .is_err());
    assert!(
        tight_hooks
            .enforcer
            .counters
            .egress_denied_total
            .load(Ordering::Relaxed)
            > 0
    );
    assert_eq!(
        tight_hooks
            .enforcer
            .counters
            .outbound_connections_active
            .load(Ordering::Relaxed),
        0
    );

    // 4. Concurrency ceiling (max_outbound_connections = 1) blocks concurrent public HTTPS.
    let tight_conn_cfg = common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(NetworkProfile::EgressAllowlist),
            allow_public_https: Some(true),
            max_egress_bytes: Some(1024 * 1024),
            max_outbound_connections: Some(1),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut conn_hooks = PolicyHttpHooks::new(
        PolicyEnforcer::new(tight_conn_cfg.resolve(8080).unwrap()),
        None,
    );
    conn_hooks.tls = test_tls_client_config();
    conn_hooks.dial_override = Some(Arc::new(move |_| local_addr));
    resolve_to(&mut conn_hooks, vec![public_ip]);
    // Pre-occupy the single connection slot.
    conn_hooks
        .enforcer
        .check_outbound_public_https_connect(public_ip.ip(), 443)
        .unwrap();
    assert!(matches!(
        send(&mut conn_hooks, "https://allowed.test/").await,
        Err(Error::DestinationIpProhibited)
    ));
    assert!(
        conn_hooks
            .enforcer
            .counters
            .connection_denied_total
            .load(Ordering::Relaxed)
            > 0
    );
    conn_hooks.enforcer.record_outbound_disconnect();
    // Releasing the slot restores public HTTPS access.
    let (resp, io) = send(&mut conn_hooks, "https://allowed.test/")
        .await
        .unwrap();
    assert_eq!(resp.status(), hyper::StatusCode::OK);
    let _ = collect(resp, io).await.unwrap();
}
