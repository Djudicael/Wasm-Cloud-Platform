//! Integration test for Pingora `upstream_read_timeout` separation from
//! `request_body_read_timeout`, per-application `request_timeout_ms` alignment
//! (both HTTP/1.1 and `h2c: true` WASI transport), operator ceiling enforcement,
//! slow-upload rejection (`408`), and early edge `403` on `/_platform/triggers/*`.

use bytes::Bytes;
use common::types::AppId;
use http_body_util::{BodyExt, Empty, Full};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use proxy::backpressure::BackpressureSignal;
use proxy::config::ProxyTimeouts;
use proxy::gateway::Gateway;
use proxy::node_table::NodeLoadTable;
use proxy::rate_limiter::RateLimiter;
use proxy::router::HostRouter;
use proxy::service::{WasmProxy, DEFAULT_MAX_BODY_SIZE_BYTES};
use proxy::tls::MtlsForwardingPolicy;
use proxy::upstream::{UpstreamEndpoint, UpstreamRegistry};
use proxy::ProxyServer;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn reserve_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

async fn spawn_delayed_upstream(delay: Duration, body: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| async move {
                        tokio::time::sleep(delay).await;
                        Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from_static(
                            body.as_bytes(),
                        ))))
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn spawn_delayed_h2c_upstream(delay: Duration, body: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let svc = service_fn(
                    move |_req: hyper::Request<hyper::body::Incoming>| async move {
                        tokio::time::sleep(delay).await;
                        Ok::<_, hyper::Error>(hyper::Response::new(Full::new(Bytes::from_static(
                            body.as_bytes(),
                        ))))
                    },
                );
                let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, svc)
                    .await;
            });
        }
    });
    addr
}

async fn http_get(proxy_port: u16, host: &str, path: &str) -> (u16, String) {
    let stream = tokio::net::TcpStream::connect(("127.0.0.1", proxy_port))
        .await
        .expect("connect to proxy");
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .expect("http1 handshake");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let req = hyper::Request::builder()
        .method("GET")
        .uri(path)
        .header("host", host)
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = sender.send_request(req).await.expect("send request");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

async fn wait_for_listener(port: u16) {
    for _ in 0..80 {
        if tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("proxy did not start listening on port {port}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_read_timeout_decoupled_from_body_timeout_and_aligned_with_app_timeout() {
    let router = Arc::new(HostRouter::default());
    let upstream = Arc::new(UpstreamRegistry::default());
    let rate_limiter = Arc::new(RateLimiter::new(Default::default()));
    let gateway = Arc::new(Gateway::new(None));

    // App 1: relies on base `upstream_read_timeout` (2s), exceeding the short
    // `request_body_read_timeout` (1s). Upstream responds in 1.4s -> 200 OK.
    let app_base = AppId("product/base-slow:v1".into());
    let base_upstream = spawn_delayed_upstream(Duration::from_millis(1400), "base-ok").await;
    upstream
        .add(
            &app_base,
            UpstreamEndpoint {
                addr: base_upstream,
                h2c: false,
            },
        )
        .await;
    router
        .add_route(
            "slow-base.example".to_string(),
            "/".to_string(),
            app_base.clone(),
            false,
        )
        .await;

    // App 2: `h2c: true` (real WASI HTTP transport) declaring `app_timeout = 3s`,
    // aligning Pingora read_timeout to min(max(2s, 3s + 5s), 4s) = 4s.
    // Upstream responds in 2.6s (> 2s base, < 4s ceiling) -> 200 OK.
    let app_llm = AppId("product/llm-slow:v1".into());
    let llm_upstream = spawn_delayed_h2c_upstream(Duration::from_millis(2600), "llm-h2c-ok").await;
    upstream
        .add(
            &app_llm,
            UpstreamEndpoint {
                addr: llm_upstream,
                h2c: true,
            },
        )
        .await;
    upstream
        .set_app_timeout(&app_llm, Some(Duration::from_secs(3)))
        .await;
    router
        .add_route(
            "slow-app.example".to_string(),
            "/".to_string(),
            app_llm.clone(),
            false,
        )
        .await;

    // App 3: no explicit `app_timeout` -> effective read_timeout = 2s.
    // Upstream stalls 3.2s -> Pingora cuts off with 502/504.
    let app_stalled = AppId("product/stalled:v1".into());
    let stalled_upstream = spawn_delayed_upstream(Duration::from_millis(3200), "too-late").await;
    upstream
        .add(
            &app_stalled,
            UpstreamEndpoint {
                addr: stalled_upstream,
                h2c: false,
            },
        )
        .await;
    router
        .add_route(
            "stalled.example".to_string(),
            "/".to_string(),
            app_stalled.clone(),
            false,
        )
        .await;

    // App 4: declares `app_timeout = 30s`, capped by operator ceiling
    // `max_upstream_read_timeout = 4s`. Upstream stalls 4.8s -> 502/504.
    let app_capped = AppId("product/capped:v1".into());
    let capped_upstream = spawn_delayed_h2c_upstream(Duration::from_millis(4800), "capped").await;
    upstream
        .add(
            &app_capped,
            UpstreamEndpoint {
                addr: capped_upstream,
                h2c: true,
            },
        )
        .await;
    upstream
        .set_app_timeout(&app_capped, Some(Duration::from_secs(30)))
        .await;
    router
        .add_route(
            "capped.example".to_string(),
            "/".to_string(),
            app_capped.clone(),
            false,
        )
        .await;

    // App 5: route with no live upstream; cold-start callback counts invocations
    // to prove `/_platform/triggers/*` is rejected 403 BEFORE cold start.
    let app_cold = AppId("product/cold-trig:v1".into());
    router
        .add_route(
            "cold-trig.example".to_string(),
            "/".to_string(),
            app_cold.clone(),
            false,
        )
        .await;
    let cold_starts = Arc::new(AtomicUsize::new(0));
    let cold_starts_cb = cold_starts.clone();

    let http_port = reserve_port();
    let timeouts = ProxyTimeouts {
        request_body_read_timeout: Duration::from_secs(1),
        upstream_read_timeout: Duration::from_secs(2),
        max_upstream_read_timeout: Duration::from_secs(4),
        ..ProxyTimeouts::default()
    };

    let proxy = WasmProxy {
        router,
        upstream,
        rate_limiter,
        backpressure: BackpressureSignal::new(),
        node_table: Arc::new(NodeLoadTable::default()),
        local_node_id: "test-node-timeout".into(),
        metrics: None,
        gateway,
        cold_start: Arc::new(move |_| {
            let counter = cold_starts_cb.clone();
            Box::pin(async move {
                counter.fetch_add(1, Ordering::SeqCst);
                None
            })
        }),
        max_body_size_bytes: DEFAULT_MAX_BODY_SIZE_BYTES,
        mtls_forwarding: MtlsForwardingPolicy::default(),
        timeouts: timeouts.clone(),
        trusted_proxies: Vec::new(),
    };

    let (server, _) = ProxyServer::build_with_tls_listeners(proxy, http_port, vec![], timeouts)
        .expect("build proxy");
    std::thread::spawn(move || {
        server.run();
    });
    wait_for_listener(http_port).await;

    // 1. Slow upstream (> request_body_read_timeout=1s, < upstream_read_timeout=2s) returns 200.
    let (status, body) = http_get(http_port, "slow-base.example", "/").await;
    assert_eq!(
        status, 200,
        "upstream slower than body_read_timeout must succeed"
    );
    assert_eq!(body, "base-ok");

    // 2. App-aligned h2c upstream (> upstream_read_timeout=2s, < ceiling=4s) returns 200.
    let (status, body) = http_get(http_port, "slow-app.example", "/").await;
    assert_eq!(
        status, 200,
        "app-aligned h2c upstream read timeout must prevent premature 502"
    );
    assert_eq!(body, "llm-h2c-ok");

    // 3. Stalled upstream (> effective read_timeout=2s) times out cleanly.
    let (status, _) = http_get(http_port, "stalled.example", "/").await;
    assert!(
        status == 502 || status == 504,
        "stalled upstream beyond effective read_timeout must return 502/504, got {status}"
    );

    // 4. Operator max_upstream_read_timeout ceiling (4s) caps app_timeout=30s.
    let (status, _) = http_get(http_port, "capped.example", "/").await;
    assert!(
        status == 502 || status == 504,
        "operator ceiling must bound app_timeout, got {status}"
    );

    // 5a. Stalled slow-POST upload past downstream `set_read_timeout` (1s) is
    //     terminated promptly by Pingora (400/408 + Connection: close).
    let mut raw = tokio::net::TcpStream::connect(("127.0.0.1", http_port))
        .await
        .expect("connect raw tcp");
    raw.write_all(
        b"POST / HTTP/1.1\r\nHost: slow-base.example\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n",
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(1250)).await;
    let _ = raw.write_all(b"1\r\nb\r\n0\r\n\r\n").await;
    let mut resp_buf = vec![0u8; 512];
    let n = tokio::time::timeout(Duration::from_secs(3), raw.read(&mut resp_buf))
        .await
        .expect("stalled upload must terminate promptly")
        .unwrap_or(0);
    let resp_str = String::from_utf8_lossy(&resp_buf[..n]);
    assert!(
        n == 0 || resp_str.contains("408") || resp_str.contains("400"),
        "stalled client upload beyond request_body_read_timeout must be rejected with 400/408 or closed, got: {resp_str:?}"
    );

    // 5b. Trickle slow-POST (each chunk < 1s read_timeout, total > 1s) is
    //     rejected by `request_body_filter` with 408 Request Timeout.
    let mut trickle = tokio::net::TcpStream::connect(("127.0.0.1", http_port))
        .await
        .expect("connect trickle tcp");
    trickle
        .write_all(
            b"POST / HTTP/1.1\r\nHost: slow-base.example\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n",
        )
        .await
        .unwrap();
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(450)).await;
        if trickle.write_all(b"1\r\nx\r\n").await.is_err() {
            break;
        }
    }
    let _ = trickle.write_all(b"0\r\n\r\n").await;
    let mut trickle_buf = vec![0u8; 512];
    let tn = tokio::time::timeout(Duration::from_secs(3), trickle.read(&mut trickle_buf))
        .await
        .expect("trickle upload must terminate promptly")
        .unwrap_or(0);
    let trickle_str = String::from_utf8_lossy(&trickle_buf[..tn]);
    assert!(
        tn == 0 || trickle_str.contains("408"),
        "trickle client upload beyond total request_body_read_timeout must return 408 or close, got: {trickle_str:?}"
    );

    // 6. External request to `/_platform/triggers/*` returns 403 at the proxy edge
    //    WITHOUT triggering cold-start.
    let (status, _) = http_get(http_port, "cold-trig.example", "/_platform/triggers/jobs").await;
    assert_eq!(status, 403);
    assert_eq!(
        cold_starts.load(Ordering::SeqCst),
        0,
        "edge 403 on reserved trigger path must short-circuit before cold_start"
    );
}
