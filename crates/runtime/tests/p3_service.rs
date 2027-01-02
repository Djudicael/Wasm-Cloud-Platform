use common::types::{AppConfig, AppId, FuelQuota, MemoryPages};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use runtime::WasmRuntime;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

/// Coordinates process-global memory telemetry checks so parallel P3 tests
/// run concurrently (shared read lock) while leak assertions acquire exclusive
/// access (write lock) and never observe another test's live modules/slots.
static TELEMETRY_ISOLATION: tokio::sync::RwLock<()> = tokio::sync::RwLock::const_new(());

fn find_p3_probe_wasm() -> PathBuf {
    let target = std::env::var("CARGO_TARGET_DIR").unwrap_or_else(|_| "../../target".into());
    let p3_path = Path::new(&target).join("wasm32-wasip3/debug/http_p3_probe.wasm");
    if p3_path.exists() {
        return p3_path;
    }
    Path::new(&target).join("wasm32-wasip2/debug/http_p3_probe.wasm")
}

/// Compile the P3 probe component once per test binary and outside each test's
/// async request timeout so unoptimized Cranelift AOT compilation on slower CI
/// runners does not starve or duplicate work across parallel tests.
fn compiled_p3_probe() -> &'static [u8] {
    static ARTIFACT: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    ARTIFACT
        .get_or_init(|| {
            let path = find_p3_probe_wasm();
            let runtime = WasmRuntime::new().unwrap();
            runtime.compile(&std::fs::read(path).unwrap()).unwrap()
        })
        .as_slice()
}

async fn request(addr: std::net::SocketAddr, path: &str) -> (u16, String) {
    let stream = loop {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => break stream,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };
    let (mut client, connection) =
        hyper::client::conn::http2::handshake::<_, _, Empty<bytes::Bytes>>(
            TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .unwrap();
    let task = tokio::spawn(connection);
    let request = hyper::Request::builder()
        .uri(format!("http://localhost{path}"))
        .header("x-trigger-id", "forged")
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let response = client.send_request(request).await.unwrap();
    let status = response.status().as_u16();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    drop(client);
    task.abort();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_http_policy_and_identity_boundary() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(
                vec![("PROBE_HTTP_TARGET".into(), "http://127.0.0.1:9".into())],
                addr,
                Some(std::sync::Arc::new(|_, _| Box::pin(async { false }))),
                None,
            )
            .unwrap();
        assert_eq!(
            request(addr, "/health").await,
            (200, "platform-p3-probe".into())
        );
        assert_eq!(
            request(addr, "/probe/trigger-identity").await,
            (200, "none".into())
        );
        assert_eq!(request(addr, "/_platform/triggers/sweep").await.0, 403);
        assert_eq!(request(addr, "/probe/http").await, (200, "denied".into()));
        assert!(
            server
                .policy_counters
                .connection_denied_total
                .load(Ordering::Relaxed)
                > 0
        );
        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 hosting test timed out");
}

#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_tcp_releases_slots_and_counts_connections() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3-tcp:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        config.policy = Some(common::policy::PolicyConfig {
            network: Some(common::policy::NetworkPolicyConfig {
                max_outbound_connections: Some(1),
                ..Default::default()
            }),
            filesystem: None,
        });
        let peer = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(
                vec![("PROBE_TCP_TARGET".into(), peer_addr.to_string())],
                addr,
                None,
                None,
            )
            .unwrap();
        assert_eq!(
            request(addr, "/probe/tcp").await,
            (200, "connected:3".into())
        );
        assert_eq!(
            server
                .policy_counters
                .outbound_connections_total
                .load(Ordering::Relaxed),
            3
        );
        assert_eq!(
            server
                .policy_counters
                .outbound_connections_active
                .load(Ordering::Relaxed),
            0
        );
        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 TCP test timed out");
}

/// Uses an explicitly selected disposable database; never prints its URL.
#[tokio::test]
#[ignore = "requires P3 probe and WCP_P3_DATABASE_FILE pointing to a disposable database URL"]
async fn p3_postgres_streams_and_egress_quota() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let file =
            std::env::var("WCP_P3_DATABASE_FILE").expect("explicit disposable database file");
        let url = std::fs::read_to_string(file).unwrap().trim().to_owned();
        let runtime = WasmRuntime::new().unwrap();
        for quota in [None, Some(1)] {
            let mut config = AppConfig::default_for(AppId("test/p3-db:v1".into()));
            config.fuel_quota = FuelQuota(2_000_000_000);
            config.memory_limit = MemoryPages(2048);
            config.policy = Some(common::policy::PolicyConfig {
                network: Some(common::policy::NetworkPolicyConfig {
                    max_egress_bytes: quota,
                    ..Default::default()
                }),
                filesystem: None,
            });
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let prepared = runtime.prepare(artifact, config).unwrap();
            let server = prepared
                .spawn_http_server(vec![("DATABASE_URL".into(), url.clone())], addr, None, None)
                .unwrap();
            let result = request(addr, "/probe/postgres").await;
            assert_eq!(
                result,
                (
                    200,
                    if quota.is_some() {
                        "denied"
                    } else {
                        "postgres:42"
                    }
                    .into()
                )
            );
            if quota.is_some() {
                assert!(
                    server
                        .policy_counters
                        .egress_denied_total
                        .load(Ordering::Relaxed)
                        > 0
                );
            } else {
                assert!(server.policy_counters.egress_bytes.load(Ordering::Relaxed) > 0);
            }
            assert_eq!(
                server
                    .policy_counters
                    .outbound_connections_active
                    .load(Ordering::Relaxed),
                0
            );
            let _ = server.shutdown_tx.send(());
            assert!(server.task.await.unwrap().trap.is_none());
        }
    })
    .await
    .expect("P3 database test timed out");
}

async fn try_request(addr: std::net::SocketAddr, path: &str) -> Result<(u16, String), String> {
    let stream = loop {
        match tokio::net::TcpStream::connect(addr).await {
            Ok(stream) => break stream,
            Err(_) => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    };
    let (mut client, connection) =
        hyper::client::conn::http2::handshake::<_, _, Empty<bytes::Bytes>>(
            TokioExecutor::new(),
            TokioIo::new(stream),
        )
        .await
        .map_err(|e| e.to_string())?;
    let task = tokio::spawn(connection);
    let req = hyper::Request::builder()
        .uri(format!("http://localhost{path}"))
        .body(Empty::<bytes::Bytes>::new())
        .unwrap();
    let result = match client.send_request(req).await {
        Ok(response) => {
            let status = response.status().as_u16();
            let body = response
                .into_body()
                .collect()
                .await
                .map_err(|e| e.to_string())?
                .to_bytes();
            Ok((status, String::from_utf8(body.to_vec()).unwrap()))
        }
        Err(e) => Err(e.to_string()),
    };
    drop(client);
    task.abort();
    result
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_warm_instance_reuses_once_lock_and_recycles_after_trap() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3-warm:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(
                vec![("PROBE_HTTP_TARGET".into(), "http://127.0.0.1:9".into())],
                addr,
                Some(std::sync::Arc::new(|_, _| Box::pin(async { false }))),
                None,
            )
            .unwrap();

        // 100 sequential requests must reuse the same warm instance: OnceLock
        // initializes exactly once (init:1) while REQ_COUNT advances to 100.
        for i in 1..=100u64 {
            assert_eq!(
                request(addr, "/probe/once-count").await,
                (200, format!("init:1:req:{i}"))
            );
        }

        // Egress policy remains strictly enforced on the warm reused instance.
        assert_eq!(request(addr, "/probe/http").await, (200, "denied".into()));
        assert!(
            server
                .policy_counters
                .connection_denied_total
                .load(Ordering::Relaxed)
                > 0
        );

        // Trigger a Wasm trap: the trapped warm slot must be discarded so the
        // next request instantiates a clean instance (req resets to 1).
        assert!(try_request(addr, "/probe/trap").await.is_err());
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 warm reuse test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_pooling_allocator_concurrent_load() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let rt_cfg = common::config::RuntimeSection {
            pooling_allocator: true,
            pooling_total_component_instances: 64,
            ..Default::default()
        };
        let runtime = WasmRuntime::new_with_runtime_config(Some(&rt_cfg)).unwrap();
        let wasm_bytes = std::fs::read(find_p3_probe_wasm()).unwrap();
        let artifact = runtime.compile(&wasm_bytes).unwrap();

        let mut config = AppConfig::default_for(AppId("test/p3-pool:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(&artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..32 {
            tasks.spawn(async move { request(addr, "/health").await });
        }
        while let Some(res) = tasks.join_next().await {
            assert_eq!(res.unwrap(), (200, "platform-p3-probe".into()));
        }

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 pooling allocator test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_multi_instance_prevents_cpu_head_of_line_blocking() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut servers = Vec::new();
        let mut addrs = Vec::new();
        for i in 0..4 {
            let mut config = AppConfig::default_for(AppId(format!("test/p3-multi-{i}:v1")));
            config.fuel_quota = FuelQuota(5_000_000_000);
            config.memory_limit = MemoryPages(2048);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let prepared = runtime.prepare(artifact, config).unwrap();
            let server = prepared
                .spawn_http_server(vec![], addr, None, None)
                .unwrap();
            // Warm up each listener
            assert_eq!(request(addr, "/health").await.0, 200);
            servers.push(server);
            addrs.push(addr);
        }

        // Launch a CPU-heavy request on instance 0 while firing fast requests
        // across instances 1..4 concurrently.
        let slow_addr = addrs[0];
        let slow_task = tokio::spawn(async move {
            let start = std::time::Instant::now();
            let (status, body) = request(slow_addr, "/probe/cpu").await;
            (status, body, start.elapsed())
        });

        // Give the slow request a brief head start onto instance 0's thread.
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        let fast_start = std::time::Instant::now();
        let mut fast_tasks = tokio::task::JoinSet::new();
        for &addr in &addrs[1..] {
            fast_tasks.spawn(async move { request(addr, "/health").await });
        }
        while let Some(res) = fast_tasks.join_next().await {
            assert_eq!(res.unwrap(), (200, "platform-p3-probe".into()));
        }
        let fast_elapsed = fast_start.elapsed();
        let (slow_status, slow_body, _slow_elapsed) = slow_task.await.unwrap();
        assert_eq!(slow_status, 200);
        assert!(slow_body.starts_with("cpu:"));
        assert!(
            fast_elapsed < std::time::Duration::from_millis(250),
            "fast requests on sibling P3 instances were stalled: {:?}",
            fast_elapsed
        );

        for server in servers {
            let _ = server.shutdown_tx.send(());
            assert!(server.task.await.unwrap().trap.is_none());
        }
    })
    .await
    .expect("P3 multi-instance test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_triggers_reuse_warm_instance_pool_and_recycle_after_trap() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3-trigger-warm:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let once_trigger = common::triggers::ScheduleTrigger {
            id: "once-count".into(),
            route: "/_platform/triggers/once-count".into(),
            method: "POST".into(),
            every: "2s".into(),
            timeout: "5s".into(),
            max_concurrency: 1,
        };
        let trap_trigger = common::triggers::ScheduleTrigger {
            id: "trap".into(),
            route: "/_platform/triggers/trap".into(),
            method: "POST".into(),
            every: "2s".into(),
            timeout: "5s".into(),
            max_concurrency: 1,
        };
        config
            .triggers
            .push(common::triggers::Trigger::Schedule(once_trigger.clone()));
        config
            .triggers
            .push(common::triggers::Trigger::Schedule(trap_trigger.clone()));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        // Five consecutive schedule trigger invocations must reuse the same
        // warm P3 slot (retaining in-memory state across ticks).
        for tick in 1..=5u64 {
            let status = server
                .trigger_handle
                .invoke(once_trigger.clone(), tick * 2000, "node-test".into())
                .await
                .unwrap();
            assert_eq!(status, 200);
        }

        // Observing the warm slot via HTTP confirms OnceLock initialized once
        // and REQ_COUNT preserved all 5 prior trigger ticks (now 6).
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:6".into())
        );

        // A trapping trigger must discard the slot so the next invocation
        // instantiates a fresh clean instance (req resets to 1).
        assert!(server
            .trigger_handle
            .invoke(trap_trigger, 12_000, "node-test".into())
            .await
            .is_err());
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 trigger warm reuse test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_warm_pool_evicts_expired_slots_in_background_without_traffic() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3-bg-evict:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime
            .prepare(artifact, config)
            .unwrap()
            .with_p3_warm_pool(runtime::executor::P3WarmPoolConfig {
                max_warm_instances: 2,
                max_requests: 100,
                max_age: std::time::Duration::from_millis(150),
                max_retained_memory_bytes: 64 * 1024 * 1024,
                sweep_interval: std::time::Duration::from_millis(60),
            });
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:2".into())
        );

        // Wait longer than max_age + sweep_interval with ZERO traffic so the
        // background sweep timer evicts the idle warm slot proactively.
        tokio::time::sleep(std::time::Duration::from_millis(350)).await;

        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 background eviction test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_warm_pool_drops_oversized_spike_store_while_succeeding_request() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let mut config = AppConfig::default_for(AppId("test/p3-spike-cap:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        // Execution limit is generous (128 MiB), while retained warm-slot cap is 3 MiB.
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime
            .prepare(artifact, config)
            .unwrap()
            .with_p3_warm_pool(runtime::executor::P3WarmPoolConfig {
                max_warm_instances: 2,
                max_requests: 100,
                max_age: std::time::Duration::from_secs(900),
                max_retained_memory_bytes: 3 * 1024 * 1024,
                sweep_interval: std::time::Duration::from_secs(30),
            });
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        // Warm up a small slot (under 3 MiB): reused across normal requests.
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:2".into())
        );

        // Allocate a 4 MiB transient spike: must succeed under 128 MiB execution
        // limit, but exceed the 3 MiB retained cap so the Store is dropped
        // instead of returned to warm_pool.
        let (status, body) = request(addr, "/probe/alloc-spike").await;
        assert_eq!(status, 200);
        assert!(body.starts_with("spiked:"));

        // Next request must instantiate a fresh clean Store (req resets to 1).
        assert_eq!(
            request(addr, "/probe/once-count").await,
            (200, "init:1:req:1".into())
        );

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 spike retention cap test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_redeploy_cycles_do_not_leak_modules_or_warm_slots() {
    let artifact = compiled_p3_probe();
    let _exclusive = TELEMETRY_ISOLATION.write().await;
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let dir = tempfile::tempdir().unwrap();
        let runtime = WasmRuntime::new()
            .unwrap()
            .with_artifact_mmap_dir(dir.path().join("cwasm-mmap"));

        let before = runtime::memory_telemetry();
        for cycle in 0..10u32 {
            let mut config = AppConfig::default_for(AppId(format!("test/p3-redeploy:v{cycle}")));
            config.fuel_quota = FuelQuota(2_000_000_000);
            config.memory_limit = MemoryPages(2048);
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let prepared = runtime.prepare(artifact, config).unwrap();
            let server = prepared
                .spawn_http_server(vec![], addr, None, None)
                .unwrap();

            assert_eq!(
                request(addr, "/health").await,
                (200, "platform-p3-probe".into())
            );
            let _ = server.shutdown_tx.send(());
            assert!(server.task.await.unwrap().trap.is_none());
        }
        let after = runtime::memory_telemetry();
        assert_eq!(
            after.prepared_modules_loaded, before.prepared_modules_loaded,
            "prepared_modules_loaded leaked across 10 redeploy cycles"
        );
        assert_eq!(
            after.p3_warm_slots_retained, before.p3_warm_slots_retained,
            "p3_warm_slots_retained leaked across 10 redeploy cycles"
        );
        assert_eq!(
            after.p3_warm_slots_memory_bytes, before.p3_warm_slots_memory_bytes,
            "p3_warm_slots_memory_bytes leaked across 10 redeploy cycles"
        );
    })
    .await
    .expect("P3 redeploy cycle leak test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_pooling_allocator_64_concurrent_requests_default_sizing() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    tokio::time::timeout(std::time::Duration::from_secs(120), async {
        let rt_cfg = common::config::RuntimeSection {
            pooling_allocator: true,
            ..Default::default()
        };
        assert_eq!(rt_cfg.pooling_total_component_instances, 256);
        let runtime = WasmRuntime::new_with_runtime_config(Some(&rt_cfg)).unwrap();
        let wasm_bytes = std::fs::read(find_p3_probe_wasm()).unwrap();
        let artifact = runtime.compile(&wasm_bytes).unwrap();

        let mut config = AppConfig::default_for(AppId("test/p3-pool-64:v1".into()));
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(&artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        let mut tasks = tokio::task::JoinSet::new();
        for _ in 0..64 {
            tasks.spawn(async move { request(addr, "/health").await });
        }
        while let Some(res) = tasks.join_next().await {
            assert_eq!(res.unwrap(), (200, "platform-p3-probe".into()));
        }

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 64-concurrent pooling allocator test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_allow_public_https_enforces_ssrf_and_protocol_boundaries() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(90), async {
        let runtime = WasmRuntime::new().unwrap();
        for blocked_target in [
            "http://example.com/",
            "https://example.com:8443/",
            "https://127.0.0.1/",
            "https://169.254.169.254/",
            "https://10.0.0.1/",
            "https://[::1]/",
            "https://0177.0.0.1/",
            "https://printer.local/",
            "https://svc.agents.internal/",
            "https://router.home.arpa/",
        ] {
            let mut config = AppConfig::default_for(AppId("agents/p3-web-collector:v1".into()));
            config.fuel_quota = FuelQuota(2_000_000_000);
            config.memory_limit = MemoryPages(2048);
            config.policy = Some(common::policy::PolicyConfig {
                network: Some(common::policy::NetworkPolicyConfig {
                    profile: Some(common::policy::NetworkProfile::EgressAllowlist),
                    allow_public_https: Some(true),
                    max_egress_bytes: Some(16 * 1024 * 1024),
                    max_outbound_connections: Some(4),
                    ..Default::default()
                }),
                filesystem: None,
            });
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            drop(listener);
            let prepared = runtime.prepare(artifact, config).unwrap();
            let server = prepared
                .spawn_http_server(
                    vec![("PROBE_HTTP_TARGET".into(), blocked_target.into())],
                    addr,
                    None,
                    None,
                )
                .unwrap();
            assert_eq!(
                request(addr, "/probe/http").await,
                (200, "denied".into()),
                "real WASI P3 component must be denied for {blocked_target}"
            );
            assert_eq!(
                server
                    .policy_counters
                    .outbound_connections_total
                    .load(Ordering::Relaxed),
                0,
                "blocked target {blocked_target} must never establish a TCP connection"
            );
            let _ = server.shutdown_tx.send(());
            assert!(server.task.await.unwrap().trap.is_none());
        }
    })
    .await
    .expect("P3 allow_public_https SSRF test timed out");
}

/// Requires `cargo build --target wasm32-wasip3 -p http-p3-probe` first.
#[tokio::test]
#[ignore = "requires the explicitly built P3 WASI probe"]
async fn p3_nats_trigger_delivers_payload_and_headers_while_blocking_public_http() {
    let _shared = TELEMETRY_ISOLATION.read().await;
    let artifact = compiled_p3_probe();
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        let runtime = WasmRuntime::new().unwrap();
        let app_id = AppId("product/app-api:v1".into());
        let mut config = AppConfig::default_for(app_id.clone());
        config.fuel_quota = FuelQuota(2_000_000_000);
        config.memory_limit = MemoryPages(2048);
        let nats_trigger = common::triggers::NatsTrigger {
            id: "nats-echo".into(),
            subject: "app.product.app-api.run-ready".into(),
            queue_group: None,
            route: "/_platform/triggers/nats-echo".into(),
            method: "POST".into(),
            max_concurrency: 2,
            timeout: "10s".into(),
            max_payload_bytes: 128,
            jetstream: false,
            stream: None,
            nak_delay_ms: None,
            max_deliver: None,
        };
        config
            .triggers
            .push(common::triggers::Trigger::Nats(nats_trigger.clone()));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        drop(listener);
        let prepared = runtime.prepare(artifact, config).unwrap();
        let server = prepared
            .spawn_http_server(vec![], addr, None, None)
            .unwrap();

        // 1. Public HTTP access to /_platform/triggers/* stays strictly 403.
        assert_eq!(request(addr, "/_platform/triggers/nats-echo").await.0, 403);
        // Forged x-trigger-* headers on normal routes remain stripped.
        assert_eq!(
            request(addr, "/probe/trigger-identity").await,
            (200, "none".into())
        );

        // 2. Native NATS trigger invocation delivers headers + payload to warm P3 guest.
        let status = server
            .trigger_handle
            .invoke_nats(
                nats_trigger.clone(),
                "msg-42".into(),
                "app.product.app-api.run-ready".into(),
                bytes::Bytes::from_static(br#"{"run_id":"r-1"}"#),
                Some("application/json".into()),
                "node-a".into(),
            )
            .await
            .expect("nats trigger invocation must succeed");
        assert_eq!(status, 200);
        assert_eq!(
            request(addr, "/probe/last-nats-trigger").await,
            (
                200,
                r#"nats-echo|msg-42|node-a|app.product.app-api.run-ready|{"run_id":"r-1"}"#.into()
            )
        );

        // 3. Oversized payload (> max_payload_bytes) is rejected fail-closed.
        let oversized = server
            .trigger_handle
            .invoke_nats(
                nats_trigger.clone(),
                "msg-big".into(),
                "app.product.app-api.run-ready".into(),
                bytes::Bytes::from(vec![b'x'; 129]),
                None,
                "node-a".into(),
            )
            .await;
        assert!(oversized.is_err(), "oversized payload must be rejected");

        // 4. Handler returning 500 propagates status 500 cleanly (for JetStream nak).
        let status_500 = server
            .trigger_handle
            .invoke_nats(
                nats_trigger,
                "msg-fail".into(),
                "app.product.app-api.run-ready".into(),
                bytes::Bytes::from_static(b"fail-500"),
                None,
                "node-a".into(),
            )
            .await
            .expect("500 response should return Ok(500)");
        assert_eq!(status_500, 500);

        let _ = server.shutdown_tx.send(());
        assert!(server.task.await.unwrap().trap.is_none());
    })
    .await
    .expect("P3 NATS trigger test timed out");
}
