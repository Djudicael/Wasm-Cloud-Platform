use crate::instance::wait_for_ready;
use crate::instance::{BillingInfo, ManagedInstance, PolicyCounterSnapshot};
use crate::is_instance_bind_allowed;
use crate::is_instance_ephemeral_bind_allowed;

#[test]
fn ephemeral_client_bind_is_limited_to_local_zero_ports() {
    let own_ip = "127.0.0.2".parse().unwrap();
    for address in ["0.0.0.0:0", "[::]:0", "127.0.0.2:0"] {
        assert!(is_instance_ephemeral_bind_allowed(
            address.parse().unwrap(),
            own_ip
        ));
    }
    for address in ["127.0.0.3:0", "127.0.0.2:8080", "0.0.0.0:8080"] {
        assert!(!is_instance_ephemeral_bind_allowed(
            address.parse().unwrap(),
            own_ip
        ));
    }
}
use crate::network::LocalServiceRegistry;
use crate::pool::InstancePool;
use crate::port_alloc::PortAllocator;
use common::types::{AppConfig, AppId};
use proxy::{router::HostRouter, upstream::UpstreamRegistry};
use runtime::executor::{ExecutionStats, PreparedModule};
use runtime::policy_tracker::PolicyCounters;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use std::time::Instant;
use storage::Store;
use tempfile::NamedTempFile;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

use crate::command_runtime::release_outbound_connection;
use crate::deployment::RollbackPolicy;
use crate::Supervisor;

#[tokio::test]
async fn test_deployment_hot_swap_basics() {
    // This is a placeholder test for hot_swap logic
    // The actual deployment logic is verified via integration tests
    let policy = RollbackPolicy::default();
    assert_eq!(policy.health_failure_threshold, 3);
    assert_eq!(policy.observation_window, Duration::from_secs(30));
}

#[test]
fn test_port_allocator_basic() {
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let allocator = PortAllocator::new(addr, 10000, 10002); // 3 ports

    // allocate() returns a different port on each call
    let p1 = allocator.allocate().unwrap();
    let p2 = allocator.allocate().unwrap();
    let p3 = allocator.allocate().unwrap();

    assert_ne!(p1, p2);
    assert_ne!(p2, p3);
    assert_ne!(p1, p3);

    // allocate() returns Err when the pool is exhausted (not a panic)
    let err = allocator.allocate();
    assert!(err.is_err());

    // release(port) returns the port to the pool so it can be re-allocated
    allocator.release(p2);

    // A port released by one instance can be re-allocated to a new instance
    let p4 = allocator.allocate().unwrap();
    assert_eq!(p2, p4);
}

#[test]
fn test_port_allocator_threading() {
    let addr = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    let allocator = Arc::new(PortAllocator::new(addr, 20000, 20050)); // 51 ports

    // allocate() and release() are safe to call from multiple threads simultaneously
    let mut handles = vec![];
    for _ in 0..20 {
        let alloc_clone = allocator.clone();
        handles.push(thread::spawn(move || {
            let p = alloc_clone.allocate().unwrap();
            // simulate some work
            thread::sleep(Duration::from_millis(2));
            alloc_clone.release(p);
        }));
    }

    for h in handles {
        h.join().unwrap();
    }

    // Ensure we can still allocate all 51 ports after the concurrent thrashing
    for _ in 0..51 {
        assert!(allocator.allocate().is_ok());
    }
    assert!(allocator.allocate().is_err());
}

#[tokio::test]
async fn test_local_service_registry() {
    let registry = LocalServiceRegistry::default();
    let app_id = AppId::new("test-app", "v1");
    let addr = "127.0.0.1:8080".parse().unwrap();

    // Resolving an unknown app returns None (not an error)
    assert!(registry.resolve("default", "test-app").await.is_none());

    // LocalServiceRegistry::register() stores an address for an app
    registry.register(&app_id, addr).await;

    // LocalServiceRegistry::resolve() returns the stored address
    assert_eq!(registry.resolve("default", "test-app").await, Some(addr));

    // LocalServiceRegistry::deregister() removes the address
    registry.deregister(&app_id, &addr).await;
    assert!(registry.resolve("default", "test-app").await.is_none());
}

#[tokio::test]
async fn test_wait_for_ready_success() {
    // Bind a listener so the port is open
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // wait_for_ready() returns Ok within 500ms when the port opens
    let result = wait_for_ready(addr, Duration::from_millis(500)).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_wait_for_ready_timeout() {
    // Bind and immediately drop to guarantee we have an unused port
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    // wait_for_ready() returns Err after the timeout when the port never opens
    let result = wait_for_ready(addr, Duration::from_millis(50)).await;
    assert!(result.is_err());

    let err_msg = result.unwrap_err().to_string();
    assert!(err_msg.contains("did not become ready"));
}

#[test]
fn test_instance_bind_policy_allows_expected_loopback_port() {
    let mut allowed_ports = std::collections::HashSet::new();
    allowed_ports.insert(18080);

    assert!(is_instance_bind_allowed(
        "127.0.0.1:18080".parse().unwrap(),
        &allowed_ports,
        "127.0.0.1".parse().unwrap(),
    ));
}

#[test]
fn test_instance_bind_policy_rejects_wildcard_bind_even_on_allowed_port() {
    let mut allowed_ports = std::collections::HashSet::new();
    allowed_ports.insert(18080);

    assert!(!is_instance_bind_allowed(
        "0.0.0.0:18080".parse().unwrap(),
        &allowed_ports,
        "127.0.0.1".parse().unwrap(),
    ));
}

#[test]
fn test_instance_bind_policy_rejects_disallowed_port() {
    let mut allowed_ports = std::collections::HashSet::new();
    allowed_ports.insert(18080);

    assert!(!is_instance_bind_allowed(
        "127.0.0.1:18081".parse().unwrap(),
        &allowed_ports,
        "127.0.0.1".parse().unwrap(),
    ));
}

#[test]
fn test_instance_bind_policy_supports_ipv6_loopback() {
    let mut allowed_ports = std::collections::HashSet::new();
    allowed_ports.insert(18080);

    assert!(is_instance_bind_allowed(
        "[::1]:18080".parse().unwrap(),
        &allowed_ports,
        "::1".parse().unwrap(),
    ));
}

// ── SupervisorCommand Channel Tests ──────────────────────────────────────────

use crate::SupervisorCommand;

#[tokio::test]
async fn test_supervisor_command_channel_send_recv() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);

    // Send a KillLargestInstance command
    tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "test OOM".to_string(),
    })
    .unwrap();

    // Receive and verify
    let cmd = rx.recv().await.unwrap();
    match cmd {
        SupervisorCommand::KillLargestInstance { reason } => {
            assert_eq!(reason, "test OOM");
        }
        _ => panic!("expected KillLargestInstance, got {:?}", cmd),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_prune_idle() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);

    tx.try_send(SupervisorCommand::PruneIdleInstances {
        idle_threshold_secs: 120,
    })
    .unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        SupervisorCommand::PruneIdleInstances {
            idle_threshold_secs,
        } => {
            assert_eq!(idle_threshold_secs, 120);
        }
        _ => panic!("expected PruneIdleInstances, got {:?}", cmd),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_remove_from_upstream() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);

    let app_id = AppId("test-app".to_string());
    tx.try_send(SupervisorCommand::RemoveAppFromUpstream {
        app_id: app_id.clone(),
    })
    .unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        SupervisorCommand::RemoveAppFromUpstream { app_id } => {
            assert_eq!(app_id.0, "test-app");
        }
        _ => panic!("expected RemoveAppFromUpstream, got {:?}", cmd),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_kill_instance() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);

    let app_id = AppId("my-app".to_string());
    let instance_id = common::types::InstanceId::new();
    let instance_id_str = instance_id.0.to_string();
    tx.try_send(SupervisorCommand::KillInstance {
        app_id: app_id.clone(),
        instance_id: instance_id.clone(),
        reason: "security violation".to_string(),
    })
    .unwrap();

    let cmd = rx.recv().await.unwrap();
    match cmd {
        SupervisorCommand::KillInstance {
            app_id,
            instance_id,
            reason,
        } => {
            assert_eq!(app_id.0, "my-app");
            assert_eq!(instance_id.0.to_string(), instance_id_str);
            assert_eq!(reason, "security violation");
        }
        _ => panic!("expected KillInstance, got {:?}", cmd),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_kill_instance_by_tid() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(1);
    tx.try_send(SupervisorCommand::KillInstanceByTid {
        tid: 4242,
        reason: "attributed security violation".to_string(),
    })
    .unwrap();

    match rx.recv().await.unwrap() {
        SupervisorCommand::KillInstanceByTid { tid, reason } => {
            assert_eq!(tid, 4242);
            assert_eq!(reason, "attributed security violation");
        }
        command => panic!("expected KillInstanceByTid, got {command:?}"),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_multiple_commands() {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);

    // Send multiple commands in sequence
    tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "OOM".to_string(),
    })
    .unwrap();
    tx.try_send(SupervisorCommand::PruneIdleInstances {
        idle_threshold_secs: 30,
    })
    .unwrap();
    tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "FD exhaustion".to_string(),
    })
    .unwrap();

    // Verify all three arrive in order
    let cmd1 = rx.recv().await.unwrap();
    let cmd2 = rx.recv().await.unwrap();
    let cmd3 = rx.recv().await.unwrap();

    match cmd1 {
        SupervisorCommand::KillLargestInstance { reason } => {
            assert_eq!(reason, "OOM");
        }
        _ => panic!("expected KillLargestInstance as first command"),
    }
    match cmd2 {
        SupervisorCommand::PruneIdleInstances {
            idle_threshold_secs,
        } => {
            assert_eq!(idle_threshold_secs, 30);
        }
        _ => panic!("expected PruneIdleInstances as second command"),
    }
    match cmd3 {
        SupervisorCommand::KillLargestInstance { reason } => {
            assert_eq!(reason, "FD exhaustion");
        }
        _ => panic!("expected KillLargestInstance as third command"),
    }
}

#[tokio::test]
async fn test_supervisor_command_channel_backpressure() {
    // Channel with capacity 2 — third send should fail
    let (tx, _rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(2);

    tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "1".to_string(),
    })
    .unwrap();
    tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "2".to_string(),
    })
    .unwrap();

    // Third send should fail (channel full)
    let result = tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "3".to_string(),
    });
    assert!(result.is_err());
}

fn dummy_managed_instance_with_counters(counters: Arc<PolicyCounters>) -> ManagedInstance {
    ManagedInstance {
        id: common::types::InstanceId::new(),
        app_id: AppId("test-app:v1".to_string()),
        addr: "127.0.0.1:1".parse().unwrap(),
        state: common::types::InstanceState::Ready {
            addr: "127.0.0.1:1".parse().unwrap(),
        },
        spawned_at: Instant::now(),
        last_request_at: Instant::now(),
        request_count: 0,
        task: None,
        shutdown_tx: None,
        billing_info: BillingInfo {
            tenant_id: "tenant-a".to_string(),
            fuel_quota: 100,
            ram_bytes: 2048,
        },
        tid: None,
        policy_counters: Some(counters),
        last_policy_export: PolicyCounterSnapshot::default(),
        trigger_handle: None,
    }
}

#[tokio::test]
async fn conditional_eviction_fences_spawn_drift_and_never_kills_replacement_instances() {
    use std::collections::BTreeSet;
    use std::sync::atomic::AtomicUsize;
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18201, 18210).await;
    let app = AppId::new_namespaced("test", "conditional", "v1");
    let exited = Arc::new(AtomicUsize::new(0));
    let make_instance = || {
        let mut instance = dummy_managed_instance_with_counters(Arc::new(PolicyCounters::new()));
        instance.app_id = app.clone();
        let (tx, rx) = oneshot::channel();
        let exited = exited.clone();
        instance.shutdown_tx = Some(tx);
        instance.task = Some(tokio::spawn(async move {
            let _ = rx.await;
            exited.fetch_add(1, Ordering::SeqCst);
            dummy_stats()
        }));
        instance
    };
    let first = make_instance();
    let old = BTreeSet::from([first.id.0.to_string()]);
    let runtime = runtime::WasmRuntime::new().unwrap();
    supervisor.pools.write().await.insert(
        app.0.clone(),
        InstancePool {
            config: AppConfig::default_for(app.clone()),
            prepared: minimal_prepared_module(&runtime, &app),
            instances: vec![first],
        },
    );
    let spawn_gate = supervisor.spawn_gate(&app).await;
    let spawn_guard = spawn_gate.lock().await;
    let s = supervisor.clone();
    let a = app.clone();
    let expected = old.clone();
    let mut eviction = tokio::spawn(async move { s.evict_instances_if(&a, &expected).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut eviction)
            .await
            .is_err()
    );
    // The in-flight spawn completes before relinquishing its gate.
    supervisor
        .pools
        .write()
        .await
        .get_mut(&app.0)
        .unwrap()
        .instances
        .push(make_instance());
    drop(spawn_guard);
    assert!(!eviction.await.unwrap().unwrap());
    assert_eq!(exited.load(Ordering::SeqCst), 0);
    assert_eq!(supervisor.list_instances(&app).await.len(), 2);
    let current = supervisor
        .list_instances(&app)
        .await
        .into_iter()
        .map(|id| id.0.to_string())
        .collect();
    assert!(supervisor.evict_instances_if(&app, &current).await.unwrap());
    assert_eq!(exited.load(Ordering::SeqCst), 2);
    assert!(supervisor.list_instances(&app).await.is_empty());
    supervisor
        .pools
        .write()
        .await
        .get_mut(&app.0)
        .unwrap()
        .instances
        .push(make_instance());
    assert!(!supervisor.evict_instances_if(&app, &current).await.unwrap());
    assert_eq!(exited.load(Ordering::SeqCst), 2);
    assert_eq!(supervisor.list_instances(&app).await.len(), 1);
    let current = supervisor
        .list_instances(&app)
        .await
        .into_iter()
        .map(|id| id.0.to_string())
        .collect();
    assert!(supervisor.evict_instances_if(&app, &current).await.unwrap());
    assert_eq!(exited.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn zero_desired_and_node_admission_fences_block_real_spawn_paths() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18401, 18410).await;
    let app = AppId::new_namespaced("test", "paused", "v1");
    let mut config = AppConfig::default_for(app.clone());
    config.max_instances = 1;
    supervisor.store.save_config(&config).unwrap();
    supervisor
        .store
        .save_meta(&format!("control-desired-instances:{}", app.0), "0")
        .unwrap();
    assert!(supervisor
        .spawn(&app)
        .await
        .unwrap_err()
        .to_string()
        .contains("paused"));
    supervisor
        .store
        .save_meta(&format!("control-desired-instances:{}", app.0), "1")
        .unwrap();
    let signal = proxy::backpressure::BackpressureSignal::new();
    let expected = supervisor.node_execution_fence().await;
    assert!(supervisor
        .change_node_admission_if(&expected, Some(true), Some(true), &signal)
        .await
        .unwrap());
    assert!(!signal.is_accepting());
    assert!(supervisor.spawn(&app).await.is_err());
    signal.set_rejecting();
    assert!(supervisor
        .change_node_admission_if(&expected, Some(false), Some(false), &signal)
        .await
        .unwrap());
    assert!(
        !signal.is_accepting(),
        "operator resume must preserve active memory rejection"
    );
}

#[tokio::test]
async fn persisted_operator_fences_restore_without_changing_memory_protection() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18411, 18420).await;
    for (cordoned, draining) in [(true, false), (false, true), (true, true), (false, false)] {
        supervisor
            .store
            .save_meta(
                "control-node-cordoned",
                if cordoned { "true" } else { "false" },
            )
            .unwrap();
        supervisor
            .store
            .save_meta(
                "control-node-draining",
                if draining { "true" } else { "false" },
            )
            .unwrap();
        let signal = proxy::backpressure::BackpressureSignal::new();
        supervisor.restore_node_admission(&signal).unwrap();
        assert_eq!(signal.is_accepting(), !draining);
        assert_eq!(signal.can_cold_start(), !draining && !cordoned);
        signal.set_rejecting();
        supervisor.restore_node_admission(&signal).unwrap();
        assert!(!signal.is_accepting());
        assert!(!signal.can_cold_start());
    }
}

#[tokio::test]
async fn cancelling_control_waiter_does_not_drop_detached_shutdown_handles() {
    use std::collections::BTreeSet;
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18501, 18510).await;
    let app = AppId::new_namespaced("test", "cancelled-control", "v1");
    let mut instance = dummy_managed_instance_with_counters(Arc::new(PolicyCounters::new()));
    instance.app_id = app.clone();
    let (tx, rx) = oneshot::channel();
    let (finished_tx, finished_rx) = oneshot::channel();
    let (release_tx, release_rx) = oneshot::channel();
    instance.shutdown_tx = Some(tx);
    instance.task = Some(tokio::spawn(async move {
        let _ = rx.await;
        let _ = release_rx.await;
        let _ = finished_tx.send(());
        dummy_stats()
    }));
    let expected = BTreeSet::from([instance.id.0.to_string()]);
    let runtime = runtime::WasmRuntime::new().unwrap();
    supervisor.pools.write().await.insert(
        app.0.clone(),
        InstancePool {
            config: AppConfig::default_for(app.clone()),
            prepared: minimal_prepared_module(&runtime, &app),
            instances: vec![instance],
        },
    );
    let owner = supervisor.clone();
    let target = app.clone();
    let waiter = tokio::spawn(async move { owner.evict_instances_if(&target, &expected).await });
    tokio::time::timeout(Duration::from_secs(1), async {
        while !supervisor.list_instances(&app).await.is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    waiter.abort();
    let _ = waiter.await;
    let contender = supervisor.clone();
    let target = app.clone();
    let mut spawn = tokio::spawn(async move { contender.spawn(&target).await });
    assert!(
        tokio::time::timeout(Duration::from_millis(30), &mut spawn)
            .await
            .is_err(),
        "cancelled control waiter must not admit a replacement while old guests retain capacity"
    );
    release_tx.send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(1), finished_rx)
        .await
        .unwrap()
        .unwrap();
    let _ = tokio::time::timeout(Duration::from_secs(1), spawn)
        .await
        .unwrap()
        .unwrap();
    assert!(supervisor.list_instances(&app).await.is_empty());
}

#[tokio::test]
async fn idle_reaper_rechecks_stale_candidate_and_preserves_active_http() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18101, 18110).await;
    let app_id = AppId::new("idle-http", "v1");
    let counters = Arc::new(PolicyCounters::new());
    counters.http_activity.enable_http_serving();
    let mut instance = dummy_managed_instance_with_counters(counters.clone());
    instance.app_id = app_id.clone();
    instance.addr = "127.0.0.1:9".parse().unwrap();
    instance.last_request_at = Instant::now() - Duration::from_secs(3600);
    let id = instance.id.clone();
    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    instance.shutdown_tx = Some(shutdown_tx);
    instance.task = Some(tokio::spawn(async move {
        let _ = shutdown_rx.await;
        dummy_stats()
    }));
    let runtime = runtime::WasmRuntime::new().unwrap();
    supervisor.pools.write().await.insert(
        app_id.0.clone(),
        InstancePool {
            config: AppConfig::default_for(app_id.clone()),
            prepared: minimal_prepared_module(&runtime, &app_id),
            instances: vec![instance],
        },
    );
    let candidates = supervisor
        .pools
        .read()
        .await
        .get(&app_id.0)
        .unwrap()
        .idle_instance_ids(0);
    assert_eq!(candidates, vec![id.clone()]);
    // A request admitted after the health-loop snapshot wins over retirement.
    let handler = counters.http_activity.begin().unwrap();
    let response_body = handler.clone();
    assert!(
        !supervisor
            .kill_idle_instance_internal(&app_id, &id, Duration::ZERO)
            .await
    );
    supervisor.prune_idle_instances(0).await;
    assert_eq!(
        supervisor
            .pools
            .read()
            .await
            .get(&app_id.0)
            .unwrap()
            .instances
            .len(),
        1
    );
    drop(handler);
    assert!(
        !supervisor
            .kill_idle_instance_internal(&app_id, &id, Duration::ZERO)
            .await
    );
    drop(response_body);
    // The timeout starts at completion, rather than the instance creation time.
    assert!(
        !supervisor
            .kill_idle_instance_internal(&app_id, &id, Duration::from_secs(60))
            .await
    );
    assert!(
        supervisor
            .kill_idle_instance_internal(&app_id, &id, Duration::ZERO)
            .await
    );
    assert!(counters.http_activity.begin().is_none());
    assert!(supervisor
        .pools
        .read()
        .await
        .get(&app_id.0)
        .unwrap()
        .instances
        .is_empty());
}

#[tokio::test]
async fn ebpf_tcp_close_releases_only_outbound_connection_reservations() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18101, 18110).await;
    let app_id = AppId::new_namespaced("production", "caller", "v1");
    let counters = Arc::new(PolicyCounters::new());
    counters
        .outbound_connections_active
        .store(2, Ordering::Relaxed);
    let mut instance = dummy_managed_instance_with_counters(counters.clone());
    instance.app_id = app_id.clone();
    instance.addr = "127.0.0.1:18105".parse().unwrap();
    instance.tid = Some(77);
    let runtime = runtime::WasmRuntime::new().unwrap();
    let prepared = minimal_prepared_module(&runtime, &app_id);
    supervisor.pools.write().await.insert(
        app_id.0.clone(),
        InstancePool {
            config: common::types::AppConfig::default_for(app_id),
            prepared,
            instances: vec![instance],
        },
    );

    release_outbound_connection(&supervisor, 77, 40_000, 9_080).await;
    assert_eq!(
        counters.outbound_connections_active.load(Ordering::Relaxed),
        1
    );

    // The HTTP transport already released its slot. A delayed kernel event
    // must not consume the remaining raw socket's reservation.
    counters.enable_host_tcp_close_tracking();
    assert!(counters.track_host_tcp_close(40_001, 443));
    release_outbound_connection(&supervisor, 77, 40_001, 443).await;
    assert_eq!(
        counters.outbound_connections_active.load(Ordering::Relaxed),
        1
    );

    release_outbound_connection(&supervisor, 77, 18_105, 40_000).await;
    assert_eq!(
        counters.outbound_connections_active.load(Ordering::Relaxed),
        1,
        "closing an accepted inbound socket must not release an outbound slot"
    );
    counters.enable_host_socket_lifecycle();
    release_outbound_connection(&supervisor, 77, 40_002, 443).await;
    assert_eq!(
        counters.outbound_connections_active.load(Ordering::Relaxed),
        1,
        "host-owned resource lifetimes must not be decremented by delayed kernel events"
    );
}

fn dummy_stats() -> ExecutionStats {
    ExecutionStats {
        instance_id: common::types::InstanceId::new(),
        fuel_limit: 10,
        fuel_consumed: 5,
        ram_bytes: 1024,
        wall_clock_ms: 1,
        trap: None,
        io_stats: runtime::limits::IoStats {
            open_fds_peak: 0,
            fs_bytes_written: 0,
            net_egress_bytes: 0,
            outbound_connections: 0,
        },
    }
}

fn make_supervisor_test_store() -> (Store, NamedTempFile) {
    let file = NamedTempFile::new().unwrap();
    let store = Store::open(file.path()).unwrap();
    (store, file)
}

fn minimal_prepared_module(runtime: &runtime::WasmRuntime, app_id: &AppId) -> Arc<PreparedModule> {
    let wasm_bytes = wat::parse_str(
        r#"
        (component
            (core module $m
                (memory (export "memory") 1)
                (func (export "run")
                    nop
                )
            )
            (core instance $i (instantiate $m))
            (type $run-func (func))
            (func $run (type $run-func) (canon lift (core func $i "run")))
            (instance $cli-run
                (export "run" (func $run))
            )
            (export "wasi:cli/run@0.2.6" (instance $cli-run))
        )
        "#,
    )
    .unwrap();
    let artifact = runtime.compile(&wasm_bytes).unwrap();
    Arc::new(
        runtime
            .prepare(
                &artifact,
                common::types::AppConfig::default_for(app_id.clone()),
            )
            .unwrap(),
    )
}

async fn make_test_supervisor(
    bind_addr: IpAddr,
    port_start: u16,
    port_end: u16,
) -> (
    Arc<Supervisor>,
    Arc<PortAllocator>,
    Arc<UpstreamRegistry>,
    Arc<LocalServiceRegistry>,
) {
    let (store, _db) = make_supervisor_test_store();
    let runtime = runtime::WasmRuntime::new().unwrap();
    let port_alloc = Arc::new(PortAllocator::new(bind_addr, port_start, port_end));
    let upstream_registry = Arc::new(UpstreamRegistry::new());
    let service_registry = Arc::new(LocalServiceRegistry::default());
    let host_router = Arc::new(HostRouter::default());
    let (event_tx, _event_rx) = mpsc::channel(8);

    let supervisor = Supervisor::new(
        store,
        "test-node".to_string(),
        runtime,
        port_alloc.clone(),
        upstream_registry.clone(),
        host_router,
        service_registry.clone(),
        9080,
        4 * 1024 * 1024 * 1024,
        Arc::new(|_, _| Vec::new()),
        event_tx,
        None,
    );

    (supervisor, port_alloc, upstream_registry, service_registry)
}

#[tokio::test]
async fn test_namespace_map_can_be_wired_after_supervisor_is_shared() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080, 18090).await;
    let shared_supervisor = supervisor.clone();
    let namespace_map = Arc::new(ebpf_monitor::NamespaceMap::new_fallback());

    supervisor.set_namespace_map(namespace_map.clone());

    let installed = shared_supervisor
        .namespace_map()
        .expect("shared supervisor should observe the installed namespace map");
    assert!(Arc::ptr_eq(&installed, &namespace_map));
}

#[tokio::test]
async fn application_pool_must_fit_node_memory_budget() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18101, 18110).await;
    let mut config = AppConfig::default_for(AppId("default/oversized:v1".to_string()));
    config.memory_limit = common::types::MemoryPages(8192);
    config.max_instances = 9;

    let error = supervisor
        .check_resource_limits(&config)
        .expect_err("4.5 GiB declared pool must not fit a 4 GiB node budget");
    assert!(error.to_string().contains("exceeds node budget"));
}

#[tokio::test]
async fn undeployed_application_cannot_be_cold_started_from_retained_artifacts() {
    let (supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18091, 18100).await;
    let app_id = AppId::new_namespaced("production", "removed", "v1");
    supervisor
        .store()
        .mark_undeployed(&app_id.0)
        .expect("undeploy marker should be persisted");

    let error = supervisor
        .ensure_instance(&app_id)
        .await
        .expect_err("undeployed app must not be cold-started");
    assert!(error.to_string().contains("is undeployed"));
}

#[test]
fn test_policy_metrics_export_flushes_deltas_once() {
    let exported_metrics = metrics::exporter::Metrics::new();
    let policy_metrics = exported_metrics.policy.clone();
    let counters = Arc::new(PolicyCounters::new());
    counters.connection_denied_total.store(2, Ordering::Relaxed);
    counters.egress_denied_total.store(3, Ordering::Relaxed);
    counters.egress_bytes.store(101, Ordering::Relaxed);
    counters.io_read_timeouts.store(2, Ordering::Relaxed);
    counters.fd_denied_total.store(5, Ordering::Relaxed);
    counters.fs_write_denied_total.store(7, Ordering::Relaxed);
    counters.bind_denied_total.store(11, Ordering::Relaxed);
    counters.dns_denied_total.store(13, Ordering::Relaxed);
    counters
        .outbound_connections_active
        .store(17, Ordering::Relaxed);
    counters.open_fds.store(19, Ordering::Relaxed);
    counters.current_memory_bytes.store(23, Ordering::Relaxed);
    counters.current_table_elements.store(29, Ordering::Relaxed);
    counters
        .memory_growth_denied_total
        .store(31, Ordering::Relaxed);
    counters
        .table_growth_denied_total
        .store(37, Ordering::Relaxed);

    let mut instances = vec![dummy_managed_instance_with_counters(counters.clone())];
    Supervisor::export_policy_metrics(&policy_metrics, &mut instances);
    Supervisor::export_policy_metrics(&policy_metrics, &mut instances);

    assert_eq!(policy_metrics.connection_denied_total.get(), 2);
    assert_eq!(policy_metrics.egress_denied_total.get(), 3);
    assert_eq!(policy_metrics.fd_denied_total.get(), 5);
    assert_eq!(policy_metrics.fs_write_denied_total.get(), 7);
    assert_eq!(policy_metrics.bind_denied_total.get(), 11);
    assert_eq!(policy_metrics.dns_denied_total.get(), 13);
    assert_eq!(policy_metrics.memory_growth_denied_total.get(), 31);
    assert_eq!(policy_metrics.table_growth_denied_total.get(), 37);
    assert_eq!(policy_metrics.active_outbound_connections.get(), 17);
    assert_eq!(policy_metrics.open_fds.get(), 19);
    assert_eq!(
        policy_metrics
            .io_timeouts_total
            .with_label_values(&["read"])
            .get(),
        2
    );
    let app = instances[0].app_id.0.as_str();
    let id = instances[0].id.0.to_string();
    assert_eq!(
        policy_metrics
            .instance_egress_bytes
            .with_label_values(&[app, &id])
            .get(),
        101
    );
    assert_eq!(
        policy_metrics
            .instance_outbound_connections
            .with_label_values(&[app, &id])
            .get(),
        17
    );
    assert_eq!(
        policy_metrics
            .instance_network_denials
            .with_label_values(&[app, &id, "egress"])
            .get(),
        3
    );
    assert_eq!(
        policy_metrics
            .instance_io_timeouts
            .with_label_values(&[app, &id, "read"])
            .get(),
        2
    );
    policy_metrics.remove_instance_network(app, &id);
    let families = exported_metrics.registry.gather();
    for name in [
        "wasm_policy_instance_egress_bytes",
        "wasm_policy_instance_io_timeouts",
    ] {
        assert!(families
            .iter()
            .find(|family| family.name() == name)
            .is_none_or(|family| family.get_metric().is_empty()));
    }
    assert_eq!(
        policy_metrics
            .io_timeouts_total
            .with_label_values(&["read"])
            .get(),
        2
    );
    assert_eq!(policy_metrics.current_memory_bytes.get(), 23);
    assert_eq!(policy_metrics.current_table_elements.get(), 29);
}

#[test]
fn test_policy_metrics_export_aggregates_live_gauges_across_instances() {
    let policy_metrics = metrics::exporter::Metrics::new().policy;
    let counters_a = Arc::new(PolicyCounters::new());
    counters_a
        .outbound_connections_active
        .store(2, Ordering::Relaxed);
    counters_a.open_fds.store(3, Ordering::Relaxed);
    counters_a.current_memory_bytes.store(5, Ordering::Relaxed);
    counters_a
        .current_table_elements
        .store(7, Ordering::Relaxed);

    let counters_b = Arc::new(PolicyCounters::new());
    counters_b
        .outbound_connections_active
        .store(5, Ordering::Relaxed);
    counters_b.open_fds.store(7, Ordering::Relaxed);
    counters_b.current_memory_bytes.store(11, Ordering::Relaxed);
    counters_b
        .current_table_elements
        .store(13, Ordering::Relaxed);

    let mut instances = vec![
        dummy_managed_instance_with_counters(counters_a),
        dummy_managed_instance_with_counters(counters_b),
    ];
    Supervisor::export_policy_metrics(&policy_metrics, &mut instances);

    assert_eq!(policy_metrics.active_outbound_connections.get(), 7);
    assert_eq!(policy_metrics.open_fds.get(), 10);
    assert_eq!(policy_metrics.current_memory_bytes.get(), 16);
    assert_eq!(policy_metrics.current_table_elements.get(), 20);
}

#[tokio::test]
async fn test_supervisor_command_channel_closed() {
    let (tx, rx) = tokio::sync::mpsc::channel::<SupervisorCommand>(256);
    drop(rx);

    // Sending to a closed channel should fail
    let result = tx.try_send(SupervisorCommand::KillLargestInstance {
        reason: "test".to_string(),
    });
    assert!(result.is_err());
}

#[test]
fn test_supervisor_command_debug_format() {
    let cmd = SupervisorCommand::KillLargestInstance {
        reason: "OOM".to_string(),
    };
    let debug_str = format!("{:?}", cmd);
    assert!(debug_str.contains("KillLargestInstance"));
    assert!(debug_str.contains("OOM"));

    let cmd = SupervisorCommand::PruneIdleInstances {
        idle_threshold_secs: 60,
    };
    let debug_str = format!("{:?}", cmd);
    assert!(debug_str.contains("PruneIdleInstances"));
    assert!(debug_str.contains("60"));
}

#[tokio::test]
async fn test_shutdown_timeout_keeps_stale_listener_fenced_until_reap() {
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let port = 32123;
    let addr = std::net::SocketAddr::new(bind_ip, port);
    let app_id = AppId::new("test-app", "v1");
    let instance_id = common::types::InstanceId::new();

    let (supervisor, port_alloc, upstream_registry, service_registry) =
        make_test_supervisor(bind_ip, port, port).await;

    let runtime = runtime::WasmRuntime::new().unwrap();
    let prepared = minimal_prepared_module(&runtime, &app_id);

    let listener = TcpListener::bind(addr).await.unwrap();
    let allocated_port = port_alloc.allocate().unwrap();
    assert_eq!(allocated_port, port);

    let (shutdown_tx, shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _listener = listener;
        let _ = shutdown_rx.await;
        tokio::time::sleep(Duration::from_millis(75)).await;
        dummy_stats()
    });

    upstream_registry
        .add(
            &app_id,
            proxy::upstream::UpstreamEndpoint { addr, h2c: false },
        )
        .await;
    service_registry.register(&app_id, addr).await;
    service_registry
        .bind_source_port(port, app_id.clone())
        .await;

    {
        let mut pools = supervisor.pools.write().await;
        pools.insert(
            app_id.0.clone(),
            InstancePool {
                config: common::types::AppConfig::default_for(app_id.clone()),
                prepared,
                instances: vec![ManagedInstance {
                    id: instance_id.clone(),
                    app_id: app_id.clone(),
                    addr,
                    state: common::types::InstanceState::Ready { addr },
                    spawned_at: Instant::now(),
                    last_request_at: Instant::now(),
                    request_count: 0,
                    task: Some(task),
                    shutdown_tx: Some(shutdown_tx),
                    billing_info: BillingInfo {
                        tenant_id: "tenant-a".to_string(),
                        fuel_quota: 100,
                        ram_bytes: 2048,
                    },
                    tid: None,
                    policy_counters: None,
                    last_policy_export: PolicyCounterSnapshot::default(),
                    trigger_handle: None,
                }],
            },
        );
    }

    let err = supervisor
        .kill_instance_gracefully(
            &app_id,
            &instance_id,
            Duration::ZERO,
            Duration::from_millis(5),
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("shutdown timed out"));
    assert!(
        supervisor.forget_app(&app_id).await.is_err(),
        "timed-out guests must remain tracked until their exit is reaped"
    );

    assert_eq!(upstream_registry.count(&app_id).await, 0);
    assert!(service_registry
        .resolve("default", "test-app")
        .await
        .is_none());
    assert!(tokio::net::TcpStream::connect(addr).await.is_ok());
    assert!(port_alloc.allocate().is_err());

    {
        let pools = supervisor.pools.read().await;
        let pool = pools.get(&app_id.0).unwrap();
        assert_eq!(pool.active_count(), 0);
        assert_eq!(pool.instance_count(), 1);
        assert!(matches!(
            pool.instances[0].state,
            common::types::InstanceState::ExitTimedOut { .. }
        ));
    }

    tokio::time::sleep(Duration::from_millis(100)).await;
    supervisor.reap_finished_shutdowns().await;

    let reused_port = port_alloc.allocate().unwrap();
    assert_eq!(reused_port, port);
    assert!(tokio::net::TcpStream::connect(addr).await.is_err());

    {
        let pools = supervisor.pools.read().await;
        let pool = pools.get(&app_id.0).unwrap();
        assert_eq!(pool.instance_count(), 0);
    }
}

#[tokio::test]
async fn restrictive_network_contract_is_enforced_at_supervisor_admission() {
    let (mut supervisor, _, _, _) =
        make_test_supervisor(IpAddr::V4(Ipv4Addr::LOCALHOST), 18080, 18090).await;
    Arc::get_mut(&mut supervisor)
        .unwrap()
        .configure_network_admission(common::policy::NetworkAdmissionConfig {
            protected_namespaces: vec!["agents".into()],
            denied_cidrs: vec!["172.20.0.10/32".into()],
            allowed_preopen_roots: Vec::new(),
        })
        .unwrap();
    let mut app = AppConfig::default_for(AppId::new_namespaced("agents", "harness", "v1"));
    assert!(supervisor.check_resource_limits(&app).is_err());
    app.policy = Some(common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            profile: Some(common::policy::NetworkProfile::Isolated),
            ..Default::default()
        }),
        ..Default::default()
    });
    supervisor.check_resource_limits(&app).unwrap();
    app.extended_limits = Some(
        serde_json::from_value(serde_json::json!({
            "max_net_egress_bytes": 1024,
            "max_outbound_connections": 0,
        }))
        .unwrap(),
    );
    let effective = supervisor.effective_network_policy(&app).unwrap();
    assert_eq!(effective.network.max_egress_bytes, 1024);
    assert_eq!(effective.network.max_outbound_connections, 0);
    assert!(supervisor
        .effective_network_policy(&app)
        .unwrap()
        .network
        .denied_cidrs
        .contains(&"172.20.0.10/32".into()));
}

#[tokio::test]
async fn caller_restricted_v2_target_cannot_be_reached_through_direct_port() {
    let (store, _file) = make_supervisor_test_store();
    let registry = Arc::new(LocalServiceRegistry::default());
    let target = AppId::new_namespaced("agents", "broker", "v2");
    let addr = "127.0.0.1:18105".parse().unwrap();
    registry.register(&target, addr).await;
    store
        .save_gateway_config(
            &target.0,
            &common::types::GatewayRouteConfig {
                allowed_callers: Some(vec!["agents/harness:v1".into()]),
                ..Default::default()
            },
        )
        .unwrap();
    let caller = crate::network_interceptor::NetworkInterceptor::new(
        registry.clone(),
        AppId::new_namespaced("agents", "harness", "v1"),
    )
    .with_store(store);
    assert!(matches!(
        caller
            .check_connect("127.0.0.1:40000".parse().unwrap(), addr)
            .await,
        crate::network_interceptor::ConnectDecision::Deny { .. }
    ));
    assert_eq!(registry.resolve_app_by_port(18105).await, Some(target));
}

#[tokio::test]
async fn restore_from_storage_recompiles_verified_raw_wasm_after_hmac_key_rotation() {
    use sha2::Digest;

    let (store, _db) = make_supervisor_test_store();
    let app_id = AppId::new("restart-app", "v1");
    let config = AppConfig::default_for(app_id.clone());
    let wasm_bytes = wat::parse_str(
        r#"
        (component
            (core module $m
                (func (export "run")
                    nop
                )
            )
            (core instance $i (instantiate $m))
            (type $run-func (func))
            (func $run (type $run-func) (canon lift (core func $i "run")))
            (instance $cli-run
                (export "run" (func $run))
            )
            (export "wasi:cli/run@0.2.6" (instance $cli-run))
        )
        "#,
    )
    .unwrap();
    let sha256 = hex::encode(sha2::Sha256::digest(&wasm_bytes));

    let runtime_old = runtime::WasmRuntime::new()
        .unwrap()
        .with_artifact_hmac_key([0x11u8; 32]);
    let old_artifact = runtime_old.compile(&wasm_bytes).unwrap();
    store.save_raw_wasm(&sha256, &wasm_bytes).unwrap();
    store
        .persist_deployment(&app_id, &old_artifact, &config, &sha256)
        .unwrap();

    // Simulate a node restart with a new ephemeral HMAC key.
    let runtime_new = runtime::WasmRuntime::new()
        .unwrap()
        .with_artifact_hmac_key([0x22u8; 32]);
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let (event_tx, _event_rx) = mpsc::channel(8);
    let supervisor = Supervisor::new(
        store.clone(),
        "test-node".to_string(),
        runtime_new.clone(),
        Arc::new(PortAllocator::new(bind_ip, 32200, 32210)),
        Arc::new(UpstreamRegistry::new()),
        Arc::new(HostRouter::default()),
        Arc::new(LocalServiceRegistry::default()),
        9080,
        4 * 1024 * 1024 * 1024,
        Arc::new(|_, _| Vec::new()),
        event_tx,
        None,
    );

    supervisor
        .restore_from_storage()
        .await
        .expect("restore_from_storage should recompile from SHA-256 verified raw_wasm");
    assert!(supervisor.pools.read().await.contains_key(&app_id.0));

    let prepared = supervisor.pools.read().await[&app_id.0].prepared.clone();
    supervisor.restore_from_storage().await.unwrap();
    assert!(Arc::ptr_eq(
        &prepared,
        &supervisor.pools.read().await[&app_id.0].prepared
    ));

    // Re-stored artifact should now verify directly under the new runtime key.
    let refreshed = store.load_artifact(&app_id).unwrap().unwrap();
    assert!(runtime_new.prepare(&refreshed, config.clone()).is_ok());

    // In-place redeploy refresh must drop the stale pool and PreparedModule.
    supervisor.refresh_deployed_app(&app_id).await.unwrap();
    assert!(!supervisor.pools.read().await.contains_key(&app_id.0));
    drop(prepared);

    // Tampering with raw_wasm must fail closed when the artifact MAC does not match.
    store.save_raw_wasm(&sha256, b"corrupted-wasm").unwrap();
    let runtime_third = runtime::WasmRuntime::new()
        .unwrap()
        .with_artifact_hmac_key([0x33u8; 32]);
    let (event_tx2, _event_rx2) = mpsc::channel(8);
    let supervisor_tampered = Supervisor::new(
        store,
        "test-node".to_string(),
        runtime_third,
        Arc::new(PortAllocator::new(bind_ip, 32220, 32230)),
        Arc::new(UpstreamRegistry::new()),
        Arc::new(HostRouter::default()),
        Arc::new(LocalServiceRegistry::default()),
        9080,
        4 * 1024 * 1024 * 1024,
        Arc::new(|_, _| Vec::new()),
        event_tx2,
        None,
    );
    assert!(supervisor_tampered.restore_from_storage().await.is_err());
}

#[tokio::test]
async fn test_drain_egress_instance_fences_routing_preserves_inflight_and_shuts_down_on_completion()
{
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let port = 32131;
    let addr = std::net::SocketAddr::new(bind_ip, port);
    let app_id = AppId::new("egress-drain-app", "v1");
    let instance_id = common::types::InstanceId::new();

    let (supervisor, port_alloc, upstream_registry, service_registry) =
        make_test_supervisor(bind_ip, port, port).await;

    let runtime = runtime::WasmRuntime::new().unwrap();
    let prepared = minimal_prepared_module(&runtime, &app_id);

    let listener = TcpListener::bind(addr).await.unwrap();
    let allocated_port = port_alloc.allocate().unwrap();
    assert_eq!(allocated_port, port);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    if let Ok((mut sock, _)) = accepted {
                        use tokio::io::AsyncWriteExt;
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                    }
                }
            }
        }
        dummy_stats()
    });

    let counters = Arc::new(runtime::policy_tracker::PolicyCounters::new());
    counters.http_activity.enable_http_serving();
    let inflight_guard = counters.http_activity.begin().unwrap();
    counters
        .egress_bytes
        .store(750, std::sync::atomic::Ordering::Release);

    upstream_registry
        .add(
            &app_id,
            proxy::upstream::UpstreamEndpoint { addr, h2c: false },
        )
        .await;
    service_registry.register(&app_id, addr).await;
    service_registry
        .bind_source_port(port, app_id.clone())
        .await;

    let mut cfg = common::types::AppConfig::default_for(app_id.clone());
    cfg.max_instances = 1;
    cfg.policy = Some(common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            max_egress_bytes: Some(1000),
            egress_drain_threshold_percent: Some(75),
            egress_drain_timeout_secs: Some(10),
            ..common::policy::NetworkPolicyConfig::default()
        }),
        filesystem: None,
    });
    supervisor
        .store
        .save_meta(&format!("control-desired-instances:{}", app_id.0), "0")
        .unwrap();

    {
        let mut pools = supervisor.pools.write().await;
        pools.insert(
            app_id.0.clone(),
            InstancePool {
                config: cfg,
                prepared,
                instances: vec![ManagedInstance {
                    id: instance_id.clone(),
                    app_id: app_id.clone(),
                    addr,
                    state: common::types::InstanceState::Ready { addr },
                    spawned_at: Instant::now(),
                    last_request_at: Instant::now(),
                    request_count: 1,
                    task: Some(task),
                    shutdown_tx: Some(shutdown_tx),
                    billing_info: BillingInfo {
                        tenant_id: "tenant-a".to_string(),
                        fuel_quota: 100,
                        ram_bytes: 2048,
                    },
                    tid: None,
                    policy_counters: Some(counters.clone()),
                    last_policy_export: PolicyCounterSnapshot::default(),
                    trigger_handle: None,
                }],
            },
        );
    }

    assert!(supervisor
        .drain_egress_instance(&app_id, &instance_id)
        .await
        .unwrap());
    assert!(!supervisor
        .drain_egress_instance(&app_id, &instance_id)
        .await
        .unwrap());

    assert_eq!(upstream_registry.count(&app_id).await, 0);
    assert!(service_registry
        .resolve("default", "egress-drain-app")
        .await
        .is_none());
    assert!(counters.http_activity.begin().is_none());

    tokio::time::sleep(Duration::from_millis(60)).await;
    assert!(
        tokio::net::TcpStream::connect(addr).await.is_ok(),
        "draining instance must stay alive while in-flight HTTP request is active"
    );
    assert!(port_alloc.allocate().is_err());

    drop(inflight_guard);
    let mut released = false;
    for _ in 0..40 {
        if port_alloc.allocate().is_ok() {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        released,
        "draining instance should shut down promptly and release its port once in-flight work finishes"
    );
}

#[tokio::test]
async fn test_undeploy_app_cancels_and_awaits_active_egress_drain() {
    let bind_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let port = 32132;
    let addr = std::net::SocketAddr::new(bind_ip, port);
    let app_id = AppId::new("egress-undeploy-app", "v1");
    let instance_id = common::types::InstanceId::new();

    let (supervisor, port_alloc, upstream_registry, service_registry) =
        make_test_supervisor(bind_ip, port, port).await;

    let runtime = runtime::WasmRuntime::new().unwrap();
    let prepared = minimal_prepared_module(&runtime, &app_id);

    let listener = TcpListener::bind(addr).await.unwrap();
    let allocated_port = port_alloc.allocate().unwrap();
    assert_eq!(allocated_port, port);

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel();
    let task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                accepted = listener.accept() => {
                    if let Ok((mut sock, _)) = accepted {
                        use tokio::io::AsyncWriteExt;
                        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                    }
                }
            }
        }
        dummy_stats()
    });

    let counters = Arc::new(runtime::policy_tracker::PolicyCounters::new());
    counters.http_activity.enable_http_serving();
    let _held_inflight = counters.http_activity.begin().unwrap();
    counters
        .egress_bytes
        .store(800, std::sync::atomic::Ordering::Release);

    upstream_registry
        .add(
            &app_id,
            proxy::upstream::UpstreamEndpoint { addr, h2c: false },
        )
        .await;
    service_registry.register(&app_id, addr).await;

    let mut cfg = common::types::AppConfig::default_for(app_id.clone());
    cfg.max_instances = 1;
    cfg.policy = Some(common::policy::PolicyConfig {
        network: Some(common::policy::NetworkPolicyConfig {
            max_egress_bytes: Some(1000),
            egress_drain_threshold_percent: Some(75),
            egress_drain_timeout_secs: Some(60),
            ..common::policy::NetworkPolicyConfig::default()
        }),
        filesystem: None,
    });
    supervisor
        .store
        .save_meta(&format!("control-desired-instances:{}", app_id.0), "0")
        .unwrap();

    {
        let mut pools = supervisor.pools.write().await;
        pools.insert(
            app_id.0.clone(),
            InstancePool {
                config: cfg,
                prepared,
                instances: vec![ManagedInstance {
                    id: instance_id.clone(),
                    app_id: app_id.clone(),
                    addr,
                    state: common::types::InstanceState::Ready { addr },
                    spawned_at: Instant::now(),
                    last_request_at: Instant::now(),
                    request_count: 1,
                    task: Some(task),
                    shutdown_tx: Some(shutdown_tx),
                    billing_info: BillingInfo {
                        tenant_id: "tenant-a".to_string(),
                        fuel_quota: 100,
                        ram_bytes: 2048,
                    },
                    tid: None,
                    policy_counters: Some(counters),
                    last_policy_export: PolicyCounterSnapshot::default(),
                    trigger_handle: None,
                }],
            },
        );
    }

    assert!(supervisor
        .drain_egress_instance(&app_id, &instance_id)
        .await
        .unwrap());

    tokio::time::timeout(Duration::from_secs(3), supervisor.undeploy_app(&app_id))
        .await
        .expect("undeploy should cancel active egress drain promptly")
        .unwrap();
    assert!(port_alloc.allocate().is_ok());
}
