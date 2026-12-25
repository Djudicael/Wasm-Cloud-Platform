// crates/proxy/src/health.rs
use crate::backpressure::BackpressureSignal;
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::get,
    Json, Router,
};
use common::health::{
    AppHealthSummary, DependencyHealth, NodeHealthReport, NodeHealthStatus, ProbeType,
};
use messaging::reconnect::NatsHealth;
use serde::Serialize;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::RwLock;

// -----------------------------------------------------------------------------
// Health Response Types
// -----------------------------------------------------------------------------

#[derive(Serialize)]
pub struct HealthResponse {
    pub status: String,
    pub node_id: String,
    pub nats_connected: bool,
    pub active_instances: u32,
    pub accepting_requests: bool,
}

// -----------------------------------------------------------------------------
// Health State & Config
// -----------------------------------------------------------------------------

/// Cached result of the background dependency health evaluation.
#[derive(Debug, Clone)]
pub struct DependencySnapshot {
    pub dependencies: Vec<DependencyHealth>,
    pub updated_at: Instant,
    /// Per-checker consecutive timeout counts used to apply `failure_threshold`
    /// hysteresis before flipping `/readyz` to 503 on transient write contention.
    pub consecutive_timeouts: std::collections::HashMap<String, u32>,
}

/// Shared state for all health check endpoints.
#[derive(Clone)]
pub struct HealthState {
    pub node_id: String,
    pub nats_health: Arc<NatsHealth>,
    pub backpressure: Arc<BackpressureSignal>,
    pub started_at: Instant,
    pub startup_complete: Arc<std::sync::atomic::AtomicBool>,
    pub instance_count_provider: Arc<dyn InstanceCountProvider + Send + Sync>,
    pub dependency_checkers: Arc<Vec<Arc<dyn DependencyChecker + Send + Sync>>>,
    pub dependency_cache: Arc<std::sync::RwLock<Option<DependencySnapshot>>>,
    pub app_health_registry: Arc<RwLock<AppHealthRegistry>>,
    pub config: HealthCheckConfig,
}

/// Configuration for health check behavior.
#[derive(Debug, Clone)]
pub struct HealthCheckConfig {
    /// Minimum free disk space in bytes (default: 1 GB).
    pub min_disk_free_bytes: u64,
    /// Minimum free filesystem inodes (default: 10,000).
    pub min_disk_free_inodes: u64,
    /// Maximum process memory in bytes (default: 4 GB).
    pub max_memory_bytes: u64,
    /// Number of consecutive failures before marking a dependency unhealthy (default: 3).
    pub failure_threshold: u32,
    /// Number of consecutive successes before marking a dependency healthy (default: 2).
    pub success_threshold: u32,
    /// Interval between background health event evaluations.
    pub check_interval: std::time::Duration,
    /// Timeout for individual dependency checks.
    pub check_timeout: std::time::Duration,
    /// Interval between background dependency snapshot refreshes (default: 2s).
    pub probe_refresh_interval: std::time::Duration,
    /// Maximum age of a dependency snapshot before probes report Unhealthy (default: 10s).
    pub snapshot_max_age: std::time::Duration,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        HealthCheckConfig {
            min_disk_free_bytes: 1024 * 1024 * 1024, // 1 GB
            min_disk_free_inodes: 10_000,
            max_memory_bytes: 4 * 1024 * 1024 * 1024, // 4 GB
            failure_threshold: 3,
            success_threshold: 2,
            check_interval: std::time::Duration::from_secs(10),
            check_timeout: std::time::Duration::from_secs(5),
            probe_refresh_interval: std::time::Duration::from_secs(2),
            snapshot_max_age: std::time::Duration::from_secs(10),
        }
    }
}

impl HealthState {
    /// Run all registered dependency checkers on blocking threads with per-checker
    /// timeouts and publish the resulting snapshot into `dependency_cache`.
    ///
    /// Transient checker timeouts (for example, `redb` waiting on a burst
    /// `persist_deployment` write transaction) are classified as `Degraded`
    /// until `config.failure_threshold` consecutive timeouts occur, preventing
    /// spurious `/readyz` 503s while still surfacing sustained hangs.
    pub async fn refresh_dependency_snapshot(&self) -> Vec<DependencyHealth> {
        let timeout = self.config.check_timeout;
        let failure_threshold = self.config.failure_threshold.max(1);
        let prev_timeouts = self
            .dependency_cache
            .read()
            .ok()
            .and_then(|guard| guard.as_ref().map(|s| s.consecutive_timeouts.clone()))
            .unwrap_or_default();

        let mut handles = Vec::with_capacity(self.dependency_checkers.len());
        for checker in self.dependency_checkers.iter() {
            let checker = Arc::clone(checker);
            handles.push(async move {
                let name = checker.name().to_string();
                let blocking_checker = Arc::clone(&checker);
                match tokio::time::timeout(
                    timeout,
                    tokio::task::spawn_blocking(move || blocking_checker.check()),
                )
                .await
                {
                    Ok(Ok(health)) => (health, false),
                    Ok(Err(join_err)) => (
                        DependencyHealth {
                            name,
                            status: common::health::DependencyStatus::Unhealthy,
                            message: format!("dependency check task failed: {join_err}"),
                            latency_ms: None,
                            last_check: jiff::Timestamp::now().to_string(),
                        },
                        false,
                    ),
                    Err(_) => (
                        DependencyHealth {
                            name,
                            status: common::health::DependencyStatus::Unhealthy,
                            message: format!(
                                "dependency check timed out after {}ms",
                                timeout.as_millis()
                            ),
                            latency_ms: Some(timeout.as_millis() as u64),
                            last_check: jiff::Timestamp::now().to_string(),
                        },
                        true,
                    ),
                }
            });
        }

        let raw_results = futures::future::join_all(handles).await;
        let mut next_timeouts = std::collections::HashMap::new();
        let mut dependencies = Vec::with_capacity(raw_results.len());
        for (mut health, timed_out) in raw_results {
            if timed_out {
                let count = prev_timeouts
                    .get(&health.name)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(1);
                next_timeouts.insert(health.name.clone(), count);
                if count < failure_threshold {
                    health.status = common::health::DependencyStatus::Degraded;
                    health.message = format!(
                        "dependency check timed out after {}ms (consecutive {count}/{failure_threshold})",
                        timeout.as_millis()
                    );
                    tracing::warn!(
                        dependency = %health.name,
                        consecutive_timeouts = count,
                        failure_threshold,
                        timeout_ms = timeout.as_millis() as u64,
                        "transient dependency health check timeout; marking degraded"
                    );
                } else {
                    health.status = common::health::DependencyStatus::Unhealthy;
                    health.message = format!(
                        "dependency check timed out after {}ms (consecutive {count}/{failure_threshold})",
                        timeout.as_millis()
                    );
                    tracing::warn!(
                        dependency = %health.name,
                        consecutive_timeouts = count,
                        failure_threshold,
                        timeout_ms = timeout.as_millis() as u64,
                        "dependency health check exceeded timeout threshold; marking unhealthy"
                    );
                }
            }
            dependencies.push(health);
        }

        if let Ok(mut guard) = self.dependency_cache.write() {
            *guard = Some(DependencySnapshot {
                dependencies: dependencies.clone(),
                updated_at: Instant::now(),
                consecutive_timeouts: next_timeouts,
            });
        }
        dependencies
    }

    /// Spawn a dedicated background task that periodically refreshes the
    /// in-memory dependency snapshot without blocking HTTP probe handlers.
    pub fn start_dependency_monitor(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        let interval_dur = self
            .config
            .probe_refresh_interval
            .max(std::time::Duration::from_millis(100));
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(interval_dur);
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let _ = state.refresh_dependency_snapshot().await;
            }
        })
    }

    /// Read the cached dependency snapshot in O(1) without performing any
    /// synchronous disk or network I/O. If the snapshot is older than
    /// `config.snapshot_max_age`, an `Unhealthy` staleness entry is appended so
    /// persistent dependency hangs are never masked.
    pub fn cached_dependencies(&self) -> Vec<DependencyHealth> {
        let max_age = self.config.snapshot_max_age;
        if let Ok(guard) = self.dependency_cache.read() {
            if let Some(snapshot) = guard.as_ref() {
                let mut deps = snapshot.dependencies.clone();
                let age = snapshot.updated_at.elapsed();
                if age > max_age {
                    deps.push(DependencyHealth {
                        name: "health_monitor".to_string(),
                        status: common::health::DependencyStatus::Unhealthy,
                        message: format!(
                            "dependency health snapshot is stale ({}ms > {}ms)",
                            age.as_millis(),
                            max_age.as_millis()
                        ),
                        latency_ms: Some(age.as_millis() as u64),
                        last_check: jiff::Timestamp::now().to_string(),
                    });
                }
                return deps;
            }
        }

        if self.dependency_checkers.is_empty() {
            return Vec::new();
        }

        let age = self.started_at.elapsed();
        if age > max_age {
            vec![DependencyHealth {
                name: "health_monitor".to_string(),
                status: common::health::DependencyStatus::Unhealthy,
                message: format!(
                    "dependency health snapshot unavailable after {}ms",
                    age.as_millis()
                ),
                latency_ms: Some(age.as_millis() as u64),
                last_check: jiff::Timestamp::now().to_string(),
            }]
        } else {
            Vec::new()
        }
    }
}

/// Trait for providing the current instance count.
/// Implemented by the Supervisor to avoid coupling health checks to Supervisor internals.
pub trait InstanceCountProvider: Send + Sync {
    fn active_instance_count(&self) -> u32;
    fn deployed_app_count(&self) -> u32;
    fn app_health_summaries(&self) -> Vec<AppHealthSummary>;
}

/// Trait for checking a dependency's health.
pub trait DependencyChecker: Send + Sync {
    fn name(&self) -> &str;
    fn check(&self) -> DependencyHealth;
}

/// Registry of per-app health status, updated by Pingora upstream health checks.
pub struct AppHealthRegistry {
    /// Map of app_id → (healthy_count, total_count).
    apps: std::collections::HashMap<String, (u32, u32)>,
}

impl AppHealthRegistry {
    pub fn new() -> Self {
        AppHealthRegistry {
            apps: std::collections::HashMap::new(),
        }
    }

    /// Update the health count for an app.
    pub fn update(&mut self, app_id: &str, healthy: u32, total: u32) {
        self.apps.insert(app_id.to_string(), (healthy, total));
    }

    /// Get the health summary for a specific app.
    pub fn get(&self, app_id: &str) -> Option<(u32, u32)> {
        self.apps.get(app_id).copied()
    }
}

impl Default for AppHealthRegistry {
    fn default() -> Self {
        Self::new()
    }
}

// -----------------------------------------------------------------------------
// Dependency Checker Implementations
// -----------------------------------------------------------------------------

/// NATS dependency checker.
pub struct NatsDependencyChecker {
    nats_health: Arc<NatsHealth>,
}

impl NatsDependencyChecker {
    pub fn new(nats_health: Arc<NatsHealth>) -> Self {
        NatsDependencyChecker { nats_health }
    }
}

impl DependencyChecker for NatsDependencyChecker {
    fn name(&self) -> &str {
        "nats"
    }

    fn check(&self) -> DependencyHealth {
        self.nats_health.check_health()
    }
}

/// Redb dependency checker.
pub struct RedbDependencyChecker {
    checker: storage::health::RedbHealthChecker,
}

impl RedbDependencyChecker {
    pub fn new(store: storage::Store) -> Self {
        RedbDependencyChecker {
            checker: storage::health::RedbHealthChecker::new(store),
        }
    }
}

impl DependencyChecker for RedbDependencyChecker {
    fn name(&self) -> &str {
        "redb"
    }

    fn check(&self) -> DependencyHealth {
        self.checker.check()
    }
}

/// Disk space dependency checker.
pub struct DiskDependencyChecker {
    db_path: std::path::PathBuf,
    min_free_bytes: u64,
    min_free_inodes: u64,
}

impl DiskDependencyChecker {
    pub fn new(db_path: std::path::PathBuf, min_free_bytes: u64, min_free_inodes: u64) -> Self {
        DiskDependencyChecker {
            db_path,
            min_free_bytes,
            min_free_inodes,
        }
    }
}

impl DependencyChecker for DiskDependencyChecker {
    fn name(&self) -> &str {
        "disk"
    }

    fn check(&self) -> DependencyHealth {
        storage::health::check_disk_space(&self.db_path, self.min_free_bytes, self.min_free_inodes)
    }
}

/// Memory dependency checker.
pub struct MemoryDependencyChecker {
    max_bytes: u64,
    detail_provider: Option<Arc<dyn Fn() -> Option<String> + Send + Sync>>,
}

impl MemoryDependencyChecker {
    pub fn new(max_bytes: u64) -> Self {
        MemoryDependencyChecker {
            max_bytes,
            detail_provider: None,
        }
    }

    pub fn with_detail_provider<F>(mut self, provider: F) -> Self
    where
        F: Fn() -> Option<String> + Send + Sync + 'static,
    {
        self.detail_provider = Some(Arc::new(provider));
        self
    }
}

impl DependencyChecker for MemoryDependencyChecker {
    fn name(&self) -> &str {
        "memory"
    }

    fn check(&self) -> DependencyHealth {
        let extra = self.detail_provider.as_ref().and_then(|f| f());
        common::health::check_memory_with_detail(self.max_bytes, extra.as_deref())
    }
}

// -----------------------------------------------------------------------------
// Router
// -----------------------------------------------------------------------------

pub fn health_router(state: HealthState) -> Router {
    Router::new()
        // Kubernetes-style probe endpoints
        .route("/healthz", get(liveness_probe))
        .route("/readyz", get(readiness_probe))
        .route("/livez", get(startup_probe))
        // Backward-compatible endpoint (maps to readiness)
        .route("/health", get(readiness_probe))
        // Detailed status (for operators and wasm-ctl)
        .route("/status", get(detailed_status))
        // Per-app health
        .route("/status/app/{app_id}", get(app_status))
        .with_state(Arc::new(state))
}

// -----------------------------------------------------------------------------
// Probe Handlers
// -----------------------------------------------------------------------------

/// Startup probe: has the node finished initializing?
/// Returns 503 until startup is complete, then 200 forever.
async fn startup_probe(State(state): State<Arc<HealthState>>) -> Response {
    let startup_complete = state
        .startup_complete
        .load(std::sync::atomic::Ordering::Relaxed);

    if startup_complete {
        (
            StatusCode::OK,
            Json(serde_json::json!({
                "status": "ok",
                "node_id": state.node_id,
            })),
        )
            .into_response()
    } else {
        let uptime = state.started_at.elapsed().as_secs();
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "starting",
                "node_id": state.node_id,
                "uptime_secs": uptime,
                "message": "node initialization in progress",
            })),
        )
            .into_response()
    }
}

/// Liveness probe: is the node process alive and functional?
/// Reads the cached dependency snapshot in O(1) without synchronous disk I/O.
/// Does NOT check: NATS (node can be alive without NATS).
async fn liveness_probe(State(state): State<Arc<HealthState>>) -> Response {
    let dependencies: Vec<DependencyHealth> = state
        .cached_dependencies()
        .into_iter()
        .filter(|dep| dep.name != "nats")
        .collect();

    // Determine overall status based on local dependencies only
    let status = compute_status_for_probe(&dependencies, ProbeType::Liveness);

    let response = NodeHealthReport {
        status,
        node_id: state.node_id.clone(),
        timestamp: jiff::Timestamp::now().to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        startup_complete: state
            .startup_complete
            .load(std::sync::atomic::Ordering::Relaxed),
        accepting_requests: state.backpressure.is_accepting(),
        active_instances: state.instance_count_provider.active_instance_count(),
        deployed_apps: state.instance_count_provider.deployed_app_count(),
        dependencies,
        apps: state.instance_count_provider.app_health_summaries(),
    };

    match status {
        NodeHealthStatus::Healthy | NodeHealthStatus::Degraded => {
            (StatusCode::OK, Json(response)).into_response()
        }
        NodeHealthStatus::Unhealthy => {
            let reasons: Vec<String> = response
                .dependencies
                .iter()
                .filter(|dep| dep.status == common::health::DependencyStatus::Unhealthy)
                .map(|dep| format!("{}: {}", dep.name, dep.message))
                .collect();
            tracing::warn!(
                node_id = %response.node_id,
                accepting_requests = response.accepting_requests,
                unhealthy_dependencies = %reasons.join("; "),
                "/readyz returning 503 Service Unavailable"
            );
            (StatusCode::SERVICE_UNAVAILABLE, Json(response)).into_response()
        }
    }
}

/// Readiness probe: can the node serve traffic?
/// Checks: cached dependency snapshot (O(1), non-blocking) + live backpressure state.
async fn readiness_probe(State(state): State<Arc<HealthState>>) -> Response {
    let accepting = state.backpressure.is_accepting();

    // Rejection already establishes non-readiness immediately. When accepting,
    // read the background-refreshed dependency snapshot in O(1) without any
    // synchronous disk/database I/O on the Tokio worker thread.
    let mut dependencies = if accepting {
        state.cached_dependencies()
    } else {
        Vec::new()
    };

    // Add backpressure as a virtual dependency
    dependencies.push(DependencyHealth {
        name: "backpressure".to_string(),
        status: if accepting {
            common::health::DependencyStatus::Healthy
        } else {
            common::health::DependencyStatus::Unhealthy
        },
        message: if accepting {
            "accepting requests".to_string()
        } else {
            "rejecting requests — node at capacity".to_string()
        },
        latency_ms: None,
        last_check: jiff::Timestamp::now().to_string(),
    });

    let status = compute_status_for_probe(&dependencies, ProbeType::Readiness);

    let response = NodeHealthReport {
        status,
        node_id: state.node_id.clone(),
        timestamp: jiff::Timestamp::now().to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        startup_complete: state
            .startup_complete
            .load(std::sync::atomic::Ordering::Relaxed),
        accepting_requests: accepting,
        active_instances: state.instance_count_provider.active_instance_count(),
        deployed_apps: state.instance_count_provider.deployed_app_count(),
        dependencies,
        apps: state.instance_count_provider.app_health_summaries(),
    };

    match status {
        NodeHealthStatus::Healthy | NodeHealthStatus::Degraded => {
            (StatusCode::OK, Json(response)).into_response()
        }
        NodeHealthStatus::Unhealthy => {
            let reasons: Vec<String> = response
                .dependencies
                .iter()
                .filter(|dep| dep.status == common::health::DependencyStatus::Unhealthy)
                .map(|dep| format!("{}: {}", dep.name, dep.message))
                .collect();
            tracing::warn!(
                node_id = %response.node_id,
                accepting_requests = response.accepting_requests,
                unhealthy_dependencies = %reasons.join("; "),
                "/readyz returning 503 Service Unavailable"
            );
            (StatusCode::SERVICE_UNAVAILABLE, Json(response)).into_response()
        }
    }
}

/// Detailed status endpoint for operators.
/// Always returns 200 with the full health report, regardless of health state.
async fn detailed_status(State(state): State<Arc<HealthState>>) -> Json<NodeHealthReport> {
    let mut dependencies = state.cached_dependencies();

    dependencies.push(DependencyHealth {
        name: "backpressure".to_string(),
        status: if state.backpressure.is_accepting() {
            common::health::DependencyStatus::Healthy
        } else {
            common::health::DependencyStatus::Unhealthy
        },
        message: if state.backpressure.is_accepting() {
            "accepting requests".to_string()
        } else {
            "rejecting requests — node at capacity".to_string()
        },
        latency_ms: None,
        last_check: jiff::Timestamp::now().to_string(),
    });

    let status = compute_status_for_probe(&dependencies, ProbeType::Readiness);

    Json(NodeHealthReport {
        status,
        node_id: state.node_id.clone(),
        timestamp: jiff::Timestamp::now().to_string(),
        uptime_secs: state.started_at.elapsed().as_secs(),
        startup_complete: state
            .startup_complete
            .load(std::sync::atomic::Ordering::Relaxed),
        accepting_requests: state.backpressure.is_accepting(),
        active_instances: state.instance_count_provider.active_instance_count(),
        deployed_apps: state.instance_count_provider.deployed_app_count(),
        dependencies,
        apps: state.instance_count_provider.app_health_summaries(),
    })
}

/// Per-app health status.
async fn app_status(Path(app_id): Path<String>, State(state): State<Arc<HealthState>>) -> Response {
    let registry = state.app_health_registry.read().await;

    match registry.get(&app_id) {
        Some((healthy, total)) => {
            let serving = healthy > 0;
            let summary = AppHealthSummary {
                app_id: app_id.clone(),
                instances: total,
                healthy_instances: healthy,
                serving,
            };
            (StatusCode::OK, Json(summary)).into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": format!("app '{}' not found", app_id),
            })),
        )
            .into_response(),
    }
}

// -----------------------------------------------------------------------------
// Status Computation
// -----------------------------------------------------------------------------

/// Compute the overall node health status from dependency health reports.
pub fn compute_status_for_probe(
    dependencies: &[DependencyHealth],
    probe_type: ProbeType,
) -> NodeHealthStatus {
    use common::health::DependencyStatus::*;

    let mut has_degraded = false;

    for dep in dependencies {
        match dep.status {
            Unhealthy => {
                // For liveness, only "local" dependencies matter (redb, memory, disk).
                // NATS being unhealthy does not make the node "not alive".
                // For readiness, any unhealthy dependency makes the node unhealthy.
                match probe_type {
                    ProbeType::Liveness => {
                        if dep.name != "nats" && dep.name != "backpressure" {
                            return NodeHealthStatus::Unhealthy;
                        }
                        // NATS/backpressure unhealthy on liveness → degraded, not unhealthy
                        has_degraded = true;
                    }
                    ProbeType::Readiness | ProbeType::Startup => {
                        return NodeHealthStatus::Unhealthy;
                    }
                }
            }
            Degraded | Unknown => {
                has_degraded = true;
            }
            Healthy => {}
        }
    }

    if has_degraded {
        NodeHealthStatus::Degraded
    } else {
        NodeHealthStatus::Healthy
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejecting_readiness_skips_dependency_io_and_resumes_checks_after_recovery() {
        struct Counts;
        impl InstanceCountProvider for Counts {
            fn active_instance_count(&self) -> u32 {
                0
            }
            fn deployed_app_count(&self) -> u32 {
                0
            }
            fn app_health_summaries(&self) -> Vec<AppHealthSummary> {
                vec![]
            }
        }
        struct Check(Arc<std::sync::atomic::AtomicUsize>);
        impl DependencyChecker for Check {
            fn name(&self) -> &str {
                "test-dependency"
            }
            fn check(&self) -> DependencyHealth {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                DependencyHealth {
                    name: self.name().into(),
                    status: common::health::DependencyStatus::Healthy,
                    message: "checked".into(),
                    latency_ms: None,
                    last_check: String::new(),
                }
            }
        }
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let signal = Arc::new(BackpressureSignal::new());
        let state = Arc::new(HealthState {
            node_id: "test".into(),
            nats_health: Arc::new(NatsHealth::new()),
            backpressure: signal.clone(),
            started_at: Instant::now(),
            startup_complete: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            instance_count_provider: Arc::new(Counts),
            dependency_checkers: Arc::new(vec![Arc::new(Check(calls.clone()))]),
            dependency_cache: Arc::new(std::sync::RwLock::new(None)),
            app_health_registry: Arc::new(RwLock::new(AppHealthRegistry::new())),
            config: HealthCheckConfig::default(),
        });
        signal.set_rejecting();
        assert_eq!(
            readiness_probe(State(state.clone())).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        state.refresh_dependency_snapshot().await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        signal.set_accepting();
        assert_eq!(readiness_probe(State(state)).await.status(), StatusCode::OK);
        // Probe reads cached snapshot without re-running synchronous checker I/O.
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn blocking_dependency_checker_does_not_stall_readiness_and_staleness_returns_503() {
        struct Counts;
        impl InstanceCountProvider for Counts {
            fn active_instance_count(&self) -> u32 {
                0
            }
            fn deployed_app_count(&self) -> u32 {
                0
            }
            fn app_health_summaries(&self) -> Vec<AppHealthSummary> {
                vec![]
            }
        }
        struct SlowCheck(std::time::Duration);
        impl DependencyChecker for SlowCheck {
            fn name(&self) -> &str {
                "slow-redb"
            }
            fn check(&self) -> DependencyHealth {
                std::thread::sleep(self.0);
                DependencyHealth {
                    name: self.name().into(),
                    status: common::health::DependencyStatus::Healthy,
                    message: "slow-ok".into(),
                    latency_ms: Some(self.0.as_millis() as u64),
                    last_check: String::new(),
                }
            }
        }

        let signal = Arc::new(BackpressureSignal::new());
        let state = Arc::new(HealthState {
            node_id: "test-nonblocking".into(),
            nats_health: Arc::new(NatsHealth::new()),
            backpressure: signal.clone(),
            started_at: Instant::now(),
            startup_complete: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            instance_count_provider: Arc::new(Counts),
            dependency_checkers: Arc::new(vec![Arc::new(SlowCheck(
                std::time::Duration::from_secs(5),
            ))]),
            dependency_cache: Arc::new(std::sync::RwLock::new(Some(DependencySnapshot {
                dependencies: vec![DependencyHealth {
                    name: "slow-redb".into(),
                    status: common::health::DependencyStatus::Healthy,
                    message: "ok".into(),
                    latency_ms: Some(1),
                    last_check: String::new(),
                }],
                updated_at: Instant::now(),
                consecutive_timeouts: std::collections::HashMap::new(),
            }))),
            app_health_registry: Arc::new(RwLock::new(AppHealthRegistry::new())),
            config: HealthCheckConfig {
                probe_refresh_interval: std::time::Duration::from_millis(200),
                check_timeout: std::time::Duration::from_secs(2),
                snapshot_max_age: std::time::Duration::from_millis(80),
                ..HealthCheckConfig::default()
            },
        });

        let monitor = state.start_dependency_monitor();

        // While the 5s blocking checker is running in the background, /readyz
        // must still respond immediately (< 10ms) with 200 OK.
        let started = Instant::now();
        let resp = readiness_probe(State(state.clone())).await;
        assert!(
            started.elapsed() < std::time::Duration::from_millis(10),
            "readiness_probe took {:?}",
            started.elapsed()
        );
        assert_eq!(resp.status(), StatusCode::OK);

        // Once the snapshot exceeds snapshot_max_age (80ms) while the checker is
        // still blocked, /readyz must flip to 503 Service Unavailable immediately.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let started = Instant::now();
        let stale_resp = readiness_probe(State(state.clone())).await;
        assert!(
            started.elapsed() < std::time::Duration::from_millis(10),
            "stale readiness_probe took {:?}",
            started.elapsed()
        );
        assert_eq!(stale_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

        // Backpressure rejection still returns 503 immediately regardless of cache.
        signal.set_rejecting();
        assert_eq!(
            readiness_probe(State(state)).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        monitor.abort();
    }

    #[test]
    fn test_compute_status_healthy() {
        let deps = vec![DependencyHealth {
            name: "redb".to_string(),
            status: common::health::DependencyStatus::Healthy,
            message: "ok".to_string(),
            latency_ms: None,
            last_check: "".to_string(),
        }];
        assert_eq!(
            compute_status_for_probe(&deps, ProbeType::Readiness),
            NodeHealthStatus::Healthy
        );
    }

    #[test]
    fn test_compute_status_degraded_nats_on_liveness() {
        let deps = vec![DependencyHealth {
            name: "nats".to_string(),
            status: common::health::DependencyStatus::Unhealthy,
            message: "down".to_string(),
            latency_ms: None,
            last_check: "".to_string(),
        }];
        // Liveness: NATS down → degraded, not unhealthy
        assert_eq!(
            compute_status_for_probe(&deps, ProbeType::Liveness),
            NodeHealthStatus::Degraded
        );
        // Readiness: NATS down → unhealthy
        assert_eq!(
            compute_status_for_probe(&deps, ProbeType::Readiness),
            NodeHealthStatus::Unhealthy
        );
    }

    #[test]
    fn test_compute_status_unhealthy_local() {
        let deps = vec![DependencyHealth {
            name: "redb".to_string(),
            status: common::health::DependencyStatus::Unhealthy,
            message: "corrupted".to_string(),
            latency_ms: None,
            last_check: "".to_string(),
        }];
        assert_eq!(
            compute_status_for_probe(&deps, ProbeType::Liveness),
            NodeHealthStatus::Unhealthy
        );
    }

    #[tokio::test]
    async fn transient_check_timeout_stays_degraded_until_failure_threshold_reached() {
        struct Counts;
        impl InstanceCountProvider for Counts {
            fn active_instance_count(&self) -> u32 {
                0
            }
            fn deployed_app_count(&self) -> u32 {
                0
            }
            fn app_health_summaries(&self) -> Vec<AppHealthSummary> {
                vec![]
            }
        }
        struct ToggleSlowCheck(Arc<std::sync::atomic::AtomicBool>);
        impl DependencyChecker for ToggleSlowCheck {
            fn name(&self) -> &str {
                "redb"
            }
            fn check(&self) -> DependencyHealth {
                if self.0.load(std::sync::atomic::Ordering::SeqCst) {
                    std::thread::sleep(std::time::Duration::from_millis(120));
                }
                DependencyHealth {
                    name: self.name().into(),
                    status: common::health::DependencyStatus::Healthy,
                    message: "ok".into(),
                    latency_ms: Some(1),
                    last_check: String::new(),
                }
            }
        }

        let slow = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let state = Arc::new(HealthState {
            node_id: "test-hysteresis".into(),
            nats_health: Arc::new(NatsHealth::new()),
            backpressure: Arc::new(BackpressureSignal::new()),
            started_at: Instant::now(),
            startup_complete: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            instance_count_provider: Arc::new(Counts),
            dependency_checkers: Arc::new(vec![Arc::new(ToggleSlowCheck(slow.clone()))]),
            dependency_cache: Arc::new(std::sync::RwLock::new(None)),
            app_health_registry: Arc::new(RwLock::new(AppHealthRegistry::new())),
            config: HealthCheckConfig {
                failure_threshold: 3,
                check_timeout: std::time::Duration::from_millis(30),
                snapshot_max_age: std::time::Duration::from_secs(10),
                ..HealthCheckConfig::default()
            },
        });

        // 1st and 2nd consecutive timeouts -> Degraded -> /readyz stays 200 OK.
        let deps1 = state.refresh_dependency_snapshot().await;
        assert_eq!(deps1[0].status, common::health::DependencyStatus::Degraded);
        assert_eq!(
            readiness_probe(State(state.clone())).await.status(),
            StatusCode::OK
        );

        let deps2 = state.refresh_dependency_snapshot().await;
        assert_eq!(deps2[0].status, common::health::DependencyStatus::Degraded);
        assert_eq!(
            readiness_probe(State(state.clone())).await.status(),
            StatusCode::OK
        );

        // 3rd consecutive timeout hits failure_threshold -> Unhealthy -> /readyz 503.
        let deps3 = state.refresh_dependency_snapshot().await;
        assert_eq!(deps3[0].status, common::health::DependencyStatus::Unhealthy);
        assert_eq!(
            readiness_probe(State(state.clone())).await.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );

        // Next healthy check resets the consecutive timeout counter.
        slow.store(false, std::sync::atomic::Ordering::SeqCst);
        let deps4 = state.refresh_dependency_snapshot().await;
        assert_eq!(deps4[0].status, common::health::DependencyStatus::Healthy);
        assert_eq!(
            readiness_probe(State(state.clone())).await.status(),
            StatusCode::OK
        );

        // A single new timeout starts again at 1/3 -> Degraded (200 OK).
        slow.store(true, std::sync::atomic::Ordering::SeqCst);
        let deps5 = state.refresh_dependency_snapshot().await;
        assert_eq!(deps5[0].status, common::health::DependencyStatus::Degraded);
        assert_eq!(readiness_probe(State(state)).await.status(), StatusCode::OK);
    }
}
