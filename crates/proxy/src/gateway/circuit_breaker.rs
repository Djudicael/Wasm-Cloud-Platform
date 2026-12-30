use dashmap::DashMap;
use std::{sync::Arc, time::Instant};

/// Circuit state for a single upstream app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    /// Requests flow normally.
    Closed,
    /// Requests are rejected immediately (too many recent failures).
    Open,
    /// A single probe request is allowed through to test recovery.
    HalfOpen,
}

/// Per-app circuit breaker state.
struct Circuit {
    state: CircuitState,
    consecutive_failures: u32,
    last_failure_at: Option<Instant>,
    last_state_change: Instant,
    epoch: Arc<()>,
}

impl Circuit {
    fn new() -> Self {
        Self {
            state: CircuitState::Closed,
            consecutive_failures: 0,
            last_failure_at: None,
            last_state_change: Instant::now(),
            epoch: Arc::new(()),
        }
    }

    fn transition(&mut self, state: CircuitState) {
        self.state = state;
        self.last_state_change = Instant::now();
        self.epoch = Arc::new(());
    }
}

/// Admission tied to one circuit epoch. Dropping an unfinished probe reopens it.
pub struct CircuitAdmission {
    manager: Arc<CircuitBreakerManager>,
    app: String,
    epoch: Arc<()>,
    probe: bool,
}

impl CircuitAdmission {
    pub fn complete(mut self, success: bool) {
        self.manager.finish(&self, success);
        self.probe = false;
    }

    pub fn response(self, status: u16) {
        let success = !self.manager.response_failed(&self.app, status);
        self.complete(success);
    }

    /// Release an admission when the request failed purely on the downstream
    /// client side (never reaching upstream). Re-opens a `HalfOpen` probe
    /// without counting an upstream failure or advancing the cooldown timer.
    pub fn cancel_without_upstream_fault(mut self) {
        if self.probe {
            self.manager.release_probe(&self);
            self.probe = false;
        }
    }
}

impl Drop for CircuitAdmission {
    fn drop(&mut self) {
        if self.probe {
            self.manager.finish(self, false);
        }
    }
}

/// Circuit breaker manager for all upstream apps.
pub struct CircuitBreakerManager {
    circuits: DashMap<String, Circuit>,
    configs: DashMap<String, common::types::CircuitBreakerConfig>,
    /// Default config for apps without explicit circuit breaker config.
    default_failure_threshold: u32,
    default_reset_timeout_secs: u32,
}

impl CircuitBreakerManager {
    pub fn new() -> Self {
        Self::with_defaults(5, 30)
    }

    /// Create a circuit breaker manager with custom default failure threshold
    /// and reset timeout (seconds) for routes without explicit overrides.
    pub fn with_defaults(default_failure_threshold: u32, default_reset_timeout_secs: u32) -> Self {
        CircuitBreakerManager {
            circuits: DashMap::new(),
            configs: DashMap::new(),
            default_failure_threshold: default_failure_threshold.max(1),
            default_reset_timeout_secs: default_reset_timeout_secs.max(1),
        }
    }

    /// Observe whether the circuit has opened without claiming a probe.
    pub fn is_circuit_open(&self, app_id: &str) -> bool {
        self.circuits
            .get(app_id)
            .is_some_and(|c| c.state != CircuitState::Closed)
    }

    /// Atomically reserve admission for this request, including the sole recovery probe.
    pub fn admit(self: &Arc<Self>, app: &str) -> Option<CircuitAdmission> {
        let mut circuit = self
            .circuits
            .entry(app.to_owned())
            .or_insert_with(Circuit::new);
        if circuit.state == CircuitState::Open {
            let timeout = self
                .configs
                .get(app)
                .map(|c| c.reset_timeout_secs)
                .unwrap_or(self.default_reset_timeout_secs);
            if circuit.last_state_change.elapsed().as_secs() < u64::from(timeout) {
                return None;
            }
            circuit.transition(CircuitState::HalfOpen);
            tracing::info!(app = app, "circuit breaker: OPEN ? HALF-OPEN");
        } else if circuit.state == CircuitState::HalfOpen {
            return None;
        }
        Some(CircuitAdmission {
            manager: Arc::clone(self),
            app: app.to_owned(),
            epoch: Arc::clone(&circuit.epoch),
            probe: circuit.state == CircuitState::HalfOpen,
        })
    }

    /// Record an untracked success in the closed circuit.
    pub fn record_success(&self, app: &str) {
        if let Some(mut circuit) = self
            .circuits
            .get_mut(app)
            .filter(|c| c.state == CircuitState::Closed)
        {
            circuit.consecutive_failures = 0;
        }
    }

    /// Record an untracked failure in the closed circuit.
    pub fn record_failure(&self, app: &str) {
        let mut circuit = self
            .circuits
            .entry(app.to_owned())
            .or_insert_with(Circuit::new);
        if circuit.state == CircuitState::Closed {
            self.closed_failure(app, &mut circuit);
        }
    }

    fn closed_failure(&self, app: &str, circuit: &mut Circuit) {
        circuit.consecutive_failures = circuit.consecutive_failures.saturating_add(1);
        circuit.last_failure_at = Some(Instant::now());
        let threshold = self
            .configs
            .get(app)
            .map(|c| c.failure_threshold)
            .unwrap_or(self.default_failure_threshold);
        if circuit.consecutive_failures >= threshold {
            circuit.transition(CircuitState::Open);
            tracing::warn!(
                app = app,
                failures = circuit.consecutive_failures,
                "circuit breaker: CLOSED ? OPEN (too many failures)"
            );
        }
    }

    fn release_probe(&self, admission: &CircuitAdmission) {
        let Some(mut circuit) = self.circuits.get_mut(&admission.app) else {
            return;
        };
        if !Arc::ptr_eq(&circuit.epoch, &admission.epoch) {
            return;
        }
        if circuit.state == CircuitState::HalfOpen {
            // Return to Open without advancing `last_state_change` so the next
            // healthy caller can immediately run the recovery probe.
            circuit.state = CircuitState::Open;
            circuit.epoch = Arc::new(());
        }
    }

    fn finish(&self, admission: &CircuitAdmission, success: bool) {
        let Some(mut circuit) = self.circuits.get_mut(&admission.app) else {
            return;
        };
        if !Arc::ptr_eq(&circuit.epoch, &admission.epoch) {
            return;
        }
        if admission.probe {
            if success {
                circuit.consecutive_failures = 0;
                circuit.transition(CircuitState::Closed);
                tracing::info!(
                    app = admission.app,
                    "circuit breaker: HALF-OPEN ? CLOSED (recovered)"
                );
            } else {
                circuit.last_failure_at = Some(Instant::now());
                circuit.consecutive_failures = circuit.consecutive_failures.saturating_add(1);
                circuit.transition(CircuitState::Open);
                tracing::warn!(
                    app = admission.app,
                    "circuit breaker: HALF-OPEN ? OPEN (probe failed)"
                );
            }
        } else if success {
            circuit.consecutive_failures = 0;
        } else {
            self.closed_failure(&admission.app, &mut circuit);
        }
    }

    pub fn configure(&self, app: &str, config: Option<common::types::CircuitBreakerConfig>) {
        if let Some(c) = config {
            self.configs.insert(app.into(), c);
        } else {
            self.configs.remove(app);
        }
    }
    pub fn record_response(&self, app: &str, status: u16) {
        if self.response_failed(app, status) {
            self.record_failure(app);
        } else {
            self.record_success(app);
        }
    }

    fn response_failed(&self, app: &str, status: u16) -> bool {
        self.configs
            .get(app)
            .map(|c| match &c.failure_criteria {
                common::types::FailureCriteria::ServerErrors => status >= 500,
                common::types::FailureCriteria::AllErrors => status >= 400,
                common::types::FailureCriteria::StatusCodes(codes) => codes.contains(&status),
            })
            .unwrap_or(status >= 500)
    }
    pub fn snapshot(&self, app: &str) -> serde_json::Value {
        self.circuits
            .get(app)
            .map(|c| Self::project(&c))
            .unwrap_or_else(|| serde_json::json!({"state":"closed","consecutiveFailures":0}))
    }
    fn project(c: &Circuit) -> serde_json::Value {
        serde_json::json!({"state":match c.state{CircuitState::Closed=>"closed",CircuitState::Open=>"open",CircuitState::HalfOpen=>"half_open"},"consecutiveFailures":c.consecutive_failures})
    }
    pub fn reset_if(&self, app: &str, expected: &serde_json::Value) -> bool {
        let mut c = self.circuits.entry(app.into()).or_insert_with(Circuit::new);
        if Self::project(&c) != *expected {
            return false;
        }
        c.transition(CircuitState::Closed);
        c.consecutive_failures = 0;
        c.last_failure_at = None;
        c.last_state_change = Instant::now();
        true
    }

    /// Count currently open circuits (for metrics).
    pub fn open_circuit_count(&self) -> i64 {
        self.circuits
            .iter()
            .filter(|c| c.state == CircuitState::Open)
            .count() as i64
    }

    /// Prune circuit breaker entries for apps that are no longer active.
    ///
    /// Call this periodically (e.g., after receiving a cluster snapshot or
    /// when apps are removed) to prevent memory leaks from stale entries.
    /// Returns the number of pruned entries.
    pub fn prune_removed_apps(&self, active_app_ids: &[String]) -> i64 {
        let before = self.circuits.len();
        self.circuits
            .retain(|app_id, _| active_app_ids.contains(app_id));
        let pruned = before.saturating_sub(self.circuits.len());
        if pruned > 0 {
            tracing::info!(
                pruned,
                remaining = self.circuits.len(),
                "pruned circuit breaker entries for removed apps"
            );
        }
        pruned as i64
    }

    /// Set the last state change time for an app (test helper).
    pub fn set_last_state_change(&self, app_id: &str, instant: Instant) {
        let mut circuit = self
            .circuits
            .entry(app_id.to_string())
            .or_insert_with(Circuit::new);
        circuit.last_state_change = instant;
    }
}

impl Default for CircuitBreakerManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_config_criteria_and_reviewed_reset_are_effective() {
        let cb = CircuitBreakerManager::new();
        cb.configure(
            "a",
            Some(common::types::CircuitBreakerConfig {
                failure_threshold: 2,
                reset_timeout_secs: 60,
                failure_criteria: common::types::FailureCriteria::StatusCodes(vec![429]),
            }),
        );
        cb.record_response("a", 500);
        assert_eq!(cb.snapshot("a")["consecutiveFailures"], 0);
        cb.record_response("a", 429);
        let stale = cb.snapshot("a");
        cb.record_response("a", 429);
        assert!(cb.is_circuit_open("a"));
        assert!(!cb.reset_if("a", &stale));
        assert!(cb.reset_if("a", &cb.snapshot("a")));
        assert!(!cb.is_circuit_open("a"));
        assert!(!cb.is_circuit_open("b"));
    }

    #[test]
    fn test_circuit_breaker_closed_to_open() {
        let cb = CircuitBreakerManager::new();
        let app = "test-app";

        // Initially closed
        assert!(!cb.is_circuit_open(app));

        // Record 5 failures (default threshold)
        for _ in 0..5 {
            cb.record_failure(app);
        }

        // Now open
        assert!(cb.is_circuit_open(app));
    }

    #[test]
    fn test_circuit_breaker_open_rejects() {
        let cb = CircuitBreakerManager::new();
        let app = "test-app";

        // Open the circuit
        for _ in 0..5 {
            cb.record_failure(app);
        }
        assert!(cb.is_circuit_open(app));

        // Still open immediately after
        assert!(cb.is_circuit_open(app));
    }

    #[test]
    fn concurrent_recovery_admits_one_probe_and_ignores_stale_results() {
        let cb = Arc::new(CircuitBreakerManager::new());
        let app = "test-app";
        let old_request = cb.admit(app).unwrap();
        for _ in 0..5 {
            cb.record_failure(app);
        }
        cb.set_last_state_change(app, Instant::now() - std::time::Duration::from_secs(31));
        let barrier = std::sync::Barrier::new(8);
        let mut probes = std::thread::scope(|scope| {
            let attempts = (0..8)
                .map(|_| {
                    scope.spawn(|| {
                        barrier.wait();
                        cb.admit(app)
                    })
                })
                .collect::<Vec<_>>();
            attempts
                .into_iter()
                .filter_map(|t| t.join().unwrap())
                .collect::<Vec<_>>()
        });
        assert_eq!(probes.len(), 1);
        old_request.complete(true);
        assert_eq!(cb.snapshot(app)["state"], "half_open");
        assert!(cb.admit(app).is_none());
        probes.pop().unwrap().response(200);
        assert_eq!(cb.snapshot(app)["state"], "closed");
    }

    #[test]
    fn dropped_probe_reopens_and_a_probe_from_before_reset_cannot_reopen() {
        let cb = Arc::new(CircuitBreakerManager::new());
        let app = "test-app";
        for _ in 0..5 {
            cb.record_failure(app);
        }
        let expire =
            || cb.set_last_state_change(app, Instant::now() - std::time::Duration::from_secs(31));
        expire();
        drop(cb.admit(app).unwrap());
        assert_eq!(cb.snapshot(app)["state"], "open");
        assert!(cb.admit(app).is_none());
        expire();
        let stale = cb.admit(app).unwrap();
        assert!(cb.reset_if(app, &cb.snapshot(app)));
        drop(stale);
        assert_eq!(cb.snapshot(app)["state"], "closed");
    }

    #[test]
    fn test_circuit_breaker_record_success_resets_failures() {
        let cb = CircuitBreakerManager::new();
        let app = "test-app";

        // 4 failures — not yet open
        for _ in 0..4 {
            cb.record_failure(app);
        }
        assert!(!cb.is_circuit_open(app));

        // Success resets the counter
        cb.record_success(app);

        // Need 5 more failures to open
        for _ in 0..5 {
            cb.record_failure(app);
        }
        assert!(cb.is_circuit_open(app));
    }

    #[test]
    fn test_open_circuit_count() {
        let cb = CircuitBreakerManager::new();
        cb.record_failure("app1");
        cb.record_failure("app1");
        cb.record_failure("app1");
        cb.record_failure("app1");
        cb.record_failure("app1");
        cb.record_failure("app2");
        cb.record_failure("app2");
        cb.record_failure("app2");
        cb.record_failure("app2");
        cb.record_failure("app2");

        assert_eq!(cb.open_circuit_count(), 2);
    }
}
