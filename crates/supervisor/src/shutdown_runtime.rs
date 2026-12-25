//! Instance shutdown and reap flow: fence from routing, wait for exit,
//! finalize billing and resource release, and bulk shutdown helpers.

use crate::{
    instance::{ManagedInstance, ShutdownOutcome},
    Supervisor,
};
use common::{
    error::PlatformError,
    types::{AppId, InstanceId, InstanceState},
};
use messaging::events::Event;
use runtime::executor::ExecutionStats;
use std::time::Duration;

impl Supervisor {
    async fn take_instance_for_shutdown(
        &self,
        app_id: &AppId,
        id: &InstanceId,
    ) -> Result<ManagedInstance, PlatformError> {
        let instance = {
            let mut pools = self.pools.write().await;
            let pool = pools
                .get_mut(&app_id.0)
                .ok_or_else(|| PlatformError::AppNotFound(app_id.0.clone()))?;

            let pos = pool
                .instances
                .iter()
                .position(|i| i.id == *id)
                .ok_or_else(|| PlatformError::runtime(format!("instance {} not found", id.0)))?;

            let instance = pool.instances.remove(pos);
            if let Some(counters) = &instance.policy_counters {
                counters.http_activity.retire();
            }
            instance
        };

        self.upstream_registry.remove(app_id, &instance.addr).await;
        self.service_registry
            .deregister(app_id, &instance.addr)
            .await;

        Ok(instance)
    }

    async fn reinsert_fenced_instance(
        &self,
        app_id: &AppId,
        instance: ManagedInstance,
    ) -> Result<(), PlatformError> {
        let mut pools = self.pools.write().await;
        let pool = pools
            .get_mut(&app_id.0)
            .ok_or_else(|| PlatformError::AppNotFound(app_id.0.clone()))?;
        pool.instances.push(instance);
        Ok(())
    }

    async fn finalize_instance_exit(
        &self,
        app_id: &AppId,
        id: &InstanceId,
        mut instance: ManagedInstance,
        stats: Option<ExecutionStats>,
    ) {
        self.flush_policy_metrics_for_instance(&mut instance);
        instance.state = InstanceState::Stopped;

        let wall_clock_ms = instance.spawned_at.elapsed().as_millis() as u64;
        let (fuel_consumed, ram_bytes, is_trap) = match &stats {
            Some(s) => (s.fuel_consumed, s.ram_bytes as u64, s.trap.is_some()),
            None => (
                instance.billing_info.fuel_quota,
                instance.billing_info.ram_bytes,
                true,
            ),
        };
        self.send_billing_record(billing::BillingInput {
            tenant_id: instance.billing_info.tenant_id.clone(),
            app_id: app_id.0.clone(),
            instance_id: id.0.to_string(),
            node_id: self.node_id().to_string(),
            fuel_consumed,
            fuel_quota: instance.billing_info.fuel_quota,
            ram_bytes,
            wall_clock_ms,
            status_code: if is_trap { 500 } else { 200 },
            is_trap,
        });

        self.service_registry
            .deregister(app_id, &instance.addr)
            .await;
        self.service_registry
            .release_source_port(instance.addr.port())
            .await;
        self.port_alloc.release(instance.addr.port());

        if let Some(tid) = instance.tid {
            if let Some(ns_map) = self.namespace_map() {
                let _ = ns_map.deregister_tid(tid);
            }
        }

        let _ = self
            .event_tx
            .send(Event::InstanceDead {
                app_id: app_id.clone(),
                addr: instance.addr,
                node_id: self.node_id().to_string(),
            })
            .await;

        self.refresh_policy_metric_gauges().await;
    }

    pub(crate) async fn handle_shutdown_outcome(
        &self,
        app_id: &AppId,
        id: &InstanceId,
        mut instance: ManagedInstance,
        outcome: ShutdownOutcome,
    ) -> Result<(), PlatformError> {
        match outcome {
            ShutdownOutcome::Exited(stats) => {
                self.finalize_instance_exit(app_id, id, instance, Some(stats))
                    .await;
                Ok(())
            }
            ShutdownOutcome::TaskPanicked(error) => {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %id.0,
                    error = %error,
                    "instance task panicked during shutdown"
                );
                self.finalize_instance_exit(app_id, id, instance, None)
                    .await;
                Ok(())
            }
            ShutdownOutcome::TimedOut => {
                instance.state = InstanceState::ExitTimedOut {
                    addr: instance.addr,
                };
                self.reinsert_fenced_instance(app_id, instance).await?;
                Err(PlatformError::runtime(format!(
                    "instance {} shutdown timed out; instance remains fenced until exit is confirmed",
                    id.0
                )))
            }
        }
    }

    pub(crate) async fn reap_finished_shutdowns(&self) {
        let candidates: Vec<(AppId, InstanceId)> = {
            let pools = self.pools.read().await;
            pools
                .iter()
                .flat_map(|(app_id_str, pool)| {
                    pool.instances.iter().filter_map(|inst| {
                        let fenced = matches!(
                            inst.state,
                            InstanceState::Draining { .. }
                                | InstanceState::Stopping { .. }
                                | InstanceState::ExitTimedOut { .. }
                        );
                        let finished = inst
                            .task
                            .as_ref()
                            .map(|task| task.is_finished())
                            .unwrap_or(false);
                        if fenced && finished {
                            Some((AppId(app_id_str.clone()), inst.id.clone()))
                        } else {
                            None
                        }
                    })
                })
                .collect()
        };

        for (app_id, instance_id) in candidates {
            let mut instance = match self.take_instance_for_shutdown(&app_id, &instance_id).await {
                Ok(instance) => instance,
                Err(_) => continue,
            };
            let outcome = instance.await_exit(Duration::from_millis(1)).await;
            if let Err(e) = self
                .handle_shutdown_outcome(&app_id, &instance_id, instance, outcome)
                .await
            {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %instance_id.0,
                    error = %e,
                    "failed to reap finished fenced instance"
                );
            }
        }
    }

    pub async fn kill_instance(
        &self,
        app_id: &AppId,
        id: &InstanceId,
    ) -> Result<(), PlatformError> {
        self.kill_instance_gracefully(app_id, id, Duration::ZERO, Duration::from_secs(2))
            .await
    }

    /// Gracefully shutdown an instance with drain timeout.
    pub async fn kill_instance_gracefully(
        &self,
        app_id: &AppId,
        id: &InstanceId,
        drain_timeout: Duration,
        grace_timeout: Duration,
    ) -> Result<(), PlatformError> {
        tracing::info!(
            app = %app_id.0,
            instance = %id.0,
            drain = ?drain_timeout,
            "starting graceful shutdown"
        );

        let mut instance = self.take_instance_for_shutdown(app_id, id).await?;
        instance.state = InstanceState::Draining {
            addr: instance.addr,
        };

        if !drain_timeout.is_zero() {
            if let Some(counters) = instance
                .policy_counters
                .as_ref()
                .filter(|c| c.http_activity.is_http_serving())
            {
                counters.http_activity.wait_drained(drain_timeout).await;
            } else {
                tokio::time::sleep(drain_timeout).await;
            }
        }

        instance.state = InstanceState::Stopping {
            addr: instance.addr,
        };
        instance.begin_shutdown().await;
        let outcome = instance.await_exit(grace_timeout).await;
        self.handle_shutdown_outcome(app_id, id, instance, outcome)
            .await
    }

    pub(crate) async fn kill_instance_internal(&self, app_id: &AppId, id: &InstanceId) {
        let instance = match self.take_instance_for_shutdown(app_id, id).await {
            Ok(instance) => instance,
            Err(e) => {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %id.0,
                    error = %e,
                    "failed to take instance for shutdown"
                );
                return;
            }
        };

        self.finish_internal_shutdown(app_id, id, instance).await;
    }

    /// Rechecks and claims idle retirement atomically with HTTP admission.
    /// A stale health-loop candidate must never kill newly active work.
    pub(crate) async fn kill_idle_instance_internal(
        &self,
        app_id: &AppId,
        id: &InstanceId,
        timeout: Duration,
    ) -> bool {
        let instance = {
            let mut pools = self.pools.write().await;
            let Some(pool) = pools.get_mut(&app_id.0) else {
                return false;
            };
            let Some(pos) = pool
                .instances
                .iter()
                .position(|instance| instance.id == *id)
            else {
                return false;
            };
            if !pool.instances[pos].try_retire_if_idle(timeout) {
                return false;
            }
            pool.instances.remove(pos)
        };
        self.upstream_registry.remove(app_id, &instance.addr).await;
        self.service_registry
            .deregister(app_id, &instance.addr)
            .await;
        tracing::info!(app = %app_id.0, instance = %id.0, "retiring idle instance");
        self.finish_internal_shutdown(app_id, id, instance).await;
        let _ = self.runtime.release_idle_memory();
        true
    }

    async fn finish_internal_shutdown(
        &self,
        app_id: &AppId,
        id: &InstanceId,
        mut instance: ManagedInstance,
    ) {
        instance.state = InstanceState::Stopping {
            addr: instance.addr,
        };
        instance.begin_shutdown().await;
        let outcome = instance.await_exit(Duration::from_secs(5)).await;
        if let Err(e) = self
            .handle_shutdown_outcome(app_id, id, instance, outcome)
            .await
        {
            tracing::warn!(
                app = %app_id.0,
                instance = %id.0,
                error = %e,
                "instance shutdown timed out while killing internally"
            );
        } else {
            tracing::info!(app = %app_id.0, instance = %id.0, "instance killed");
        }
    }

    /// Fence all ready instances for an app from routing, then wait for the
    /// provided timeout so in-flight requests can complete.
    pub async fn drain_app(&self, app_id: &AppId, timeout: Duration) -> Result<(), PlatformError> {
        self.paused_triggers.write().await.insert(app_id.0.clone());
        {
            let pools = self.pools.read().await;
            if let Some(pool) = pools.get(&app_id.0) {
                for addr in pool.ready_addrs() {
                    self.upstream_registry.remove(app_id, &addr).await;
                }
            }
        }

        tokio::time::sleep(timeout).await;
        Ok(())
    }

    /// Evict exactly a reviewed instance set. The spawn gate prevents an
    /// in-flight cold start from entering the pool between comparison and take.
    /// A mismatch has no side effects. Successful eviction permits lazy restart
    /// on the next request; it does not promise a newly running instance.
    pub async fn evict_instances_if(
        self: &std::sync::Arc<Self>,
        app_id: &AppId,
        expected: &std::collections::BTreeSet<String>,
    ) -> Result<bool, PlatformError> {
        if expected.is_empty() || expected.len() > 128 {
            return Ok(false);
        }
        let gate = self.spawn_gate(app_id).await;
        let guard = gate.lock_owned().await;
        let instances = {
            let mut pools = self.pools.write().await;
            let Some(pool) = pools.get_mut(&app_id.0) else {
                return Ok(false);
            };
            let actual: std::collections::BTreeSet<_> =
                pool.instances.iter().map(|i| i.id.0.to_string()).collect();
            if &actual != expected {
                return Ok(false);
            }
            for instance in &pool.instances {
                if let Some(counters) = &instance.policy_counters {
                    counters.http_activity.retire();
                }
            }
            std::mem::take(&mut pool.instances)
        };
        self.finish_control_shutdown(app_id, instances, guard)
            .await?;
        let _ = self.runtime.release_idle_memory();
        Ok(true)
    }

    /// Kill every currently tracked instance for the target app.
    pub async fn kill_all_instances(&self, app_id: &AppId) -> Result<(), PlatformError> {
        let instance_ids: Vec<_> = {
            let pools = self.pools.read().await;
            if let Some(pool) = pools.get(&app_id.0) {
                pool.instances.iter().map(|i| i.id.clone()).collect()
            } else {
                Vec::new()
            }
        };

        for id in instance_ids {
            if let Err(e) = self.kill_instance(app_id, &id).await {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %id.0,
                    error = %e,
                    "failed to kill instance"
                );
            }
        }
        let _ = self.runtime.release_idle_memory();
        Ok(())
    }

    /// Refresh an already-deployed application after an in-place redeploy.
    /// Shuts down stale instances, removes the stale `InstancePool` (dropping
    /// its old `Arc<PreparedModule>` immediately), and releases idle runtime
    /// pool/heap memory so the next request cold-starts the new artifact cleanly.
    pub async fn refresh_deployed_app(&self, app_id: &AppId) -> Result<(), PlatformError> {
        let gate = self.spawn_gate(app_id).await;
        let _guard = gate.lock().await;
        self.cancel_and_await_egress_drains(Some(app_id)).await;
        self.kill_all_instances(app_id).await?;
        let removed = self.pools.write().await.remove(&app_id.0).is_some();
        let released = self.runtime.release_idle_memory();
        if removed || released > 0 {
            tracing::info!(
                app = %app_id.0,
                removed_stale_pool = removed,
                released_pool_bytes = released,
                "refreshed deployed app pool after in-place redeploy"
            );
        }
        Ok(())
    }

    /// Persist the admission fence before awaiting a cold start or shutdown.
    /// An already-starting instance reaches Supervisor ownership, then is reaped;
    /// no concurrent ensure/spawn can register a new instance after this returns.
    pub async fn undeploy_app(&self, app_id: &AppId) -> Result<(), PlatformError> {
        self.paused_triggers.write().await.insert(app_id.0.clone());
        self.store.mark_undeployed(&app_id.0)?;
        let gate = self.spawn_gate(app_id).await;
        let _guard = gate.lock().await;
        self.cancel_and_await_egress_drains(Some(app_id)).await;
        self.kill_all_instances(app_id).await?;
        let res = self.forget_app(app_id).await;
        let _ = self.runtime.release_idle_memory();
        res
    }

    /// Remove an undeployed application's now-empty pool from live state.
    /// Persisted artifacts remain available to the storage GC grace period.
    pub async fn forget_app(&self, app_id: &AppId) -> Result<(), PlatformError> {
        let mut pools = self.pools.write().await;
        if pools
            .get(&app_id.0)
            .is_some_and(|pool| pool.instance_count() != 0)
        {
            return Err(PlatformError::runtime(format!(
                "cannot forget app {} while instances are still tracked",
                app_id.0
            )));
        }
        pools.remove(&app_id.0);
        self.paused_triggers.write().await.remove(&app_id.0);
        Ok(())
    }

    /// Convert a runtime trap into the standard instance shutdown path.
    pub async fn handle_trap(&self, app_id: &AppId, instance_id: &InstanceId, reason: &str) {
        tracing::error!(
            app = %app_id.0,
            instance = %instance_id.0,
            reason,
            "Wasm trap - killing instance"
        );

        self.kill_instance(app_id, instance_id).await.ok();
    }

    /// Sweep all pools for `Ready` instances that crossed their soft lifetime
    /// egress drain watermark (safety net in addition to the immediate hook).
    pub(crate) async fn sweep_egress_drain_candidates(self: &std::sync::Arc<Self>) {
        use std::sync::atomic::Ordering;

        let candidates: Vec<(AppId, InstanceId)> = {
            let pools = self.pools.read().await;
            pools
                .iter()
                .flat_map(|(app_id_str, pool)| {
                    let threshold = self
                        .network_admission
                        .effective_policy(&pool.config)
                        .or_else(|_| {
                            pool.config
                                .resolve_instance_policy(pool.config.wasm_bind_port)
                        })
                        .ok()
                        .and_then(|policy| policy.network.egress_drain_threshold_bytes());
                    let Some(threshold) = threshold else {
                        return Vec::new();
                    };
                    pool.instances
                        .iter()
                        .filter_map(|inst| {
                            if !matches!(inst.state, InstanceState::Ready { .. }) {
                                return None;
                            }
                            let current = inst
                                .policy_counters
                                .as_ref()?
                                .egress_bytes
                                .load(Ordering::Acquire);
                            (current >= threshold)
                                .then(|| (AppId(app_id_str.clone()), inst.id.clone()))
                        })
                        .collect()
                })
                .collect()
        };

        for (app_id, instance_id) in candidates {
            if let Err(e) = self.drain_egress_instance(&app_id, &instance_id).await {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %instance_id.0,
                    error = %e,
                    "periodic egress drain sweep failed"
                );
            }
        }
    }

    /// Fence an instance that reached its soft lifetime egress watermark,
    /// ensure a fresh replacement instance is routing before retiring admission,
    /// and let in-flight HTTP requests finish cleanly in the background.
    pub async fn drain_egress_instance(
        self: &std::sync::Arc<Self>,
        app_id: &AppId,
        id: &InstanceId,
    ) -> Result<bool, PlatformError> {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        let _node_guard = self.node_control_gate.read().await;
        let gate = self.spawn_gate(app_id).await;
        let _guard = gate.lock().await;

        let (max_instances, drain_timeout, pool_len, active_count) = {
            let pools = self.pools.read().await;
            let Some(pool) = pools.get(&app_id.0) else {
                return Ok(false);
            };
            let Some(inst) = pool.instances.iter().find(|i| i.id == *id) else {
                return Ok(false);
            };
            if !matches!(inst.state, InstanceState::Ready { .. }) {
                return Ok(false);
            }
            let policy = self
                .network_admission
                .effective_policy(&pool.config)
                .or_else(|_| {
                    pool.config
                        .resolve_instance_policy(pool.config.wasm_bind_port)
                })
                .map_err(PlatformError::runtime)?;
            let Some(threshold) = policy.network.egress_drain_threshold_bytes() else {
                return Ok(false);
            };
            let Some(counters) = inst.policy_counters.as_ref() else {
                return Ok(false);
            };
            if counters.egress_bytes.load(Ordering::Acquire) < threshold {
                return Ok(false);
            }
            let drain_timeout = policy
                .network
                .egress_drain_timeout_secs
                .map(Duration::from_secs)
                .unwrap_or_else(|| {
                    pool.config
                        .request_timeout_ms
                        .map(|ms| {
                            Duration::from_millis(u64::from(ms))
                                .saturating_add(Duration::from_secs(5))
                                .min(Duration::from_secs(300))
                        })
                        .unwrap_or_else(|| Duration::from_secs(30))
                });
            (
                pool.config.max_instances,
                drain_timeout,
                pool.instances.len(),
                pool.active_count(),
            )
        };

        {
            let drains = self.egress_drains.lock().await;
            let active_drains = drains.get(&app_id.0).map(|m| m.len()).unwrap_or(0);
            if active_drains >= max_instances.max(1) as usize {
                tracing::debug!(
                    app = %app_id.0,
                    instance = %id.0,
                    active_drains,
                    max_instances,
                    "deferring egress drain until an in-flight drain slot frees"
                );
                return Ok(false);
            }
        }

        let desired = self
            .store
            .load_meta(&format!("control-desired-instances:{}", app_id.0))
            .map_err(PlatformError::storage_source)?
            .and_then(|s| s.parse::<u32>().ok());
        let target_ready = if desired == Some(0) {
            0
        } else {
            desired.unwrap_or(1).max(1).min(max_instances) as usize
        };

        // When pool has spare headroom under max_instances, pre-warm the
        // replacement BEFORE removing the draining instance from routing.
        if target_ready > 0
            && active_count.saturating_sub(1) < target_ready
            && pool_len < max_instances as usize
        {
            if let Err(e) = self.spawn_inner(app_id).await {
                tracing::warn!(
                    app = %app_id.0,
                    instance = %id.0,
                    error = %e,
                    "failed to pre-spawn replacement before egress drain"
                );
            }
        }

        // Remove the draining instance from the pool and routing tables.
        let mut instance = {
            let mut pools = self.pools.write().await;
            let Some(pool) = pools.get_mut(&app_id.0) else {
                return Ok(false);
            };
            let Some(pos) = pool
                .instances
                .iter()
                .position(|i| i.id == *id && matches!(i.state, InstanceState::Ready { .. }))
            else {
                return Ok(false);
            };
            pool.instances.remove(pos)
        };

        self.upstream_registry.remove(app_id, &instance.addr).await;
        self.service_registry
            .deregister(app_id, &instance.addr)
            .await;

        // If max_instances == 1 (or pool was full), spawn replacement now while
        // still holding spawn_gate so concurrent cold-starts queue cleanly onto
        // the replacement instance with zero 503 gap.
        if target_ready > 0 {
            let remaining_ready = self
                .pools
                .read()
                .await
                .get(&app_id.0)
                .map(|p| p.active_count())
                .unwrap_or(0);
            if remaining_ready < target_ready {
                if let Err(e) = self.spawn_inner(app_id).await {
                    tracing::warn!(
                        app = %app_id.0,
                        instance = %id.0,
                        error = %e,
                        "failed to spawn replacement during egress drain"
                    );
                }
            }
        }

        if let Some(counters) = &instance.policy_counters {
            counters.http_activity.retire();
        }
        instance.state = InstanceState::Draining {
            addr: instance.addr,
        };

        let cancelled = Arc::new(AtomicBool::new(false));
        let cancel = Arc::new(tokio::sync::Notify::new());
        let done = Arc::new(tokio::sync::Notify::new());
        let finished = Arc::new(AtomicBool::new(false));
        {
            let mut drains = self.egress_drains.lock().await;
            drains.entry(app_id.0.clone()).or_default().insert(
                id.clone(),
                crate::EgressDrainHandle {
                    cancelled: cancelled.clone(),
                    cancel: cancel.clone(),
                    done: done.clone(),
                    finished: finished.clone(),
                },
            );
        }

        tracing::info!(
            app = %app_id.0,
            instance = %id.0,
            addr = %instance.addr,
            drain_timeout = ?drain_timeout,
            "fenced instance at egress watermark; draining in-flight requests"
        );

        let owner = self.clone();
        let drain_app = app_id.clone();
        let drain_id = id.clone();
        tokio::spawn(async move {
            struct CompletionGuard {
                done: Arc<tokio::sync::Notify>,
                finished: Arc<AtomicBool>,
            }
            impl Drop for CompletionGuard {
                fn drop(&mut self) {
                    self.finished.store(true, Ordering::Release);
                    self.done.notify_waiters();
                }
            }
            let _completion = CompletionGuard { done, finished };

            if let Some(counters) = instance
                .policy_counters
                .as_ref()
                .filter(|c| c.http_activity.is_http_serving())
            {
                let clean = counters
                    .http_activity
                    .wait_drained_or_cancelled(drain_timeout, &cancelled, &cancel)
                    .await;
                tracing::info!(
                    app = %drain_app.0,
                    instance = %drain_id.0,
                    drained_cleanly = clean,
                    active_remaining = counters.http_activity.active_count(),
                    "egress drain wait finished; shutting down instance"
                );
            }

            instance.state = InstanceState::Stopping {
                addr: instance.addr,
            };
            instance.begin_shutdown().await;
            let outcome = instance.await_exit(Duration::from_secs(5)).await;
            if let Err(e) = owner
                .handle_shutdown_outcome(&drain_app, &drain_id, instance, outcome)
                .await
            {
                tracing::warn!(
                    app = %drain_app.0,
                    instance = %drain_id.0,
                    error = %e,
                    "egress-drained instance shutdown outcome warning"
                );
            }

            let mut drains = owner.egress_drains.lock().await;
            if let Some(app_drains) = drains.get_mut(&drain_app.0) {
                app_drains.remove(&drain_id);
                if app_drains.is_empty() {
                    drains.remove(&drain_app.0);
                }
            }
        });

        Ok(true)
    }

    pub(crate) async fn cancel_and_await_egress_drains(&self, target_app: Option<&AppId>) {
        use std::sync::atomic::Ordering;

        let waiters = {
            let drains = self.egress_drains.lock().await;
            let mut list = Vec::new();
            for (app_key, app_drains) in drains.iter() {
                if let Some(app_id) = target_app {
                    if app_key != &app_id.0 {
                        continue;
                    }
                }
                for handle in app_drains.values() {
                    list.push((
                        handle.cancelled.clone(),
                        handle.cancel.clone(),
                        handle.done.clone(),
                        handle.finished.clone(),
                    ));
                }
            }
            list
        };

        for (cancelled, cancel, _, _) in &waiters {
            cancelled.store(true, Ordering::Release);
            cancel.notify_waiters();
        }
        for (_, _, done, finished) in waiters {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            loop {
                let notified = done.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if finished.load(Ordering::Acquire) {
                    break;
                }
                if tokio::time::timeout_at(deadline, notified).await.is_err() {
                    break;
                }
            }
        }
    }
}
