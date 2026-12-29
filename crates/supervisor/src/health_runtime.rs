//! Health checks, idle/dead instance cleanup, scale-up decisions, and
//! cold restore of app state from persistent storage.

use crate::{pool::InstancePool, Supervisor};
use common::{
    error::PlatformError,
    types::{AppId, InstanceId, InstanceState},
};
use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tracing::{error, info, warn};

impl Supervisor {
    /// Start the periodic health-check loop. The interval is hot-reloadable
    /// through the optional watch receiver configured at startup.
    pub fn start_health_loop(self: Arc<Self>) {
        let supervisor = self.clone();
        tokio::spawn(async move {
            let initial_secs = supervisor
                .health_interval_rx
                .as_ref()
                .map(|rx| *rx.borrow())
                .unwrap_or(5);
            let mut last_secs = initial_secs;
            let mut interval = tokio::time::interval(Duration::from_secs(initial_secs));

            loop {
                interval.tick().await;

                if let Some(ref rx) = supervisor.health_interval_rx {
                    let new_secs = *rx.borrow();
                    if new_secs != last_secs && new_secs > 0 {
                        tracing::info!(
                            old_secs = last_secs,
                            new_secs,
                            "health loop interval updated via hot-reload"
                        );
                        interval = tokio::time::interval(Duration::from_secs(new_secs));
                        interval.tick().await;
                        last_secs = new_secs;
                    }
                }

                if let Err(e) = supervisor.health_tick().await {
                    error!(error = %e, "health tick failed");
                }
            }
        });
    }

    async fn health_tick(self: &Arc<Self>) -> Result<(), PlatformError> {
        if let Some(policy_metrics) = self
            .policy_metrics
            .read()
            .ok()
            .and_then(|slot| slot.as_ref().cloned())
        {
            let mut pools = self.pools.write().await;
            Self::export_policy_metrics_from_pools(&policy_metrics, &mut pools);
        }

        if let Some(ns_map) = self.namespace_map() {
            let removed = ns_map.cleanup_stale_tids();
            if removed > 0 {
                tracing::info!(removed, "Cleaned up stale TIDs from namespace map");
            }
        }

        let health_checks: Vec<(String, InstanceId, SocketAddr)>;
        let idle_by_app: Vec<(String, AppId, u64, Vec<InstanceId>)>;

        {
            let pools = self.pools.read().await;
            health_checks = pools
                .iter()
                .flat_map(|(app_id_str, pool)| {
                    pool.instances.iter().filter_map(|inst| match &inst.state {
                        InstanceState::Ready { addr } => {
                            Some((app_id_str.clone(), inst.id.clone(), *addr))
                        }
                        _ => None,
                    })
                })
                .collect();

            idle_by_app = pools
                .iter()
                .map(|(app_id_str, pool)| {
                    (
                        app_id_str.clone(),
                        AppId(app_id_str.clone()),
                        pool.config.idle_timeout_secs,
                        pool.idle_instance_ids(pool.config.idle_timeout_secs),
                    )
                })
                .collect();
        }

        let mut dead_by_app: HashMap<String, Vec<InstanceId>> = HashMap::new();
        for (app_id_str, instance_id, addr) in &health_checks {
            let alive = tokio::time::timeout(
                Duration::from_millis(500),
                tokio::net::TcpStream::connect(addr),
            )
            .await
            .is_ok_and(|res| res.is_ok());
            if !alive {
                warn!(app = app_id_str, %addr, "instance not responding, marking dead");
                dead_by_app
                    .entry(app_id_str.clone())
                    .or_default()
                    .push(instance_id.clone());
            }
        }

        let store_for_idle = self.store.clone();
        let desired_by_app: HashMap<String, u32> =
            tokio::task::spawn_blocking(move || -> Result<HashMap<String, u32>, PlatformError> {
                let mut desired = HashMap::new();
                for app in store_for_idle.list_deployed_apps()? {
                    if let Some(count) = store_for_idle
                        .load_meta(&format!("control-desired-instances:{}", app.0))
                        .map_err(PlatformError::storage_source)?
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        desired.insert(app.0, count);
                    }
                }
                Ok(desired)
            })
            .await
            .map_err(|e| {
                PlatformError::runtime(format!("health_tick storage task failed: {e}"))
            })??;

        for (app_id_str, app_id, idle_timeout_secs, idle_ids) in idle_by_app {
            if let Some(dead_ids) = dead_by_app.remove(&app_id_str) {
                for id in dead_ids {
                    self.kill_instance_internal(&app_id, &id).await;
                }
            }

            if desired_by_app
                .get(&app_id.0)
                .copied()
                .is_some_and(|n| n > 0)
            {
                continue;
            }

            for id in idle_ids {
                self.kill_idle_instance_internal(
                    &app_id,
                    &id,
                    Duration::from_secs(idle_timeout_secs),
                )
                .await;
            }
        }

        self.sweep_egress_drain_candidates().await;
        self.reap_finished_shutdowns().await;

        let store_for_reconcile = self.store.clone();
        let reconcile_targets: Vec<(AppId, u32)> =
            tokio::task::spawn_blocking(move || -> Result<Vec<(AppId, u32)>, PlatformError> {
                let mut targets = Vec::new();
                for app in store_for_reconcile.list_deployed_apps()? {
                    if let Some(desired) = store_for_reconcile
                        .load_meta(&format!("control-desired-instances:{}", app.0))
                        .map_err(PlatformError::storage_source)?
                        .and_then(|s| s.parse::<u32>().ok())
                    {
                        if let Some(c) = store_for_reconcile.load_config(&app)? {
                            targets.push((app, desired.min(c.max_instances)));
                        }
                    }
                }
                Ok(targets)
            })
            .await
            .map_err(|e| {
                PlatformError::runtime(format!("health_tick reconcile task failed: {e}"))
            })??;

        for (app, target) in reconcile_targets {
            if let Err(e) = self.reconcile_desired_instances(&app, target).await {
                tracing::warn!(app=%app.0,error=%e,"desired instance reconciliation failed");
            }
        }

        // Reclaim any idle pooling pages and fragmented glibc heap pages
        // when process RSS approaches the configured memory budget.
        let pressure_threshold =
            common::health::effective_memory_limit_bytes(self.node_memory_budget_bytes) * 3 / 4;
        if common::health::process_memory_breakdown()
            .is_some_and(|m| m.vm_rss_bytes >= pressure_threshold)
        {
            let released = self.runtime.release_idle_memory();
            if released > 0 {
                tracing::debug!(
                    released_pool_bytes = released,
                    "reclaimed idle Wasmtime pool memory under elevated RSS"
                );
            }
        }

        Ok(())
    }

    pub async fn maybe_scale_up(&self, app_id: &AppId) -> Result<(), PlatformError> {
        let pool_info = {
            let pools = self.pools.read().await;
            pools
                .get(&app_id.0)
                .map(|p| (p.active_count(), p.config.max_instances))
        };
        if let Some((active, max)) = pool_info {
            if active < max as usize {
                self.spawn(app_id).await?;
            }
        }
        Ok(())
    }

    /// Rehydrate app pools from persisted config and prepared artifacts so
    /// apps can cold-start again on first request after a node restart.
    pub async fn restore_from_storage(&self) -> Result<(), PlatformError> {
        let store_for_list = self.store.clone();
        let apps = tokio::task::spawn_blocking(move || store_for_list.list_apps())
            .await
            .map_err(|e| PlatformError::runtime(format!("restore list_apps join error: {e}")))??;
        for app_id in apps {
            let gate = self.spawn_gate(&app_id).await;
            let _guard = gate.lock().await;
            if self.pools.read().await.contains_key(&app_id.0) {
                continue;
            }
            let store_for_load = self.store.clone();
            let app_id_load = app_id.clone();
            type RestoredAppRecord = (common::types::AppConfig, Option<Vec<u8>>);
            let loaded = tokio::task::spawn_blocking(
                move || -> Result<Option<RestoredAppRecord>, PlatformError> {
                    if store_for_load.is_undeployed(&app_id_load.0)? {
                        return Ok(None);
                    }
                    let Some(config) = store_for_load.load_config(&app_id_load)? else {
                        return Ok(None);
                    };
                    let artifact = store_for_load.load_artifact(&app_id_load)?;
                    Ok(Some((config, artifact)))
                },
            )
            .await
            .map_err(|e| PlatformError::runtime(format!("restore load join error: {e}")))??;
            let Some((config, artifact)) = loaded else {
                continue;
            };
            self.check_resource_limits(&config)?;
            let Some(artifact) = artifact else {
                warn!(app = %app_id.0, "no compiled artifact found, skipping");
                continue;
            };
            let prepared = self
                .prepare_or_recompile_artifact(&app_id, &artifact, config.clone())
                .await?;
            self.pools
                .write()
                .await
                .entry(app_id.0.clone())
                .or_insert_with(|| InstancePool {
                    config,
                    prepared: Arc::new(prepared),
                    instances: Vec::new(),
                });
            info!(app = %app_id.0, "restored app from storage (waiting for first request)");
        }
        let _ = self.runtime.release_idle_memory();
        Ok(())
    }
}
