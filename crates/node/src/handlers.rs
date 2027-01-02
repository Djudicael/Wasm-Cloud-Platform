//! Cluster event handling entrypoint.
//!
//! The event dispatcher stays here while heavier domain logic lives in focused
//! submodules for deploy ingestion, bootstrap, cluster runtime updates, and
//! upgrade/drain behavior.

use common::{
    artifact_transfer::{
        ArtifactManifestAudienceBinding, ArtifactTransferAuthority,
        BootstrapArtifactFetchAuthorization, SignedArtifactTransferManifest,
        ARTIFACT_TRANSFER_MANIFEST_HEADER, ARTIFACT_TRANSFER_REQUESTER_NODE_HEADER,
    },
    error::PlatformError,
    types::{AppId, ClusterNodeRecord},
};
use messaging::events::Event;
use proxy::dns_webhook::DnsWebhookManager;
use proxy::node_table::NodeLoadTable;
use proxy::router::HostRouter;
use proxy::upstream::UpstreamRegistry;
use reqwest::Url;
use runtime::WasmRuntime;
use secrets::{BootstrapKeyPair, SecretProvider, SecretTransportEntry};
use sha2::Digest;
use std::sync::Arc;
use storage::Store;
use supervisor::Supervisor;
use tokio::sync::Mutex;
use tracing::{info, warn};

mod bootstrap;
mod cluster_runtime;
mod deploy_intent;
#[cfg(test)]
mod tests;
pub(crate) mod upgrade_runtime;

use bootstrap::BootstrapContext;
pub(crate) use bootstrap::{apply_secret_update, BootstrapSessionState};
use cluster_runtime::ClusterRuntimeContext;
#[allow(dead_code)]
pub(crate) const BOOTSTRAP_APPLIED_META_KEY: &str = bootstrap::BOOTSTRAP_APPLIED_META_KEY;
#[allow(dead_code)]
pub(crate) const BOOTSTRAP_PENDING_META_KEY: &str = bootstrap::BOOTSTRAP_PENDING_META_KEY;
#[cfg(test)]
pub(crate) use deploy_intent::artifact_credentials_app_id;
pub use deploy_intent::{
    ingest_remote_artifact, oci_reference_is_digest_pinned, process_deploy_intent,
    DeployIntentContext,
};
#[cfg(test)]
use deploy_intent::{
    is_loopback_artifact_url, normalized_host_architecture, validate_peer_artifact_url,
    MAX_REMOTE_ARTIFACT_BYTES,
};
use upgrade_runtime::UpgradeContext;

fn now_unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Returns `true` when an `AppConfig` update modifies execution-baked fields
/// that require evicting warm instances so subsequent requests / triggers see
/// the new runtime configuration. Non-runtime fields (`rate_limit`,
/// `max_instances`, `idle_timeout_secs`, `health_check_path`, `tenant_id`,
/// `db_max_connections`) do not require killing warm instances.
fn runtime_config_changed(old: &common::types::AppConfig, new: &common::types::AppConfig) -> bool {
    old.fuel_quota != new.fuel_quota
        || old.request_timeout_ms != new.request_timeout_ms
        || old.memory_limit != new.memory_limit
        || old.wasm_bind_port != new.wasm_bind_port
        || old.env_vars != new.env_vars
        || old.secret_keys != new.secret_keys
        || old.extended_limits != new.extended_limits
        || old.policy != new.policy
        || old.triggers != new.triggers
        || old.namespace != new.namespace
        || old.local_dependencies != new.local_dependencies
}

fn merge_cluster_node_record(
    existing: Option<ClusterNodeRecord>,
    node_id: &str,
) -> ClusterNodeRecord {
    existing.unwrap_or_else(|| ClusterNodeRecord::new(node_id.to_string(), now_unix_secs()))
}

fn extract_proxy_host(address: &str) -> Option<String> {
    Url::parse(&format!("http://{address}"))
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
}

pub struct EventDispatcher {
    pub(crate) lifecycle_gate: Mutex<()>,
    pub supervisor: Arc<Supervisor>,
    pub upstream: Arc<UpstreamRegistry>,
    pub host_router: Arc<HostRouter>,
    pub store: Store,
    pub runtime: WasmRuntime,
    pub node_id: String,
    pub artifact_server_url: String,
    pub artifact_transfer_authority: ArtifactTransferAuthority,
    pub upgrade_signing_public_key: Option<String>,
    pub allowed_preopen_roots: Vec<String>,
    pub production_environment: bool,
    pub secret_provider: Arc<dyn SecretProvider>,
    pub secret_transport_keypair: Arc<BootstrapKeyPair>,
    pub(crate) bootstrap_session: Option<Arc<Mutex<BootstrapSessionState>>>,
    pub bus: messaging::NatsBus,
    pub dns_webhook: Option<DnsWebhookManager>,
    pub node_table: Arc<NodeLoadTable>,
    /// Node-local application limiter, updated from each persisted AppConfig.
    pub rate_limiter: Arc<proxy::rate_limiter::RateLimiter>,
    /// Shared request gate. A terminal node drain fences new traffic before
    /// application instances begin their graceful shutdown window.
    pub backpressure: proxy::backpressure::BackpressureSignal,
    pub cluster_node_stale_after_secs: u64,
    /// In-memory gateway cache (also updated when persistent storage changes).
    pub gateway: Option<Arc<proxy::gateway::Gateway>>,
}

impl EventDispatcher {
    pub async fn handle_durable(
        &self,
        event: Event,
        delivery: messaging::DurableDelivery,
    ) -> Result<(), PlatformError> {
        let (app, remove) = match &event {
            Event::DeployApp { app_id, .. } => (app_id.clone(), false),
            Event::RemoveApp { app_id } => (app_id.clone(), true),
            _ => {
                let mutates = matches!(
                    &event,
                    Event::RouteAdd { .. }
                        | Event::RouteRemove { .. }
                        | Event::ConfigUpdate { .. }
                        | Event::GatewayConfigUpdate { .. }
                        | Event::GatewayConfigRemove { .. }
                        | Event::ApiKeysUpdate { .. }
                        | Event::SecretUpdate { .. }
                        | Event::SecretDelete { .. }
                );
                let _guard = if mutates {
                    Some(self.lifecycle_gate.lock().await)
                } else {
                    None
                };
                return self.handle(event).await;
            }
        };
        let _guard = self.lifecycle_gate.lock().await;
        if !self.store.begin_lifecycle_event(
            &delivery.stream,
            &delivery.stream_created,
            delivery.sequence,
            &app,
            remove,
        )? {
            tracing::info!(app = %app.0, sequence = delivery.sequence, "ignoring superseded or completed lifecycle delivery");
            return Ok(());
        }
        self.handle(event).await?;
        self.store.complete_lifecycle_event(
            &delivery.stream,
            &delivery.stream_created,
            delivery.sequence,
            &app,
        )
    }

    pub async fn handle(&self, event: Event) -> Result<(), PlatformError> {
        let event_name = format!("{:?}", std::mem::discriminant(&event));
        tracing::info!(event = %event_name, "received event in handler");

        match event {
            Event::DeployApp {
                app_id,
                config,
                artifact_url,
                artifact_transfer_manifests,
                expected_hash,
                size_bytes,
            } => {
                info!(
                    "🚀 Handling DeployApp for app_id: {}, url: {}",
                    app_id.0, artifact_url
                );
                self.handle_deploy(
                    app_id,
                    config,
                    artifact_url,
                    artifact_transfer_manifests,
                    expected_hash,
                    size_bytes,
                )
                .await
            }
            Event::RemoveApp { app_id } => self.handle_remove(app_id).await,
            Event::RouteAdd { route } => self.handle_route_add(route).await,
            Event::RouteRemove { host, path_prefix } => {
                self.handle_route_remove(host, path_prefix).await
            }
            Event::InstanceReady {
                app_id,
                addr,
                node_id,
            } => {
                self.handle_remote_instance_ready(app_id, addr, node_id)
                    .await
            }
            Event::InstanceDead {
                app_id,
                addr,
                node_id,
            } => {
                self.handle_remote_instance_dead(app_id, addr, node_id)
                    .await
            }
            Event::SecretUpdate {
                app_id,
                key,
                target_node_id,
                secret,
            } => {
                self.handle_secret_update(app_id, key, target_node_id, secret)
                    .await
            }
            Event::SecretDelete {
                app_id,
                key,
                target_node_id,
            } => self.handle_secret_delete(app_id, key, target_node_id).await,
            Event::ConfigUpdate { app_id, config } => {
                self.handle_config_update(app_id, config).await
            }
            Event::NodeLoad {
                node_id,
                cpu_percent: _,
                fuel_budget_used_percent,
                active_instances,
                proxy_address,
            } => {
                self.handle_node_load(
                    node_id,
                    fuel_budget_used_percent,
                    active_instances,
                    proxy_address,
                )
                .await
            }
            Event::NodeJoined {
                node_id,
                bootstrap_session_id,
                bootstrap_nonce,
                artifact_server_url,
                public_key_bytes,
                protocol_version,
                binary_version,
            } => {
                self.handle_node_joined(
                    node_id,
                    bootstrap_session_id,
                    bootstrap_nonce,
                    artifact_server_url,
                    public_key_bytes,
                    protocol_version,
                    binary_version,
                )
                .await
            }
            Event::StateSnapshot {
                for_node_id,
                bootstrap_session_id,
                bootstrap_nonce,
                configs,
                routes,
                encrypted_secrets,
                gateway_configs,
                api_keys,
                artifact_fetches,
                artifact_hashes,
            } => {
                if for_node_id == self.node_id {
                    self.handle_state_snapshot(
                        bootstrap_session_id,
                        bootstrap_nonce,
                        configs,
                        routes,
                        encrypted_secrets,
                        gateway_configs,
                        api_keys,
                        artifact_fetches,
                        artifact_hashes,
                    )
                    .await
                } else {
                    Ok(())
                }
            }
            Event::NodeUpgrade { .. } => {
                self.handle_node_upgrade(event).await;
                Ok(())
            }
            Event::NodeUpgradeComplete {
                node_id,
                new_binary_version,
                new_protocol_version,
            } => {
                self.handle_node_upgrade_complete(node_id, new_binary_version, new_protocol_version)
                    .await
            }
            Event::NodeDraining {
                node_id,
                drain_timeout_secs,
            } => self.handle_node_draining(node_id, drain_timeout_secs).await,

            // ── eBPF Monitor Events ──────────────────────────────────────
            Event::NodeUnderPressure {
                node_id,
                pressure_level,
            } => {
                self.handle_node_under_pressure(node_id, pressure_level)
                    .await
            }

            Event::NodePressureRecovered { node_id } => {
                self.handle_node_pressure_recovered(node_id).await
            }

            Event::SecurityIncident {
                node_id,
                app_id,
                pid,
                syscall_nr,
                category,
            } => self.handle_security_incident(node_id, app_id, pid, syscall_nr, category),

            // ── Health Events ─────────────────────────────────────────────
            Event::NodeHealthChanged {
                node_id,
                status,
                cause,
                active_instances,
                accepting_requests,
                timestamp: _,
            } => {
                tracing::info!(
                    node = %node_id,
                    status = %status,
                    cause = ?cause,
                    active_instances,
                    accepting_requests,
                    "node health status changed"
                );
                self.handle_node_health_changed(
                    node_id,
                    status,
                    active_instances,
                    accepting_requests,
                )
                .await
            }

            Event::NodeHealthSnapshot {
                node_id,
                status,
                active_instances,
                deployed_apps,
                nats_connected,
                disk_free_mb,
                memory_used_mb,
                ..
            } => {
                tracing::debug!(
                    node = %node_id,
                    status = %status,
                    active_instances,
                    deployed_apps,
                    nats_connected,
                    disk_free_mb,
                    memory_used_mb,
                    "node health snapshot received"
                );
                self.handle_node_health_snapshot(node_id, status, active_instances, deployed_apps)
                    .await
            }

            Event::GatewayConfigUpdate { app_id, config } => {
                self.handle_gateway_config_update(app_id, config).await
            }
            Event::GatewayConfigRemove { app_id } => {
                self.handle_gateway_config_remove(app_id).await
            }
            Event::ApiKeysUpdate { app_id, keys } => {
                self.handle_api_keys_update(app_id, keys).await
            }
            // ── Configuration Hot-Reload ──────────────────────────────────
            Event::ConfigHotReload { node_id, changes } => {
                self.handle_config_hot_reload(node_id, changes)
            }
            Event::DeployIngressArtifactReplicated { .. } => Ok(()),
        }
    }

    async fn handle_deploy(
        &self,
        app_id: AppId,
        config: common::types::AppConfig,
        artifact_url: String,
        artifact_transfer_manifests: Vec<ArtifactManifestAudienceBinding>,
        expected_hash: Option<String>,
        size_bytes: u64,
    ) -> Result<(), PlatformError> {
        tracing::info!(app = %app_id.0, "handle_deploy invoked");

        self.supervisor.check_resource_limits(&config)?;
        self.validate_local_placement(&config)?;
        if let Some(paths) = config
            .policy
            .as_ref()
            .and_then(|p| p.filesystem.as_ref())
            .and_then(|fs| fs.allowed_paths.as_ref())
        {
            for path in paths {
                common::policy::validate_preopen_path_under_roots(
                    path,
                    &self.allowed_preopen_roots,
                )
                .map_err(PlatformError::config_validation)?;
            }
        }

        let sha256 = expected_hash
            .clone()
            .ok_or_else(|| PlatformError::messaging("deploy event missing expected_hash"))?;

        info!(
            app = %app_id.0,
            url = %artifact_url,
            size_mb = size_bytes as f64 / 1_048_576.0,
            "deploying artifact"
        );

        // 1. Check local cache first off the Tokio worker thread
        let cached_store = self.store.clone();
        let cached_sha = sha256.clone();
        let cached_wasm =
            tokio::task::spawn_blocking(move || cached_store.load_raw_wasm(&cached_sha))
                .await
                .map_err(|e| PlatformError::runtime(format!("load_raw_wasm task failed: {e}")))??;
        let wasm_bytes = if let Some(bytes) = cached_wasm {
            verify_artifact_digest(&bytes, &sha256).map_err(PlatformError::security)?;
            info!(sha256, "artifact already in local cache");
            bytes
        } else {
            // 2. Fetch from the source node
            info!(url = %artifact_url, "fetching artifact via HTTP");
            let Some(targeted_manifest) = artifact_transfer_manifests
                .iter()
                .find(|binding| binding.audience_node_id == self.node_id)
                .map(|binding| &binding.artifact_transfer_manifest)
            else {
                // Durable consumers replay historical deployments when a new node joins.
                // A missing audience binding means that this node was not active when the
                // artifact was published, so it was not an intended transfer target. NAKing
                // cannot make an authorization appear and can eventually stall later control
                // events behind an unprocessable message.
                info!(
                    app = %app_id.0,
                    artifact = %sha256,
                    node = %self.node_id,
                    "skipping deploy event not authorized for this node"
                );
                return Ok(());
            };
            if size_bytes > deploy_intent::MAX_REMOTE_ARTIFACT_BYTES {
                return Err(PlatformError::security(format!(
                    "deploy event artifact size {} exceeds limit {}",
                    size_bytes,
                    deploy_intent::MAX_REMOTE_ARTIFACT_BYTES
                )));
            }
            let parsed_artifact_url = Url::parse(&artifact_url).map_err(|e| {
                PlatformError::config_validation(format!("invalid deploy artifact URL: {e}"))
            })?;
            deploy_intent::validate_remote_artifact_url(&parsed_artifact_url)?;
            let bytes = fetch_artifact(
                &artifact_url,
                Some(self.node_id.as_str()),
                Some(targeted_manifest),
                &sha256,
            )
            .await
            .map_err(PlatformError::external)?;

            // Persisting raw bytes is part of successful deploy processing.
            let raw_store = self.store.clone();
            let raw_sha = sha256.clone();
            tokio::task::spawn_blocking(move || -> Result<Vec<u8>, PlatformError> {
                raw_store.save_raw_wasm(&raw_sha, &bytes)?;
                Ok(bytes)
            })
            .await
            .map_err(|e| PlatformError::runtime(format!("save_raw_wasm task failed: {e}")))??
        };

        info!(app = %app_id.0, bytes = wasm_bytes.len(), "artifact ready, compiling");

        // 5. Compile and persist off the Tokio worker threads so 40-90 MiB
        // redb writes/fsyncs never stall async request handling and buffers
        // are dropped + trimmed immediately after commit.
        let runtime = self.runtime.clone();
        let store = self.store.clone();
        let persist_app_id = app_id.clone();
        let persist_config = config.clone();
        let persist_sha256 = sha256.clone();
        tokio::task::spawn_blocking(move || -> Result<(), PlatformError> {
            let artifact_bytes = runtime.compile(&wasm_bytes)?;
            drop(wasm_bytes);
            // Publish one complete deployment atomically with its undeploy fence.
            // GC must never observe a new artifact under an older undeploy marker.
            store.persist_deployment(
                &persist_app_id,
                &artifact_bytes,
                &persist_config,
                &persist_sha256,
            )?;
            drop(artifact_bytes);
            runtime::trim_process_heap();
            Ok(())
        })
        .await
        .map_err(|e| PlatformError::runtime(format!("spawn_blocking panic: {e}")))??;
        // Evict any stale in-memory InstancePool / PreparedModule from a prior
        // deployment of the same app_id so old compiled artifacts and instances
        // do not accumulate in RAM across in-place redeploys.
        self.supervisor.refresh_deployed_app(&app_id).await?;
        self.apply_rate_limit(&app_id, &config);
        self.sync_app_timeout(&app_id, &config).await;
        info!(
            app = %app_id.0,
            "deploy complete, waiting for first request"
        );
        Ok(())
    }

    async fn handle_remove(&self, app_id: AppId) -> Result<(), PlatformError> {
        info!(app = %app_id.0, "removing app");

        // Fence new admissions before any await in route/instance cleanup.
        // Persisted artifacts remain available for the storage GC grace period.
        self.supervisor.undeploy_app(&app_id).await?;

        // Admissions are fenced while persisted routes owned by this app are removed.
        // Remove only this app's specific (host, path_prefix) entries so sibling
        // apps sharing the same host under other prefixes remain untouched.
        let app_routes: Vec<(String, String)> = self
            .store
            .list_routes_for_app(&app_id.0)?
            .into_iter()
            .map(|route| (route.host, route.path_prefix))
            .collect();
        for (host, path_prefix) in app_routes {
            self.handle_route_remove(host, Some(path_prefix)).await?;
        }

        self.rate_limiter.remove_app_config(&app_id.0);
        self.upstream.set_app_timeout(&app_id, None).await;

        // Note: We don't immediately delete artifacts/configs anymore
        // The GC loop will purge them after the grace period
        info!(app = %app_id.0, "app marked for deletion, grace period started");
        Ok(())
    }

    fn our_node_id(&self) -> String {
        self.node_id.clone()
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_node_joined(
        &self,
        new_node_id: String,
        bootstrap_session_id: String,
        bootstrap_nonce: String,
        peer_artifact_url: String,
        peer_public_key: Vec<u8>,
        protocol_version: u32,
        binary_version: String,
    ) -> Result<(), PlatformError> {
        info!(
            new_node = %new_node_id,
            protocol = protocol_version,
            version = %binary_version,
            "node joined cluster"
        );

        if new_node_id == self.node_id {
            tracing::debug!(new_node = %new_node_id, "ignoring our own NodeJoined event");
            return Ok(());
        }
        bootstrap::handle_node_joined(
            BootstrapContext {
                supervisor: &self.supervisor,
                upstream: &self.upstream,
                host_router: &self.host_router,
                store: &self.store,
                runtime: &self.runtime,
                node_id: &self.node_id,
                artifact_server_url: &self.artifact_server_url,
                artifact_transfer_authority: &self.artifact_transfer_authority,
                secret_provider: &self.secret_provider,
                bootstrap_session: self.bootstrap_session.as_ref(),
                bus: &self.bus,
                gateway: self.gateway.as_ref(),
            },
            new_node_id,
            bootstrap_session_id,
            bootstrap_nonce,
            peer_artifact_url,
            peer_public_key,
            protocol_version,
            binary_version,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_state_snapshot(
        &self,
        bootstrap_session_id: String,
        bootstrap_nonce: String,
        configs: Vec<common::types::AppConfig>,
        routes: Vec<common::types::Route>,
        encrypted_secrets: Vec<SecretTransportEntry>,
        gateway_configs: Vec<(String, common::types::GatewayRouteConfig)>,
        api_keys: Vec<(String, Vec<common::types::ApiKeyRecord>)>,
        artifact_fetches: Vec<BootstrapArtifactFetchAuthorization>,
        artifact_hashes: Vec<(String, String)>,
    ) -> Result<(), PlatformError> {
        bootstrap::handle_state_snapshot(
            BootstrapContext {
                supervisor: &self.supervisor,
                upstream: &self.upstream,
                host_router: &self.host_router,
                store: &self.store,
                runtime: &self.runtime,
                node_id: &self.node_id,
                artifact_server_url: &self.artifact_server_url,
                artifact_transfer_authority: &self.artifact_transfer_authority,
                secret_provider: &self.secret_provider,
                bootstrap_session: self.bootstrap_session.as_ref(),
                bus: &self.bus,
                gateway: self.gateway.as_ref(),
            },
            bootstrap_session_id,
            bootstrap_nonce,
            configs,
            routes,
            encrypted_secrets,
            gateway_configs,
            api_keys,
            artifact_fetches,
            artifact_hashes,
        )
        .await
    }

    async fn handle_node_upgrade(&self, event: Event) {
        upgrade_runtime::handle_node_upgrade(
            UpgradeContext {
                supervisor: &self.supervisor,
                store: &self.store,
                node_id: &self.node_id,
                cluster_node_stale_after_secs: self.cluster_node_stale_after_secs,
                upgrade_signing_public_key: self.upgrade_signing_public_key.as_deref(),
                production_environment: self.production_environment,
                bus: &self.bus,
            },
            event,
        )
        .await
    }

    async fn begin_graceful_shutdown(&self, timeout_secs: u64) {
        upgrade_runtime::begin_graceful_shutdown(&self.supervisor, timeout_secs).await;
    }

    fn cluster_runtime_context(&self) -> ClusterRuntimeContext<'_> {
        ClusterRuntimeContext {
            host_router: &self.host_router,
            store: &self.store,
            dns_webhook: self.dns_webhook.as_ref(),
            node_table: &self.node_table,
            gateway: self.gateway.as_ref(),
        }
    }

    async fn handle_route_add(&self, route: common::types::Route) -> Result<(), PlatformError> {
        cluster_runtime::handle_route_add(self.cluster_runtime_context(), route).await
    }

    async fn handle_route_remove(
        &self,
        host: String,
        path_prefix: Option<String>,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_route_remove(self.cluster_runtime_context(), host, path_prefix)
            .await
    }

    async fn handle_node_load(
        &self,
        node_id: String,
        fuel_budget_used_percent: f32,
        active_instances: u32,
        proxy_address: String,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_node_load(
            self.cluster_runtime_context(),
            node_id,
            fuel_budget_used_percent,
            active_instances,
            proxy_address,
        )
        .await
    }

    async fn handle_node_health_changed(
        &self,
        node_id: String,
        status: String,
        active_instances: u32,
        accepting_requests: bool,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_node_health_changed(
            self.cluster_runtime_context(),
            node_id,
            status,
            active_instances,
            accepting_requests,
        )
        .await
    }

    async fn handle_node_health_snapshot(
        &self,
        node_id: String,
        status: String,
        active_instances: u32,
        deployed_apps: u32,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_node_health_snapshot(
            self.cluster_runtime_context(),
            node_id,
            status,
            active_instances,
            deployed_apps,
        )
        .await
    }

    async fn handle_gateway_config_update(
        &self,
        app_id: AppId,
        config: common::types::GatewayRouteConfig,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_gateway_config_update(
            self.cluster_runtime_context(),
            app_id,
            config,
        )
        .await
    }

    async fn handle_gateway_config_remove(&self, app_id: AppId) -> Result<(), PlatformError> {
        cluster_runtime::handle_gateway_config_remove(self.cluster_runtime_context(), app_id).await
    }

    async fn handle_api_keys_update(
        &self,
        app_id: AppId,
        keys: Vec<common::types::ApiKeyRecord>,
    ) -> Result<(), PlatformError> {
        cluster_runtime::handle_api_keys_update(self.cluster_runtime_context(), app_id, keys).await
    }

    /// Register a peer-owned instance with the local upstream table.
    ///
    /// Local instances are tracked directly by the supervisor, so this only
    /// handles cross-node announcements.
    async fn handle_remote_instance_ready(
        &self,
        app_id: AppId,
        addr: std::net::SocketAddr,
        node_id: String,
    ) -> Result<(), PlatformError> {
        if node_id != self.our_node_id() {
            // Runtime instances bind to the guest loopback interface. A loopback
            // address announced by another node refers to that peer's namespace,
            // not ours; registering it locally can collide with a local instance
            // using the same port and route traffic to the wrong protocol socket.
            // Cross-node steering uses the peer's advertised node proxy instead.
            if addr.ip().is_loopback() {
                info!(
                    app = %app_id.0,
                    %addr,
                    from_node = %node_id,
                    "ignoring peer-local instance address"
                );
                return Ok(());
            }
            self.upstream
                .add(
                    &app_id,
                    proxy::upstream::UpstreamEndpoint { addr, h2c: false },
                )
                .await;
            info!(app = %app_id.0, %addr, from_node = %node_id, "remote instance registered");
        }
        Ok(())
    }

    async fn handle_remote_instance_dead(
        &self,
        app_id: AppId,
        addr: std::net::SocketAddr,
        node_id: String,
    ) -> Result<(), PlatformError> {
        if node_id != self.our_node_id() {
            if addr.ip().is_loopback() {
                return Ok(());
            }
            self.upstream.remove(&app_id, &addr).await;
            info!(app = %app_id.0, %addr, from_node = %node_id, "remote instance deregistered");
        }
        Ok(())
    }

    async fn handle_secret_update(
        &self,
        app_id: AppId,
        key: String,
        target_node_id: Option<String>,
        secret: secrets::SecretTransportEnvelope,
    ) -> Result<(), PlatformError> {
        if let Some(target_node_id) = target_node_id {
            if target_node_id != self.our_node_id() {
                return Ok(());
            }
        }
        info!(app = %app_id.0, key, "received secret rotation");
        apply_secret_update(
            self.secret_provider.as_ref(),
            self.secret_transport_keypair.as_ref(),
            &app_id,
            &key,
            &secret,
        )
        .await?;
        // WASI environment values are resolved at instance creation. Evict
        // warm instances so subsequent requests cannot continue using the old
        // value after a completed rotation.
        self.supervisor.kill_all_instances(&app_id).await?;
        info!(app = %app_id.0, key, "secret rotation applied; warm instances invalidated");
        Ok(())
    }

    async fn handle_secret_delete(
        &self,
        app_id: AppId,
        key: String,
        target_node_id: String,
    ) -> Result<(), PlatformError> {
        if target_node_id != self.our_node_id() {
            return Ok(());
        }
        self.secret_provider.delete(&app_id, &key).await?;
        self.supervisor.kill_all_instances(&app_id).await?;
        info!(app = %app_id.0, key, "secret revoked; warm instances invalidated");
        Ok(())
    }

    async fn handle_config_update(
        &self,
        app_id: AppId,
        config: common::types::AppConfig,
    ) -> Result<(), PlatformError> {
        self.supervisor.check_resource_limits(&config)?;
        self.validate_local_placement(&config)?;
        if let Some(paths) = config
            .policy
            .as_ref()
            .and_then(|p| p.filesystem.as_ref())
            .and_then(|fs| fs.allowed_paths.as_ref())
        {
            for path in paths {
                common::policy::validate_preopen_path_under_roots(
                    path,
                    &self.allowed_preopen_roots,
                )
                .map_err(PlatformError::config_validation)?;
            }
        }
        let previous = self.store.load_config(&app_id)?;
        self.store.save_config(&config)?;
        if previous
            .as_ref()
            .is_some_and(|old| runtime_config_changed(old, &config))
        {
            self.supervisor.refresh_deployed_app(&app_id).await?;
        }
        self.apply_rate_limit(&app_id, &config);
        self.sync_app_timeout(&app_id, &config).await;
        info!(app = %app_id.0, "config updated");
        Ok(())
    }

    async fn sync_app_timeout(&self, app_id: &AppId, config: &common::types::AppConfig) {
        self.upstream
            .set_app_timeout(
                app_id,
                proxy::upstream::app_timeout_from_ms(config.request_timeout_ms),
            )
            .await;
    }

    pub(crate) fn validate_local_placement(
        &self,
        config: &common::types::AppConfig,
    ) -> Result<(), PlatformError> {
        supervisor::config_validator::validate_placement_contract(config)?;
        for dependency in &config.local_dependencies {
            let dependency_is_available = !self.store.is_undeployed(&dependency.0)?
                && self.store.load_config(dependency)?.is_some()
                && self.store.artifact_exists(dependency)?;
            if !dependency_is_available {
                return Err(PlatformError::ConfigValidation(format!(
                    "required node-local dependency {} for {} is not deployed on node {}; deploy the dependency first with the same every_node placement",
                    dependency.0, config.id.0, self.node_id
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn apply_rate_limit(&self, app_id: &AppId, config: &common::types::AppConfig) {
        if let Some(limit) = &config.rate_limit {
            self.rate_limiter.set_app_config(
                &app_id.0,
                proxy::rate_limiter::RateLimitConfig {
                    requests_per_second: limit.requests_per_second,
                    burst_capacity: limit.burst_capacity,
                    per_ip_limit: limit.per_ip_limit,
                },
            );
        } else {
            self.rate_limiter.remove_app_config(&app_id.0);
        }
    }

    async fn handle_node_upgrade_complete(
        &self,
        node_id: String,
        new_binary_version: String,
        new_protocol_version: u32,
    ) -> Result<(), PlatformError> {
        info!(
            node = %node_id,
            version = %new_binary_version,
            protocol = new_protocol_version,
            "node upgrade completed"
        );
        upgrade_runtime::handle_node_upgrade_complete(
            UpgradeContext {
                supervisor: &self.supervisor,
                store: &self.store,
                node_id: &self.node_id,
                cluster_node_stale_after_secs: self.cluster_node_stale_after_secs,
                upgrade_signing_public_key: self.upgrade_signing_public_key.as_deref(),
                production_environment: self.production_environment,
                bus: &self.bus,
            },
            node_id,
            new_binary_version,
            new_protocol_version,
        )
        .await;
        Ok(())
    }

    async fn handle_node_draining(
        &self,
        node_id: String,
        drain_timeout_secs: u64,
    ) -> Result<(), PlatformError> {
        if node_id == self.node_id {
            info!(
                timeout_secs = drain_timeout_secs,
                "beginning graceful shutdown"
            );
            self.backpressure.set_rejecting();
            self.begin_graceful_shutdown(drain_timeout_secs).await;
        } else {
            info!(node = %node_id, "peer node draining");
        }
        Ok(())
    }

    async fn handle_node_under_pressure(
        &self,
        node_id: String,
        pressure_level: u32,
    ) -> Result<(), PlatformError> {
        if node_id == self.node_id {
            warn!(
                pressure_level,
                "local node under pressure — excluding self from least-loaded routing"
            );
            self.node_table.mark_unhealthy(&node_id).await;
        } else {
            warn!(
                node = %node_id,
                pressure_level,
                "peer node under pressure — removing from routing"
            );
            self.node_table.mark_unhealthy(&node_id).await;
            if pressure_level >= 2 {
                tracing::warn!(
                    node = %node_id,
                    "peer node under CRITICAL pressure — removing all upstream entries"
                );
            }
        }
        Ok(())
    }

    async fn handle_node_pressure_recovered(&self, node_id: String) -> Result<(), PlatformError> {
        if node_id == self.node_id {
            info!("our node pressure recovered");
            self.node_table.mark_healthy(&node_id).await;
        } else {
            info!(node = %node_id, "peer node pressure recovered — restoring in routing");
            self.node_table.mark_healthy(&node_id).await;
        }
        Ok(())
    }

    fn handle_security_incident(
        &self,
        node_id: String,
        app_id: String,
        pid: u32,
        syscall_nr: u64,
        category: String,
    ) -> Result<(), PlatformError> {
        tracing::error!(
            node = %node_id,
            app = %app_id,
            pid,
            syscall_nr,
            category,
            "SECURITY INCIDENT: privileged syscall detected by eBPF monitor"
        );
        if node_id != self.node_id {
            warn!(
                node = %node_id,
                app = %app_id,
                "security incident on peer node — consider quarantining artifact"
            );
        }
        Ok(())
    }

    fn handle_config_hot_reload(
        &self,
        node_id: String,
        changes: serde_json::Value,
    ) -> Result<(), PlatformError> {
        tracing::info!(
            node = %node_id,
            changes = ?changes,
            "peer node changed hot-reloadable config (informational only, not auto-applied)"
        );
        Ok(())
    }
}

/// Fetch an artifact from a URL with timeouts, no-redirect policy, streaming
/// size cap, URL validation, and SHA-256 verification.
async fn fetch_artifact(
    url: &str,
    requester_node_id: Option<&str>,
    artifact_transfer_manifest: Option<&SignedArtifactTransferManifest>,
    expected_sha256: &str,
) -> Result<Vec<u8>, String> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid artifact URL: {e}"))?;
    deploy_intent::validate_remote_artifact_url(&parsed).map_err(|e| e.to_string())?;

    let client = reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(10))
        .timeout(std::time::Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))?;
    let mut request = client.get(parsed);
    if let Some(manifest) = artifact_transfer_manifest {
        let header_value = manifest.encode_header_value()?;
        request = request.header(ARTIFACT_TRANSFER_MANIFEST_HEADER, header_value);
        if manifest.manifest.audience.is_some() {
            if let Some(requester_node_id) = requester_node_id {
                request =
                    request.header(ARTIFACT_TRANSFER_REQUESTER_NODE_HEADER, requester_node_id);
            }
        }
    }

    let mut response = request
        .send()
        .await
        .map_err(|e| format!("download failed: {e}"))?;

    if !response.status().is_success() {
        return Err(format!("download failed with HTTP {}", response.status()));
    }

    let max_bytes = deploy_intent::MAX_REMOTE_ARTIFACT_BYTES;
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes {
            return Err(format!(
                "artifact download exceeds maximum size: {} bytes > {} bytes",
                content_length, max_bytes
            ));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("failed to read artifact response body: {e}"))?
    {
        if (bytes.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(format!(
                "artifact download exceeds maximum size: {} bytes",
                max_bytes
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    verify_artifact_digest(&bytes, expected_sha256)?;
    Ok(bytes)
}

fn verify_artifact_digest(bytes: &[u8], expected_sha256: &str) -> Result<(), String> {
    let actual_sha256 = hex::encode(sha2::Sha256::digest(bytes));
    if !common::crypto::constant_time_eq(
        actual_sha256.as_bytes(),
        expected_sha256.to_ascii_lowercase().as_bytes(),
    ) {
        return Err(format!(
            "artifact hash mismatch: expected {}, got {}",
            expected_sha256, actual_sha256
        ));
    }

    Ok(())
}
