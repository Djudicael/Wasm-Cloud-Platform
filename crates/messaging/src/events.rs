// crates/messaging/src/events.rs
use common::artifact_transfer::{
    ArtifactManifestAudienceBinding, BootstrapArtifactFetchAuthorization,
};
use common::types::{ApiKeyRecord, AppConfig, AppId, GatewayRouteConfig};
use common::upgrade_provenance::SignedNodeBinaryReleaseProvenance;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// Default protocol version for deserialization of old messages without the field.
fn default_protocol_version() -> u32 {
    common::protocol::PROTOCOL_VERSION
}

pub fn node_upgrade_signature_payload(
    target_node: &str,
    binary_url: &str,
    binary_sha256: &str,
    new_protocol_version: u32,
    new_binary_version: &str,
) -> Vec<u8> {
    format!(
        "target_node={target_node}\nbinary_url={binary_url}\nbinary_sha256={binary_sha256}\nnew_protocol_version={new_protocol_version}\nnew_binary_version={new_binary_version}\n"
    )
    .into_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    // ── Deployment ─────────────────────────────────────────────────
    DeployApp {
        app_id: AppId,
        config: AppConfig,
        /// The URL where the .wasm artifact can be fetched.
        /// Format: "http://<node-ip>:<port>/artifacts/<sha256>"
        artifact_url: String,
        /// Per-node audience-bound GET manifests.
        #[serde(default)]
        artifact_transfer_manifests: Vec<ArtifactManifestAudienceBinding>,
        /// SHA-256 hex string of the raw .wasm bytes.
        expected_hash: Option<String>,
        /// Size in bytes (for logging and progress tracking).
        #[serde(default)]
        size_bytes: u64,
    },
    RemoveApp {
        app_id: AppId,
    },

    // ── Routing ────────────────────────────────────────────────────
    RouteAdd {
        route: common::types::Route,
    },
    RouteRemove {
        host: String,
        /// Optional path prefix to remove. When `None`, removes all routes
        /// registered for `host` (backward-compatible with older publishers).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path_prefix: Option<String>,
    },

    // ── Instance Lifecycle ─────────────────────────────────────────
    InstanceReady {
        app_id: AppId,
        addr: SocketAddr,
        node_id: String,
    },
    InstanceDead {
        app_id: AppId,
        addr: SocketAddr,
        node_id: String,
    },

    // ── Configuration ──────────────────────────────────────────────
    SecretUpdate {
        app_id: AppId,
        key: String,
        /// Optional target node for per-node encrypted secret rotation.
        /// When set, non-target nodes must ignore the event.
        #[serde(default)]
        target_node_id: Option<String>,
        /// Canonical secret transport envelope for ctl -> NATS -> node.
        secret: secrets::SecretTransportEnvelope,
    },
    /// Revoke a secret on a specific node. Delete events carry no secret
    /// material but remain targeted so every recorded node can consume the
    /// revocation when it reconnects.
    SecretDelete {
        app_id: AppId,
        key: String,
        target_node_id: String,
    },
    ConfigUpdate {
        app_id: AppId,
        config: AppConfig,
    },
    GatewayConfigUpdate {
        app_id: AppId,
        config: GatewayRouteConfig,
    },
    GatewayConfigRemove {
        app_id: AppId,
    },
    ApiKeysUpdate {
        app_id: AppId,
        keys: Vec<common::types::ApiKeyRecord>,
    },
    DeployIngressArtifactReplicated {
        source_ingress_id: String,
        artifact_url: String,
        expected_hash: String,
        #[serde(default)]
        size_bytes: u64,
    },

    // ── Load Reporting ────────────────────────────────────────────
    NodeLoad {
        node_id: String,
        cpu_percent: f32,
        fuel_budget_used_percent: f32,
        active_instances: u32,
        /// Routable proxy endpoint for this node, used for cross-node request steering.
        proxy_address: String,
    },

    // ── Cluster Bootstrap ──────────────────────────────────────────
    NodeJoined {
        node_id: String,
        /// Correlates a fresh-node bootstrap request with the snapshot that answers it.
        bootstrap_session_id: String,
        /// Single-use nonce bound to the current bootstrap attempt.
        bootstrap_nonce: String,
        /// The node's advertised artifact base URL for peer exchange.
        /// This may differ from the local listener bind address.
        artifact_server_url: String,
        /// A one-time public key for encrypting the secret transfer.
        /// (Ephemeral X25519 key, used only for this bootstrap session.)
        public_key_bytes: Vec<u8>,
        /// Protocol version of the joining node (for compatibility checks).
        #[serde(default = "default_protocol_version")]
        protocol_version: u32,
        /// Binary version string (e.g., "0.4.0").
        #[serde(default)]
        binary_version: String,
    },
    StateSnapshot {
        /// Recipient node ID.
        for_node_id: String,
        /// Correlates this snapshot with the fresh-node bootstrap session that requested it.
        bootstrap_session_id: String,
        /// Single-use nonce echoed from the corresponding NodeJoined event.
        bootstrap_nonce: String,
        /// All app configs (JSON).
        configs: Vec<AppConfig>,
        /// All routes.
        routes: Vec<common::types::Route>,
        /// Secrets encrypted with the joining node's one-time public key.
        encrypted_secrets: Vec<secrets::SecretTransportEntry>,
        /// Gateway policy state for each app.
        #[serde(default)]
        gateway_configs: Vec<(String, GatewayRouteConfig)>,
        /// API-key policy state for each app.
        #[serde(default)]
        api_keys: Vec<(String, Vec<ApiKeyRecord>)>,
        /// Per-artifact remote fetch authorizations for bootstrap recovery.
        /// Newer nodes prefer this signed-fetch path over legacy remote PUT push.
        #[serde(default)]
        artifact_fetches: Vec<BootstrapArtifactFetchAuthorization>,
        /// SHA-256 of each app's .wasm (so node can fetch artifacts).
        artifact_hashes: Vec<(String, String)>, // (app_id, sha256)
    },

    // ── Platform Upgrades ──────────────────────────────────────────
    NodeUpgrade {
        /// Which node should upgrade. Use "*" for all nodes (rolling).
        target_node: String,
        /// URL to download the new binary from the artifact registry.
        binary_url: String,
        /// Expected SHA-256 hash of the new binary.
        binary_sha256: String,
        /// Optional Ed25519 signature over the upgrade metadata.
        #[serde(default)]
        signature_ed25519: Option<String>,
        /// Optional stronger release provenance bundle: a root-signed delegation
        /// plus a delegated signed release manifest bound to the artifact and version.
        #[serde(default)]
        release_provenance: Option<SignedNodeBinaryReleaseProvenance>,
        /// The new binary's protocol version. Used for compatibility checks.
        new_protocol_version: u32,
        /// The new binary version string (e.g., "0.5.0").
        new_binary_version: String,
    },
    NodeUpgradeComplete {
        node_id: String,
        new_binary_version: String,
        new_protocol_version: u32,
    },
    NodeDraining {
        node_id: String,
        /// Expected time until shutdown (seconds).
        drain_timeout_secs: u64,
    },

    // ── eBPF Monitor Events ──────────────────────────────────────────
    /// A node is under memory or I/O pressure detected by eBPF.
    /// Other nodes should stop steering traffic to it.
    NodeUnderPressure {
        node_id: String,
        /// 1 = medium, 2 = critical
        pressure_level: u32,
    },

    /// A node recovered from pressure.
    NodePressureRecovered {
        node_id: String,
    },

    /// Security incident: a Wasm instance made a privileged syscall
    /// detected by the eBPF syscall anomaly detector.
    SecurityIncident {
        node_id: String,
        /// App ID of the offending instance (if known).
        app_id: String,
        /// PID of the offending process.
        pid: u32,
        /// Syscall number that triggered the incident.
        syscall_nr: u64,
        /// Category of the suspicious syscall (e.g., "PrivilegeEscalation").
        category: String,
    },

    // ── Configuration Hot-Reload ──────────────────────────────────────────────
    /// A node changed its hot-reloadable configuration.
    /// This event is informational only — peer nodes do NOT auto-apply it.
    /// Operators who want cluster-wide consistency must apply the same change
    /// to each node individually.
    ConfigHotReload {
        node_id: String,
        /// The hot-config fields that changed (serialized HotConfigUpdate).
        changes: serde_json::Value,
    },

    // ── Health Events ──────────────────────────────────────────────
    /// Published when a node's health status changes.
    NodeHealthChanged {
        node_id: String,
        /// The new health status: "healthy", "degraded", or "unhealthy".
        status: String,
        /// Which dependency caused the change (if applicable).
        cause: Option<String>,
        /// ISO-8601 timestamp.
        timestamp: String,
        /// Number of active instances.
        active_instances: u32,
        /// Whether the node is accepting requests.
        accepting_requests: bool,
    },

    /// Published periodically with the node's current health snapshot.
    NodeHealthSnapshot {
        node_id: String,
        status: String,
        active_instances: u32,
        deployed_apps: u32,
        nats_connected: bool,
        disk_free_mb: u64,
        memory_used_mb: u64,
        timestamp: String,
    },
}

/// Sanitize an identifier embedded as a single NATS subject token so dots,
/// wildcards, or whitespace can never change subject token boundaries or bypass
/// per-node NATS ACL patterns.
pub fn sanitize_event_subject_token(value: &str) -> String {
    if value.is_empty() {
        return "_".to_string();
    }
    value
        .chars()
        .map(|ch| {
            if ch == '.' || ch == '*' || ch == '>' || ch.is_whitespace() || ch.is_control() {
                '_'
            } else {
                ch
            }
        })
        .collect()
}

impl Event {
    /// Returns the node ID claimed by node-originated events so authenticated
    /// control-plane receivers can verify that `MessageEnvelope.sender` matches.
    pub fn declared_sender_node_id(&self) -> Option<&str> {
        match self {
            Event::InstanceReady { node_id, .. }
            | Event::InstanceDead { node_id, .. }
            | Event::NodeLoad { node_id, .. }
            | Event::NodeJoined { node_id, .. }
            | Event::NodeUpgradeComplete { node_id, .. }
            | Event::NodeDraining { node_id, .. }
            | Event::NodeUnderPressure { node_id, .. }
            | Event::NodePressureRecovered { node_id, .. }
            | Event::SecurityIncident { node_id, .. }
            | Event::ConfigHotReload { node_id, .. }
            | Event::NodeHealthChanged { node_id, .. }
            | Event::NodeHealthSnapshot { node_id, .. } => Some(node_id.as_str()),
            _ => None,
        }
    }

    /// Convert to NATS subject string.
    pub fn subject(&self) -> String {
        match self {
            Event::DeployApp { .. } => "deploy.app.new".to_string(),
            Event::RemoveApp { .. } => "deploy.app.remove".to_string(),
            Event::RouteAdd { .. } => "routes.add".to_string(),
            Event::RouteRemove { .. } => "routes.remove".to_string(),
            Event::InstanceReady {
                app_id, node_id, ..
            } => {
                format!(
                    "instance.ready.{}.{}",
                    sanitize_event_subject_token(&app_id.0),
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::InstanceDead {
                app_id, node_id, ..
            } => {
                format!(
                    "instance.dead.{}.{}",
                    sanitize_event_subject_token(&app_id.0),
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::SecretUpdate {
                app_id,
                target_node_id,
                ..
            } => match target_node_id {
                Some(target_node_id) => {
                    format!(
                        "secrets.update.{}.{}",
                        sanitize_event_subject_token(&app_id.0),
                        sanitize_event_subject_token(target_node_id)
                    )
                }
                None => format!("secrets.update.{}", sanitize_event_subject_token(&app_id.0)),
            },
            Event::SecretDelete {
                app_id,
                target_node_id,
                ..
            } => format!(
                "secrets.delete.{}.{}",
                sanitize_event_subject_token(&app_id.0),
                sanitize_event_subject_token(target_node_id)
            ),
            Event::ConfigUpdate { app_id, .. } => {
                format!("config.update.{}", sanitize_event_subject_token(&app_id.0))
            }
            Event::GatewayConfigUpdate { app_id, .. } => {
                format!(
                    "gateway.config.update.{}",
                    sanitize_event_subject_token(&app_id.0)
                )
            }
            Event::GatewayConfigRemove { app_id, .. } => {
                format!(
                    "gateway.config.remove.{}",
                    sanitize_event_subject_token(&app_id.0)
                )
            }
            Event::ApiKeysUpdate { app_id, .. } => {
                format!(
                    "gateway.config.api_keys.{}",
                    sanitize_event_subject_token(&app_id.0)
                )
            }
            Event::DeployIngressArtifactReplicated { expected_hash, .. } => {
                format!(
                    "platform.deploy_ingress.artifact.{}",
                    sanitize_event_subject_token(expected_hash)
                )
            }
            Event::NodeLoad { node_id, .. } => {
                format!("node.load.{}", sanitize_event_subject_token(node_id))
            }
            Event::NodeJoined { node_id, .. } => {
                format!(
                    "cluster.node_joined.{}",
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::StateSnapshot { for_node_id, .. } => {
                format!(
                    "cluster.snapshot.{}",
                    sanitize_event_subject_token(for_node_id)
                )
            }
            Event::NodeUpgrade { target_node, .. } => {
                if target_node == "*" {
                    "platform.upgrade.rolling".to_string()
                } else {
                    format!(
                        "platform.upgrade.{}",
                        sanitize_event_subject_token(target_node)
                    )
                }
            }
            Event::NodeUpgradeComplete { node_id, .. } => {
                format!(
                    "platform.upgrade_complete.{}",
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::NodeDraining { node_id, .. } => {
                format!(
                    "platform.draining.{}",
                    sanitize_event_subject_token(node_id)
                )
            }

            // ── eBPF Monitor Events ──────────────────────────────────
            Event::NodeUnderPressure { node_id, .. } => {
                format!("ebpf.pressure.{}", sanitize_event_subject_token(node_id))
            }
            Event::NodePressureRecovered { node_id, .. } => {
                format!(
                    "ebpf.pressure.recovered.{}",
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::SecurityIncident { node_id, .. } => {
                format!(
                    "ebpf.security.incident.{}",
                    sanitize_event_subject_token(node_id)
                )
            }

            // ── Configuration Hot-Reload ──────────────────────────────────────
            Event::ConfigHotReload { node_id, .. } => {
                format!(
                    "config.hot_reload.{}",
                    sanitize_event_subject_token(node_id)
                )
            }

            // ── Health Events ──────────────────────────────────────────────
            Event::NodeHealthChanged { node_id, .. } => {
                format!(
                    "cluster.health.changed.{}",
                    sanitize_event_subject_token(node_id)
                )
            }
            Event::NodeHealthSnapshot { node_id, .. } => {
                format!(
                    "cluster.health.snapshot.{}",
                    sanitize_event_subject_token(node_id)
                )
            }
        }
    }
}
