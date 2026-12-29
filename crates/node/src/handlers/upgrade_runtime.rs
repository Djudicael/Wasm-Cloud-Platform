//! Rolling upgrade and graceful drain behavior.
//!
//! The event dispatcher delegates here so upgrade sequencing and shutdown logic
//! remain separate from ordinary cluster state handling.

use std::sync::Arc;

use messaging::events::Event;
use serde::{Deserialize, Serialize};
use storage::Store;
use supervisor::Supervisor;
use tracing::{error, info, warn};

pub(crate) const PENDING_ROLLING_UPGRADE_META_KEY: &str = "platform.pending_rolling_upgrade";
pub(crate) const IN_PROGRESS_UPGRADE_META_KEY: &str = "platform.in_progress_upgrade";

/// Called once on node boot AFTER startup completes and readiness probes are
/// active. If a rolling upgrade marker was persisted prior to restart and the
/// running binary matches the expected target version/protocol, publishes
/// `Event::NodeUpgradeComplete` and clears the marker so the next node in the
/// rolling upgrade sequence can safely proceed.
#[allow(dead_code)] // invoked from the wasm-node binary entrypoint (main.rs)
pub async fn publish_completed_upgrade_on_boot(
    store: &Store,
    bus: &messaging::NatsBus,
    node_id: &str,
) {
    let raw = match store.load_meta(IN_PROGRESS_UPGRADE_META_KEY) {
        Ok(Some(raw)) => raw,
        _ => return,
    };
    let parsed: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "clearing malformed in-progress upgrade marker");
            let _ = store.delete_meta(IN_PROGRESS_UPGRADE_META_KEY);
            return;
        }
    };
    let expected_version = parsed
        .get("new_binary_version")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    let expected_protocol = parsed
        .get("new_protocol_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    if expected_version != common::protocol::BINARY_VERSION
        || expected_protocol != common::protocol::PROTOCOL_VERSION
    {
        warn!(
            expected_version,
            actual_version = common::protocol::BINARY_VERSION,
            expected_protocol,
            actual_protocol = common::protocol::PROTOCOL_VERSION,
            "in-progress upgrade marker does not match booted binary; NOT publishing NodeUpgradeComplete"
        );
        return;
    }

    let complete_event = Event::NodeUpgradeComplete {
        node_id: node_id.to_string(),
        new_binary_version: common::protocol::BINARY_VERSION.to_string(),
        new_protocol_version: common::protocol::PROTOCOL_VERSION,
    };
    match bus.publish(&complete_event).await {
        Ok(()) => {
            info!(
                version = common::protocol::BINARY_VERSION,
                protocol = common::protocol::PROTOCOL_VERSION,
                "published post-boot NodeUpgradeComplete after startup verification"
            );
            let _ = store.delete_meta(IN_PROGRESS_UPGRADE_META_KEY);
        }
        Err(e) => {
            error!(error = %e, "failed to publish post-boot NodeUpgradeComplete");
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct PendingRollingUpgrade {
    pub predecessor: String,
    pub event: Event,
    #[serde(default)]
    pub completed_nodes: Vec<String>,
}

pub(crate) struct UpgradeContext<'a> {
    pub supervisor: &'a Arc<Supervisor>,
    pub store: &'a Store,
    pub node_id: &'a str,
    pub cluster_node_stale_after_secs: u64,
    pub upgrade_signing_public_key: Option<&'a str>,
    pub production_environment: bool,
    pub bus: &'a messaging::NatsBus,
}

fn active_cluster_nodes(ctx: &UpgradeContext<'_>) -> Vec<String> {
    let mut cluster_nodes: Vec<String> = ctx
        .store
        .list_cluster_nodes()
        .unwrap_or_default()
        .into_iter()
        .filter(|node| !node.is_stale(ctx.cluster_node_stale_after_secs))
        .map(|node| node.node_id)
        .collect();
    if !cluster_nodes.contains(&ctx.node_id.to_string()) {
        cluster_nodes.push(ctx.node_id.to_string());
    }
    cluster_nodes
}

pub(crate) fn persist_pending_rolling_upgrade(
    store: &Store,
    pending: &PendingRollingUpgrade,
) -> Result<(), common::error::PlatformError> {
    let json = serde_json::to_string(pending).map_err(|e| {
        common::error::PlatformError::storage_with_msg("serialize pending rolling upgrade", e)
    })?;
    store
        .save_meta(PENDING_ROLLING_UPGRADE_META_KEY, &json)
        .map_err(|e| {
            common::error::PlatformError::storage_with_msg("persist pending rolling upgrade", e)
        })
}

pub(crate) fn load_pending_rolling_upgrade(store: &Store) -> Option<PendingRollingUpgrade> {
    let raw = store
        .load_meta(PENDING_ROLLING_UPGRADE_META_KEY)
        .ok()
        .flatten()?;
    serde_json::from_str(&raw).ok()
}

/// Record a `NodeUpgradeComplete` notification against any persisted pending
/// rolling upgrade. Returns `Some(event)` when the predecessor has completed
/// and this node is now ready to execute its turn.
pub(crate) fn advance_pending_rolling_upgrade(
    store: &Store,
    own_node_id: &str,
    cluster_nodes: &[String],
    completed_node_id: &str,
    new_binary_version: &str,
    new_protocol_version: u32,
) -> Option<Event> {
    let mut pending = load_pending_rolling_upgrade(store)?;
    let (expected_version, expected_protocol) = match &pending.event {
        Event::NodeUpgrade {
            new_binary_version,
            new_protocol_version,
            ..
        } => (new_binary_version.as_str(), *new_protocol_version),
        _ => {
            let _ = store.delete_meta(PENDING_ROLLING_UPGRADE_META_KEY);
            return None;
        }
    };
    if expected_version != new_binary_version || expected_protocol != new_protocol_version {
        return None;
    }

    if !pending
        .completed_nodes
        .iter()
        .any(|id| id == completed_node_id)
    {
        pending.completed_nodes.push(completed_node_id.to_string());
    }

    match crate::upgrade::handle_upgrade_event_with_completed(
        &pending.event,
        own_node_id,
        cluster_nodes,
        &pending.completed_nodes,
    ) {
        Ok(crate::upgrade::UpgradeAction::ProceedWithUpgrade) => {
            let _ = store.delete_meta(PENDING_ROLLING_UPGRADE_META_KEY);
            Some(pending.event)
        }
        Ok(crate::upgrade::UpgradeAction::WaitForPredecessor { predecessor }) => {
            pending.predecessor = predecessor;
            if let Err(e) = persist_pending_rolling_upgrade(store, &pending) {
                warn!(error = %e, "failed to update pending rolling upgrade state");
            }
            None
        }
        _ => {
            let _ = store.delete_meta(PENDING_ROLLING_UPGRADE_META_KEY);
            None
        }
    }
}

pub(crate) async fn handle_node_upgrade(ctx: UpgradeContext<'_>, event: Event) {
    handle_node_upgrade_with_completed(ctx, event, &[]).await;
}

pub(crate) async fn handle_node_upgrade_complete(
    ctx: UpgradeContext<'_>,
    completed_node_id: String,
    new_binary_version: String,
    new_protocol_version: u32,
) {
    let cluster_nodes = active_cluster_nodes(&ctx);
    let Some(pending_event) = advance_pending_rolling_upgrade(
        ctx.store,
        ctx.node_id,
        &cluster_nodes,
        &completed_node_id,
        &new_binary_version,
        new_protocol_version,
    ) else {
        return;
    };

    info!(
        predecessor = %completed_node_id,
        version = %new_binary_version,
        protocol = new_protocol_version,
        "predecessor completed rolling upgrade; resuming queued upgrade for this node"
    );
    handle_node_upgrade_with_completed(ctx, pending_event, &[completed_node_id]).await;
}

async fn handle_node_upgrade_with_completed(
    ctx: UpgradeContext<'_>,
    event: Event,
    completed_nodes: &[String],
) {
    use crate::upgrade::{
        download_and_verify, handle_upgrade_event_with_completed,
        verify_upgrade_signature_with_policy, UpgradeAction,
    };

    let cluster_nodes = active_cluster_nodes(&ctx);

    if let Err(e) = verify_upgrade_signature_with_policy(
        &event,
        ctx.upgrade_signing_public_key,
        ctx.production_environment,
    ) {
        error!(error = %e, "upgrade signature verification failed");
        return;
    }

    match handle_upgrade_event_with_completed(&event, ctx.node_id, &cluster_nodes, completed_nodes)
    {
        Ok(UpgradeAction::NotAnUpgradeEvent) => {
            warn!("handle_node_upgrade called with non-upgrade event")
        }
        Ok(UpgradeAction::NotTargeted) => info!("upgrade not targeted at this node"),
        Ok(UpgradeAction::WaitForPredecessor { predecessor }) => {
            info!(
                predecessor = %predecessor,
                "waiting for predecessor node to complete upgrade; persisting rolling upgrade state"
            );
            let pending = PendingRollingUpgrade {
                predecessor,
                event,
                completed_nodes: completed_nodes.to_vec(),
            };
            if let Err(e) = persist_pending_rolling_upgrade(ctx.store, &pending) {
                error!(error = %e, "failed to persist pending rolling upgrade state");
            }
        }
        Ok(UpgradeAction::IncompatibleVersion) => {
            error!("upgrade version is incompatible with this node's protocol or binary version");
        }
        Ok(UpgradeAction::ProceedWithUpgrade) => {
            if let Event::NodeUpgrade {
                binary_url,
                binary_sha256,
                new_protocol_version,
                new_binary_version,
                ..
            } = event
            {
                info!(
                    url = %binary_url,
                    version = %new_binary_version,
                    protocol = new_protocol_version,
                    "proceeding with upgrade"
                );

                let install_dir = std::path::PathBuf::from("/opt/wasm-cloud");
                match download_and_verify(&binary_url, &binary_sha256, &install_dir, "node").await {
                    Ok(new_binary_path) => {
                        let _ = ctx.store.delete_meta(PENDING_ROLLING_UPGRADE_META_KEY);
                        // Persist an in-progress upgrade marker so `NodeUpgradeComplete` is
                        // only published AFTER the new binary boots and passes startup checks,
                        // preventing a broken binary from cascading across the cluster.
                        let marker = serde_json::json!({
                            "new_binary_version": new_binary_version,
                            "new_protocol_version": new_protocol_version,
                        })
                        .to_string();
                        if let Err(e) = ctx.store.save_meta(IN_PROGRESS_UPGRADE_META_KEY, &marker) {
                            error!(error = %e, "failed to persist in-progress upgrade marker");
                        }
                        info!(path = ?new_binary_path, "new binary downloaded, verified, and activated");
                        info!("release links updated, initiating graceful shutdown");

                        let drain_event = Event::NodeDraining {
                            node_id: ctx.node_id.to_string(),
                            drain_timeout_secs: 30,
                        };

                        if let Err(e) = ctx.bus.publish(&drain_event).await {
                            error!(error = %e, "failed to publish draining event");
                        }

                        begin_graceful_shutdown(ctx.supervisor, 30).await;

                        info!("exiting for upgrade, expecting systemd restart");
                        std::process::exit(0);
                    }
                    Err(e) => error!(error = %e, "failed to download or verify new binary"),
                }
            }
        }
        Err(e) => error!(error = %e, "upgrade event handling failed"),
    }
}

pub(crate) async fn begin_graceful_shutdown(supervisor: &Arc<Supervisor>, timeout_secs: u64) {
    supervisor.stop_schedules().await;
    tracing::info!("Beginning graceful shutdown with {}s timeout", timeout_secs);
    tokio::time::sleep(tokio::time::Duration::from_secs(timeout_secs)).await;
    tracing::info!("drain timeout elapsed, stopping all instances");
    supervisor
        .shutdown_all(tokio::time::Duration::from_secs(timeout_secs))
        .await;
    tracing::info!("graceful shutdown complete");
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    #[test]
    fn rolling_upgrade_advances_when_predecessor_completes() {
        let temp = NamedTempFile::new().unwrap();
        let store = Store::open(temp.path()).unwrap();
        let event = Event::NodeUpgrade {
            target_node: "*".to_string(),
            binary_url: "https://releases.example.com/wasm-node".to_string(),
            binary_sha256: "a".repeat(64),
            signature_ed25519: None,
            release_provenance: None,
            new_protocol_version: common::protocol::PROTOCOL_VERSION,
            new_binary_version: "0.2.0".to_string(),
        };
        let cluster = vec![
            "node-0".to_string(),
            "node-1".to_string(),
            "node-2".to_string(),
        ];

        persist_pending_rolling_upgrade(
            &store,
            &PendingRollingUpgrade {
                predecessor: "node-0".to_string(),
                event: event.clone(),
                completed_nodes: vec![],
            },
        )
        .unwrap();

        // Unrelated node completion does not prematurely advance node-1
        assert!(advance_pending_rolling_upgrade(
            &store,
            "node-1",
            &cluster,
            "node-2",
            "0.2.0",
            common::protocol::PROTOCOL_VERSION
        )
        .is_none());

        // Predecessor node-0 completing advances node-1 and clears pending record
        let ready = advance_pending_rolling_upgrade(
            &store,
            "node-1",
            &cluster,
            "node-0",
            "0.2.0",
            common::protocol::PROTOCOL_VERSION,
        );
        assert!(ready.is_some());
        assert!(load_pending_rolling_upgrade(&store).is_none());
    }
}
