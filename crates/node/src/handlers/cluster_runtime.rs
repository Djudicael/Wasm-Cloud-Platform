//! Cluster runtime state mutations.
//!
//! These helpers keep routing, gateway state, and node health/load updates out
//! of the top-level event dispatcher so the event match stays readable.

use std::sync::Arc;

use common::{error::PlatformError, types::AppId};
use proxy::{
    dns_webhook::DnsWebhookManager,
    node_table::{NodeEntry, NodeLoadTable},
    router::HostRouter,
};
use storage::Store;
use tracing::info;

use super::{extract_proxy_host, merge_cluster_node_record, now_unix_secs};

pub(crate) struct ClusterRuntimeContext<'a> {
    pub host_router: &'a Arc<HostRouter>,
    pub store: &'a Store,
    pub dns_webhook: Option<&'a DnsWebhookManager>,
    pub node_table: &'a Arc<NodeLoadTable>,
    pub gateway: Option<&'a Arc<proxy::gateway::Gateway>>,
}

pub(crate) async fn handle_route_add(
    ctx: ClusterRuntimeContext<'_>,
    route: common::types::Route,
) -> Result<(), PlatformError> {
    if !ctx.store.save_route_if_newer(&route)? {
        info!(
            host = %route.host,
            path_prefix = %route.path_prefix,
            app = %route.app_id.0,
            "ignoring stale RouteAdd event"
        );
        return Ok(());
    }
    ctx.host_router
        .add_route(
            route.host.clone(),
            route.path_prefix.clone(),
            route.app_id.clone(),
            route.strip_prefix,
        )
        .await;
    info!(
        host = %route.host,
        path_prefix = %route.path_prefix,
        app = %route.app_id.0,
        "route added"
    );
    if let Some(webhook) = ctx.dns_webhook {
        webhook
            .notify_route_change("add", &route.host, &route.app_id.0)
            .await;
    }
    Ok(())
}

pub(crate) async fn handle_route_remove(
    ctx: ClusterRuntimeContext<'_>,
    host: String,
    path_prefix: Option<String>,
) -> Result<(), PlatformError> {
    match path_prefix.filter(|p| !p.trim().is_empty()) {
        Some(prefix) => {
            let removed = ctx.store.delete_route_prefix(&host, &prefix)?;
            ctx.host_router.remove_route(&host, &prefix).await;
            info!(host, path_prefix = %prefix, "route prefix removed");
            if let Some(webhook) = ctx.dns_webhook {
                if let Some(app_id) = removed.map(|r| r.app_id) {
                    webhook
                        .notify_route_change("remove", &host, &app_id.0)
                        .await;
                }
            }
        }
        None => {
            let existing = ctx.store.load_routes_for_host(&host)?;
            ctx.store.delete_route(&host)?;
            ctx.host_router.remove_host(&host).await;
            info!(host, removed_count = existing.len(), "host routes removed");
            if let Some(webhook) = ctx.dns_webhook {
                let mut notified = std::collections::HashSet::new();
                for route in existing {
                    if notified.insert(route.app_id.0.clone()) {
                        webhook
                            .notify_route_change("remove", &host, &route.app_id.0)
                            .await;
                    }
                }
            }
        }
    }
    Ok(())
}

pub(crate) async fn handle_node_load(
    ctx: ClusterRuntimeContext<'_>,
    node_id: String,
    fuel_budget_used_percent: f32,
    active_instances: u32,
    proxy_address: String,
) -> Result<(), PlatformError> {
    let mut cluster_node =
        merge_cluster_node_record(ctx.store.load_cluster_node(&node_id)?, &node_id);
    cluster_node.last_seen_unix_secs = now_unix_secs();
    cluster_node.proxy_address = Some(proxy_address.clone());
    cluster_node.active_instances = Some(active_instances);
    ctx.store.save_cluster_node(&cluster_node)?;

    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let entry = NodeEntry {
        node_id: node_id.clone(),
        proxy_address,
        fuel_used_percent: fuel_budget_used_percent,
        active_instances,
        last_seen: now,
        health_status: common::health::NodeHealthStatus::Healthy,
    };
    ctx.node_table.update(entry).await;

    if let Some(webhook) = ctx.dns_webhook {
        let nodes = ctx.node_table.nodes.read().await;
        let ips: Vec<String> = nodes
            .values()
            .filter_map(|n| extract_proxy_host(&n.proxy_address))
            .collect();
        drop(nodes);
        webhook.set_node_ips(ips).await;
    }
    Ok(())
}

fn parse_health_status(status: &str) -> common::health::NodeHealthStatus {
    match status {
        "healthy" => common::health::NodeHealthStatus::Healthy,
        "degraded" => common::health::NodeHealthStatus::Degraded,
        "unhealthy" => common::health::NodeHealthStatus::Unhealthy,
        _ => common::health::NodeHealthStatus::Degraded,
    }
}

pub(crate) async fn handle_node_health_changed(
    ctx: ClusterRuntimeContext<'_>,
    node_id: String,
    status: String,
    active_instances: u32,
    accepting_requests: bool,
) -> Result<(), PlatformError> {
    let health_status = parse_health_status(&status);
    ctx.node_table.update_health(&node_id, health_status).await;
    let mut cluster_node =
        merge_cluster_node_record(ctx.store.load_cluster_node(&node_id)?, &node_id);
    cluster_node.last_seen_unix_secs = now_unix_secs();
    cluster_node.health_status = health_status;
    cluster_node.active_instances = Some(active_instances);
    cluster_node.accepting_requests = Some(accepting_requests);
    ctx.store.save_cluster_node(&cluster_node)?;
    Ok(())
}

pub(crate) async fn handle_node_health_snapshot(
    ctx: ClusterRuntimeContext<'_>,
    node_id: String,
    status: String,
    active_instances: u32,
    deployed_apps: u32,
) -> Result<(), PlatformError> {
    let health_status = parse_health_status(&status);
    ctx.node_table.update_health(&node_id, health_status).await;
    let mut cluster_node =
        merge_cluster_node_record(ctx.store.load_cluster_node(&node_id)?, &node_id);
    cluster_node.last_seen_unix_secs = now_unix_secs();
    cluster_node.health_status = health_status;
    cluster_node.active_instances = Some(active_instances);
    cluster_node.deployed_apps = Some(deployed_apps);
    ctx.store.save_cluster_node(&cluster_node)?;
    Ok(())
}

pub(crate) async fn handle_gateway_config_update(
    ctx: ClusterRuntimeContext<'_>,
    app_id: AppId,
    config: common::types::GatewayRouteConfig,
) -> Result<(), PlatformError> {
    info!(app = %app_id.0, "received gateway config update");
    ctx.store.save_gateway_config(&app_id.0, &config)?;
    if let Some(gw) = ctx.gateway {
        gw.set_route_config(&app_id.0, config).await;
    }
    Ok(())
}

pub(crate) async fn handle_gateway_config_remove(
    ctx: ClusterRuntimeContext<'_>,
    app_id: AppId,
) -> Result<(), PlatformError> {
    info!(app = %app_id.0, "received gateway config remove");
    ctx.store.delete_gateway_config(&app_id.0)?;
    if let Some(gw) = ctx.gateway {
        gw.remove_route_config(&app_id.0).await;
    }
    Ok(())
}

pub(crate) async fn handle_api_keys_update(
    ctx: ClusterRuntimeContext<'_>,
    app_id: AppId,
    keys: Vec<common::types::ApiKeyRecord>,
) -> Result<(), PlatformError> {
    info!(app = %app_id.0, key_count = keys.len(), "received API keys update");
    ctx.store.save_api_keys(&app_id.0, &keys)?;
    if let Some(gw) = ctx.gateway {
        let validator = proxy::gateway::api_key::ApiKeyValidator::new(keys);
        gw.set_api_key_validator(&app_id.0, validator).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::{next_route_timestamp_ms, Route};
    use tempfile::NamedTempFile;

    #[tokio::test]
    async fn multi_prefix_burst_same_host_persists_routes_reloads_and_deletes_selectively() {
        let temp = NamedTempFile::new().unwrap();
        let store = Store::open(temp.path()).unwrap();
        let host_router = Arc::new(HostRouter::default());
        let node_table = Arc::new(NodeLoadTable::default());

        let make_ctx = || ClusterRuntimeContext {
            host_router: &host_router,
            store: &store,
            dns_webhook: None,
            node_table: &node_table,
            gateway: None,
        };

        // 1. Publish 5 different prefixes on the SAME host in a burst (< 50 ms).
        let burst_start = std::time::Instant::now();
        let specs = [
            ("/api/v1/", "product/app-api:v1", true),
            ("/oauth2", "product/oidc-hub:v1", false),
            ("/.well-known", "product/oidc-hub:v1", false),
            ("/admin", "product/back-office:v1", false),
            ("/", "product/chat:v1", false),
        ];
        for (prefix, app, strip) in specs {
            let ts = next_route_timestamp_ms();
            let route = Route {
                host: "hub.product.local".to_string(),
                app_id: AppId(app.to_string()),
                path_prefix: prefix.to_string(),
                strip_prefix: strip,
                created_at: ts,
                updated_at: ts,
            };
            handle_route_add(make_ctx(), route).await.unwrap();
        }
        assert!(
            burst_start.elapsed() < std::time::Duration::from_secs(1),
            "burst test should complete well within 1s"
        );

        // All 5 prefixes must be persisted in Store and active in HostRouter.
        assert_eq!(store.list_routes().unwrap().len(), 5);
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/api/v1/items")
                .await
                .unwrap()
                .app_id
                .0,
            "product/app-api:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/oauth2/token")
                .await
                .unwrap()
                .app_id
                .0,
            "product/oidc-hub:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/.well-known/openid-configuration")
                .await
                .unwrap()
                .app_id
                .0,
            "product/oidc-hub:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/admin/users")
                .await
                .unwrap()
                .app_id
                .0,
            "product/back-office:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/chat/rooms")
                .await
                .unwrap()
                .app_id
                .0,
            "product/chat:v1"
        );

        // 2. Reloading from Store into a fresh HostRouter restores all 5 prefixes.
        let reloaded_router = HostRouter::default();
        reloaded_router.load_routes_from_store(&store).await;
        assert_eq!(reloaded_router.list_routes().await.len(), 5);
        assert_eq!(
            reloaded_router
                .resolve("hub.product.local", "/api/v1/items")
                .await
                .unwrap()
                .app_id
                .0,
            "product/app-api:v1"
        );
        assert_eq!(
            reloaded_router
                .resolve("hub.product.local", "/")
                .await
                .unwrap()
                .app_id
                .0,
            "product/chat:v1"
        );

        // 3. A genuinely older RouteAdd on an existing (host, path_prefix) is ignored as stale.
        let stale_api = Route {
            host: "hub.product.local".to_string(),
            app_id: AppId("product/stale-api:v0".to_string()),
            path_prefix: "/api/v1".to_string(),
            strip_prefix: false,
            created_at: 1,
            updated_at: 1,
        };
        handle_route_add(make_ctx(), stale_api).await.unwrap();
        assert_eq!(
            store
                .load_route_prefix("hub.product.local", "/api/v1")
                .unwrap()
                .unwrap()
                .app_id
                .0,
            "product/app-api:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/api/v1/items")
                .await
                .unwrap()
                .app_id
                .0,
            "product/app-api:v1"
        );

        // 4. Removing a single prefix leaves the other 4 prefixes intact in Store & HostRouter.
        handle_route_remove(
            make_ctx(),
            "hub.product.local".to_string(),
            Some("/api/v1/".to_string()),
        )
        .await
        .unwrap();
        assert_eq!(store.list_routes().unwrap().len(), 4);
        assert!(store
            .load_route_prefix("hub.product.local", "/api/v1")
            .unwrap()
            .is_none());
        // /api/v1/items now falls back to root "/" ("product/chat:v1") while /oauth2 still routes to Hub.
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/api/v1/items")
                .await
                .unwrap()
                .app_id
                .0,
            "product/chat:v1"
        );
        assert_eq!(
            host_router
                .resolve("hub.product.local", "/oauth2/token")
                .await
                .unwrap()
                .app_id
                .0,
            "product/oidc-hub:v1"
        );
    }
}
