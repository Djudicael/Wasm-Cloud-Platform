use common::types::AppId;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisteredEndpoint {
    pub addr: SocketAddr,
    pub h2c: bool,
    /// Operator-admitted target application budget, never a caller/header value.
    pub request_timeout_ms: Option<u32>,
}

type AppInstanceMap = HashMap<String, (AtomicUsize, Vec<RegisteredEndpoint>)>;
type NamespaceInstanceMap = HashMap<String, AppInstanceMap>;

/// Registry of running instances, scoped by namespace.
/// Replaces LocalServiceRegistry with namespace awareness and source-port attribution.
#[derive(Clone, Default)]
pub struct NamespaceRegistry {
    /// namespace → bare_app_name → list of SocketAddr
    /// The inner key is the bare app name WITHOUT version (e.g. "echo-service"),
    /// so service discovery resolves by app name, not specific version.
    instances: Arc<RwLock<NamespaceInstanceMap>>,

    /// Reverse lookup: source_port (TCP ephemeral port allocated to an instance) → AppId.
    /// Populated by the Supervisor when an instance is spawned.
    port_to_app: Arc<RwLock<HashMap<u16, AppId>>>,
    endpoint_owners: Arc<RwLock<HashMap<SocketAddr, AppId>>>,
}

impl NamespaceRegistry {
    /// Register an instance address for an app.
    pub async fn register(&self, app_id: &AppId, addr: SocketAddr) {
        self.register_endpoint(
            app_id,
            RegisteredEndpoint {
                addr,
                h2c: false,
                request_timeout_ms: None,
            },
        )
        .await;
    }

    /// Register an instance endpoint for an app.
    pub async fn register_endpoint(&self, app_id: &AppId, endpoint: RegisteredEndpoint) {
        let mut map = self.instances.write().await;
        let (_, endpoints) = map
            .entry(app_id.namespace().to_string())
            .or_default()
            .entry(app_id.bare_app_name().to_string())
            .or_insert_with(|| (AtomicUsize::new(0), Vec::new()));
        if !endpoints
            .iter()
            .any(|existing| existing.addr == endpoint.addr)
        {
            endpoints.push(endpoint);
        }
        self.endpoint_owners
            .write()
            .await
            .insert(endpoint.addr, app_id.clone());
    }

    /// Deregister an instance address.
    pub async fn deregister(&self, app_id: &AppId, addr: &SocketAddr) {
        let mut map = self.instances.write().await;
        self.endpoint_owners.write().await.remove(addr);
        if let Some(ns) = map.get_mut(app_id.namespace()) {
            let key = app_id.bare_app_name();
            if let Some((_, addrs)) = ns.get_mut(key) {
                addrs.retain(|endpoint| &endpoint.addr != addr);
                if addrs.is_empty() {
                    ns.remove(key);
                }
            }
            if ns.is_empty() {
                map.remove(app_id.namespace());
            }
        }
    }

    /// Resolve a bare app name inside a given namespace to its local address.
    pub async fn resolve(&self, namespace: &str, bare_name: &str) -> Option<SocketAddr> {
        self.resolve_endpoint(namespace, bare_name)
            .await
            .map(|endpoint| endpoint.addr)
    }

    /// Resolve a bare app name inside a given namespace to its local endpoint metadata,
    /// distributing requests round-robin across all registered instances.
    pub async fn resolve_endpoint(
        &self,
        namespace: &str,
        bare_name: &str,
    ) -> Option<RegisteredEndpoint> {
        let map = self.instances.read().await;
        let (counter, endpoints) = map.get(namespace)?.get(bare_name)?;
        if endpoints.is_empty() {
            return None;
        }
        let idx = counter.fetch_add(1, Ordering::Relaxed) % endpoints.len();
        Some(endpoints[idx])
    }

    /// Resolve an app by its destination port (for cross-namespace checks).
    /// Scans the instances map to find which app is listening on the given port.
    pub async fn resolve_app_by_port(&self, port: u16) -> Option<AppId> {
        self.endpoint_owners
            .read()
            .await
            .iter()
            .find(|(addr, _)| addr.port() == port)
            .map(|(_, app)| app.clone())
    }

    pub async fn resolve_app_by_endpoint(&self, address: SocketAddr) -> Option<AppId> {
        self.endpoint_owners.read().await.get(&address).cloned()
    }

    /// Register which app owns a given source port (for outbound call attribution).
    pub async fn bind_source_port(&self, port: u16, app_id: AppId) {
        self.port_to_app.write().await.insert(port, app_id);
    }

    /// Look up the app that owns a source port.
    pub async fn resolve_source_app(&self, port: u16) -> Option<AppId> {
        self.port_to_app.read().await.get(&port).cloned()
    }

    /// Unregister a source port when an instance stops.
    pub async fn release_source_port(&self, port: u16) {
        self.port_to_app.write().await.remove(&port);
    }

    /// Get all registered service addresses as a flat map (for compatibility).
    /// Keys are in format "{namespace}/{bare_app_name}".
    pub async fn get_all_services(&self) -> HashMap<String, Vec<SocketAddr>> {
        let mut result = HashMap::new();
        let map = self.instances.read().await;
        for (ns, apps) in map.iter() {
            for (bare_name, (_, endpoints)) in apps.iter() {
                result.insert(
                    format!("{ns}/{bare_name}"),
                    endpoints.iter().map(|endpoint| endpoint.addr).collect(),
                );
            }
        }
        result
    }

    /// Get all services within a specific namespace, keyed by bare app name
    /// (without namespace prefix or version).
    /// Used by the Supervisor for service discovery env var injection.
    pub async fn get_namespace_services(
        &self,
        namespace: &str,
    ) -> HashMap<String, Vec<SocketAddr>> {
        let map = self.instances.read().await;
        let Some(ns) = map.get(namespace) else {
            return HashMap::new();
        };
        ns.iter()
            .map(|(bare_name, (_, endpoints))| {
                (
                    bare_name.clone(),
                    endpoints.iter().map(|endpoint| endpoint.addr).collect(),
                )
            })
            .collect()
    }
}

/// Backwards-compatible re-export as LocalServiceRegistry.
pub type LocalServiceRegistry = NamespaceRegistry;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn resolve_endpoint_round_robins_across_registered_instances() {
        let registry = NamespaceRegistry::default();
        let app = AppId("prod/oidc-hub:v1".to_string());
        let addr1: SocketAddr = "127.0.0.1:10001".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.1:10002".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.1:10003".parse().unwrap();

        for addr in [addr1, addr2, addr3] {
            registry
                .register_endpoint(
                    &app,
                    RegisteredEndpoint {
                        addr,
                        h2c: true,
                        request_timeout_ms: None,
                    },
                )
                .await;
        }

        let resolved: Vec<SocketAddr> = vec![
            registry.resolve("prod", "oidc-hub").await.unwrap(),
            registry.resolve("prod", "oidc-hub").await.unwrap(),
            registry.resolve("prod", "oidc-hub").await.unwrap(),
            registry.resolve("prod", "oidc-hub").await.unwrap(),
        ];
        assert_eq!(resolved, vec![addr1, addr2, addr3, addr1]);
    }
}
