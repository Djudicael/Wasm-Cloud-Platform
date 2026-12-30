use common::types::AppId;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

/// Result of checking an outbound TCP connection.
#[derive(Debug)]
pub enum ConnectDecision {
    /// Allow the connection to the specified address.
    Allow(SocketAddr),
    /// Deny the connection (returns ECONNREFUSED to the Wasm module).
    Deny { reason: String },
}

fn is_default_denied_metadata_or_link_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            v4.is_link_local()
                || v4.is_unspecified()
                || octets[0] == 0
                || octets == [100, 100, 100, 200] // Alibaba Cloud metadata
        }
        IpAddr::V6(v6) => {
            let segs = v6.segments();
            v6.is_unicast_link_local()
                || v6.is_unspecified()
                || (segs[0] == 0xfd00 && segs[1] == 0x0ec2) // AWS IMDSv6 fd00:ec2::254
        }
    }
}

/// Transparent network interceptor for East-West traffic.
/// Lives in the Supervisor and is wired into every instance's WasiCtx
/// via the `socket_addr_check` callback.
pub struct NetworkInterceptor {
    pub registry: Arc<super::network::NamespaceRegistry>,
    pub source_app: AppId,
    store: Option<storage::Store>,
    allowed_loopback_ports: std::collections::HashSet<u16>,
}

impl NetworkInterceptor {
    pub fn new(registry: Arc<super::network::NamespaceRegistry>, source_app: AppId) -> Self {
        NetworkInterceptor {
            registry,
            source_app,
            store: None,
            allowed_loopback_ports: std::collections::HashSet::new(),
        }
    }

    pub fn with_store(mut self, store: storage::Store) -> Self {
        self.store = Some(store);
        self
    }

    pub fn with_allowed_loopback_ports(mut self, ports: impl IntoIterator<Item = u16>) -> Self {
        self.allowed_loopback_ports.extend(ports);
        self
    }

    /// Called for every outbound TCP connect.
    /// Returns the **rewritten** destination address, or denies the connection.
    pub async fn check_connect(
        &self,
        _source_addr: SocketAddr,
        dest_addr: SocketAddr,
    ) -> ConnectDecision {
        tracing::debug!(
            source_app = %self.source_app.0,
            dest = %dest_addr,
            "interceptor check_connect called"
        );

        let canonical_ip = dest_addr.ip().to_canonical();
        // Unspecified addresses (0.0.0.0, ::, ::ffff:0.0.0.0) route to loopback on Linux
        // and must always be rejected to prevent bypassing the loopback gate.
        if canonical_ip.is_unspecified() {
            tracing::warn!(
                source_app = %self.source_app.0,
                dest = %dest_addr,
                "blocked outbound connection to unspecified address"
            );
            return ConnectDecision::Deny {
                reason: "unspecified destination address is forbidden".into(),
            };
        }

        let canonical_dest = SocketAddr::new(canonical_ip, dest_addr.port());
        let target = if canonical_ip.is_loopback() {
            self.registry
                .resolve_app_by_port(canonical_dest.port())
                .await
        } else {
            self.registry.resolve_app_by_endpoint(canonical_dest).await
        };
        if let Some(target_app) = target {
            if let Some(store) = &self.store {
                match store.load_gateway_config(&target_app.0) {
                    Ok(Some(config)) if config.requires_mesh_gateway() => {
                        return ConnectDecision::Deny {
                            reason: "target requires the internal gateway".into(),
                        }
                    }
                    Err(_) => {
                        return ConnectDecision::Deny {
                            reason: "target policy unavailable".into(),
                        }
                    }
                    _ => {}
                }
            }
            tracing::debug!(
                target_app = %target_app.0,
                target_ns = %target_app.namespace(),
                source_ns = %self.source_app.namespace(),
                "interceptor found target app"
            );

            // Cross-namespace block
            if target_app.namespace() != self.source_app.namespace() {
                tracing::warn!(
                    source_ns = %self.source_app.namespace(),
                    target_ns = %target_app.namespace(),
                    "cross-namespace connection denied"
                );
                return ConnectDecision::Deny {
                    reason: format!(
                        "cross-namespace connection blocked: {} → {}",
                        self.source_app.namespace(),
                        target_app.namespace()
                    ),
                };
            }

            tracing::debug!("same-namespace connection allowed");
            return ConnectDecision::Allow(dest_addr);
        }

        // Defense-in-depth: block unknown host loopback services (e.g. admin API,
        // artifact server, NATS, metrics) unless targeting the local internal
        // gateway or an explicitly authorized loopback port.
        if canonical_ip.is_loopback()
            && canonical_dest.port() != common::INTERNAL_GATEWAY_PORT
            && !self.allowed_loopback_ports.contains(&canonical_dest.port())
        {
            tracing::warn!(
                source_app = %self.source_app.0,
                dest = %dest_addr,
                "blocked outbound connection to unauthorized host loopback port"
            );
            return ConnectDecision::Deny {
                reason: "unauthorized host loopback destination is forbidden".into(),
            };
        }

        // Defense-in-depth: block link-local and cloud metadata endpoints even if
        // operator network_admission.denied_cidrs was left empty.
        if !canonical_ip.is_loopback() && is_default_denied_metadata_or_link_local(canonical_ip) {
            tracing::warn!(
                source_app = %self.source_app.0,
                dest = %dest_addr,
                "blocked outbound connection to link-local or metadata endpoint"
            );
            return ConnectDecision::Deny {
                reason: "link-local and metadata destinations are forbidden".into(),
            };
        }

        tracing::debug!(dest = %dest_addr, "unknown destination allowed by interceptor");
        ConnectDecision::Allow(dest_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn test_registry() -> (Arc<super::super::network::NamespaceRegistry>, AppId, AppId) {
        let registry = Arc::new(super::super::network::NamespaceRegistry::default());
        let app_a = AppId::new_namespaced("production", "payments", "v1");
        let app_b = AppId::new_namespaced("production", "api-b", "v1");

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            registry
                .register(
                    &app_a,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10100),
                )
                .await;
            registry
                .register(
                    &app_b,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10101),
                )
                .await;
        });

        (registry, app_a, app_b)
    }

    #[test]
    fn test_same_namespace_allowed() {
        let (registry, app_a, _app_b) = test_registry();
        let interceptor = NetworkInterceptor::new(registry.clone(), app_a.clone());

        let rt = tokio::runtime::Runtime::new().unwrap();
        let decision = rt.block_on(async {
            interceptor
                .check_connect(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50000),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10101),
                )
                .await
        });

        match decision {
            ConnectDecision::Allow(addr) => assert_eq!(addr.port(), 10101),
            other => panic!("expected Allow, got {:?}", other),
        }
    }

    #[test]
    fn test_cross_namespace_denied() {
        let registry = Arc::new(super::super::network::NamespaceRegistry::default());
        let app_a = AppId::new_namespaced("ns1", "app-a", "v1");
        let app_b = AppId::new_namespaced("ns2", "app-b", "v1");

        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async {
            registry
                .register(
                    &app_a,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10100),
                )
                .await;
            registry
                .register(
                    &app_b,
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10101),
                )
                .await;
        });

        let interceptor = NetworkInterceptor::new(registry.clone(), app_a.clone());
        let decision = rt.block_on(async {
            interceptor
                .check_connect(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50000),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 10101),
                )
                .await
        });

        match decision {
            ConnectDecision::Deny { reason } => {
                assert!(reason.contains("cross-namespace connection blocked"));
            }
            other => panic!("expected Deny, got {:?}", other),
        }
    }

    #[test]
    fn test_external_connection_allowed() {
        let registry = Arc::new(super::super::network::NamespaceRegistry::default());
        let app_a = AppId::new_namespaced("default", "app-a", "v1");

        let interceptor = NetworkInterceptor::new(registry, app_a);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let decision = rt.block_on(async {
            interceptor
                .check_connect(
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 50000),
                    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443),
                )
                .await
        });

        match decision {
            ConnectDecision::Allow(addr) => assert_eq!(
                addr,
                SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)
            ),
            other => panic!("expected Allow, got {:?}", other),
        }
    }

    #[test]
    fn test_unspecified_and_metadata_destinations_denied() {
        let registry = Arc::new(super::super::network::NamespaceRegistry::default());
        let app_a = AppId::new_namespaced("default", "app-a", "v1");
        let interceptor = NetworkInterceptor::new(registry, app_a);
        let rt = tokio::runtime::Runtime::new().unwrap();

        let forbidden = [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8081),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 8081),
            "[::ffff:0.0.0.0]:8081".parse().unwrap(),
            "169.254.169.254:80".parse().unwrap(),
            "[fe80::1]:80".parse().unwrap(),
            "[fd00:ec2::254]:80".parse().unwrap(),
        ];
        for dest in forbidden {
            let decision = rt.block_on(interceptor.check_connect(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
                dest,
            ));
            assert!(
                matches!(decision, ConnectDecision::Deny { .. }),
                "expected Deny for {dest}, got {decision:?}"
            );
        }

        // Unknown host loopback ports (admin/artifact/NATS) must be denied,
        // while the internal mesh gateway port (9080) remains reachable.
        let blocked_loopback = rt.block_on(interceptor.check_connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8081),
        ));
        assert!(matches!(blocked_loopback, ConnectDecision::Deny { .. }));

        let allowed_mesh = rt.block_on(interceptor.check_connect(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 50000),
            SocketAddr::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                common::INTERNAL_GATEWAY_PORT,
            ),
        ));
        assert!(matches!(allowed_mesh, ConnectDecision::Allow(_)));
    }
}
