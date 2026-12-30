// crates/proxy/src/upstream_health.rs
use crate::upstream::{AppHealthCheckConfig, UpstreamEndpoint, UpstreamRegistry};
use std::sync::Arc;

/// Background health checker that probes each app's health endpoint.
pub struct UpstreamHealthChecker {
    registry: Arc<UpstreamRegistry>,
    http_client: reqwest::Client,
    h2c_client: reqwest::Client,
}

impl UpstreamHealthChecker {
    pub fn new(registry: Arc<UpstreamRegistry>) -> Self {
        UpstreamHealthChecker {
            registry,
            http_client: reqwest::Client::builder()
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            h2c_client: reqwest::Client::builder()
                .http2_prior_knowledge()
                .connect_timeout(std::time::Duration::from_secs(2))
                .timeout(std::time::Duration::from_secs(5))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
        }
    }

    /// Start the background health check loop.
    pub fn start(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));

            loop {
                interval.tick().await;
                self.check_all_apps().await;
            }
        })
    }

    /// Check all registered apps without holding the upstream registry read lock
    /// across network I/O.
    async fn check_all_apps(&self) {
        let configs = self.registry.health_configs.read().await.clone();
        let targets: Vec<(String, AppHealthCheckConfig, Vec<UpstreamEndpoint>)> = {
            let inner = self.registry.inner.read().await;
            configs
                .into_iter()
                .filter_map(|(app_id, config)| {
                    inner
                        .get(&app_id)
                        .map(|(_, endpoints)| (app_id, config, endpoints.clone()))
                })
                .collect()
        };

        for (app_id, config, endpoints) in targets {
            let total = endpoints.len() as u32;
            // Probe all instances of this app concurrently so one hung instance
            // does not stall health checks for sibling instances.
            let probe_futs = endpoints.into_iter().map(|endpoint| {
                let url = format!("http://{}{}", endpoint.addr, config.path);
                let config_ref = &config;
                let app_id_ref = app_id.as_str();
                async move {
                    let ok = match self.probe(&url, endpoint.h2c, config_ref).await {
                        Ok(()) => true,
                        Err(e) => {
                            tracing::debug!(
                                app_id = app_id_ref,
                                addr = %endpoint.addr,
                                h2c = endpoint.h2c,
                                error = %e,
                                "health check failed for instance"
                            );
                            false
                        }
                    };
                    (endpoint.addr, ok)
                }
            });
            let results = futures::future::join_all(probe_futs).await;

            let mut healthy_count = 0u32;
            for (addr, ok) in results {
                if ok {
                    healthy_count += 1;
                }
                self.registry
                    .record_endpoint_health_result(&app_id, addr, ok)
                    .await;
            }

            // Update the app health registry
            self.registry
                .app_health_registry
                .write()
                .await
                .update(&app_id, healthy_count, total);

            // Record the overall result
            let app_healthy = healthy_count > 0;
            self.registry
                .record_health_result(&app_id, app_healthy)
                .await;
        }
    }

    /// Probe a single health check endpoint using HTTP/1.1 or HTTP/2 prior knowledge (h2c).
    async fn probe(
        &self,
        url: &str,
        h2c: bool,
        config: &AppHealthCheckConfig,
    ) -> Result<(), String> {
        let client = if h2c {
            &self.h2c_client
        } else {
            &self.http_client
        };
        let resp = client
            .get(url)
            .timeout(config.timeout)
            .send()
            .await
            .map_err(|e| format!("request failed: {}", e))?;

        if resp.status().as_u16() == config.expected_status {
            Ok(())
        } else {
            Err(format!(
                "expected status {}, got {}",
                config.expected_status,
                resp.status()
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::types::AppId;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn upstream_health_checker_probes_h2c_p3_endpoints_with_http2_prior_knowledge() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let saw_h2 = Arc::new(AtomicBool::new(false));
        let saw_h2_handler = saw_h2.clone();

        let app = axum::Router::new().route(
            "/health",
            axum::routing::get(move |version: http::Version| {
                let saw_h2_handler = saw_h2_handler.clone();
                async move {
                    if version == http::Version::HTTP_2 {
                        saw_h2_handler.store(true, Ordering::SeqCst);
                        axum::http::StatusCode::OK
                    } else {
                        axum::http::StatusCode::HTTP_VERSION_NOT_SUPPORTED
                    }
                }
            }),
        );
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let registry = Arc::new(UpstreamRegistry::new());
        let app_id = AppId("default/p3-health:v1".to_string());
        registry
            .add(&app_id, UpstreamEndpoint { addr, h2c: true })
            .await;
        registry
            .register_health_check(&app_id.0, AppHealthCheckConfig::default())
            .await;

        let checker = UpstreamHealthChecker::new(registry.clone());
        checker.check_all_apps().await;

        assert!(
            saw_h2.load(Ordering::SeqCst),
            "expected HTTP/2 prior knowledge probe"
        );
        assert_eq!(
            registry.app_health_registry.read().await.get(&app_id.0),
            Some((1, 1))
        );
        assert!(registry.is_app_healthy(&app_id.0).await);
        server.abort();
    }

    #[tokio::test]
    async fn upstream_health_checker_does_not_follow_redirects() {
        let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let target_hit = Arc::new(AtomicBool::new(false));
        let target_hit_clone = target_hit.clone();
        let target_app = axum::Router::new().route(
            "/secret",
            axum::routing::get(move || {
                let target_hit_clone = target_hit_clone.clone();
                async move {
                    target_hit_clone.store(true, Ordering::SeqCst);
                    axum::http::StatusCode::OK
                }
            }),
        );
        let target_server = tokio::spawn(async move {
            let _ = axum::serve(target_listener, target_app).await;
        });

        let evil_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let evil_addr = evil_listener.local_addr().unwrap();
        let redirect_url = format!("http://{target_addr}/secret");
        let evil_app = axum::Router::new().route(
            "/health",
            axum::routing::get(move || {
                let redirect_url = redirect_url.clone();
                async move { axum::response::Redirect::temporary(&redirect_url) }
            }),
        );
        let evil_server = tokio::spawn(async move {
            let _ = axum::serve(evil_listener, evil_app).await;
        });

        let registry = Arc::new(UpstreamRegistry::new());
        let app_id = AppId("default/redirect-health:v1".to_string());
        registry
            .add(
                &app_id,
                UpstreamEndpoint {
                    addr: evil_addr,
                    h2c: false,
                },
            )
            .await;
        registry
            .register_health_check(&app_id.0, AppHealthCheckConfig::default())
            .await;

        let checker = UpstreamHealthChecker::new(registry.clone());
        for _ in 0..3 {
            checker.check_all_apps().await;
        }

        assert!(
            !target_hit.load(Ordering::SeqCst),
            "health checker must never follow 3xx redirects to internal targets"
        );
        assert_eq!(
            registry.app_health_registry.read().await.get(&app_id.0),
            Some((0, 1))
        );
        assert!(!registry.is_app_healthy(&app_id.0).await);
        evil_server.abort();
        target_server.abort();
    }
}
