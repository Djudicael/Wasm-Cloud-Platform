pub mod admin;
pub mod auth_middleware;
pub mod backpressure;
pub mod config;
pub mod dns_webhook;
pub mod gateway;
pub mod health;
pub mod health_events;
pub mod metrics;
pub mod node_table;
pub mod rate_limiter;
pub mod router;
pub mod service;
pub mod tls;
pub mod upstream;
pub mod upstream_health;

use config::ProxyTimeouts;
use pingora::apps::HttpServerOptions;
use pingora::server::Server;
use pingora_proxy::ProxyServiceBuilder;
use service::WasmProxy;
use tls::{
    build_pingora_tls_settings, MtlsCaReloader, MtlsForwardingPolicy, ProxyTlsListenerConfig,
};

pub struct ProxyServer {
    pub server: Server,
}

impl ProxyServer {
    /// Build the proxy server with optional legacy HTTPS listener (no mTLS).
    pub fn build(
        proxy: WasmProxy,
        http_port: u16,
        https_port: Option<u16>,
        tls: Option<(String, String)>,
        timeouts: ProxyTimeouts,
    ) -> Self {
        let mut tls_listeners = Vec::new();
        if let (Some(port), Some((cert_path, key_path))) = (https_port, tls) {
            tls_listeners.push(ProxyTlsListenerConfig {
                bind_addr: "0.0.0.0".to_string(),
                port,
                cert_path,
                key_path,
                client_auth: common::config::ClientAuthMode::None,
                client_ca_cert: None,
                forwarding: MtlsForwardingPolicy::default(),
            });
        }
        Self::build_with_tls_listeners(proxy, http_port, tls_listeners, timeouts)
            .expect("Failed to load TLS settings")
            .0
    }

    /// Build the proxy server with zero or more TLS/mTLS listeners (for example,
    /// a standard HTTPS listener plus an optional dedicated RFC 8705 §5 mTLS listener).
    pub fn build_with_tls_listeners(
        proxy: WasmProxy,
        http_port: u16,
        tls_listeners: Vec<ProxyTlsListenerConfig>,
        timeouts: ProxyTimeouts,
    ) -> Result<(Self, Vec<MtlsCaReloader>), String> {
        tracing::info!(
            header_read_timeout_secs = timeouts.request_header_read_timeout.as_secs(),
            body_read_timeout_secs = timeouts.request_body_read_timeout.as_secs(),
            upstream_read_timeout_secs = timeouts.upstream_read_timeout.as_secs(),
            max_upstream_read_timeout_secs = timeouts.max_upstream_read_timeout.as_secs(),
            keepalive_idle_timeout_secs = timeouts.keepalive_idle_timeout.as_secs(),
            max_header_size = timeouts.max_header_size,
            max_connections_per_ip = timeouts.max_connections_per_ip,
            "proxy timeouts configured"
        );

        let mut server = Server::new(None).expect("Pingora server init failed");
        server.bootstrap();

        // Cleartext HTTP listener ALWAYS disables Client-Cert forwarding while
        // still stripping any caller-supplied Client-Cert / X-Ssl-Client-Verify.
        let mut http_proxy = proxy.clone();
        http_proxy.mtls_forwarding.forward_client_cert_header = false;
        http_proxy.timeouts = timeouts.clone();

        // Pingora cannot reliably peek for the cleartext HTTP/2 preface after a
        // TLS handshake. Keep h2c on the cleartext listener only and use ALPN
        // negotiation for HTTP/2 on the TLS listeners.
        let mut http_options = HttpServerOptions::default();
        http_options.h2c = true;
        http_options.h2_idle_timeout = Some(timeouts.keepalive_idle_timeout);
        let mut http_service = ProxyServiceBuilder::new(&server.configuration, http_proxy)
            .server_options(http_options)
            .build();

        // HTTP listener
        http_service.add_tcp(&format!("0.0.0.0:{http_port}"));
        server.add_service(http_service);

        // HTTPS and dedicated mTLS listeners
        let mut reloaders = Vec::new();
        for listener in tls_listeners {
            let (tls_settings, reloader) = build_pingora_tls_settings(
                &listener.cert_path,
                &listener.key_path,
                listener.client_auth,
                listener.client_ca_cert.as_deref(),
            )?;
            if let Some(reloader) = reloader {
                reloaders.push(reloader);
            }

            let mut tls_proxy = proxy.clone();
            tls_proxy.mtls_forwarding = listener.forwarding;
            tls_proxy.timeouts = timeouts.clone();

            let mut tls_options = HttpServerOptions::default();
            tls_options.h2_idle_timeout = Some(timeouts.keepalive_idle_timeout);
            let mut tls_service = ProxyServiceBuilder::new(&server.configuration, tls_proxy)
                .server_options(tls_options)
                .build();
            let host = listener.bind_addr.trim();
            let addr = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{}", listener.port)
            } else {
                format!("{host}:{}", listener.port)
            };
            tls_service.add_tls_with_settings(&addr, None, tls_settings);
            server.add_service(tls_service);

            tracing::info!(
                listen = %addr,
                client_auth = ?listener.client_auth,
                "configured proxy TLS listener"
            );
        }

        Ok((ProxyServer { server }, reloaders))
    }

    /// Run the Pingora server (blocks the current thread).
    pub fn run(self) -> ! {
        self.server.run_forever()
    }
}
