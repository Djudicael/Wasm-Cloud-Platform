use clap::Parser;

/// CLI surface for node startup and one-shot maintenance commands.
#[derive(Parser)]
#[command(name = "wasm-node", about = "Wasm Cloud Platform Node")]
pub(crate) struct Args {
    /// Path to a TOML configuration file. Values in the file are used as
    /// defaults; CLI flags and environment variables take precedence.
    #[arg(long)]
    pub(crate) config: Option<String>,
    /// Private owned 0600 audit file. Omitted preserves the system audit path.
    #[arg(long)]
    pub(crate) audit_log_file: Option<String>,

    /// Private 0600 JSON grants for the scoped application control API.
    /// Omitted disables that API; legacy administration is unchanged.
    #[arg(long)]
    pub(crate) control_grants_file: Option<String>,

    /// Separate listener exposing only the scoped control routes.
    #[arg(long)]
    pub(crate) control_port: Option<u16>,
    #[arg(long, default_value = "127.0.0.1")]
    pub(crate) control_bind_address: String,
    /// Explicit local-development exception; never accepted in production.
    #[arg(long)]
    pub(crate) control_allow_http: bool,

    #[arg(long, default_value = "/tmp/wasm-node/state.redb")]
    pub(crate) db_path: String,

    #[arg(long, default_value = "nats://127.0.0.1:4222")]
    pub(crate) nats_url: String,

    #[arg(long)]
    pub(crate) nats_creds: Option<String>,

    /// PEM CA bundle used to authenticate a private NATS server certificate.
    #[arg(long, env = "WASM_NODE_NATS_CA_CERT")]
    pub(crate) nats_ca_cert: Option<String>,

    /// PEM client certificate used for NATS mutual TLS.
    #[arg(long, env = "WASM_NODE_NATS_CLIENT_CERT")]
    pub(crate) nats_client_cert: Option<String>,

    /// PEM client private key used for NATS mutual TLS.
    #[arg(long, env = "WASM_NODE_NATS_CLIENT_KEY")]
    pub(crate) nats_client_key: Option<String>,

    #[arg(long)]
    pub(crate) proxy_port: Option<u16>,

    #[arg(long)]
    pub(crate) proxy_https_port: Option<u16>,

    #[arg(long)]
    pub(crate) tls_cert: Option<String>,

    #[arg(long)]
    pub(crate) tls_key: Option<String>,

    /// PEM CA bundle for client certificate verification on proxy HTTPS/mTLS listeners.
    #[arg(long, env = "WASM_NODE_PROXY_CLIENT_CA_CERT")]
    pub(crate) proxy_client_ca_cert: Option<String>,

    /// Client auth mode on the primary HTTPS listener: none | optional | required | optional_unverified.
    #[arg(long, env = "WASM_NODE_PROXY_CLIENT_AUTH")]
    pub(crate) proxy_client_auth: Option<String>,

    /// Forward RFC 9440 Client-Cert / X-Ssl-Client-Verify headers on the primary HTTPS listener.
    #[arg(long, env = "WASM_NODE_PROXY_FORWARD_CLIENT_CERT_HEADER")]
    pub(crate) proxy_forward_client_cert_header: Option<bool>,

    /// Header name for forwarding RFC 9440 Client-Cert (default: client-cert).
    #[arg(long, env = "WASM_NODE_PROXY_CERT_HEADER_NAME")]
    pub(crate) proxy_cert_header_name: Option<String>,

    /// Header name for forwarding client cert verification status (default: x-ssl-client-verify).
    #[arg(long, env = "WASM_NODE_PROXY_VERIFY_HEADER_NAME")]
    pub(crate) proxy_verify_header_name: Option<String>,

    /// Bind address for the optional dedicated mTLS listener (RFC 8705 §5).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_BIND")]
    pub(crate) proxy_mtls_bind: Option<String>,

    /// Port for the optional dedicated mTLS listener (0 disables it).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_PORT")]
    pub(crate) proxy_mtls_port: Option<u16>,

    /// Optional dedicated server TLS cert PEM for the mTLS listener (falls back to --tls-cert).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_TLS_CERT")]
    pub(crate) proxy_mtls_tls_cert: Option<String>,

    /// Optional dedicated server TLS key PEM for the mTLS listener (falls back to --tls-key).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_TLS_KEY")]
    pub(crate) proxy_mtls_tls_key: Option<String>,

    /// Optional dedicated CA bundle PEM for the mTLS listener (falls back to --proxy-client-ca-cert).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_CLIENT_CA_CERT")]
    pub(crate) proxy_mtls_client_ca_cert: Option<String>,

    /// Client auth mode on the dedicated mTLS listener: optional | required | optional_unverified.
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_CLIENT_AUTH")]
    pub(crate) proxy_mtls_client_auth: Option<String>,

    /// Forward RFC 9440 Client-Cert headers on the dedicated mTLS listener (default: true).
    #[arg(long, env = "WASM_NODE_PROXY_MTLS_FORWARD_CLIENT_CERT_HEADER")]
    pub(crate) proxy_mtls_forward_client_cert_header: Option<bool>,

    /// SPIFFE trust domain for host-managed internal workload X.509 certificates (default: cluster.local).
    #[arg(long, env = "WASM_NODE_PROXY_WORKLOAD_TRUST_DOMAIN")]
    pub(crate) proxy_workload_trust_domain: Option<String>,

    /// Maximum time (seconds) to receive a client HTTP request body (default: 30).
    #[arg(long, env = "WASM_NODE_PROXY_REQUEST_BODY_READ_TIMEOUT_SECS")]
    pub(crate) proxy_request_body_read_timeout_secs: Option<u64>,

    /// Base Pingora upstream response read timeout in seconds (default: 60).
    #[arg(long, env = "WASM_NODE_PROXY_UPSTREAM_READ_TIMEOUT_SECS")]
    pub(crate) proxy_upstream_read_timeout_secs: Option<u64>,

    /// Hard operator ceiling (seconds) for app-aligned Pingora upstream read timeout (default: 320).
    #[arg(long, env = "WASM_NODE_PROXY_MAX_UPSTREAM_READ_TIMEOUT_SECS")]
    pub(crate) proxy_max_upstream_read_timeout_secs: Option<u64>,

    #[arg(long)]
    pub(crate) admin_port: Option<u16>,

    #[arg(long, env = "WASM_NODE_ADMIN_BIND_ADDRESS")]
    pub(crate) admin_bind_address: Option<String>,

    #[arg(long)]
    pub(crate) artifact_port: Option<u16>,

    #[arg(long, env = "WASM_NODE_ADMIN_ARTIFACT_BIND_ADDRESS")]
    pub(crate) artifact_bind_address: Option<String>,

    #[arg(long, env = "WASM_NODE_DEPLOY_INGRESS_PORT")]
    pub(crate) deploy_ingress_port: Option<u16>,

    #[arg(long, env = "WASM_NODE_DEPLOY_INGRESS_BIND_ADDRESS")]
    pub(crate) deploy_ingress_bind_address: Option<String>,

    #[arg(long, env = "WASM_NODE_ADMIN_TLS_CERT")]
    pub(crate) admin_tls_cert: Option<String>,

    #[arg(long, env = "WASM_NODE_ADMIN_TLS_KEY")]
    pub(crate) admin_tls_key: Option<String>,

    #[arg(long, env = "WASM_NODE_ADMIN_ADVERTISED_HOST")]
    pub(crate) admin_advertised_host: Option<String>,

    #[arg(long, env = "WASM_NODE_ADMIN_ADVERTISED_ARTIFACT_URL")]
    pub(crate) admin_advertised_artifact_url: Option<String>,

    #[arg(long)]
    pub(crate) otlp_endpoint: Option<String>,

    #[arg(long, env = "NODE_ID", default_value = "node-0")]
    pub(crate) node_id: String,

    #[arg(long)]
    pub(crate) port_start: Option<u16>,

    #[arg(long)]
    pub(crate) port_end: Option<u16>,

    #[arg(long, default_value = "generate")]
    pub(crate) key_source: String,

    #[arg(long)]
    pub(crate) key_file: Option<String>,

    #[arg(long)]
    pub(crate) key_command: Vec<String>,

    #[arg(long)]
    pub(crate) key_vault_url: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_token_env: Option<String>,

    /// PEM CA bundle used to authenticate a private Vault TLS endpoint.
    #[arg(long)]
    pub(crate) key_vault_ca_cert: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_mount: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_path: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_field: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_transit_mount: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_transit_key: Option<String>,

    #[arg(long)]
    pub(crate) key_vault_transit_context: Option<String>,

    #[arg(long)]
    pub(crate) key_aws_kms_region: Option<String>,

    #[arg(long)]
    pub(crate) key_aws_kms_endpoint: Option<String>,

    #[arg(long)]
    pub(crate) key_aws_kms_key_id: Option<String>,

    #[arg(long)]
    pub(crate) key_aws_kms_context: Option<String>,

    #[arg(long, env = "WASM_NODE_RUNTIME_CACHE_DIRECTORY")]
    pub(crate) runtime_cache_directory: Option<String>,

    /// Runtime trust boundary. Currently only `single-trust-domain` is supported.
    #[arg(long, env = "WASM_NODE_RUNTIME_ISOLATION_MODE")]
    pub(crate) runtime_isolation_mode: Option<String>,

    #[arg(long, env = "WASM_NODE_RUNTIME_UPGRADE_SIGNING_PUBLIC_KEY")]
    pub(crate) runtime_upgrade_signing_public_key: Option<String>,

    #[arg(long, env = "WASM_NODE_RUNTIME_POOLING_ALLOCATOR")]
    pub(crate) runtime_pooling_allocator: Option<bool>,

    #[arg(long, env = "WASM_NODE_RUNTIME_POOLING_TOTAL_COMPONENT_INSTANCES")]
    pub(crate) runtime_pooling_total_component_instances: Option<u32>,

    #[arg(
        long,
        env = "WASM_NODE_RUNTIME_POOLING_MAX_CORE_INSTANCES_PER_COMPONENT"
    )]
    pub(crate) runtime_pooling_max_core_instances_per_component: Option<u32>,

    #[arg(long, env = "WASM_NODE_RUNTIME_POOLING_MAX_MEMORIES_PER_COMPONENT")]
    pub(crate) runtime_pooling_max_memories_per_component: Option<u32>,

    #[arg(long, env = "WASM_NODE_RUNTIME_POOLING_MAX_TABLES_PER_COMPONENT")]
    pub(crate) runtime_pooling_max_tables_per_component: Option<u32>,

    #[arg(long, env = "ADMIN_TOKEN")]
    pub(crate) admin_token: Option<String>,

    /// Enable admin API authentication (requires tokens).
    #[arg(long)]
    pub(crate) auth_enabled: Option<bool>,

    /// Read-only bearer token for admin API (for Prometheus, monitoring).
    #[arg(long, env = "WASM_NODE_AUTH_READ_TOKEN")]
    pub(crate) auth_read_token: Option<String>,

    /// Read-write bearer token for admin API (for operators, CI/CD).
    #[arg(long, env = "WASM_NODE_AUTH_WRITE_TOKEN")]
    pub(crate) auth_write_token: Option<String>,

    /// Require TLS for admin API when auth is enabled (default: true).
    #[arg(long)]
    pub(crate) auth_require_tls: Option<bool>,

    /// Admin API rate limit per second per IP (default: 10).
    #[arg(long)]
    pub(crate) auth_rate_limit_per_second: Option<u32>,

    /// Admin API rate limit burst capacity (default: 20).
    #[arg(long)]
    pub(crate) auth_rate_limit_burst: Option<u32>,

    /// Generate random auth tokens and print to stdout, then exit.
    #[arg(long)]
    pub(crate) generate_tokens: bool,

    #[arg(long)]
    pub(crate) database_url: Option<String>,

    #[arg(long)]
    pub(crate) pgbouncer_addr: Option<String>,

    #[arg(long)]
    pub(crate) enable_db_proxy: bool,

    #[arg(long)]
    pub(crate) db_proxy_addr: Option<String>,

    #[arg(long)]
    pub(crate) db_backend_addr: Option<String>,

    #[arg(long)]
    pub(crate) db_proxy_max_connections: Option<usize>,

    #[arg(
        long,
        help = "Directory for billing record exports (if set, enables periodic export)"
    )]
    pub(crate) billing_export_dir: Option<String>,

    #[arg(
        long,
        help = "Billing export interval in seconds (requires --billing-export-dir)"
    )]
    pub(crate) billing_export_interval_secs: Option<u64>,

    #[arg(long, help = "Platform domain for subdomains (e.g. myplatform.com)")]
    pub(crate) platform_domain: Option<String>,

    #[arg(long, help = "Webhook URL for DNS automation")]
    pub(crate) dns_webhook_url: Option<String>,

    #[arg(long, help = "Auth token for DNS webhook")]
    pub(crate) dns_webhook_token: Option<String>,

    /// Generate a default config file and print to stdout, then exit.
    #[arg(long)]
    pub(crate) generate_config: bool,

    /// Validate a config file without starting the node, then exit.
    #[arg(long)]
    pub(crate) validate_config: Option<String>,

    /// Remove the legacy plaintext auth override from redb and exit. Rotate
    /// both affected tokens in the external manager before using this command.
    #[arg(long)]
    pub(crate) clear_persisted_auth_override: bool,

    /// Log output format: "json" or "text"
    #[arg(long, default_value = "json", env = "WASM_NODE_LOG_FORMAT")]
    pub(crate) log_format: String,

    /// Log output destination: "stdout", "stderr", or a file path
    #[arg(long, env = "WASM_NODE_LOG_OUTPUT")]
    pub(crate) log_output: Option<String>,

    /// Default log level (overridden by RUST_LOG)
    #[arg(long, env = "WASM_NODE_LOG_LEVEL")]
    pub(crate) log_level: Option<String>,

    /// Enable log sampling for high-throughput scenarios
    #[arg(long, default_value = "false")]
    pub(crate) log_sampling: bool,

    /// INFO log sampling rate (1 = 100%, 10 = 10%)
    #[arg(long, default_value = "1")]
    pub(crate) log_info_sample_rate: u64,

    /// DEBUG log sampling rate
    #[arg(long, default_value = "10")]
    pub(crate) log_debug_sample_rate: u64,

    /// TRACE log sampling rate
    #[arg(long, default_value = "100")]
    pub(crate) log_trace_sample_rate: u64,

    /// Internal out-of-process AOT compiler mode (not for direct user invocation).
    #[arg(long, hide = true)]
    pub(crate) internal_compile_artifact: bool,

    /// Input `.wasm` path for `--internal-compile-artifact`.
    #[arg(long, hide = true)]
    pub(crate) compile_input: Option<std::path::PathBuf>,

    /// Output `.cwasm` path for `--internal-compile-artifact`.
    #[arg(long, hide = true)]
    pub(crate) compile_output: Option<std::path::PathBuf>,

    /// Optional JSON-serialized `RuntimeSection` path for `--internal-compile-artifact`.
    #[arg(long, hide = true)]
    pub(crate) compile_runtime_config: Option<std::path::PathBuf>,
}
