use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClusterNodeRecord {
    pub node_id: String,
    pub last_seen_unix_secs: u64,
    pub joined_at_unix_secs: Option<u64>,
    pub health_status: crate::health::NodeHealthStatus,
    pub proxy_address: Option<String>,
    pub artifact_server_url: Option<String>,
    pub protocol_version: Option<u32>,
    pub binary_version: Option<String>,
    pub secret_transport_public_key: Option<String>,
    pub accepting_requests: Option<bool>,
    pub active_instances: Option<u32>,
    pub deployed_apps: Option<u32>,
}

impl ClusterNodeRecord {
    pub fn new(node_id: impl Into<String>, last_seen_unix_secs: u64) -> Self {
        Self {
            node_id: node_id.into(),
            last_seen_unix_secs,
            joined_at_unix_secs: None,
            health_status: crate::health::NodeHealthStatus::Healthy,
            proxy_address: None,
            artifact_server_url: None,
            protocol_version: None,
            binary_version: None,
            secret_transport_public_key: None,
            accepting_requests: None,
            active_instances: None,
            deployed_apps: None,
        }
    }

    pub fn is_stale(&self, max_age_secs: u64) -> bool {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| {
                elapsed.as_secs().saturating_sub(self.last_seen_unix_secs) > max_age_secs
            })
            .unwrap_or(false)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
pub struct AppId(pub String);

impl<'de> Deserialize<'de> for AppId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        AppId::new_validate(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct Route {
    /// The Host header value to match. Supports exact match only for now.
    /// e.g. "api.myapp.com" or "myapp.com"
    pub host: String,

    /// The target app. Must exist in the [configs] table.
    pub app_id: AppId,

    /// Optional path prefix (default "/").
    pub path_prefix: String,

    /// If true, strip the path_prefix before forwarding.
    pub strip_prefix: bool,

    pub created_at: u64,
    pub updated_at: u64,
}

/// Return a monotonic Unix millisecond timestamp for `Route::{created_at, updated_at}`.
///
/// Guarantees strictly increasing values even when multiple route updates are
/// generated within the same millisecond on the same process, while remaining
/// strictly greater than legacy Unix-second timestamps (~1.7e9 vs ~1.7e12).
pub fn next_route_timestamp_ms() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST_TS_MS: AtomicU64 = AtomicU64::new(0);
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut prev = LAST_TS_MS.load(Ordering::Relaxed);
    loop {
        let next = now_ms.max(prev.saturating_add(1));
        match LAST_TS_MS.compare_exchange_weak(prev, next, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => return next,
            Err(observed) => prev = observed,
        }
    }
}
impl AppId {
    pub fn new(name: &str, version: &str) -> Self {
        let id = format!("{name}:{version}");
        Self::new_validate(&id).unwrap_or_else(|_| {
            panic!("Invalid AppId: name and version must be non-empty and contain no whitespace or NATS-invalid characters (> * . newline)")
        })
    }

    /// Create a qualified AppId with namespace.
    /// Format: "<namespace>/<name>:<version>"
    pub fn new_namespaced(namespace: &str, name: &str, version: &str) -> Self {
        let id = format!("{namespace}/{name}:{version}");
        Self::new_validate(&id).unwrap_or_else(|_| {
            panic!("Invalid AppId: namespace, name and version must be non-empty and contain no whitespace or NATS-invalid characters (> * . newline)")
        })
    }

    pub fn new_validate(s: &str) -> Result<Self, &'static str> {
        if s.is_empty() {
            return Err("AppId cannot be empty");
        }
        if s.len() > 256 {
            return Err("AppId exceeds maximum length of 256 bytes");
        }
        if !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'/' | b':'))
        {
            return Err("AppId contains invalid characters (allowed: ASCII [a-zA-Z0-9._-], optional single '/' and ':')");
        }
        if s.contains("..") {
            return Err("AppId cannot contain '..' path traversal sequence");
        }

        let rest = if let Some((ns, tail)) = s.split_once('/') {
            if ns.is_empty() || tail.is_empty() {
                return Err("AppId namespace and name parts cannot be empty around '/'");
            }
            if tail.contains('/') {
                return Err("AppId may contain at most one '/' separator");
            }
            if ns.contains(':') || ns == "." || ns == ".." {
                return Err("AppId namespace segment is invalid");
            }
            tail
        } else {
            s
        };

        if let Some((name, version)) = rest.split_once(':') {
            if name.is_empty() || version.is_empty() {
                return Err("AppId name and version parts cannot be empty around ':'");
            }
            if version.contains(':') {
                return Err("AppId may contain at most one ':' separator");
            }
            if name == "." || version == "." {
                return Err("AppId segments cannot be '.'");
            }
        } else if rest == "." {
            return Err("AppId cannot be '.'");
        }

        Ok(AppId(s.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Extract namespace from a qualified AppId.
    /// For "default/api-users:v2" returns "default".
    /// For "api-users:v2" returns "default".
    pub fn namespace(&self) -> &str {
        if self.0.contains('/') {
            self.0.split('/').next().unwrap_or("default")
        } else {
            "default"
        }
    }

    /// Extract bare name (without namespace) from a qualified AppId.
    /// For "default/api-users:v2" returns "api-users:v2".
    /// For "api-users:v2" returns "api-users:v2".
    pub fn bare_name(&self) -> &str {
        if self.0.contains('/') {
            self.0.split('/').nth(1).unwrap_or(&self.0)
        } else {
            &self.0
        }
    }

    /// Extract bare app name without version.
    /// For "default/api-users:v2" returns "api-users".
    pub fn bare_app_name(&self) -> &str {
        let name_part = self.bare_name();
        name_part.split(':').next().unwrap_or(name_part)
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct InstanceId(pub Uuid);
impl InstanceId {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        InstanceId(Uuid::new_v4())
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct FuelQuota(pub u64);
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct MemoryPages(pub u32);
impl MemoryPages {
    pub fn to_bytes(self) -> u64 {
        self.0 as u64 * 65536
    }
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct ExtendedLimits {
    pub max_open_fds: u32,
    pub max_fs_write_bytes: u64,
    pub max_net_egress_bytes: u64,
    pub max_outbound_connections: u32,
    pub max_table_elements: u32,
}

impl Default for ExtendedLimits {
    fn default() -> Self {
        ExtendedLimits {
            max_open_fds: 64,
            max_fs_write_bytes: 50 * 1024 * 1024,
            max_net_egress_bytes: 10 * 1024 * 1024,
            max_outbound_connections: 16,
            max_table_elements: 10_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExtendedLimitsConfig {
    pub max_open_fds: Option<u32>,
    pub max_fs_write_bytes: Option<u64>,
    /// Additional ceiling for raw socket payloads and HTTP wire bytes; zero
    /// adds no ceiling. TCP charges are conservative; omission preserves policy.
    pub max_net_egress_bytes: Option<u64>,
    /// Additional active TCP/HTTP ceiling; zero denies outbound connections.
    /// Omission preserves the network policy.
    pub max_outbound_connections: Option<u32>,
    pub max_table_elements: Option<u32>,
}

impl ExtendedLimitsConfig {
    pub fn to_limits(&self) -> ExtendedLimits {
        let defaults = ExtendedLimits::default();
        ExtendedLimits {
            max_open_fds: self.max_open_fds.unwrap_or(defaults.max_open_fds),
            max_fs_write_bytes: self
                .max_fs_write_bytes
                .unwrap_or(defaults.max_fs_write_bytes),
            max_net_egress_bytes: self
                .max_net_egress_bytes
                .unwrap_or(defaults.max_net_egress_bytes),
            max_outbound_connections: self
                .max_outbound_connections
                .unwrap_or(defaults.max_outbound_connections),
            max_table_elements: self
                .max_table_elements
                .unwrap_or(defaults.max_table_elements),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppConfig {
    #[serde(default)]
    pub triggers: Vec<crate::triggers::Trigger>,
    /// Unique app identifier: "<name>:<version>" or "<namespace>/<name>:<version>"
    pub id: AppId,

    /// Maximum Fuel units per execution.
    pub fuel_quota: FuelQuota,

    /// Optional per-request wall-clock budget. Omitted applications retain 30s.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_timeout_ms: Option<u32>,

    /// Maximum linear memory pages (1 page = 64 KiB).
    pub memory_limit: MemoryPages,

    /// Maximum concurrent instances for this app on this node.
    pub max_instances: u32,

    /// Idle timeout: kill instance if no requests for this many seconds.
    pub idle_timeout_secs: u64,

    /// Port the Wasm app binds internally (usually 8080).
    pub wasm_bind_port: u16,

    /// Static environment variables (non-secret).
    /// Secrets are stored separately in the [secrets] table.
    pub env_vars: std::collections::HashMap<String, String>,

    /// List of secret keys to inject (resolved from the secrets table).
    /// e.g. ["DATABASE_URL", "STRIPE_KEY"]
    pub secret_keys: Vec<String>,

    #[serde(default)]
    pub extended_limits: Option<ExtendedLimitsConfig>,

    pub health_check_path: Option<String>,

    /// Maximum simultaneous database connections this app is allowed to hold.
    /// This is used for documentation/audit purposes. The actual enforcement
    /// is done by pgBouncer via max_client_conn and per-user limits.
    #[serde(default)]
    pub db_max_connections: Option<u32>,

    /// Rate limit configuration for this app.
    #[serde(default)]
    pub rate_limit: Option<AppRateLimitConfig>,

    /// Tenant identifier for billing attribution.
    /// If not specified, the app name (without version) is used as the tenant.
    #[serde(default)]
    pub tenant_id: Option<String>,

    #[serde(default)]
    pub policy: Option<crate::policy::PolicyConfig>,

    /// The namespace this app belongs to.
    /// Namespaces are flat strings (e.g., "production", "tenant-a").
    /// Default = "default". The Wasm app never sees this value.
    #[serde(default = "default_namespace")]
    pub namespace: String,

    /// Placement contract for this application. The platform deliberately
    /// supports node-local service mesh traffic only, so the current and
    /// default policy replicates the application to every eligible node.
    #[serde(default)]
    pub placement: PlacementPolicy,

    /// Applications that must be deployed on the same node before this
    /// application can be admitted or started. These dependencies are never
    /// resolved through another platform node.
    #[serde(default)]
    pub local_dependencies: Vec<AppId>,
}

fn default_namespace() -> String {
    "default".to_string()
}

/// Shared admission/runtime validation. This budget never replaces CPU, memory
/// or network policy and cannot disable a deadline.
pub fn request_timeout_duration(value: Option<u32>) -> Result<std::time::Duration, &'static str> {
    match value {
        None => Ok(std::time::Duration::from_secs(30)),
        Some(ms) if (1_000..=300_000).contains(&ms) => {
            Ok(std::time::Duration::from_millis(u64::from(ms)))
        }
        Some(_) => Err("request_timeout_ms must be 1000..=300000"),
    }
}

#[cfg(test)]
mod request_timeout_tests {
    use super::*;
    #[test]
    fn budgets_are_finite_bounded_and_legacy_serialization_is_unchanged() {
        assert_eq!(request_timeout_duration(None).unwrap().as_millis(), 30_000);
        for value in [1_000, 30_000, 180_000, 300_000] {
            assert_eq!(
                request_timeout_duration(Some(value)).unwrap().as_millis(),
                u128::from(value)
            );
        }
        for value in [0, 999, 300_001, u32::MAX] {
            assert!(request_timeout_duration(Some(value)).is_err());
        }
        let mut config = AppConfig::default_for(AppId::new("budget", "v1"));
        let legacy = serde_json::to_value(&config).unwrap();
        assert!(legacy.get("request_timeout_ms").is_none());
        let restored: AppConfig = serde_json::from_value(legacy).unwrap();
        assert_eq!(restored.request_timeout_ms, None);
        config.request_timeout_ms = Some(180_000);
        let restored: AppConfig =
            serde_json::from_value(serde_json::to_value(&config).unwrap()).unwrap();
        assert_eq!(restored.request_timeout_ms, Some(180_000));
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum PlacementPolicy {
    /// Replicate the workload and its declared dependency closure to every
    /// eligible platform node. East-west calls remain inside each node.
    #[default]
    EveryNode,
}

/// Rate limit configuration, stored as part of AppConfig.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AppRateLimitConfig {
    /// Maximum sustained requests per second per node.
    pub requests_per_second: u32,

    /// Burst tolerance (number of requests above the sustained rate).
    pub burst_capacity: u32,

    /// Maximum requests per second from a single IP to this app.
    pub per_ip_limit: u32,
}

impl Default for AppRateLimitConfig {
    fn default() -> Self {
        AppRateLimitConfig {
            requests_per_second: 1_000,
            burst_capacity: 50,
            per_ip_limit: 100,
        }
    }
}

impl AppConfig {
    /// Resolve the instance policy, intersecting explicitly configured network
    /// limits with the policy ceilings. ExtendedLimits defaults must not add
    /// undeclared limits to existing applications.
    pub fn resolve_instance_policy(
        &self,
        port: u16,
    ) -> Result<crate::policy::InstancePolicy, String> {
        let mut policy = self.policy.clone().unwrap_or_default().resolve(port)?;
        if let Some(limits) = &self.extended_limits {
            if let Some(connections) = limits.max_outbound_connections {
                policy.network.max_outbound_connections =
                    policy.network.max_outbound_connections.min(connections);
            }
            if let Some(bytes) = limits.max_net_egress_bytes.filter(|bytes| *bytes > 0) {
                policy.network.max_egress_bytes = if policy.network.max_egress_bytes == 0 {
                    bytes
                } else {
                    policy.network.max_egress_bytes.min(bytes)
                };
                if policy.network.max_egress_bytes_per_request > policy.network.max_egress_bytes {
                    policy.network.max_egress_bytes_per_request = policy.network.max_egress_bytes;
                }
            }
        }
        Ok(policy)
    }

    /// Default safe config for a new app.
    pub fn default_for(app_id: AppId) -> Self {
        let namespace = app_id.namespace().to_string();
        AppConfig {
            id: app_id,
            fuel_quota: FuelQuota(500_000_000), // ~500ms of compute
            request_timeout_ms: None,
            memory_limit: MemoryPages(2048), // 128 MB
            max_instances: 10,
            idle_timeout_secs: 300,
            wasm_bind_port: 8080,
            env_vars: std::collections::HashMap::new(),
            secret_keys: Vec::new(),
            extended_limits: None,
            health_check_path: None,
            db_max_connections: None,
            rate_limit: None,
            tenant_id: None,
            policy: None,
            namespace,
            placement: PlacementPolicy::EveryNode,
            local_dependencies: Vec::new(),
            triggers: Vec::new(),
        }
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InstanceState {
    Starting,
    Ready {
        addr: std::net::SocketAddr,
    },
    Busy,
    /// Removed from routing and discovery; waiting for in-flight work to drain.
    Draining {
        addr: std::net::SocketAddr,
    },
    /// Shutdown signal has been sent and the supervisor is waiting for process exit.
    Stopping {
        addr: std::net::SocketAddr,
    },
    /// Grace timeout elapsed; the worker is fenced but not yet confirmed exited.
    ExitTimedOut {
        addr: std::net::SocketAddr,
    },
    Stopped,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    pub platform_domain: Option<String>,
    pub dns_webhook_url: Option<String>,
    pub dns_webhook_token: Option<String>,
    pub admin_port: u16,
}

impl Default for DnsConfig {
    fn default() -> Self {
        DnsConfig {
            platform_domain: None,
            dns_webhook_url: None,
            dns_webhook_token: None,
            admin_port: 9053,
        }
    }
}

impl DnsConfig {
    pub fn default_with_port(port: u16) -> Self {
        DnsConfig {
            platform_domain: None,
            dns_webhook_url: None,
            dns_webhook_token: None,
            admin_port: port,
        }
    }
}

// ── Gateway Configuration ────────────────────────────────────────────────────

/// Gateway configuration for a single route.
/// Stored per-route in the route table. All fields are optional —
/// a route with no gateway config is fully public (no auth, no CORS,
/// default rate limits).
/// Client certificate requirement enforced by the API Gateway on a route or endpoint
/// (RFC 8705 / RFC 9440).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum MtlsRequirement {
    /// No client certificate is required on this route/endpoint.
    #[default]
    None,
    /// A client certificate must be presented (either CA-verified or self-signed
    /// with verified TLS Proof-of-Possession, e.g. RFC 8705 §2.2).
    Present,
    /// A CA-verified client certificate is required (`X-Ssl-Client-Verify: SUCCESS`
    /// on Edge, or host-authenticated workload identity on `InternalGateway`).
    Verified,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct GatewayRouteConfig {
    /// Exact namespace/application:version identities allowed on the mesh.
    /// None preserves legacy admission; Some(empty) denies every caller.
    /// Any configured list closes this route to edge traffic.
    #[serde(default)]
    pub allowed_callers: Option<Vec<String>>,
    /// Authentication policy for this route.
    #[serde(default)]
    pub auth: AuthPolicy,

    /// CORS policy. None = no CORS headers (browsers will block cross-origin).
    #[serde(default)]
    pub cors: Option<CorsPolicy>,

    /// Request transformation rules.
    #[serde(default)]
    pub transform: Option<RequestTransform>,

    /// Override the app-level rate limit for this route.
    #[serde(default)]
    pub rate_limit: Option<RouteRateLimit>,

    /// Circuit breaker configuration for this route's upstream.
    #[serde(default)]
    pub circuit_breaker: Option<CircuitBreakerConfig>,

    /// Per-endpoint security overrides.
    /// Evaluated top-to-bottom; first match wins.
    #[serde(default)]
    pub endpoints: Vec<EndpointRule>,

    /// When `true`, `internal_gateway` injects the authenticated caller's
    /// host-managed X.509 workload certificate as RFC 9440 `Client-Cert` and
    /// `X-Ssl-Client-Verify: SUCCESS` for RFC 8705 certificate-bound tokens.
    #[serde(default)]
    pub forward_workload_mtls: bool,

    /// Optional mTLS client certificate requirement enforced by the API Gateway
    /// for this route (can be overridden per endpoint).
    #[serde(default)]
    pub mtls: MtlsRequirement,
}

impl GatewayRouteConfig {
    pub fn validate_allowed_callers(&self) -> Result<(), String> {
        if let Some(callers) = &self.allowed_callers {
            let mut seen = std::collections::HashSet::new();
            for caller in callers {
                let parts: Vec<_> = caller.split(['/', ':']).collect();
                if caller.find('/') >= caller.find(':')
                    || parts.len() != 3
                    || parts.iter().any(|part| part.is_empty())
                    || !caller.contains('/')
                    || !caller.contains(':')
                    || caller.contains('*')
                    || caller.bytes().any(|byte| byte.is_ascii_whitespace())
                    || AppId::new_validate(caller).is_err()
                    || !seen.insert(caller)
                {
                    return Err(format!("allowed_callers requires unique exact namespace/app:version IDs: {caller:?}"));
                }
            }
        }
        Ok(())
    }

    pub fn caller_allowed(&self, caller: Option<&str>) -> bool {
        self.validate_allowed_callers().is_ok()
            && match &self.allowed_callers {
                None => true,
                Some(allowed) => {
                    caller.is_some_and(|caller| allowed.iter().any(|item| item == caller))
                }
            }
    }

    pub fn requires_mesh_gateway(&self) -> bool {
        self.allowed_callers.is_some()
            || !self.endpoints.is_empty()
            || self.forward_workload_mtls
            || self.mtls != MtlsRequirement::None
    }
}

/// Authentication policy for a route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthPolicy {
    /// No authentication required. Anyone can access this route.
    #[default]
    None,

    /// Valid JWT required. The token is validated against the OIDC provider's
    /// JWKS endpoint. User identity is extracted and forwarded to the upstream
    /// via X-User-Id, X-User-Roles headers.
    Authenticated,

    /// Valid JWT required AND the user must have at least one of the specified
    /// roles. Roles are checked against the JWT's `realm_access.roles` or
    /// `resource_access.<client_id>.roles` claims.
    Roles {
        /// Which roles are accepted (OR logic — any match passes).
        allowed_roles: Vec<String>,
        /// Which Keycloak client's roles to check.
        /// None = check realm_access.roles.
        /// Some("my-client") = check resource_access.my-client.roles.
        client_id: Option<String>,
    },
}

/// CORS policy for a route.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CorsPolicy {
    /// Allowed origins. Use "*" for public APIs, or list specific origins.
    pub allowed_origins: Vec<String>,

    /// Allowed HTTP methods.
    #[serde(default = "CorsPolicy::default_methods")]
    pub allowed_methods: Vec<String>,

    /// Allowed request headers.
    #[serde(default = "CorsPolicy::default_headers")]
    pub allowed_headers: Vec<String>,

    /// Headers exposed to the browser.
    #[serde(default)]
    pub expose_headers: Vec<String>,

    /// Whether to include credentials in cross-origin requests.
    #[serde(default)]
    pub allow_credentials: bool,

    /// How long the browser can cache the preflight response (seconds).
    #[serde(default = "CorsPolicy::default_max_age")]
    pub max_age_secs: u32,
}

impl CorsPolicy {
    pub fn default_methods() -> Vec<String> {
        vec![
            "GET".into(),
            "POST".into(),
            "PUT".into(),
            "DELETE".into(),
            "PATCH".into(),
            "OPTIONS".into(),
        ]
    }
    pub fn default_headers() -> Vec<String> {
        vec![
            "Authorization".into(),
            "Content-Type".into(),
            "X-Request-Id".into(),
        ]
    }
    fn default_max_age() -> u32 {
        86400
    }
}

/// Request transformation rules applied before forwarding to upstream.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RequestTransform {
    /// Headers to add to the request before forwarding.
    pub add_headers: Vec<(String, String)>,

    /// Headers to remove from the request before forwarding.
    pub remove_headers: Vec<String>,

    /// Path prefix to add before the existing path.
    pub path_prefix: Option<String>,

    /// Query parameters to strip from the request before forwarding.
    pub strip_query_params: Vec<String>,
}

/// Per-route rate limit override.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouteRateLimit {
    /// Requests per second for this specific route (overrides app-level).
    pub requests_per_second: u32,

    /// Burst capacity for this route.
    pub burst_capacity: u32,

    /// Whether this route's rate limit is shared across all nodes (distributed)
    /// or node-local only. Default: node-local.
    #[serde(default)]
    pub distributed: bool,
}

/// Circuit breaker configuration per upstream app.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Number of consecutive failures before opening the circuit.
    #[serde(default = "CircuitBreakerConfig::default_failure_threshold")]
    pub failure_threshold: u32,

    /// Duration in seconds to keep the circuit open before allowing a
    /// half-open probe request through.
    #[serde(default = "CircuitBreakerConfig::default_reset_timeout_secs")]
    pub reset_timeout_secs: u32,

    /// What counts as a "failure". Default: 5xx responses and connection errors.
    #[serde(default)]
    pub failure_criteria: FailureCriteria,
}

impl CircuitBreakerConfig {
    fn default_failure_threshold() -> u32 {
        5
    }
    fn default_reset_timeout_secs() -> u32 {
        30
    }
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        CircuitBreakerConfig {
            failure_threshold: Self::default_failure_threshold(),
            reset_timeout_secs: Self::default_reset_timeout_secs(),
            failure_criteria: FailureCriteria::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum FailureCriteria {
    /// Default: 5xx responses and connection errors.
    #[default]
    ServerErrors,
    /// 5xx responses, connection errors, and 4xx responses.
    AllErrors,
    /// Custom: count only specific HTTP status codes as failures.
    StatusCodes(Vec<u16>),
}

/// Per-endpoint security rule for fine-grained gateway policy.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EndpointRule {
    /// Path prefix to match. Exact match for now.
    pub path: String,

    /// HTTP methods this rule applies to. Empty = all methods.
    #[serde(default)]
    pub methods: Vec<String>,

    /// Authentication policy for this endpoint.
    #[serde(default)]
    pub auth: EndpointAuth,

    /// Required JWT scopes for this endpoint.
    /// Empty = no scope restriction beyond the auth policy.
    #[serde(default)]
    pub required_scopes: Vec<String>,

    /// Optional rate limit override.
    pub rate_limit: Option<RouteRateLimit>,

    /// Optional per-endpoint mTLS client certificate requirement.
    /// `None` inherits the route-level `GatewayRouteConfig::mtls` policy.
    #[serde(default)]
    pub mtls: Option<MtlsRequirement>,
}

/// Authentication methods supported at the endpoint level.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum EndpointAuth {
    /// Inherit from route-level config.
    #[default]
    Inherit,

    /// No authentication required.
    None,

    /// Valid JWT required.
    Authenticated,

    /// Valid JWT + one of the specified roles.
    Roles {
        allowed_roles: Vec<String>,
        client_id: Option<String>,
    },

    /// API key authentication via X-Api-Key header.
    ApiKey,
}

/// API key record stored in redb.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub name: String,
    /// "sha256$<hex>" hashed key
    pub key_hash: String,
    /// Allowed path prefixes
    pub scopes: Vec<String>,
}

/// OIDC provider configuration. Stored once per platform (not per-route).
/// All routes that require auth share the same OIDC provider.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OidcConfig {
    /// The OIDC issuer URL (e.g., "https://keycloak.example.com/realms/my-realm")
    /// Used to validate the token `iss` claim and, unless `jwks_url` is set,
    /// fetch `/.well-known/openid-configuration`.
    pub issuer_url: String,

    /// Expected audience (aud claim) in the JWT.
    /// Must match the client_id configured in Keycloak.
    pub audience: String,

    /// Optional private JWKS endpoint. This supports split-horizon deployments
    /// where clients use a public issuer URL but platform nodes fetch signing
    /// keys over a private network. The token issuer is still validated against
    /// `issuer_url`.
    #[serde(default)]
    pub jwks_url: Option<String>,

    /// Optional PEM CA bundle path trusted when fetching OIDC discovery and
    /// JWKS over HTTPS from a private-PKI IdP (for example, a platform-hosted
    /// `OpenID-Connect-WASI-Hub` instance).
    #[serde(default)]
    pub ca_cert: Option<String>,

    /// How often to refresh the JWKS cache (seconds).
    /// Default: 3600 (1 hour). Keycloak rotates keys infrequently.
    #[serde(default = "default_jwks_refresh_secs")]
    pub jwks_refresh_secs: u64,

    /// Clock skew tolerance (seconds). Allows JWTs that are slightly
    /// expired due to clock differences between nodes.
    #[serde(default = "default_clock_skew_secs")]
    pub clock_skew_secs: u64,
}

fn default_jwks_refresh_secs() -> u64 {
    3600
}
fn default_clock_skew_secs() -> u64 {
    30
}

#[cfg(test)]
mod app_id_tests {
    use super::AppId;

    #[test]
    fn accepts_valid_app_ids() {
        for valid in [
            "hello:v1",
            "default/api-users:v2",
            "prod/oidc_hub:v0.1.0-rc1",
            "simple-app",
            "ns/app",
        ] {
            assert!(AppId::new_validate(valid).is_ok(), "should accept {valid}");
            let json = serde_json::to_string(valid).unwrap();
            let parsed: AppId = serde_json::from_str(&json).unwrap();
            assert_eq!(parsed.as_str(), valid);
        }
    }

    #[test]
    fn rejects_invalid_and_traversal_app_ids() {
        for invalid in [
            "",
            "..",
            "../etc:v1",
            "ns/../app:v1",
            "ns/a/b:v1",
            "ns:x/app:v1",
            "app:v1:v2",
            "app name:v1",
            "app>wild:v1",
            "app*:v1",
            "/app:v1",
            "ns/",
            ":v1",
            "app:",
            r"app\bad:v1",
            "app\0:v1",
        ] {
            assert!(
                AppId::new_validate(invalid).is_err(),
                "should reject {invalid:?}"
            );
            let json = serde_json::to_string(invalid).unwrap();
            assert!(
                serde_json::from_str::<AppId>(&json).is_err(),
                "serde should reject {invalid:?}"
            );
        }
        let too_long = "a".repeat(257);
        assert!(AppId::new_validate(&too_long).is_err());
    }
}
