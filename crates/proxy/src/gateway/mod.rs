pub mod api_key;
pub mod authz;
pub mod circuit_breaker;
pub mod config;
pub mod cors;
pub mod distributed_limiter;
pub mod errors;
pub mod identity;
pub mod metrics;
pub mod mtls;
pub mod oidc;
pub mod path;
pub mod transform;

use config::GatewayRouteConfig;
use oidc::OidcProvider;
use prometheus::Registry;

use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;

type CrossNamespaceAllowlist = Option<HashMap<(String, String), bool>>;

/// The API gateway. Owns all middleware state and orchestrates the pipeline.
pub struct Gateway {
    /// OIDC provider for JWT validation. None = auth disabled globally.
    pub oidc: Option<Arc<OidcProvider>>,

    /// Circuit breaker manager for all upstream apps.
    pub circuit_breaker: Arc<circuit_breaker::CircuitBreakerManager>,

    /// Per-app distributed rate limiters.
    pub distributed_limiters:
        Arc<RwLock<HashMap<String, Arc<distributed_limiter::DistributedRateLimiter>>>>,

    /// Per-route gateway configurations.
    pub route_configs: Arc<RwLock<HashMap<String, GatewayRouteConfig>>>,

    /// Per-app API key validators (loaded from storage).
    pub api_key_validators: Arc<RwLock<HashMap<String, api_key::ApiKeyValidator>>>,

    /// Gateway metrics.
    pub metrics: Arc<metrics::GatewayMetrics>,

    /// Shared Prometheus registry for all gateway metrics.
    pub registry: Arc<Registry>,

    /// Cross-namespace allowlist: (source_ns, target_ns) → allowed.
    /// Default: deny all cross-namespace calls.
    pub cross_namespace_allowlist: Arc<RwLock<CrossNamespaceAllowlist>>,
}

impl Gateway {
    pub fn new(oidc: Option<Arc<OidcProvider>>) -> Self {
        Self::with_circuit_breaker_defaults(oidc, 5, 30)
    }

    pub fn with_circuit_breaker_defaults(
        oidc: Option<Arc<OidcProvider>>,
        default_failure_threshold: u32,
        default_reset_timeout_secs: u32,
    ) -> Self {
        let registry = Arc::new(Registry::new());
        Gateway {
            oidc,
            circuit_breaker: Arc::new(circuit_breaker::CircuitBreakerManager::with_defaults(
                default_failure_threshold,
                default_reset_timeout_secs,
            )),
            distributed_limiters: Arc::new(RwLock::new(HashMap::new())),
            route_configs: Arc::new(RwLock::new(HashMap::new())),
            api_key_validators: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(metrics::GatewayMetrics::new(&registry)),
            registry,
            cross_namespace_allowlist: Arc::new(RwLock::new(None)),
        }
    }

    /// Check if cross-namespace access is allowed.
    /// Default: deny all cross-namespace calls.
    pub async fn is_cross_namespace_allowed(&self, source_ns: &str, target_ns: &str) -> bool {
        // Same namespace is always allowed
        if source_ns == target_ns {
            return true;
        }
        // Check allowlist if configured
        let allowlist = self.cross_namespace_allowlist.read().await;
        if let Some(ref map) = *allowlist {
            if map
                .get(&(source_ns.to_string(), target_ns.to_string()))
                .copied()
                == Some(true)
            {
                return true;
            }
        }
        false
    }

    /// Set the cross-namespace allowlist.
    pub async fn set_cross_namespace_allowlist(&self, allowlist: HashMap<(String, String), bool>) {
        *self.cross_namespace_allowlist.write().await = Some(allowlist);
    }

    /// Add a cross-namespace allowlist rule.
    pub async fn add_cross_namespace_rule(&self, source_ns: &str, target_ns: &str) {
        let mut allowlist = self.cross_namespace_allowlist.write().await;
        if allowlist.is_none() {
            *allowlist = Some(HashMap::new());
        }
        if let Some(ref mut map) = *allowlist {
            map.insert((source_ns.to_string(), target_ns.to_string()), true);
        }
    }

    /// Remove a cross-namespace allowlist rule.
    pub async fn remove_cross_namespace_rule(&self, source_ns: &str, target_ns: &str) {
        let mut allowlist = self.cross_namespace_allowlist.write().await;
        if let Some(ref mut map) = *allowlist {
            map.remove(&(source_ns.to_string(), target_ns.to_string()));
        }
    }

    /// List all cross-namespace allowlist rules.
    pub async fn list_cross_namespace_rules(&self) -> Vec<(String, String)> {
        let allowlist = self.cross_namespace_allowlist.read().await;
        match *allowlist {
            Some(ref map) => map.keys().cloned().collect(),
            None => Vec::new(),
        }
    }

    /// Set the API key validator for an app.
    pub async fn set_api_key_validator(&self, app_id: &str, validator: api_key::ApiKeyValidator) {
        self.api_key_validators
            .write()
            .await
            .insert(app_id.to_string(), validator);
    }

    /// Validate an API key for an app and path.
    pub async fn validate_api_key(&self, app_id: &str, api_key: &str, path: &str) -> bool {
        let validators = self.api_key_validators.read().await;
        if let Some(validator) = validators.get(app_id) {
            validator.validate(api_key, path)
        } else {
            false
        }
    }

    /// Get the gateway config for a route (by app_id).
    pub async fn get_route_config(
        &self,
        app_id: &common::types::AppId,
    ) -> Option<GatewayRouteConfig> {
        self.route_configs.read().await.get(&app_id.0).cloned()
    }

    /// Set the gateway config for a route.
    pub async fn set_route_config(&self, app_id: &str, config: GatewayRouteConfig) {
        self.circuit_breaker
            .configure(app_id, config.circuit_breaker.clone());
        self.route_configs
            .write()
            .await
            .insert(app_id.to_string(), config);
    }

    /// Remove the gateway config for a route.
    pub async fn remove_route_config(&self, app_id: &str) {
        self.circuit_breaker.configure(app_id, None);
        self.route_configs.write().await.remove(app_id);
    }

    /// Authenticate a request using the route-level default auth.
    pub async fn authenticate(
        &self,
        session: &pingora_proxy::Session,
    ) -> Result<oidc::UserIdentity, GatewayError> {
        self.authenticate_with_policy(session, &config::AuthPolicy::Authenticated)
            .await
    }

    /// Authenticate a request with a specific auth policy, automatically enforcing
    /// RFC 8705 §3 `cnf["x5t#S256"]` confirmation against the TLS peer certificate
    /// when the JWT is certificate-bound.
    pub async fn authenticate_with_policy(
        &self,
        session: &pingora_proxy::Session,
        policy: &config::AuthPolicy,
    ) -> Result<oidc::UserIdentity, GatewayError> {
        let peer_x5t_s256 = session
            .digest()
            .and_then(|d| d.ssl_digest.as_ref())
            .and_then(|ssl| ssl.extension.get::<crate::tls::PeerClientCert>())
            .map(crate::tls::PeerClientCert::x5t_s256);
        self.authenticate_header_map_with_policy_and_mtls(
            &session.req_header().headers,
            policy,
            peer_x5t_s256,
        )
        .await
    }

    /// Authenticate request headers with a specific auth policy (without mTLS peer cert).
    /// Certificate-bound JWTs (`cnf.x5t#S256`) fail closed with 401 when no peer cert is bound.
    pub async fn authenticate_header_map_with_policy(
        &self,
        headers: &http::HeaderMap,
        policy: &config::AuthPolicy,
    ) -> Result<oidc::UserIdentity, GatewayError> {
        self.authenticate_header_map_with_policy_and_mtls(headers, policy, None)
            .await
    }

    /// Authenticate request headers with a specific auth policy and optional mTLS
    /// client certificate thumbprint (`x5t#S256`) for RFC 8705 §3 enforcement.
    pub async fn authenticate_header_map_with_policy_and_mtls(
        &self,
        headers: &http::HeaderMap,
        policy: &config::AuthPolicy,
        peer_x5t_s256: Option<&str>,
    ) -> Result<oidc::UserIdentity, GatewayError> {
        // For None policy, return an anonymous identity instead of an error
        if *policy == config::AuthPolicy::None {
            return Ok(oidc::UserIdentity::anonymous());
        }

        let provider = self
            .oidc
            .as_ref()
            .ok_or(GatewayError::Auth("OIDC not configured".to_string()))?;

        let token = headers
            .get("Authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(common::auth::extract_bearer_token)
            .ok_or(GatewayError::Auth(
                "missing Authorization header".to_string(),
            ))?;

        let identity = provider.validate_token(token).await?;
        mtls::verify_jwt_cnf_thumbprint(&identity.raw_claims, peer_x5t_s256)
            .map_err(|err| GatewayError::Auth(err.to_string()))?;
        Ok(identity)
    }

    /// Check if the circuit breaker is open for an app.
    pub fn is_circuit_open(&self, app_id: &common::types::AppId) -> bool {
        self.circuit_breaker.is_circuit_open(&app_id.0)
    }
}

/// Gateway errors returned to the client.
#[derive(Debug)]
pub enum GatewayError {
    Auth(String),
    Oidc(String),
    RateLimit(String),
    CircuitOpen(String),
    Cors(String),
    Internal(String),
}

impl std::fmt::Display for GatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GatewayError::Auth(msg) => write!(f, "authentication error: {msg}"),
            GatewayError::Oidc(msg) => write!(f, "OIDC error: {msg}"),
            GatewayError::RateLimit(msg) => write!(f, "rate limit: {msg}"),
            GatewayError::CircuitOpen(msg) => write!(f, "circuit open: {msg}"),
            GatewayError::Cors(msg) => write!(f, "CORS error: {msg}"),
            GatewayError::Internal(msg) => write!(f, "internal error: {msg}"),
        }
    }
}

impl std::error::Error for GatewayError {}
