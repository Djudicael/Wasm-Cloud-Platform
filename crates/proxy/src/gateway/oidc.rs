use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

use super::GatewayError;

pub use common::types::OidcConfig;

/// Minimum interval between on-demand JWKS refreshes triggered by an unknown `kid`.
const UNKNOWN_KID_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);

/// Maximum response body accepted for OIDC discovery / JWKS documents (256 KiB).
const MAX_OIDC_RESPONSE_BYTES: usize = 256 * 1024;

/// Maximum number of JWK entries cached per provider to bound memory.
const MAX_JWKS_KEYS: usize = 64;

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<T, GatewayError> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(GatewayError::Oidc(format!(
                "{label} response size {len} exceeds maximum {max_bytes} bytes"
            )));
        }
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| GatewayError::Oidc(format!("{label} read failed: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(GatewayError::Oidc(format!(
                "{label} response exceeded maximum {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf)
        .map_err(|e| GatewayError::Oidc(format!("{label} parse failed: {e}")))
}

/// Validate an OIDC discovery or JWKS URL.
///
/// Requires `https://` for all non-loopback hosts so JWKS material cannot be
/// tampered with on the wire; permits `http://` only for loopback hosts
/// (`localhost`, `127.0.0.1`, `::1`) for local development and tests.
fn validate_oidc_url(raw: &str, label: &str) -> Result<reqwest::Url, GatewayError> {
    let url = reqwest::Url::parse(raw)
        .map_err(|e| GatewayError::Oidc(format!("invalid {label} URL: {e}")))?;

    if !url.username().is_empty() || url.password().is_some() {
        return Err(GatewayError::Oidc(format!(
            "{label} URL must not contain embedded credentials"
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| GatewayError::Oidc(format!("{label} URL missing host")))?;

    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let trimmed = host.trim_start_matches('[').trim_end_matches(']');
            let is_loopback = trimmed.eq_ignore_ascii_case("localhost")
                || trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
            if is_loopback {
                Ok(url)
            } else {
                Err(GatewayError::Oidc(format!(
                    "{label} URL must use https:// for non-loopback host '{host}'"
                )))
            }
        }
        scheme => Err(GatewayError::Oidc(format!(
            "{label} URL uses unsupported scheme '{scheme}'"
        ))),
    }
}

/// Cached JWK decoding key paired with its strictly allowed asymmetric algorithms.
/// Prevents algorithm-confusion attacks (e.g. HS256 using an RSA/EC public key).
struct CachedJwk {
    key: jsonwebtoken::DecodingKey,
    allowed_algs: Vec<jsonwebtoken::Algorithm>,
}

/// Cached JWKS with the last fetch time.
struct JwksCache {
    /// Map from key ID (kid) to the decoded public key and allowed algorithms.
    keys: HashMap<String, CachedJwk>,

    /// When the JWKS was last fetched (`None` forces an initial fetch without
    /// subtracting from `Instant::now()`, which would panic on freshly booted
    /// Linux/Firecracker nodes whose monotonic uptime is < 1 hour).
    fetched_at: Option<Instant>,
}

#[derive(serde::Deserialize)]
struct OpenIdConfiguration {
    jwks_uri: String,
}

#[derive(serde::Deserialize)]
struct JsonWebKeySet {
    #[serde(default)]
    keys: Vec<JsonWebKey>,
}

#[derive(serde::Deserialize)]
struct JsonWebKey {
    kid: Option<String>,
    kty: Option<String>,
    #[serde(rename = "use")]
    key_use: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

fn parse_jwk(key: &JsonWebKey) -> Option<(String, CachedJwk)> {
    use jsonwebtoken::{Algorithm, DecodingKey};

    if let Some(use_val) = key.key_use.as_deref() {
        if use_val != "sig" {
            return None;
        }
    }
    let kid = key.kid.as_deref()?.to_string();
    let kty = key.kty.as_deref()?;
    let explicit_alg = match key.alg.as_deref() {
        None => None,
        Some("RS256") => Some(Algorithm::RS256),
        Some("RS384") => Some(Algorithm::RS384),
        Some("RS512") => Some(Algorithm::RS512),
        Some("PS256") => Some(Algorithm::PS256),
        Some("PS384") => Some(Algorithm::PS384),
        Some("PS512") => Some(Algorithm::PS512),
        Some("ES256") => Some(Algorithm::ES256),
        Some("ES384") => Some(Algorithm::ES384),
        Some("EdDSA") => Some(Algorithm::EdDSA),
        // Reject symmetric (HS*) or unknown algorithms fail-closed.
        Some(_) => return None,
    };

    match kty {
        "RSA" => {
            let (n, e) = (key.n.as_deref()?, key.e.as_deref()?);
            let decoding_key = DecodingKey::from_rsa_components(n, e).ok()?;
            let allowed_algs = match explicit_alg {
                Some(
                    alg @ (Algorithm::RS256
                    | Algorithm::RS384
                    | Algorithm::RS512
                    | Algorithm::PS256
                    | Algorithm::PS384
                    | Algorithm::PS512),
                ) => vec![alg],
                Some(_) => return None,
                None => vec![
                    Algorithm::RS256,
                    Algorithm::RS384,
                    Algorithm::RS512,
                    Algorithm::PS256,
                    Algorithm::PS384,
                    Algorithm::PS512,
                ],
            };
            Some((
                kid,
                CachedJwk {
                    key: decoding_key,
                    allowed_algs,
                },
            ))
        }
        "EC" => {
            let (crv, x, y) = (key.crv.as_deref()?, key.x.as_deref()?, key.y.as_deref()?);
            let curve_alg = match crv {
                "P-256" => Algorithm::ES256,
                "P-384" => Algorithm::ES384,
                _ => return None,
            };
            if let Some(alg) = explicit_alg {
                if alg != curve_alg {
                    return None;
                }
            }
            let decoding_key = DecodingKey::from_ec_components(x, y).ok()?;
            Some((
                kid,
                CachedJwk {
                    key: decoding_key,
                    allowed_algs: vec![curve_alg],
                },
            ))
        }
        "OKP" => {
            let (crv, x) = (key.crv.as_deref()?, key.x.as_deref()?);
            if crv != "Ed25519" {
                return None;
            }
            if let Some(alg) = explicit_alg {
                if alg != Algorithm::EdDSA {
                    return None;
                }
            }
            let decoding_key = DecodingKey::from_ed_components(x).ok()?;
            Some((
                kid,
                CachedJwk {
                    key: decoding_key,
                    allowed_algs: vec![Algorithm::EdDSA],
                },
            ))
        }
        _ => None,
    }
}

/// Cached OIDC provider state.
pub struct OidcProvider {
    config: OidcConfig,

    /// The JWKS (JSON Web Key Set) used to verify JWT signatures.
    /// Fetched from the configured `jwks_url` or discovered via
    /// `<issuer_url>/.well-known/openid-configuration` and refreshed periodically.
    jwks: Arc<RwLock<JwksCache>>,

    /// Serializes concurrent JWKS refresh attempts (single-flight).
    refresh_lock: Arc<tokio::sync::Mutex<()>>,

    /// Timestamp of the last on-demand refresh triggered by an unknown `kid`.
    last_unknown_kid_refresh: Arc<Mutex<Option<Instant>>>,

    /// Bounded HTTP client for fetching JWKS and OIDC discovery.
    http_client: reqwest::Client,
}

impl OidcProvider {
    /// Construct an `OidcProvider`, failing closed if a configured `ca_cert`
    /// cannot be read or contains no valid PEM certificates.
    pub fn try_new(config: OidcConfig) -> Result<Self, GatewayError> {
        let mut builder = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none());

        if let Some(ref ca_path) = config.ca_cert {
            use rustls::pki_types::pem::PemObject;
            let pem = std::fs::read(ca_path).map_err(|err| {
                GatewayError::Oidc(format!(
                    "failed to read gateway.oidc.ca_cert '{ca_path}': {err}"
                ))
            })?;
            let mut added = 0usize;
            for cert_der in
                rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_slice()).flatten()
            {
                if let Ok(cert) = reqwest::Certificate::from_der(cert_der.as_ref()) {
                    builder = builder.add_root_certificate(cert);
                    added += 1;
                }
            }
            if added == 0 {
                return Err(GatewayError::Oidc(format!(
                    "gateway.oidc.ca_cert '{ca_path}' contained no valid PEM certificates"
                )));
            }
            tracing::info!(
                ca_cert = %ca_path,
                ca_certs_loaded = added,
                "loaded private CA bundle for OIDC JWKS client"
            );
        }

        let http_client = builder
            .build()
            .map_err(|e| GatewayError::Oidc(format!("failed to build OIDC HTTP client: {e}")))?;

        Ok(OidcProvider {
            config,
            jwks: Arc::new(RwLock::new(JwksCache {
                keys: HashMap::new(),
                fetched_at: None,
            })),
            refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
            last_unknown_kid_refresh: Arc::new(Mutex::new(None)),
            http_client,
        })
    }

    pub fn new(config: OidcConfig) -> Self {
        match Self::try_new(config.clone()) {
            Ok(provider) => provider,
            Err(err) => {
                tracing::error!(error = %err, "OIDC provider initialization error");
                let http_client = reqwest::Client::builder()
                    .connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(15))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .expect("valid fallback OIDC HTTP client");
                OidcProvider {
                    config,
                    jwks: Arc::new(RwLock::new(JwksCache {
                        keys: HashMap::new(),
                        fetched_at: None,
                    })),
                    refresh_lock: Arc::new(tokio::sync::Mutex::new(())),
                    last_unknown_kid_refresh: Arc::new(Mutex::new(None)),
                    http_client,
                }
            }
        }
    }

    /// Start the background JWKS refresh loop.
    pub fn start_refresh_loop(self: Arc<Self>) {
        let provider = self.clone();
        tokio::spawn(async move {
            let mut interval =
                tokio::time::interval(Duration::from_secs(provider.config.jwks_refresh_secs));
            loop {
                interval.tick().await;
                if let Err(e) = provider.refresh_jwks().await {
                    tracing::error!(error = %e, "failed to refresh JWKS");
                }
            }
        });
    }

    async fn discover_jwks_uri(&self) -> Result<String, GatewayError> {
        if let Some(jwks_url) = self.config.jwks_url.as_deref() {
            let validated = validate_oidc_url(jwks_url, "OIDC jwks_url")?;
            return Ok(validated.to_string());
        }

        validate_oidc_url(&self.config.issuer_url, "OIDC issuer_url")?;
        let discovery_url = format!(
            "{}/.well-known/openid-configuration",
            self.config.issuer_url.trim_end_matches('/')
        );
        let resp = self
            .http_client
            .get(&discovery_url)
            .send()
            .await
            .map_err(|e| GatewayError::Oidc(format!("OIDC discovery fetch failed: {e}")))?;
        let resp = resp.error_for_status().map_err(|e| {
            GatewayError::Oidc(format!("OIDC discovery returned error status: {e}"))
        })?;
        let discovery: OpenIdConfiguration =
            read_bounded_json(resp, MAX_OIDC_RESPONSE_BYTES, "OIDC discovery").await?;
        let validated_jwks = validate_oidc_url(&discovery.jwks_uri, "discovered jwks_uri")?;
        Ok(validated_jwks.to_string())
    }

    async fn refresh_jwks_locked(&self) -> Result<(), GatewayError> {
        let jwks_url = self.discover_jwks_uri().await?;

        let resp = self
            .http_client
            .get(&jwks_url)
            .send()
            .await
            .map_err(|e| GatewayError::Oidc(format!("JWKS fetch failed: {e}")))?;
        let resp = resp
            .error_for_status()
            .map_err(|e| GatewayError::Oidc(format!("JWKS returned error status: {e}")))?;

        let jwks: JsonWebKeySet = read_bounded_json(resp, MAX_OIDC_RESPONSE_BYTES, "JWKS").await?;

        let mut keys = HashMap::new();
        for key in jwks.keys.into_iter().take(MAX_JWKS_KEYS) {
            if let Some((kid, cached)) = parse_jwk(&key) {
                keys.insert(kid, cached);
            }
        }

        let mut cache = self.jwks.write().await;
        let key_count = keys.len();
        cache.keys = keys;
        cache.fetched_at = Some(Instant::now());
        tracing::info!(key_count, "JWKS refreshed from OIDC provider");

        Ok(())
    }

    /// Fetch the JWKS from the OIDC provider (serialized single-flight).
    pub async fn refresh_jwks(&self) -> Result<(), GatewayError> {
        let _guard = self.refresh_lock.lock().await;
        self.refresh_jwks_locked().await
    }

    fn is_cache_stale(&self, cache: &JwksCache) -> bool {
        match cache.fetched_at {
            None => true,
            Some(fetched_at) => fetched_at.elapsed().as_secs() > self.config.jwks_refresh_secs * 2,
        }
    }

    /// Refresh stale JWKS single-flight, falling back to existing cached keys on
    /// transient upstream errors so valid tokens keep working during brief IdP blips.
    async fn refresh_if_stale(&self) -> Result<(), GatewayError> {
        let _guard = self.refresh_lock.lock().await;
        let (stale, has_keys) = {
            let cache = self.jwks.read().await;
            (self.is_cache_stale(&cache), !cache.keys.is_empty())
        };
        if !stale {
            return Ok(());
        }
        if let Err(err) = self.refresh_jwks_locked().await {
            if has_keys {
                tracing::warn!(error = %err, "JWKS refresh failed; continuing with stale cached keys");
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    /// Trigger a rate-limited single-flight refresh when an unknown `kid` is seen
    /// (supports immediate key rotation without opening a DoS amplification vector).
    async fn maybe_refresh_for_unknown_kid(&self, kid: &str) {
        let _guard = self.refresh_lock.lock().await;
        {
            let cache = self.jwks.read().await;
            if cache.keys.contains_key(kid) {
                return;
            }
        }
        let allow_refresh = {
            let mut last = self.last_unknown_kid_refresh.lock().unwrap();
            let now = Instant::now();
            if last
                .as_ref()
                .is_some_and(|t| now.duration_since(*t) < UNKNOWN_KID_REFRESH_COOLDOWN)
            {
                false
            } else {
                *last = Some(now);
                true
            }
        };
        if allow_refresh {
            if let Err(err) = self.refresh_jwks_locked().await {
                tracing::warn!(kid, error = %err, "on-demand JWKS refresh for unknown kid failed");
            }
        }
    }

    /// Validate a JWT token and extract the user identity.
    pub async fn validate_token(&self, token: &str) -> Result<UserIdentity, GatewayError> {
        let header = jsonwebtoken::decode_header(token)
            .map_err(|e| GatewayError::Auth(format!("invalid JWT header: {e}")))?;
        // RFC 9068 / OIDC Back-Channel Logout §2.4: explicitly reject logout
        // and security-event tokens so they can never be accepted as bearer credentials.
        if let Some(ref typ) = header.typ {
            let normalized = typ.trim().to_ascii_lowercase();
            let subtype = normalized
                .strip_prefix("application/")
                .unwrap_or(normalized.as_str());
            if matches!(subtype, "logout+jwt" | "secevent+jwt") {
                return Err(GatewayError::Auth(format!(
                    "rejected disallowed JWT typ '{typ}'"
                )));
            }
        }
        let kid = header
            .kid
            .ok_or_else(|| GatewayError::Auth("JWT missing kid header".to_string()))?;

        let (stale, has_kid) = {
            let cache = self.jwks.read().await;
            (self.is_cache_stale(&cache), cache.keys.contains_key(&kid))
        };

        if stale {
            self.refresh_if_stale().await?;
        } else if !has_kid {
            self.maybe_refresh_for_unknown_kid(&kid).await;
        }

        let cache = self.jwks.read().await;
        self.validate_with_cache(token, header.alg, kid, &cache)
            .await
    }

    async fn validate_with_cache(
        &self,
        token: &str,
        alg: jsonwebtoken::Algorithm,
        kid: String,
        cache: &JwksCache,
    ) -> Result<UserIdentity, GatewayError> {
        let cached_key = cache
            .keys
            .get(&kid)
            .ok_or_else(|| GatewayError::Auth(format!("unknown key ID: {}", kid)))?;

        if !cached_key.allowed_algs.contains(&alg) {
            return Err(GatewayError::Auth(format!(
                "JWT algorithm {alg:?} not permitted for key ID '{kid}'"
            )));
        }

        let mut validation = jsonwebtoken::Validation::new(alg);
        validation.set_audience(&[&self.config.audience]);
        validation.set_issuer(&[&self.config.issuer_url]);
        validation.leeway = self.config.clock_skew_secs;
        validation.validate_nbf = true;

        let token_data =
            jsonwebtoken::decode::<serde_json::Value>(token, &cached_key.key, &validation)
                .map_err(|e| GatewayError::Auth(format!("JWT validation failed: {e}")))?;

        let claims = &token_data.claims;
        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| GatewayError::Auth("JWT missing non-empty sub claim".to_string()))?
            .to_string();

        let email = claims
            .get("email")
            .and_then(|v| v.as_str())
            .map(String::from);

        let realm_roles = claims
            .get("realm_access")
            .and_then(|ra| ra.get("roles"))
            .and_then(|r| r.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let client_roles = claims
            .get("resource_access")
            .and_then(|ra| ra.as_object())
            .map(|obj| {
                obj.iter()
                    .flat_map(|(client_id, client_val)| {
                        client_val
                            .get("roles")
                            .and_then(|r| r.as_array())
                            .map(|arr| {
                                arr.iter()
                                    .filter_map(|v| v.as_str().map(String::from))
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default()
                            .into_iter()
                            .map(move |role| format!("{}:{}", client_id, role))
                    })
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();

        let all_roles: Vec<String> = realm_roles.into_iter().chain(client_roles).collect();

        Ok(UserIdentity {
            sub,
            email,
            roles: all_roles,
            raw_claims: token_data.claims.clone(),
        })
    }
}

impl OidcProvider {
    /// Inject an RSA JWKS key directly into the cache (test helper).
    pub async fn inject_jwks_key(&self, kid: String, key: jsonwebtoken::DecodingKey) {
        self.inject_jwks_key_with_algs(kid, key, vec![jsonwebtoken::Algorithm::RS256])
            .await;
    }

    /// Inject a JWKS key with explicit allowed asymmetric algorithms into the cache.
    pub async fn inject_jwks_key_with_algs(
        &self,
        kid: String,
        key: jsonwebtoken::DecodingKey,
        allowed_algs: Vec<jsonwebtoken::Algorithm>,
    ) {
        let mut cache = self.jwks.write().await;
        cache.keys.insert(kid, CachedJwk { key, allowed_algs });
        cache.fetched_at = Some(Instant::now());
    }

    /// Set the cache fetch time (test helper).
    pub async fn set_cache_fetched_at(&self, instant: Instant) {
        let mut cache = self.jwks.write().await;
        cache.fetched_at = Some(instant);
    }
}

/// Extracted user identity from a validated JWT.
#[derive(Debug, Clone)]
pub struct UserIdentity {
    /// Subject — unique user identifier (Keycloak user ID).
    pub sub: String,

    /// Email (if present in token).
    pub email: Option<String>,

    /// All roles (realm + client-scoped).
    pub roles: Vec<String>,

    /// Raw JWT claims for custom extraction.
    pub raw_claims: serde_json::Value,
}

impl UserIdentity {
    /// Create an anonymous identity for routes with `AuthPolicy::None`.
    ///
    /// This allows downstream code to always work with a `UserIdentity`
    /// even when no authentication is required, avoiding `Option` checks.
    pub fn anonymous() -> Self {
        UserIdentity {
            sub: "anonymous".to_string(),
            email: None,
            roles: vec![],
            raw_claims: serde_json::json!({}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{extract::State, routing::get, Json, Router};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpListener;

    #[test]
    fn test_oidc_config_defaults() {
        let config = OidcConfig {
            issuer_url: "https://keycloak.example.com/realms/test".to_string(),
            audience: "my-app".to_string(),
            jwks_url: None,
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        };
        assert_eq!(config.jwks_refresh_secs, 3600);
        assert_eq!(config.clock_skew_secs, 30);
    }

    #[test]
    fn test_oidc_config_serialization() {
        let config = OidcConfig {
            issuer_url: "https://keycloak.example.com/realms/test".to_string(),
            audience: "my-app".to_string(),
            jwks_url: Some("https://keycloak.internal/jwks".to_string()),
            ca_cert: None,
            jwks_refresh_secs: 1800,
            clock_skew_secs: 60,
        };
        let json = serde_json::to_string(&config).unwrap();
        assert!(json.contains("https://keycloak.example.com/realms/test"));
        assert!(json.contains("my-app"));
        assert!(json.contains("https://keycloak.internal/jwks"));

        let decoded: OidcConfig = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded.jwks_refresh_secs, 1800);
        assert_eq!(decoded.clock_skew_secs, 60);
        assert_eq!(
            decoded.jwks_url.as_deref(),
            Some("https://keycloak.internal/jwks")
        );
    }

    #[test]
    fn test_oidc_config_without_jwks_override_is_backward_compatible() {
        let decoded: OidcConfig = serde_json::from_value(serde_json::json!({
            "issuer_url": "https://issuer.example",
            "audience": "my-app"
        }))
        .unwrap();

        assert_eq!(decoded.jwks_url, None);
        assert_eq!(decoded.jwks_refresh_secs, 3600);
        assert_eq!(decoded.clock_skew_secs, 30);
    }

    #[test]
    fn validate_oidc_url_rejects_plaintext_non_loopback_and_credentials() {
        assert!(validate_oidc_url("https://idp.example.com/jwks", "jwks").is_ok());
        assert!(validate_oidc_url("http://127.0.0.1:8080/jwks", "jwks").is_ok());
        assert!(validate_oidc_url("http://localhost:8080/jwks", "jwks").is_ok());
        assert!(validate_oidc_url("http://idp.example.com/jwks", "jwks").is_err());
        assert!(validate_oidc_url("https://user:pass@idp.example.com/jwks", "jwks").is_err());
        assert!(validate_oidc_url("file:///etc/passwd", "jwks").is_err());
    }

    #[tokio::test]
    async fn test_refresh_jwks_uses_discovered_jwks_uri() {
        #[derive(Clone)]
        struct TestState {
            discovery_hits: Arc<AtomicUsize>,
            jwks_hits: Arc<AtomicUsize>,
        }

        let state = TestState {
            discovery_hits: Arc::new(AtomicUsize::new(0)),
            jwks_hits: Arc::new(AtomicUsize::new(0)),
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{}", addr);
        let discovery_url = format!("{}/issuer/.well-known/openid-configuration", base_url);
        let jwks_url = format!("{}/custom/jwks.json", base_url);

        let app = Router::new()
            .route(
                "/issuer/.well-known/openid-configuration",
                get({
                    let jwks_url = jwks_url.clone();
                    move |State(state): State<TestState>| {
                        let jwks_url = jwks_url.clone();
                        async move {
                            state.discovery_hits.fetch_add(1, Ordering::SeqCst);
                            Json(serde_json::json!({ "jwks_uri": jwks_url }))
                        }
                    }
                }),
            )
            .route(
                "/custom/jwks.json",
                get(|State(state): State<TestState>| async move {
                    state.jwks_hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({
                        "keys": [{
                            "kid": "test-key",
                            "kty": "RSA",
                            "n": "sXchK4A8mZLrN8qQxY2d9jN0l2dYxwL1J2m2fH5eP7hM4vK6aR8uQw3cT1bN6pF4zRj8hP7kY2mL1sQ9dV3xZ5cW7bN4pR8tQ6mH2kL9vD3xC5bF7nP1qR4tV6wX8yZ0aB2cD4eF6gH8jK0mN2pQ4rS6tU8vW0xY2zA4bC6dE8fG0hJ2kL4mN6pQ8rS0tU2vW4xY6z",
                            "e": "AQAB"
                        }]
                    }))
                }),
            )
            .with_state(state.clone());

        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = OidcProvider::new(OidcConfig {
            issuer_url: format!("{}/issuer", base_url),
            audience: "my-app".to_string(),
            jwks_url: None,
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        });

        provider.refresh_jwks().await.unwrap();

        let cache = provider.jwks.read().await;
        assert!(
            cache
                .fetched_at
                .expect("fetched_at set")
                .elapsed()
                .as_secs()
                < 5
        );
        drop(cache);
        assert_eq!(state.discovery_hits.load(Ordering::SeqCst), 1);
        assert_eq!(state.jwks_hits.load(Ordering::SeqCst), 1);
        assert_ne!(
            discovery_url.replace(
                "/.well-known/openid-configuration",
                "/protocol/openid-connect/certs"
            ),
            jwks_url
        );

        server.abort();
    }

    #[tokio::test]
    async fn test_refresh_jwks_uses_private_override_without_discovery() {
        #[derive(Clone)]
        struct TestState {
            discovery_hits: Arc<AtomicUsize>,
            jwks_hits: Arc<AtomicUsize>,
        }

        let state = TestState {
            discovery_hits: Arc::new(AtomicUsize::new(0)),
            jwks_hits: Arc::new(AtomicUsize::new(0)),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let app = Router::new()
            .route(
                "/issuer/.well-known/openid-configuration",
                get(|State(state): State<TestState>| async move {
                    state.discovery_hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "jwks_uri": "http://invalid.test/jwks" }))
                }),
            )
            .route(
                "/private/jwks",
                get(|State(state): State<TestState>| async move {
                    state.jwks_hits.fetch_add(1, Ordering::SeqCst);
                    Json(serde_json::json!({ "keys": [] }))
                }),
            )
            .with_state(state.clone());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let provider = OidcProvider::new(OidcConfig {
            issuer_url: format!("{base_url}/issuer"),
            audience: "my-app".to_string(),
            jwks_url: Some(format!("{base_url}/private/jwks")),
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        });
        provider.refresh_jwks().await.unwrap();

        assert_eq!(state.discovery_hits.load(Ordering::SeqCst), 0);
        assert_eq!(state.jwks_hits.load(Ordering::SeqCst), 1);
        server.abort();
    }

    #[tokio::test]
    async fn jwks_supports_es256_and_eddsa_and_rejects_algorithm_confusion() {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{
            EcdsaKeyPair, Ed25519KeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING,
        };
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;

        let rng = SystemRandom::new();
        let ec_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let ec_kp =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, ec_pkcs8.as_ref()).unwrap();
        let ec_pub = ec_kp.public_key().as_ref();
        assert_eq!(ec_pub.len(), 65); // 0x04 || X(32) || Y(32)
        let ec_x = URL_SAFE_NO_PAD.encode(&ec_pub[1..33]);
        let ec_y = URL_SAFE_NO_PAD.encode(&ec_pub[33..65]);

        let ed_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let ed_kp = Ed25519KeyPair::from_pkcs8(ed_pkcs8.as_ref()).unwrap();
        let ed_x = URL_SAFE_NO_PAD.encode(ed_kp.public_key().as_ref());

        let jwks_doc = serde_json::json!({
            "keys": [
                { "kid": "ec-1", "kty": "EC", "use": "sig", "alg": "ES256", "crv": "P-256", "x": ec_x, "y": ec_y },
                { "kid": "ed-1", "kty": "OKP", "use": "sig", "alg": "EdDSA", "crv": "Ed25519", "x": ed_x },
                { "kid": "hs-bad", "kty": "oct", "use": "sig", "alg": "HS256", "k": "c2VjcmV0" }
            ]
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let jwks_clone = jwks_doc.clone();
        let app = Router::new().route("/jwks", get(move || async move { Json(jwks_clone) }));
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let issuer = "https://oidc-hub.example";
        let provider = OidcProvider::new(OidcConfig {
            issuer_url: issuer.to_string(),
            audience: "sm-api".to_string(),
            jwks_url: Some(format!("http://{addr}/jwks")),
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        });
        provider.refresh_jwks().await.unwrap();

        let exp = (jiff::Timestamp::now().as_second() + 600) as u64;
        let claims = serde_json::json!({
            "iss": issuer,
            "aud": "sm-api",
            "sub": "spiffe://cluster.local/ns/agents/app/worker:v4",
            "exp": exp,
        });

        // 1. ES256 token validates cleanly against EC P-256 JWK.
        let mut ec_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256);
        ec_header.kid = Some("ec-1".into());
        let ec_jwt = jsonwebtoken::encode(
            &ec_header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ec_der(ec_pkcs8.as_ref()),
        )
        .unwrap();
        let ec_id = provider.validate_token(&ec_jwt).await.unwrap();
        assert_eq!(ec_id.sub, "spiffe://cluster.local/ns/agents/app/worker:v4");

        // 2. EdDSA token validates cleanly against OKP Ed25519 JWK.
        let mut ed_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        ed_header.kid = Some("ed-1".into());
        let ed_jwt = jsonwebtoken::encode(
            &ed_header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(ed_pkcs8.as_ref()),
        )
        .unwrap();
        let ed_id = provider.validate_token(&ed_jwt).await.unwrap();
        assert_eq!(ed_id.sub, "spiffe://cluster.local/ns/agents/app/worker:v4");

        // 3. Symmetric HS256 key in JWKS is ignored (rejected).
        let mut hs_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        hs_header.kid = Some("hs-bad".into());
        let hs_jwt = jsonwebtoken::encode(
            &hs_header,
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"secret").unwrap(),
        )
        .unwrap();
        assert!(provider.validate_token(&hs_jwt).await.is_err());

        // 4. Algorithm confusion: HS256 token referencing an EC kid is rejected.
        let mut conf_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        conf_header.kid = Some("ec-1".into());
        let conf_jwt = jsonwebtoken::encode(
            &conf_header,
            &claims,
            &jsonwebtoken::EncodingKey::from_secret(b"anything").unwrap(),
        )
        .unwrap();
        assert!(provider.validate_token(&conf_jwt).await.is_err());

        // 5. OIDC Back-Channel Logout token (`typ: logout+jwt`) is rejected even with valid signature.
        let mut logout_header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        logout_header.kid = Some("ed-1".into());
        logout_header.typ = Some("logout+jwt".into());
        let logout_jwt = jsonwebtoken::encode(
            &logout_header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(ed_pkcs8.as_ref()),
        )
        .unwrap();
        assert!(provider.validate_token(&logout_jwt).await.is_err());

        server.abort();
    }

    #[tokio::test]
    async fn oidc_provider_trusts_private_ca_cert_for_https_jwks_and_rejects_without_it() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pki = crate::tls::tests::issue_test_localhost_pki();
        let ca_path = std::env::temp_dir().join(format!(
            "wasm-cloud-oidc-ca-{}-{}.pem",
            std::process::id(),
            rand::random::<u64>()
        ));
        std::fs::write(&ca_path, &pki.ca_pem).unwrap();

        let provider_crypto = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = rustls::ServerConfig::builder_with_provider(provider_crypto)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(pki.server_cert_der)],
                rustls::pki_types::PrivateKeyDer::Pkcs8(
                    rustls::pki_types::PrivatePkcs8KeyDer::from(pki.server_key_pkcs8),
                ),
            )
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((stream, _)) = listener.accept().await {
                    let acceptor = acceptor.clone();
                    tokio::spawn(async move {
                        if let Ok(mut tls) = acceptor.accept(stream).await {
                            let mut buf = [0u8; 1024];
                            let _ = tls.read(&mut buf).await;
                            let body = r#"{"keys":[]}"#;
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    });
                }
            }
        });

        let jwks_url = format!("https://localhost:{}/jwks", addr.port());

        // Without ca_cert, private-CA HTTPS JWKS fetch MUST fail TLS verification.
        let untrusted_provider = OidcProvider::new(OidcConfig {
            issuer_url: "https://localhost".to_string(),
            audience: "sm-api".to_string(),
            jwks_url: Some(jwks_url.clone()),
            ca_cert: None,
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        });
        assert!(
            untrusted_provider.refresh_jwks().await.is_err(),
            "HTTPS JWKS signed by untrusted private CA must fail without ca_cert"
        );

        // With ca_cert configured, private-CA HTTPS JWKS fetch succeeds cleanly.
        let trusted_provider = OidcProvider::new(OidcConfig {
            issuer_url: "https://localhost".to_string(),
            audience: "sm-api".to_string(),
            jwks_url: Some(jwks_url),
            ca_cert: Some(ca_path.to_str().unwrap().to_string()),
            jwks_refresh_secs: 3600,
            clock_skew_secs: 30,
        });
        trusted_provider.refresh_jwks().await.expect(
            "HTTPS JWKS fetch must succeed when gateway.oidc.ca_cert trusts the private CA",
        );

        let _ = std::fs::remove_file(&ca_path);
        server.abort();
    }
}
