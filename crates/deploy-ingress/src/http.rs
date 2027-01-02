use crate::{
    app::{
        AppState, ArtifactReferencePolicy, ACTIVE_NODE_WAIT_TIMEOUT_SECS,
        ARTIFACT_CREDENTIALS_APP_ID, CLUSTER_NODE_STALE_AFTER_SECS,
    },
    audit::write_audit,
    crypto::{decrypt_credential_value, encrypt_credential_value},
    ha::publish_artifact_replication,
    signature::{prevalidate_signature_policy, verify_artifact_signature},
};
use axum::{
    extract::{Path as AxumPath, State},
    http::{HeaderMap, Method, StatusCode},
    middleware::Next,
    response::{IntoResponse, Response},
    routing::{get, post, put},
    Json, Router,
};
use common::{
    auth::Permission,
    deploy::{
        ArtifactCredentialSetRequest, ArtifactCredentialSetResponse, DeployIntentRequest,
        DeployIntentResponse,
    },
    error::PlatformError,
    types::AppId,
};
use messaging::events::Event;
use node::handlers::{ingest_remote_artifact, oci_reference_is_digest_pinned};
use secrets::SecretProvider;
use storage::Store;

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/deploy/intent", post(deploy_intent))
        .route("/deploy/artifact-credentials", put(set_artifact_credential))
        .route(
            "/artifacts/{sha256}/verification",
            get(get_artifact_verification),
        )
        .with_state(state.clone())
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            auth_middleware,
        ))
        .layer(axum::extract::DefaultBodyLimit::max(256 * 1024))
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let leader_state = state.leader_state.read().await.clone();
    let mut active_target_nodes = state
        .store
        .list_cluster_nodes()
        .unwrap_or_default()
        .into_iter()
        .filter(|node| !node.is_stale(CLUSTER_NODE_STALE_AFTER_SECS))
        .map(|node| node.node_id)
        .filter(|node_id| node_id != &state.ingress_id)
        .collect::<Vec<_>>();
    active_target_nodes.sort();
    Json(serde_json::json!({
        "status": "ok",
        "ingress_id": state.ingress_id,
        "ha_enabled": state.ha_enabled,
        "is_leader": leader_state.is_leader,
        "leader_ingress_id": leader_state.leader_ingress_id,
        "leader_artifact_server_url": leader_state.leader_artifact_server_url,
        "active_target_nodes": active_target_nodes,
    }))
}

async fn get_artifact_verification(
    State(state): State<AppState>,
    AxumPath(sha256): AxumPath<String>,
) -> impl IntoResponse {
    match state.store.load_artifact_verification(&sha256) {
        Ok(Some(record)) => (StatusCode::OK, Json(serde_json::to_value(record).unwrap())),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({
                "error": "artifact_verification_not_found",
                "message": format!("no verification record found for artifact {}", sha256),
            })),
        ),
        Err(err) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "artifact_verification_lookup_failed",
                "message": err.to_string(),
            })),
        ),
    }
}

async fn auth_middleware(
    State(state): State<AppState>,
    headers: HeaderMap,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    if request.uri().path() == "/health" {
        return next.run(request).await;
    }

    // Bounded global auth-failure window to throttle brute-force token guessing.
    static AUTH_FAIL_WINDOW: std::sync::OnceLock<std::sync::Mutex<(std::time::Instant, u32)>> =
        std::sync::OnceLock::new();
    const MAX_AUTH_FAILURES_PER_MINUTE: u32 = 60;

    let auth = state.auth.read().await;
    let auth_header = headers.get("authorization").and_then(|v| v.to_str().ok());
    let result = auth.authenticate(auth_header);
    let required = if request.method() == Method::GET {
        Permission::Read
    } else {
        Permission::Write
    };
    if result.permission < required {
        let throttled = {
            let window = AUTH_FAIL_WINDOW
                .get_or_init(|| std::sync::Mutex::new((std::time::Instant::now(), 0)));
            if let Ok(mut guard) = window.lock() {
                if guard.0.elapsed() >= std::time::Duration::from_secs(60) {
                    *guard = (std::time::Instant::now(), 1);
                    false
                } else {
                    guard.1 = guard.1.saturating_add(1);
                    guard.1 > MAX_AUTH_FAILURES_PER_MINUTE
                }
            } else {
                false
            }
        };
        let status = if throttled {
            StatusCode::TOO_MANY_REQUESTS
        } else if result.permission == Permission::None {
            StatusCode::UNAUTHORIZED
        } else {
            StatusCode::FORBIDDEN
        };
        write_audit(
            &state.audit_path,
            &serde_json::json!({
                "timestamp": jiff::Timestamp::now().to_string(),
                "ingress_id": state.ingress_id,
                "event": "auth_rejected",
                "method": request.method().as_str(),
                "path": request.uri().path(),
                "status": status.as_u16(),
                "throttled": throttled,
            }),
        );
        return (
            status,
            Json(serde_json::json!({
                "error": if throttled {
                    "rate_limit_exceeded"
                } else if result.permission == Permission::None {
                    "unauthorized"
                } else {
                    "forbidden"
                },
            })),
        )
            .into_response();
    }

    if request.method() != Method::GET
        && state.ha_enabled
        && !state.leader_state.read().await.is_leader
    {
        let leader = state.leader_state.read().await.clone();
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "error": "deploy_ingress_not_leader",
                "leader_ingress_id": leader.leader_ingress_id,
                "leader_artifact_server_url": leader.leader_artifact_server_url,
            })),
        )
            .into_response();
    }

    next.run(request).await
}

fn validate_credential_key(key: &str) -> Result<&str, &'static str> {
    let trimmed = key.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err("credential key must be between 1 and 128 characters");
    }
    if trimmed.contains("..") {
        return Err("credential key must not contain '..'");
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err("credential key may only contain ASCII letters, digits, '.', '_', and '-'");
    }
    Ok(trimmed)
}

fn validate_route_host(host: &str) -> Result<(), &'static str> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err("route host must be between 1 and 253 characters");
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.contains('?')
        || trimmed.contains('#')
        || trimmed.contains('@')
        || trimmed.contains('*')
        || trimmed.bytes().any(|b| b.is_ascii_whitespace())
    {
        return Err("route host must be a bare hostname without scheme, path, port, or wildcards");
    }
    // Reject port suffix unless valid IPv4/hostname; RFC 1123 hostnames have no ':'
    if trimmed.contains(':') {
        return Err("route host must not contain ':'");
    }
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err("route host contains an invalid DNS label length");
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err("route host DNS labels cannot start or end with '-'");
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err("route host contains invalid characters");
        }
    }
    Ok(())
}

async fn set_artifact_credential(
    State(state): State<AppState>,
    Json(request): Json<ArtifactCredentialSetRequest>,
) -> impl IntoResponse {
    let key = match validate_credential_key(&request.key) {
        Ok(k) => k,
        Err(msg) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": msg })),
            );
        }
    };

    let app_id = AppId(ARTIFACT_CREDENTIALS_APP_ID.to_string());
    let encrypted = match encrypt_credential_value(state.credential_kek_bytes, &request.value) {
        Ok(value) => value,
        Err(err) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "credential_encrypt_failed",
                    "message": err.to_string(),
                })),
            )
        }
    };
    if let Err(err) = state
        .credential_kv
        .put(key, encrypted.into_bytes().into())
        .await
    {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "error": "credential_store_failed",
                "message": err.to_string(),
            })),
        );
    }
    match state
        .secret_provider
        .set(&app_id, key, &request.value)
        .await
    {
        Ok(()) => {
            write_audit(
                &state.audit_path,
                &serde_json::json!({
                    "timestamp": jiff::Timestamp::now().to_string(),
                    "ingress_id": state.ingress_id,
                    "event": "artifact_credential_set",
                    "key": key,
                }),
            );
            (
                StatusCode::OK,
                Json(
                    serde_json::to_value(ArtifactCredentialSetResponse {
                        key: key.to_string(),
                    })
                    .unwrap(),
                ),
            )
        }
        Err(err) => {
            // Keep KV and local secret store consistent if local persistence fails.
            let _ = state.credential_kv.delete(key).await;
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "error": "credential_store_failed",
                    "message": err.to_string(),
                })),
            )
        }
    }
}

async fn deploy_intent(
    State(state): State<AppState>,
    Json(request): Json<DeployIntentRequest>,
) -> impl IntoResponse {
    let audit_app_id = request.app_id.0.clone();
    let audit_artifact_reference = request.artifact.reference.clone();
    let audit_artifact_url = request.artifact.url.clone();
    let audit_artifact_sha256 = request.artifact.sha256.clone();
    match process_deploy_intent(&state, request).await {
        Ok(response) => (
            StatusCode::ACCEPTED,
            Json(serde_json::to_value(response).unwrap()),
        ),
        Err(err) => {
            write_audit(
                &state.audit_path,
                &serde_json::json!({
                    "timestamp": jiff::Timestamp::now().to_string(),
                    "ingress_id": state.ingress_id,
                    "event": "deploy_intent_rejected",
                    "app_id": audit_app_id,
                    "artifact_source_reference": audit_artifact_reference,
                    "artifact_source_url": audit_artifact_url,
                    "artifact_sha256": audit_artifact_sha256,
                    "message": err.to_string(),
                }),
            );
            let status = match &err {
                PlatformError::ConfigValidation(_) => StatusCode::BAD_REQUEST,
                PlatformError::Security(_) => StatusCode::FORBIDDEN,
                PlatformError::External { .. } => StatusCode::BAD_GATEWAY,
                PlatformError::Storage { .. }
                | PlatformError::Internal(_)
                | PlatformError::Io { .. } => StatusCode::INTERNAL_SERVER_ERROR,
                _ => StatusCode::BAD_REQUEST,
            };
            (
                status,
                Json(serde_json::json!({
                    "error": "deploy_intent_failed",
                    "message": err.to_string(),
                })),
            )
        }
    }
}

async fn process_deploy_intent(
    state: &AppState,
    request: DeployIntentRequest,
) -> Result<DeployIntentResponse, PlatformError> {
    validate_deploy_intent_request(&state.artifact_reference_policy, &request)?;
    validate_route_ownership(&state.store, &request)?;

    // Reject missing signatures, untrusted keys, or disallowed claims BEFORE
    // fetching or persisting any remote artifact bytes.
    prevalidate_signature_policy(
        &state.signature_policy,
        &request.artifact,
        Some(request.app_id.namespace()),
    )?;
    if !request.artifact.sha256.trim().is_empty() {
        verify_artifact_signature(
            &state.signature_policy,
            request.artifact.sha256.trim(),
            &request.artifact,
            Some(request.app_id.namespace()),
        )?;
    }

    ensure_local_artifact_credential(state, request.artifact.credential_ref.as_deref()).await?;
    let target_node_ids = wait_for_active_cluster_target_nodes(
        &state.store,
        &state.ingress_id,
        CLUSTER_NODE_STALE_AFTER_SECS,
    )
    .await?;

    // Deploy ingress normalizes remote fetch, verification, and internal distribution so
    // CI only submits an intent while the platform owns the actual artifact movement.
    let ingress = ingest_remote_artifact(
        &state.store,
        state.secret_provider.as_ref(),
        &state.artifact_server_url,
        &state.artifact_transfer_authority,
        &state.ingress_id,
        CLUSTER_NODE_STALE_AFTER_SECS,
        request.artifact.clone(),
    )
    .await?;
    let verification = match verify_artifact_signature(
        &state.signature_policy,
        &ingress.expected_hash,
        &request.artifact,
        Some(request.app_id.namespace()),
    ) {
        Ok(record) => record,
        Err(err) => {
            // Never leave an unverified artifact persisted/servable when an OCI
            // deploy fails post-fetch signature verification.
            if state
                .store
                .load_artifact_verification(&ingress.expected_hash)
                .ok()
                .flatten()
                .is_none()
            {
                let _ = state.store.delete_raw_wasm(&ingress.expected_hash);
            }
            return Err(err);
        }
    };
    state
        .store
        .save_artifact_verification(&ingress.expected_hash, &verification)?;
    let artifact_transfer_manifests = target_node_ids
        .into_iter()
        .map(
            |audience_node_id| common::artifact_transfer::ArtifactManifestAudienceBinding {
                artifact_transfer_manifest: state
                    .artifact_transfer_authority
                    .issue_read_manifest_for_audience(&ingress.expected_hash, &audience_node_id),
                audience_node_id,
            },
        )
        .collect::<Vec<_>>();
    publish_artifact_replication(state, &ingress).await?;

    state
        .bus
        .publish(&Event::DeployApp {
            app_id: request.app_id.clone(),
            config: request.config.clone(),
            artifact_url: ingress.artifact_url.clone(),
            artifact_transfer_manifests: artifact_transfer_manifests.clone(),
            expected_hash: Some(ingress.expected_hash.clone()),
            size_bytes: ingress.size_bytes,
        })
        .await?;

    let gateway_config_published = if let Some(gateway_config) = request.gateway_config.clone() {
        state
            .bus
            .publish(&Event::GatewayConfigUpdate {
                app_id: request.app_id.clone(),
                config: gateway_config,
            })
            .await?;
        true
    } else {
        false
    };

    for route in &request.routes {
        state.store.save_route(route)?;
        state
            .bus
            .publish(&Event::RouteAdd {
                route: route.clone(),
            })
            .await?;
    }

    if !request.api_keys.is_empty() {
        state
            .store
            .save_api_keys(&request.app_id.0, &request.api_keys)?;
        state
            .bus
            .publish(&Event::ApiKeysUpdate {
                app_id: request.app_id.clone(),
                keys: request.api_keys.clone(),
            })
            .await?;
    }

    write_audit(
        &state.audit_path,
        &serde_json::json!({
            "timestamp": jiff::Timestamp::now().to_string(),
            "ingress_id": state.ingress_id,
            "event": "deploy_intent_accepted",
            "app_id": request.app_id.0,
            "artifact_url": ingress.artifact_url,
            "expected_hash": ingress.expected_hash,
            "size_bytes": ingress.size_bytes,
            "artifact_verification": verification,
            "gateway_config_published": gateway_config_published,
            "route_count": request.routes.len(),
            "api_key_count": request.api_keys.len(),
            "artifact_source_reference": request.artifact.reference,
            "artifact_source_url": request.artifact.url,
        }),
    );

    Ok(DeployIntentResponse {
        app_id: request.app_id,
        artifact_url: ingress.artifact_url,
        expected_hash: ingress.expected_hash,
        size_bytes: ingress.size_bytes,
        source_node_id: ingress.source_node_id,
        artifact_transfer_manifests,
        gateway_config_published,
        route_count: request.routes.len(),
        api_key_count: request.api_keys.len(),
    })
}

fn canonical_route_host(host: &str) -> String {
    let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
    normalized
        .strip_prefix("www.")
        .unwrap_or(&normalized)
        .to_string()
}

fn canonical_route_prefix(prefix: &str) -> String {
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed == "/" {
        return "/".to_string();
    }
    let with_leading = if trimmed.starts_with('/') {
        trimmed.to_string()
    } else {
        format!("/{trimmed}")
    };
    let stripped = with_leading.trim_end_matches('/');
    if stripped.is_empty() {
        "/".to_string()
    } else {
        stripped.to_string()
    }
}

fn route_prefixes_overlap(a: &str, b: &str) -> bool {
    if a == b || a == "/" || b == "/" {
        return true;
    }
    a.strip_prefix(b).is_some_and(|rest| rest.starts_with('/'))
        || b.strip_prefix(a).is_some_and(|rest| rest.starts_with('/'))
}

fn validate_route_ownership(
    store: &Store,
    request: &DeployIntentRequest,
) -> Result<(), PlatformError> {
    if request.routes.is_empty() {
        return Ok(());
    }
    let existing = store.list_routes()?;
    for route in &request.routes {
        let req_host = canonical_route_host(&route.host);
        let req_prefix = canonical_route_prefix(&route.path_prefix);
        for current in &existing {
            if canonical_route_host(&current.host) == req_host
                && route_prefixes_overlap(
                    &canonical_route_prefix(&current.path_prefix),
                    &req_prefix,
                )
                && current.app_id.namespace() != request.app_id.namespace()
            {
                return Err(PlatformError::security(format!(
                    "route host '{}' prefix '{}' conflicts with existing route '{}' owned by app '{}' in another namespace",
                    route.host, route.path_prefix, current.path_prefix, current.app_id.0
                )));
            }
        }
    }
    Ok(())
}

async fn wait_for_active_cluster_target_nodes(
    store: &Store,
    self_node_id: &str,
    stale_after_secs: u64,
) -> Result<Vec<String>, PlatformError> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_secs(ACTIVE_NODE_WAIT_TIMEOUT_SECS);
    loop {
        let active_target_nodes = store
            .list_cluster_nodes()?
            .into_iter()
            .filter(|node| !node.is_stale(stale_after_secs))
            .map(|node| node.node_id)
            .filter(|node_id| node_id != self_node_id)
            .collect::<Vec<_>>();
        if !active_target_nodes.is_empty() {
            return Ok(active_target_nodes);
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(PlatformError::external(
                "no active target cluster nodes registered in deploy ingress before deploy intent timeout",
            ));
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

async fn ensure_local_artifact_credential(
    state: &AppState,
    credential_ref: Option<&str>,
) -> Result<(), PlatformError> {
    let Some(credential_ref) = credential_ref else {
        return Ok(());
    };
    let credential_ref =
        validate_credential_key(credential_ref).map_err(PlatformError::config_validation)?;
    let app_id = AppId(ARTIFACT_CREDENTIALS_APP_ID.to_string());
    if state
        .secret_provider
        .get(&app_id, credential_ref)
        .await
        .is_ok()
    {
        return Ok(());
    }
    let Some(entry) = state
        .credential_kv
        .entry(credential_ref)
        .await
        .map_err(PlatformError::messaging_source)?
    else {
        return Err(PlatformError::security(format!(
            "artifact credential '{}' not found in shared deploy-ingress credential store",
            credential_ref
        )));
    };
    let encrypted = std::str::from_utf8(entry.value.as_ref()).map_err(|e| {
        PlatformError::encryption_with_msg("artifact credential entry is not utf-8", e)
    })?;
    let plaintext = decrypt_credential_value(state.credential_kek_bytes, encrypted)?;
    state
        .secret_provider
        .set(&app_id, credential_ref, &plaintext)
        .await
}

fn validate_deploy_intent_request(
    artifact_reference_policy: &ArtifactReferencePolicy,
    request: &DeployIntentRequest,
) -> Result<(), PlatformError> {
    if request.app_id != request.config.id {
        return Err(PlatformError::config_validation(format!(
            "deploy intent app_id {} does not match config.id {}",
            request.app_id.0, request.config.id.0
        )));
    }
    if request.config.namespace.trim() != request.app_id.namespace() {
        return Err(PlatformError::config_validation(format!(
            "deploy intent namespace {} does not match app_id namespace {}",
            request.config.namespace,
            request.app_id.namespace()
        )));
    }
    if request
        .config
        .secret_keys
        .iter()
        .any(|key| key.trim().is_empty() || key.contains('='))
    {
        return Err(PlatformError::config_validation(
            "deploy intent secret references must be non-empty names, not inline values",
        ));
    }
    common::types::request_timeout_duration(request.config.request_timeout_ms)
        .map_err(PlatformError::config_validation)?;
    common::triggers::validate_app_config(&request.config)
        .map_err(PlatformError::config_validation)?;
    if request.artifact.reference.is_none() && request.artifact.sha256.trim().is_empty() {
        return Err(PlatformError::config_validation(
            "remote HTTP artifact sources require sha256",
        ));
    }
    for route in &request.routes {
        if route.app_id != request.app_id {
            return Err(PlatformError::config_validation(format!(
                "deploy intent route host {} targets app_id {} instead of {}",
                route.host, route.app_id.0, request.app_id.0
            )));
        }
        validate_route_host(&route.host).map_err(|msg| {
            PlatformError::config_validation(format!("invalid route host '{}': {msg}", route.host))
        })?;
    }
    if artifact_reference_policy.require_oci_digest_refs {
        if let Some(reference) = request.artifact.reference.as_deref() {
            if !oci_reference_is_digest_pinned(reference)? {
                return Err(PlatformError::security(
                    "deploy-ingress policy requires OCI artifact references to be digest-pinned",
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_credential_keys_and_route_hosts() {
        assert!(validate_credential_key("ghcr-ro-token_1.prod").is_ok());
        assert!(validate_credential_key("").is_err());
        assert!(validate_credential_key("../escape").is_err());
        assert!(validate_credential_key("bad key").is_err());

        assert!(validate_route_host("api.example.com").is_ok());
        assert!(validate_route_host("localhost").is_ok());
        assert!(validate_route_host("https://evil.example").is_err());
        assert!(validate_route_host("*.example.com").is_err());
        assert!(validate_route_host("evil.example:8080").is_err());
        assert!(validate_route_host("evil.example/path").is_err());
    }
}
