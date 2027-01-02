use common::{
    artifact_transfer::{ArtifactManifestAudienceBinding, ArtifactTransferAuthority},
    deploy::{
        DeployIntentRequest, DeployIntentResponse, RemoteArtifactIngressResponse,
        RemoteArtifactSource,
    },
    error::PlatformError,
    policy::validate_preopen_path_under_roots,
    types::AppId,
};
use messaging::events::Event;
use reqwest::Url;
use secrets::SecretProvider;
use sha2::Digest;
use std::net::IpAddr;
use std::time::Duration;
use storage::Store;

const ARTIFACT_CREDENTIALS_APP_ID: &str = "_platform/artifact-credentials:v1";
const OCI_ACCEPT_HEADER: &str = concat!(
    "application/vnd.oci.image.manifest.v1+json,",
    "application/vnd.oci.image.index.v1+json,",
    "application/vnd.docker.distribution.manifest.v2+json,",
    "application/vnd.docker.distribution.manifest.list.v2+json,",
    "application/vnd.oci.artifact.manifest.v1+json"
);
pub(super) const MAX_REMOTE_ARTIFACT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_OCI_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const REMOTE_FETCH_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REMOTE_FETCH_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

async fn build_pinned_http_client_for_url(parsed: &Url) -> Result<reqwest::Client, PlatformError> {
    let host = validate_remote_artifact_url(parsed)?;
    let mut builder = reqwest::Client::builder()
        .connect_timeout(REMOTE_FETCH_CONNECT_TIMEOUT)
        .timeout(REMOTE_FETCH_TOTAL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());

    // Resolve DNS once and pin validated SocketAddrs on the HTTP client so
    // DNS rebinding cannot redirect the outbound fetch to link-local / IMDS IPs.
    if host.parse::<IpAddr>().is_err() {
        let port = parsed.port_or_known_default().unwrap_or(443);
        let resolved: Vec<std::net::SocketAddr> = tokio::net::lookup_host((host.as_str(), port))
            .await
            .map_err(|e| {
                PlatformError::external(format!("failed to resolve artifact host '{host}': {e}"))
            })?
            .collect();
        if resolved.is_empty() {
            return Err(PlatformError::external(format!(
                "artifact host '{host}' resolved to no addresses"
            )));
        }
        for addr in &resolved {
            if is_disallowed_ssrf_ip(addr.ip()) {
                return Err(PlatformError::security(format!(
                    "artifact host '{host}' resolved to disallowed address '{}'",
                    addr.ip()
                )));
            }
        }
        builder = builder.resolve_to_addrs(&host, &resolved);
    }

    builder
        .build()
        .map_err(|e| PlatformError::external(format!("failed to build HTTP client: {e}")))
}

fn is_disallowed_ssrf_ip(ip: IpAddr) -> bool {
    let canonical = match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    };
    match canonical {
        IpAddr::V4(v4) => v4.is_unspecified() || v4.is_link_local() || v4.is_multicast(),
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            v6.is_unspecified()
                || v6.is_unicast_link_local()
                || v6.is_multicast()
                // AWS IMDSv6 (fd00:ec2::254)
                || (seg[0] == 0xfd00 && seg[1] == 0x0ec2)
        }
    }
}

pub(super) fn validate_remote_artifact_url(parsed: &Url) -> Result<String, PlatformError> {
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(PlatformError::config_validation(format!(
                "unsupported artifact URL scheme: {other}"
            )));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PlatformError::security(
            "artifact URL must not contain embedded credentials",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| PlatformError::config_validation("artifact URL must include a host"))?;
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("metadata.google.internal")
        || trimmed.eq_ignore_ascii_case("metadata")
    {
        return Err(PlatformError::security(format!(
            "artifact URL targets disallowed metadata host '{host}'"
        )));
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if is_disallowed_ssrf_ip(ip) {
            return Err(PlatformError::security(format!(
                "artifact URL targets disallowed address '{ip}'"
            )));
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}

pub(super) fn is_loopback_artifact_url(url: &str) -> bool {
    Url::parse(url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(str::to_string))
        .map(|host| {
            let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
            trimmed.eq_ignore_ascii_case("localhost")
                || trimmed
                    .parse::<IpAddr>()
                    .map(|ip| ip.is_loopback())
                    .unwrap_or(false)
        })
        .unwrap_or(false)
}

pub(super) fn validate_peer_artifact_url(
    new_node_id: &str,
    peer_artifact_url: &str,
) -> Result<(), PlatformError> {
    let parsed = Url::parse(peer_artifact_url).map_err(|e| {
        PlatformError::config_validation(format!(
            "node {} advertised invalid artifact URL {}: {e}",
            new_node_id, peer_artifact_url
        ))
    })?;
    validate_remote_artifact_url(&parsed)?;
    if is_loopback_artifact_url(peer_artifact_url) {
        return Err(PlatformError::config_validation(format!(
            "node {} advertised loopback artifact URL {} which is invalid for remote cluster exchange",
            new_node_id, peer_artifact_url
        )));
    }
    Ok(())
}

pub(crate) fn artifact_credentials_app_id() -> AppId {
    AppId(ARTIFACT_CREDENTIALS_APP_ID.to_string())
}

#[derive(Debug, serde::Deserialize)]
struct ScopedArtifactCredential {
    authorization: String,
    #[serde(default)]
    allowed_hosts: Vec<String>,
}

fn host_without_port(host_or_authority: &str) -> String {
    let trimmed = host_or_authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_ascii_lowercase();
        }
    }
    trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase()
}

async fn resolve_artifact_authorization_header(
    secret_provider: &dyn SecretProvider,
    credential_ref: &str,
    target_host: &str,
) -> Result<String, PlatformError> {
    let normalized_target = host_without_port(target_host);
    // Support explicit host scoping in credential_ref (e.g. `ghcr@ghcr.io`)
    if let Some((_, bound_host)) = credential_ref.rsplit_once('@') {
        if !bound_host.trim().is_empty() && host_without_port(bound_host) != normalized_target {
            return Err(PlatformError::security(format!(
                "artifact credential '{}' is scoped to host '{}' and cannot be sent to '{}'",
                credential_ref, bound_host, normalized_target
            )));
        }
    }

    let app_id = artifact_credentials_app_id();
    let value = secret_provider.get(&app_id, credential_ref).await?;
    let trimmed = value.trim();

    if trimmed.starts_with('{') {
        if let Ok(scoped) = serde_json::from_str::<ScopedArtifactCredential>(trimmed) {
            if !scoped.allowed_hosts.is_empty()
                && !scoped
                    .allowed_hosts
                    .iter()
                    .any(|h| host_without_port(h) == normalized_target)
            {
                return Err(PlatformError::security(format!(
                    "artifact credential '{}' is not permitted for target host '{}'",
                    credential_ref, normalized_target
                )));
            }
            let auth = scoped.authorization.trim();
            if let Some(header) = auth.strip_prefix("authorization:") {
                return Ok(header.trim().to_string());
            }
            if auth.contains(' ') {
                return Ok(auth.to_string());
            }
            return Ok(format!("Bearer {auth}"));
        }
    }

    if let Some(header) = trimmed.strip_prefix("authorization:") {
        return Ok(header.trim().to_string());
    }
    Ok(format!("Bearer {trimmed}"))
}

fn trim_artifact_base_url(base_url: &str) -> &str {
    base_url.trim_end_matches('/')
}

fn registry_base_url(registry: &str) -> String {
    let host = host_without_port(registry);
    let is_loopback = host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<IpAddr>()
            .map(|ip| ip.is_loopback())
            .unwrap_or(false);
    let scheme = if is_loopback { "http" } else { "https" };
    format!("{scheme}://{registry}")
}

#[derive(Debug, Clone)]
struct OciReference {
    registry: String,
    repository: String,
    reference: String,
    is_digest: bool,
}

#[derive(Debug, serde::Deserialize)]
struct OciPlatform {
    architecture: String,
    os: String,
    #[serde(default)]
    _variant: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct OciDescriptor {
    #[serde(rename = "mediaType")]
    media_type: Option<String>,
    digest: String,
    #[serde(default)]
    platform: Option<OciPlatform>,
}

#[derive(Debug, serde::Deserialize)]
struct OciManifestDocument {
    #[serde(rename = "mediaType")]
    _media_type: Option<String>,
    #[serde(default)]
    config: Option<OciDescriptor>,
    #[serde(default)]
    layers: Vec<OciDescriptor>,
    #[serde(default)]
    manifests: Vec<OciDescriptor>,
}

pub(super) fn normalized_host_architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

fn preferred_oci_platforms() -> Vec<(&'static str, &'static str)> {
    vec![
        (std::env::consts::OS, normalized_host_architecture()),
        ("wasi", "wasm"),
        ("wasi", "wasm32"),
        ("wasip2", "wasm"),
        ("wasip2", "wasm32"),
        ("wasip3", "wasm"),
        ("wasip3", "wasm32"),
    ]
}

fn select_oci_manifest_descriptor(manifests: &[OciDescriptor]) -> Option<&OciDescriptor> {
    for (os, arch) in preferred_oci_platforms() {
        if let Some(descriptor) = manifests.iter().find(|descriptor| {
            descriptor
                .platform
                .as_ref()
                .map(|platform| {
                    platform.os.eq_ignore_ascii_case(os)
                        && platform.architecture.eq_ignore_ascii_case(arch)
                })
                .unwrap_or(false)
        }) {
            return Some(descriptor);
        }
    }

    if manifests
        .iter()
        .all(|descriptor| descriptor.platform.is_none())
    {
        manifests.first()
    } else {
        None
    }
}

fn select_oci_wasm_layer(layers: &[OciDescriptor]) -> Option<&OciDescriptor> {
    layers
        .iter()
        .find(|layer| {
            layer.media_type.as_deref().is_some_and(|mt| {
                let lower = mt.to_ascii_lowercase();
                lower.contains("wasm") || lower.contains("component")
            })
        })
        .or_else(|| layers.first())
}

fn parse_oci_reference(reference: &str) -> Result<OciReference, PlatformError> {
    let without_scheme = reference.strip_prefix("oci://").ok_or_else(|| {
        PlatformError::config_validation("OCI artifact reference must start with oci://")
    })?;
    let slash_index = without_scheme.find('/').ok_or_else(|| {
        PlatformError::config_validation(
            "OCI artifact reference must include a registry and repository path",
        )
    })?;
    let registry = &without_scheme[..slash_index];
    let repo_and_ref = &without_scheme[slash_index + 1..];
    let last_slash = repo_and_ref.rfind('/').unwrap_or(0);
    let at_index = repo_and_ref.rfind('@');
    let colon_index = repo_and_ref.rfind(':');

    let (repository, reference_value) = if let Some(at_index) = at_index {
        (&repo_and_ref[..at_index], &repo_and_ref[at_index + 1..])
    } else if let Some(colon_index) = colon_index {
        if colon_index <= last_slash {
            return Err(PlatformError::config_validation(
                "OCI artifact reference must include a tag or digest",
            ));
        }
        (
            &repo_and_ref[..colon_index],
            &repo_and_ref[colon_index + 1..],
        )
    } else {
        return Err(PlatformError::config_validation(
            "OCI artifact reference must include a tag or digest",
        ));
    };

    if registry.trim().is_empty()
        || repository.trim().is_empty()
        || reference_value.trim().is_empty()
    {
        return Err(PlatformError::config_validation(
            "OCI artifact reference contains an empty registry, repository, or tag/digest",
        ));
    }
    if registry.contains(['@', '?', '#', ' ', '\t', '\r', '\n']) {
        return Err(PlatformError::config_validation(
            "OCI registry contains disallowed characters",
        ));
    }
    for segment in repository.split('/') {
        if segment.is_empty()
            || segment == "."
            || segment == ".."
            || !segment.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            })
        {
            return Err(PlatformError::config_validation(format!(
                "OCI repository '{repository}' contains invalid path segment '{segment}'"
            )));
        }
    }
    if at_index.is_some() {
        strip_sha256_prefix(reference_value)?;
    } else if reference_value.len() > 128
        || reference_value.starts_with(['.', '-'])
        || !reference_value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    {
        return Err(PlatformError::config_validation(format!(
            "OCI tag '{reference_value}' contains invalid characters"
        )));
    }

    Ok(OciReference {
        registry: registry.to_string(),
        repository: repository.to_string(),
        reference: reference_value.to_string(),
        is_digest: at_index.is_some(),
    })
}

pub fn oci_reference_is_digest_pinned(reference: &str) -> Result<bool, PlatformError> {
    Ok(parse_oci_reference(reference)?.is_digest)
}

async fn send_authenticated_get(
    client: &reqwest::Client,
    url: &str,
    authorization: Option<&str>,
    accept: Option<&str>,
) -> Result<reqwest::Response, PlatformError> {
    let mut request = client.get(url);
    if let Some(authorization) = authorization {
        request = request.header(reqwest::header::AUTHORIZATION, authorization);
    }
    if let Some(accept) = accept {
        request = request.header(reqwest::header::ACCEPT, accept);
    }
    request.send().await.map_err(PlatformError::external_source)
}

async fn fetch_http_artifact_bytes(
    url: &str,
    expected_hash: &str,
    authorization: Option<&str>,
) -> Result<Vec<u8>, PlatformError> {
    let parsed = Url::parse(url)
        .map_err(|e| PlatformError::config_validation(format!("invalid artifact URL: {e}")))?;
    let client = build_pinned_http_client_for_url(&parsed).await?;
    let response = send_authenticated_get(&client, parsed.as_str(), authorization, None).await?;
    if !response.status().is_success() {
        return Err(PlatformError::external(format!(
            "artifact download failed with HTTP {}",
            response.status()
        )));
    }
    let bytes = read_response_bytes_with_limit(
        response,
        MAX_REMOTE_ARTIFACT_BYTES,
        "remote artifact download",
    )
    .await?;
    let actual_hash = hex::encode(sha2::Sha256::digest(&bytes));
    if !common::crypto::constant_time_eq(
        actual_hash.as_bytes(),
        expected_hash.to_ascii_lowercase().as_bytes(),
    ) {
        return Err(PlatformError::security(format!(
            "artifact sha256 mismatch: expected {}, got {}",
            expected_hash, actual_hash
        )));
    }
    Ok(bytes)
}

fn strip_sha256_prefix(digest: &str) -> Result<String, PlatformError> {
    let hash = digest
        .strip_prefix("sha256:")
        .ok_or_else(|| PlatformError::config_validation("OCI digest must use sha256"))?;
    if hash.len() != 64 || !hash.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(PlatformError::config_validation(
            "OCI digest contains an invalid sha256 value",
        ));
    }
    Ok(hash.to_lowercase())
}

async fn fetch_oci_manifest_document(
    client: &reqwest::Client,
    registry: &str,
    repository: &str,
    reference: &str,
    authorization: Option<&str>,
) -> Result<OciManifestDocument, PlatformError> {
    let manifest_url = format!(
        "{}/v2/{repository}/manifests/{reference}",
        registry_base_url(registry)
    );
    let parsed = Url::parse(&manifest_url)
        .map_err(|e| PlatformError::config_validation(format!("invalid OCI manifest URL: {e}")))?;
    validate_remote_artifact_url(&parsed)?;

    let response = send_authenticated_get(
        client,
        parsed.as_str(),
        authorization,
        Some(OCI_ACCEPT_HEADER),
    )
    .await?;
    if !response.status().is_success() {
        return Err(PlatformError::external(format!(
            "OCI manifest fetch failed with HTTP {}",
            response.status()
        )));
    }
    let raw_bytes =
        read_response_bytes_with_limit(response, MAX_OCI_MANIFEST_BYTES, "OCI manifest").await?;

    // When fetching by digest, verify the manifest bytes match the pinned sha256 digest.
    if reference.starts_with("sha256:") {
        let expected_manifest_hash = strip_sha256_prefix(reference)?;
        let actual_manifest_hash = hex::encode(sha2::Sha256::digest(&raw_bytes));
        if !common::crypto::constant_time_eq(
            actual_manifest_hash.as_bytes(),
            expected_manifest_hash.as_bytes(),
        ) {
            return Err(PlatformError::security(format!(
                "OCI manifest sha256 mismatch: expected {}, got {}",
                expected_manifest_hash, actual_manifest_hash
            )));
        }
    }

    serde_json::from_slice::<OciManifestDocument>(&raw_bytes)
        .map_err(|e| PlatformError::external(format!("invalid OCI manifest JSON: {e}")))
}

async fn resolve_oci_blob_digest(
    client: &reqwest::Client,
    reference: &OciReference,
    authorization: Option<&str>,
) -> Result<String, PlatformError> {
    let mut current_ref = reference.reference.clone();
    for _ in 0..4 {
        let manifest = fetch_oci_manifest_document(
            client,
            &reference.registry,
            &reference.repository,
            &current_ref,
            authorization,
        )
        .await?;

        if let Some(descriptor) = select_oci_wasm_layer(&manifest.layers) {
            return strip_sha256_prefix(&descriptor.digest);
        }
        if let Some(descriptor) = select_oci_manifest_descriptor(&manifest.manifests) {
            current_ref = descriptor.digest.clone();
            continue;
        }
        if !manifest.manifests.is_empty() {
            return Err(PlatformError::config_validation(
                "OCI manifest list did not contain a descriptor matching this node platform",
            ));
        }
        if let Some(descriptor) = manifest.config.as_ref() {
            return strip_sha256_prefix(&descriptor.digest);
        }
        return Err(PlatformError::config_validation(
            "OCI manifest did not contain a fetchable blob descriptor",
        ));
    }

    Err(PlatformError::config_validation(
        "OCI manifest resolution exceeded recursion limit",
    ))
}

async fn fetch_oci_artifact_bytes(
    parsed: &OciReference,
    authorization: Option<&str>,
) -> Result<(String, Vec<u8>), PlatformError> {
    let registry_url = Url::parse(&registry_base_url(&parsed.registry))
        .map_err(|e| PlatformError::config_validation(format!("invalid OCI registry URL: {e}")))?;
    let client = build_pinned_http_client_for_url(&registry_url).await?;
    // Always resolve the OCI manifest (even for digest-pinned `repo@sha256:...`
    // references, where the digest pins the manifest/index, NOT the layer blob).
    let blob_hash = resolve_oci_blob_digest(&client, parsed, authorization).await?;
    let blob_url = format!(
        "{}/v2/{}/blobs/sha256:{}",
        registry_base_url(&parsed.registry),
        parsed.repository,
        blob_hash
    );
    let bytes = fetch_http_artifact_bytes(&blob_url, &blob_hash, authorization).await?;
    Ok((blob_hash, bytes))
}

async fn read_response_bytes_with_limit(
    mut response: reqwest::Response,
    max_bytes: u64,
    context: &str,
) -> Result<Vec<u8>, PlatformError> {
    if let Some(content_length) = response.content_length() {
        if content_length > max_bytes {
            return Err(PlatformError::security(format!(
                "{context} exceeds maximum size: {} bytes > {} bytes",
                content_length, max_bytes
            )));
        }
    }

    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(PlatformError::external_source)?
    {
        let next_len = bytes.len() as u64 + chunk.len() as u64;
        if next_len > max_bytes {
            return Err(PlatformError::security(format!(
                "{context} exceeds maximum size: {} bytes > {} bytes",
                next_len, max_bytes
            )));
        }
        bytes.extend_from_slice(&chunk);
    }

    Ok(bytes)
}

pub async fn ingest_remote_artifact(
    store: &Store,
    secret_provider: &dyn SecretProvider,
    artifact_server_url: &str,
    artifact_transfer_authority: &ArtifactTransferAuthority,
    node_id: &str,
    cluster_node_stale_after_secs: u64,
    artifact: RemoteArtifactSource,
) -> Result<RemoteArtifactIngressResponse, PlatformError> {
    let (expected_hash, bytes) = if let Some(reference) = artifact.reference.as_deref() {
        let parsed_ref = parse_oci_reference(reference)?;
        let base_url = Url::parse(&registry_base_url(&parsed_ref.registry))
            .map_err(|e| PlatformError::config_validation(format!("invalid OCI registry: {e}")))?;
        let target_host = validate_remote_artifact_url(&base_url)?;
        let authorization = if let Some(credential_ref) = artifact.credential_ref.as_deref() {
            Some(
                resolve_artifact_authorization_header(
                    secret_provider,
                    credential_ref,
                    &target_host,
                )
                .await?,
            )
        } else {
            None
        };
        fetch_oci_artifact_bytes(&parsed_ref, authorization.as_deref()).await?
    } else {
        if artifact.url.trim().is_empty() {
            return Err(PlatformError::config_validation(
                "remote artifact source must include either url or reference",
            ));
        }
        if artifact.sha256.trim().is_empty() {
            return Err(PlatformError::config_validation(
                "remote artifact URL sources require sha256",
            ));
        }
        let parsed = Url::parse(&artifact.url)
            .map_err(|e| PlatformError::config_validation(format!("invalid artifact URL: {e}")))?;
        let target_host = validate_remote_artifact_url(&parsed)?;
        let authorization = if let Some(credential_ref) = artifact.credential_ref.as_deref() {
            Some(
                resolve_artifact_authorization_header(
                    secret_provider,
                    credential_ref,
                    &target_host,
                )
                .await?,
            )
        } else {
            None
        };
        let expected_hash = artifact.sha256.to_lowercase();
        let bytes =
            fetch_http_artifact_bytes(&artifact.url, &expected_hash, authorization.as_deref())
                .await?;
        (expected_hash, bytes)
    };

    if !store.raw_wasm_matches(&expected_hash, &bytes)? {
        store.save_raw_wasm(&expected_hash, &bytes)?;
    }

    let target_node_ids: Vec<String> = store
        .list_cluster_nodes()?
        .into_iter()
        .filter(|node| !node.is_stale(cluster_node_stale_after_secs))
        .map(|node| node.node_id)
        .filter(|peer_id| peer_id != node_id)
        .collect();

    let artifact_transfer_manifests = target_node_ids
        .into_iter()
        .map(|audience_node_id| ArtifactManifestAudienceBinding {
            artifact_transfer_manifest: artifact_transfer_authority
                .issue_read_manifest_for_audience(&expected_hash, &audience_node_id),
            audience_node_id,
        })
        .collect();

    Ok(RemoteArtifactIngressResponse {
        source_node_id: node_id.to_string(),
        artifact_url: format!(
            "{}/artifacts/{}",
            trim_artifact_base_url(artifact_server_url),
            expected_hash
        ),
        expected_hash,
        size_bytes: bytes.len() as u64,
        artifact_transfer_manifests,
    })
}

fn audit_deploy_intent(
    node_id: &str,
    event_type: supervisor::audit::AuditEventType,
    app_id: &AppId,
    artifact: &RemoteArtifactSource,
    result: &str,
    detail: serde_json::Value,
) {
    let source_kind = if artifact.reference.is_some() {
        "oci"
    } else {
        "http"
    };
    let source = artifact
        .reference
        .as_deref()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or(artifact.url.as_str());
    supervisor::audit::write_audit_event(
        "/var/log/wasm-node/audit.jsonl",
        &supervisor::audit::AuditEvent {
            timestamp: jiff::Timestamp::now().as_millisecond() as u64,
            node_id: node_id.to_string(),
            event_type,
            actor: "admin:deploy_intent".to_string(),
            app_id: app_id.0.clone(),
            details: serde_json::json!({
                "artifact_source_kind": source_kind,
                "artifact_source": source,
                "expected_sha256": artifact.sha256,
                "credential_ref": artifact.credential_ref,
                "result": result,
                "detail": detail,
            }),
        },
    );
}

fn validate_route_host(host: &str) -> Result<(), PlatformError> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(PlatformError::config_validation(
            "deploy intent route host must be 1..=253 characters",
        ));
    }
    if trimmed.contains("://")
        || trimmed.contains('/')
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(PlatformError::config_validation(format!(
            "deploy intent route host '{}' contains invalid characters",
            host
        )));
    }
    let check_host = trimmed.strip_prefix("*.").unwrap_or(trimmed);
    if check_host.contains('*') {
        return Err(PlatformError::config_validation(format!(
            "deploy intent route host '{}' contains invalid wildcard",
            host
        )));
    }
    // Strip optional :port suffix if present
    let host_part = check_host.split(':').next().unwrap_or(check_host);
    if host_part.is_empty()
        || !host_part.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(PlatformError::config_validation(format!(
            "deploy intent route host '{}' is not a valid RFC 1123 hostname",
            host
        )));
    }
    Ok(())
}

fn validate_deploy_intent_request(
    ctx: &DeployIntentContext<'_>,
    request: &DeployIntentRequest,
) -> Result<(), PlatformError> {
    AppId::new_validate(&request.app_id.0).map_err(PlatformError::config_validation)?;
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
    if let Some(paths) = request
        .config
        .policy
        .as_ref()
        .and_then(|p| p.filesystem.as_ref())
        .and_then(|fs| fs.allowed_paths.as_ref())
    {
        for path in paths {
            validate_preopen_path_under_roots(path, ctx.allowed_preopen_roots)
                .map_err(PlatformError::config_validation)?;
        }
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
    if ctx.production_environment {
        return Err(PlatformError::security(
            "direct node deploy intents are disabled in production; submit deployments through deploy-ingress so artifact signatures and OCI digest policies are cryptographically verified",
        ));
    }
    for route in &request.routes {
        if route.app_id != request.app_id {
            return Err(PlatformError::config_validation(format!(
                "deploy intent route host {} targets app_id {} instead of {}",
                route.host, route.app_id.0, request.app_id.0
            )));
        }
        validate_route_host(&route.host)?;
        if let Some(existing) = ctx.store.load_route(&route.host)? {
            if existing.app_id != request.app_id
                && existing.app_id.namespace() != request.app_id.namespace()
            {
                return Err(PlatformError::security(format!(
                    "route host '{}' is already owned by '{}' in another namespace",
                    route.host, existing.app_id.0
                )));
            }
        }
    }
    Ok(())
}

pub async fn process_deploy_intent(
    ctx: DeployIntentContext<'_>,
    request: DeployIntentRequest,
) -> Result<DeployIntentResponse, PlatformError> {
    validate_deploy_intent_request(&ctx, &request)?;

    let ingress = ingest_remote_artifact(
        ctx.store,
        ctx.secret_provider,
        ctx.artifact_server_url,
        ctx.artifact_transfer_authority,
        ctx.node_id,
        ctx.cluster_node_stale_after_secs,
        request.artifact.clone(),
    )
    .await
    .inspect_err(|err| {
        audit_deploy_intent(
            ctx.node_id,
            supervisor::audit::AuditEventType::AdminApiCall,
            &request.app_id,
            &request.artifact,
            "artifact_ingest_failed",
            serde_json::json!({
                "error": err.to_string(),
            }),
        );
    })?;

    ctx.bus
        .publish(&Event::DeployApp {
            app_id: request.app_id.clone(),
            config: request.config.clone(),
            artifact_url: ingress.artifact_url.clone(),
            artifact_transfer_manifests: ingress.artifact_transfer_manifests.clone(),
            expected_hash: Some(ingress.expected_hash.clone()),
            size_bytes: ingress.size_bytes,
        })
        .await?;

    let gateway_config_published = if let Some(gateway_config) = request.gateway_config.clone() {
        ctx.bus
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
        ctx.bus
            .publish(&Event::RouteAdd {
                route: route.clone(),
            })
            .await?;
    }

    if !request.api_keys.is_empty() {
        ctx.store
            .save_api_keys(&request.app_id.0, &request.api_keys)?;
        ctx.bus
            .publish(&Event::ApiKeysUpdate {
                app_id: request.app_id.clone(),
                keys: request.api_keys.clone(),
            })
            .await?;
    }

    audit_deploy_intent(
        ctx.node_id,
        supervisor::audit::AuditEventType::AppDeployed,
        &request.app_id,
        &request.artifact,
        "accepted",
        serde_json::json!({
            "artifact_url": ingress.artifact_url,
            "size_bytes": ingress.size_bytes,
            "gateway_config_published": gateway_config_published,
            "route_count": request.routes.len(),
            "api_key_count": request.api_keys.len(),
        }),
    );

    Ok(DeployIntentResponse {
        app_id: request.app_id,
        artifact_url: ingress.artifact_url,
        expected_hash: ingress.expected_hash,
        size_bytes: ingress.size_bytes,
        source_node_id: ingress.source_node_id,
        artifact_transfer_manifests: ingress.artifact_transfer_manifests,
        gateway_config_published,
        route_count: request.routes.len(),
        api_key_count: request.api_keys.len(),
    })
}

pub struct DeployIntentContext<'a> {
    pub store: &'a Store,
    pub secret_provider: &'a dyn SecretProvider,
    pub artifact_server_url: &'a str,
    pub artifact_transfer_authority: &'a ArtifactTransferAuthority,
    pub node_id: &'a str,
    pub cluster_node_stale_after_secs: u64,
    pub bus: &'a messaging::NatsBus,
    pub allowed_preopen_roots: &'a [String],
    pub production_environment: bool,
}
