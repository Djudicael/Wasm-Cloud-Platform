use crate::{app::SignaturePolicy, audit::now_unix_secs};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use common::{
    deploy::{ArtifactSignature, ArtifactVerificationRecord, RemoteArtifactSource},
    error::PlatformError,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use sha2::Digest;
use sigstore_verify::{
    trust_root::{TrustedRoot, SIGSTORE_PRODUCTION_TRUSTED_ROOT},
    types::{Bundle, Sha256Hash},
    VerificationPolicy, Verifier as SigstoreVerifier,
};

/// Canonical fixed-field-order JSON representation for native Ed25519
/// artifact claims. Declaring fields in alphabetical order produces the exact
/// same bytes as `serde_json::json!` without `preserve_order`, while remaining
/// immune to feature unification enabling `serde_json/preserve_order`.
#[derive(serde::Serialize)]
struct NativeArtifactClaims<'a> {
    identity: Option<&'a str>,
    issuer: Option<&'a str>,
    namespace: Option<&'a str>,
    repository: Option<&'a str>,
    sha256: &'a str,
}

pub(crate) fn canonical_native_artifact_claims(
    artifact_sha256: &str,
    signature_meta: &ArtifactSignature,
) -> Result<Vec<u8>, PlatformError> {
    let claims = NativeArtifactClaims {
        identity: signature_meta.identity.as_deref(),
        issuer: signature_meta.issuer.as_deref(),
        namespace: signature_meta.namespace.as_deref(),
        repository: signature_meta.repository.as_deref(),
        sha256: artifact_sha256,
    };
    serde_json::to_vec(&claims).map_err(|e| {
        PlatformError::internal(format!(
            "failed to serialize artifact signature claims: {e}"
        ))
    })
}

/// Validate signature policy prerequisites (key trust, algorithm, namespace,
/// and claim allowlists) before fetching or persisting any remote artifact.
pub fn prevalidate_signature_policy(
    policy: &SignaturePolicy,
    artifact: &RemoteArtifactSource,
    expected_namespace: Option<&str>,
) -> Result<(), PlatformError> {
    let signature = artifact.signature.as_ref();
    if policy.require_signature && signature.is_none() {
        return Err(PlatformError::security(
            "artifact signature is required by deploy-ingress policy",
        ));
    }
    let Some(signature_meta) = signature else {
        return Ok(());
    };

    match signature_meta.algorithm.to_lowercase().as_str() {
        "ed25519" => {
            decode_and_authorize_ed25519(policy, signature_meta)?;
            enforce_expected_namespace(signature_meta.namespace.as_deref(), expected_namespace)?;
            enforce_allowed_claim(
                "issuer",
                signature_meta.issuer.as_deref(),
                &policy.allowed_issuers,
            )?;
            enforce_allowed_claim(
                "identity",
                signature_meta.identity.as_deref(),
                &policy.allowed_identities,
            )?;
            enforce_allowed_claim(
                "repository",
                signature_meta.repository.as_deref(),
                &policy.allowed_repositories,
            )?;
            enforce_allowed_claim(
                "namespace",
                signature_meta.namespace.as_deref(),
                &policy.allowed_namespaces,
            )?;
            Ok(())
        }
        "cosign-ed25519" => {
            decode_and_authorize_ed25519(policy, signature_meta)?;
            if signature_meta.payload.is_none() {
                return Err(PlatformError::security(
                    "cosign-ed25519 signatures require an inline payload",
                ));
            }
            Ok(())
        }
        "sigstore-bundle" => {
            if !policy.allowed_repositories.is_empty() || !policy.allowed_namespaces.is_empty() {
                return Err(PlatformError::security(
                    "sigstore-bundle verification currently supports issuer/identity policy only",
                ));
            }
            if policy.require_signature
                && (policy.allowed_issuers.is_empty() || policy.allowed_identities.is_empty())
            {
                return Err(PlatformError::security(
                    "sigstore-bundle verification requires non-empty allowed_issuers and allowed_identities",
                ));
            }
            enforce_expected_namespace(signature_meta.namespace.as_deref(), expected_namespace)?;
            if signature_meta.payload.is_none() {
                return Err(PlatformError::security(
                    "sigstore-bundle signatures require an inline bundle payload",
                ));
            }
            let issuer = signature_meta.issuer.as_deref().ok_or_else(|| {
                PlatformError::security("sigstore-bundle signatures require an issuer claim")
            })?;
            let identity = signature_meta.identity.as_deref().ok_or_else(|| {
                PlatformError::security("sigstore-bundle signatures require an identity claim")
            })?;
            enforce_allowed_claim("issuer", Some(issuer), &policy.allowed_issuers)?;
            enforce_allowed_claim("identity", Some(identity), &policy.allowed_identities)?;
            Ok(())
        }
        other => Err(PlatformError::security(format!(
            "unsupported artifact signature algorithm: {other}"
        ))),
    }
}

pub fn verify_artifact_signature(
    policy: &SignaturePolicy,
    artifact_sha256: &str,
    artifact: &RemoteArtifactSource,
    expected_namespace: Option<&str>,
) -> Result<ArtifactVerificationRecord, PlatformError> {
    let signature = artifact.signature.as_ref();
    if policy.require_signature && signature.is_none() {
        return Err(PlatformError::security(
            "artifact signature is required by deploy-ingress policy",
        ));
    }

    let Some(signature_meta) = signature else {
        return Ok(ArtifactVerificationRecord {
            sha256: artifact_sha256.to_string(),
            verified: false,
            algorithm: None,
            issuer: None,
            identity: None,
            repository: None,
            namespace: None,
            public_key_sha256: None,
            verified_at_unix_secs: now_unix_secs(),
        });
    };

    match signature_meta.algorithm.to_lowercase().as_str() {
        "ed25519" => {
            let (verifying_key, signature, public_key_sha256) =
                decode_and_authorize_ed25519(policy, signature_meta)?;
            verify_native_signature(
                policy,
                artifact_sha256,
                signature_meta,
                expected_namespace,
                &verifying_key,
                &signature,
                public_key_sha256,
            )
        }
        "cosign-ed25519" => {
            let (verifying_key, signature, public_key_sha256) =
                decode_and_authorize_ed25519(policy, signature_meta)?;
            verify_cosign_payload_signature(
                policy,
                artifact_sha256,
                signature_meta,
                expected_namespace,
                &verifying_key,
                &signature,
                public_key_sha256,
            )
        }
        "sigstore-bundle" => verify_sigstore_bundle_signature(
            policy,
            artifact_sha256,
            signature_meta,
            expected_namespace,
        ),
        other => Err(PlatformError::security(format!(
            "unsupported artifact signature algorithm: {}",
            other
        ))),
    }
}

fn decode_and_authorize_ed25519(
    policy: &SignaturePolicy,
    signature_meta: &ArtifactSignature,
) -> Result<(VerifyingKey, Signature, String), PlatformError> {
    let public_key_bytes = STANDARD.decode(&signature_meta.public_key).map_err(|e| {
        PlatformError::security(format!(
            "invalid artifact signature public key encoding: {e}"
        ))
    })?;
    let signature_bytes = STANDARD.decode(&signature_meta.signature).map_err(|e| {
        PlatformError::security(format!("invalid artifact signature encoding: {e}"))
    })?;

    let public_key_sha256 = hex::encode(sha2::Sha256::digest(&public_key_bytes));
    let public_key: [u8; 32] = public_key_bytes
        .try_into()
        .map_err(|_| PlatformError::security("artifact signature public key must be 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&public_key)
        .map_err(|e| PlatformError::security(format!("invalid Ed25519 public key: {e}")))?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|e| PlatformError::security(format!("invalid Ed25519 signature: {e}")))?;

    enforce_trusted_public_key(policy, &signature_meta.public_key, &public_key_sha256)?;
    Ok((verifying_key, signature, public_key_sha256))
}

fn enforce_trusted_public_key(
    policy: &SignaturePolicy,
    public_key_b64: &str,
    public_key_sha256: &str,
) -> Result<(), PlatformError> {
    if policy.trusted_public_keys.is_empty() {
        if policy.require_signature {
            return Err(PlatformError::security(
                "Ed25519 artifact signature verification requires trusted_public_keys in deploy-ingress policy",
            ));
        }
        return Ok(());
    }
    let trusted = policy.trusted_public_keys.iter().any(|candidate| {
        let trimmed = candidate.trim();
        trimmed == public_key_b64 || trimmed.eq_ignore_ascii_case(public_key_sha256)
    });
    if !trusted {
        return Err(PlatformError::security(format!(
            "artifact signing public key (sha256:{public_key_sha256}) is not trusted by deploy-ingress policy"
        )));
    }
    Ok(())
}

fn enforce_expected_namespace(
    signed_namespace: Option<&str>,
    expected_namespace: Option<&str>,
) -> Result<(), PlatformError> {
    if let (Some(signed), Some(expected)) = (signed_namespace, expected_namespace) {
        if signed != expected {
            return Err(PlatformError::security(format!(
                "artifact signature namespace '{}' does not match target app namespace '{}'",
                signed, expected
            )));
        }
    }
    Ok(())
}

fn verify_native_signature(
    policy: &SignaturePolicy,
    artifact_sha256: &str,
    signature_meta: &ArtifactSignature,
    expected_namespace: Option<&str>,
    verifying_key: &VerifyingKey,
    signature: &Signature,
    public_key_sha256: String,
) -> Result<ArtifactVerificationRecord, PlatformError> {
    enforce_expected_namespace(signature_meta.namespace.as_deref(), expected_namespace)?;
    enforce_allowed_claim(
        "issuer",
        signature_meta.issuer.as_deref(),
        &policy.allowed_issuers,
    )?;
    enforce_allowed_claim(
        "identity",
        signature_meta.identity.as_deref(),
        &policy.allowed_identities,
    )?;
    enforce_allowed_claim(
        "repository",
        signature_meta.repository.as_deref(),
        &policy.allowed_repositories,
    )?;
    enforce_allowed_claim(
        "namespace",
        signature_meta.namespace.as_deref(),
        &policy.allowed_namespaces,
    )?;

    let claims = canonical_native_artifact_claims(artifact_sha256, signature_meta)?;

    verifying_key.verify(&claims, signature).map_err(|e| {
        PlatformError::security(format!("artifact signature verification failed: {e}"))
    })?;

    Ok(ArtifactVerificationRecord {
        sha256: artifact_sha256.to_string(),
        verified: true,
        algorithm: Some("ed25519".to_string()),
        issuer: signature_meta.issuer.clone(),
        identity: signature_meta.identity.clone(),
        repository: signature_meta.repository.clone(),
        namespace: signature_meta.namespace.clone(),
        public_key_sha256: Some(public_key_sha256),
        verified_at_unix_secs: now_unix_secs(),
    })
}

fn verify_cosign_payload_signature(
    policy: &SignaturePolicy,
    artifact_sha256: &str,
    signature_meta: &ArtifactSignature,
    expected_namespace: Option<&str>,
    verifying_key: &VerifyingKey,
    signature: &Signature,
    public_key_sha256: String,
) -> Result<ArtifactVerificationRecord, PlatformError> {
    let payload = signature_meta.payload.as_deref().ok_or_else(|| {
        PlatformError::security("cosign-ed25519 signatures require an inline payload")
    })?;
    verifying_key
        .verify(payload.as_bytes(), signature)
        .map_err(|e| {
            PlatformError::security(format!("artifact signature verification failed: {e}"))
        })?;

    let payload_json: serde_json::Value = serde_json::from_str(payload)
        .map_err(|e| PlatformError::security(format!("cosign payload is not valid json: {e}")))?;

    let digest = payload_json
        .get("critical")
        .and_then(|v| v.get("image"))
        .and_then(|v| v.get("docker-manifest-digest"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            PlatformError::security(
                "cosign payload is missing critical.image.docker-manifest-digest",
            )
        })?;
    if digest != format!("sha256:{artifact_sha256}") {
        return Err(PlatformError::security(format!(
            "cosign payload digest mismatch: expected sha256:{artifact_sha256}, got {digest}"
        )));
    }

    let repository = payload_json
        .get("optional")
        .and_then(|v| v.get("repository"))
        .and_then(|v| v.as_str())
        .map(str::to_string)
        .or_else(|| {
            payload_json
                .get("critical")
                .and_then(|v| v.get("identity"))
                .and_then(|v| v.get("docker-reference"))
                .and_then(|v| v.as_str())
                .map(str::to_string)
        });
    // Security: extract policy claims strictly from the signed cosign payload.
    // Never fall back to unsigned outer request metadata, and reject fail-closed
    // if outer metadata contradicts signed claims.
    let issuer = payload_json
        .get("optional")
        .and_then(|v| v.get("issuer"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let identity = payload_json
        .get("optional")
        .and_then(|v| v.get("identity"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let namespace = payload_json
        .get("optional")
        .and_then(|v| v.get("namespace"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    for (field, outer, signed) in [
        (
            "issuer",
            signature_meta.issuer.as_deref(),
            issuer.as_deref(),
        ),
        (
            "identity",
            signature_meta.identity.as_deref(),
            identity.as_deref(),
        ),
        (
            "repository",
            signature_meta.repository.as_deref(),
            repository.as_deref(),
        ),
        (
            "namespace",
            signature_meta.namespace.as_deref(),
            namespace.as_deref(),
        ),
    ] {
        if let Some(outer_val) = outer {
            if signed != Some(outer_val) {
                return Err(PlatformError::security(format!(
                    "cosign unsigned metadata '{field}' does not match signed payload claim"
                )));
            }
        }
    }

    enforce_expected_namespace(namespace.as_deref(), expected_namespace)?;
    enforce_allowed_claim("issuer", issuer.as_deref(), &policy.allowed_issuers)?;
    enforce_allowed_claim("identity", identity.as_deref(), &policy.allowed_identities)?;
    enforce_allowed_claim(
        "repository",
        repository.as_deref(),
        &policy.allowed_repositories,
    )?;
    enforce_allowed_claim(
        "namespace",
        namespace.as_deref(),
        &policy.allowed_namespaces,
    )?;

    Ok(ArtifactVerificationRecord {
        sha256: artifact_sha256.to_string(),
        verified: true,
        algorithm: Some("cosign-ed25519".to_string()),
        issuer,
        identity,
        repository,
        namespace,
        public_key_sha256: Some(public_key_sha256),
        verified_at_unix_secs: now_unix_secs(),
    })
}

// Sigstore bundle verification binds the deploy policy to Fulcio issuer and identity.
fn verify_sigstore_bundle_signature(
    policy: &SignaturePolicy,
    artifact_sha256: &str,
    signature_meta: &ArtifactSignature,
    expected_namespace: Option<&str>,
) -> Result<ArtifactVerificationRecord, PlatformError> {
    if !policy.allowed_repositories.is_empty() || !policy.allowed_namespaces.is_empty() {
        return Err(PlatformError::security(
            "sigstore-bundle verification currently supports issuer/identity policy only",
        ));
    }
    if policy.require_signature
        && (policy.allowed_issuers.is_empty() || policy.allowed_identities.is_empty())
    {
        return Err(PlatformError::security(
            "sigstore-bundle verification requires non-empty allowed_issuers and allowed_identities",
        ));
    }
    enforce_expected_namespace(signature_meta.namespace.as_deref(), expected_namespace)?;

    let payload = signature_meta.payload.as_deref().ok_or_else(|| {
        PlatformError::security("sigstore-bundle signatures require an inline bundle payload")
    })?;
    let issuer = signature_meta.issuer.as_deref().ok_or_else(|| {
        PlatformError::security("sigstore-bundle signatures require an issuer claim")
    })?;
    let identity = signature_meta.identity.as_deref().ok_or_else(|| {
        PlatformError::security("sigstore-bundle signatures require an identity claim")
    })?;

    enforce_allowed_claim("issuer", Some(issuer), &policy.allowed_issuers)?;
    enforce_allowed_claim("identity", Some(identity), &policy.allowed_identities)?;

    let trusted_root = TrustedRoot::from_json(SIGSTORE_PRODUCTION_TRUSTED_ROOT).map_err(|e| {
        PlatformError::security(format!("failed to load Sigstore trusted root: {e}"))
    })?;
    let bundle = Bundle::from_json(payload)
        .map_err(|e| PlatformError::security(format!("invalid Sigstore bundle: {e}")))?;
    let digest = Sha256Hash::from_hex(artifact_sha256).map_err(|e| {
        PlatformError::security(format!(
            "invalid artifact digest for Sigstore verification: {e}"
        ))
    })?;

    let verification_policy = VerificationPolicy::new(identity, issuer);
    let verifier = SigstoreVerifier::new(&trusted_root).map_err(|e| {
        PlatformError::security(format!("failed to initialize Sigstore verifier: {e}"))
    })?;
    verifier
        .verify(digest, &bundle, &verification_policy)
        .map_err(|e| {
            PlatformError::security(format!("Sigstore bundle verification failed: {e}"))
        })?;

    Ok(ArtifactVerificationRecord {
        sha256: artifact_sha256.to_string(),
        verified: true,
        algorithm: Some("sigstore-bundle".to_string()),
        issuer: Some(issuer.to_string()),
        identity: Some(identity.to_string()),
        repository: None,
        namespace: None,
        public_key_sha256: None,
        verified_at_unix_secs: now_unix_secs(),
    })
}

fn enforce_allowed_claim(
    claim_name: &str,
    value: Option<&str>,
    allowed: &[String],
) -> Result<(), PlatformError> {
    if allowed.is_empty() {
        return Ok(());
    }
    let Some(value) = value else {
        return Err(PlatformError::security(format!(
            "artifact signature is missing required {} claim",
            claim_name
        )));
    };
    if allowed.iter().any(|candidate| candidate == value) {
        return Ok(());
    }
    Err(PlatformError::security(format!(
        "artifact signature {} claim '{}' is not allowed by deploy-ingress policy",
        claim_name, value
    )))
}

#[cfg(test)]
mod tests {
    use super::{canonical_native_artifact_claims, verify_artifact_signature};
    use crate::app::SignaturePolicy;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use common::deploy::{ArtifactSignature, RemoteArtifactSource};
    use ed25519_dalek::{Signer, SigningKey};

    fn test_pubkey_b64(seed_byte: u8) -> String {
        let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
        STANDARD.encode(signing_key.verifying_key().to_bytes())
    }

    fn sign_artifact_claims(
        sha256: &str,
        issuer: Option<&str>,
        repository: Option<&str>,
        namespace: Option<&str>,
    ) -> ArtifactSignature {
        let signing_key = SigningKey::from_bytes(&[7u8; 32]);
        let claims = serde_json::to_vec(&serde_json::json!({
            "sha256": sha256,
            "issuer": issuer,
            "identity": serde_json::Value::Null,
            "repository": repository,
            "namespace": namespace,
        }))
        .unwrap();
        let signature = signing_key.sign(&claims);
        ArtifactSignature {
            algorithm: "ed25519".to_string(),
            public_key: STANDARD.encode(signing_key.verifying_key().to_bytes()),
            signature: STANDARD.encode(signature.to_bytes()),
            payload: None,
            issuer: issuer.map(ToOwned::to_owned),
            identity: None,
            repository: repository.map(ToOwned::to_owned),
            namespace: namespace.map(ToOwned::to_owned),
        }
    }

    fn sign_cosign_payload(
        sha256: &str,
        docker_reference: &str,
        issuer: Option<&str>,
        repository: Option<&str>,
        namespace: Option<&str>,
    ) -> ArtifactSignature {
        let signing_key = SigningKey::from_bytes(&[8u8; 32]);
        let payload = serde_json::json!({
            "critical": {
                "identity": {
                    "docker-reference": docker_reference,
                },
                "image": {
                    "docker-manifest-digest": format!("sha256:{sha256}"),
                },
                "type": "cosign container image signature",
            },
            "optional": {
                "issuer": issuer,
                "repository": repository,
                "namespace": namespace,
            }
        })
        .to_string();
        let signature = signing_key.sign(payload.as_bytes());
        ArtifactSignature {
            algorithm: "cosign-ed25519".to_string(),
            public_key: STANDARD.encode(signing_key.verifying_key().to_bytes()),
            signature: STANDARD.encode(signature.to_bytes()),
            payload: Some(payload),
            issuer: issuer.map(ToOwned::to_owned),
            identity: None,
            repository: repository.map(ToOwned::to_owned),
            namespace: namespace.map(ToOwned::to_owned),
        }
    }

    #[test]
    fn test_native_artifact_claims_canonical_bytes_are_deterministic() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let sig = sign_artifact_claims(
            sha256,
            Some("https://token.actions.githubusercontent.com"),
            Some("example-org/hello"),
            Some("production"),
        );
        let bytes = canonical_native_artifact_claims(sha256, &sig).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert_eq!(
            text,
            r#"{"identity":null,"issuer":"https://token.actions.githubusercontent.com","namespace":"production","repository":"example-org/hello","sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}"#
        );
    }

    #[test]
    fn test_verify_artifact_signature_accepts_valid_signed_claims() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(sign_artifact_claims(
                sha256,
                Some("https://token.actions.githubusercontent.com"),
                Some("example-org/hello"),
                Some("production"),
            )),
        };
        let verification = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(7)],
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect("signature should verify");

        assert!(verification.verified);
        assert_eq!(verification.algorithm.as_deref(), Some("ed25519"));
    }

    #[test]
    fn test_verify_artifact_signature_rejects_untrusted_key() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(sign_artifact_claims(
                sha256,
                Some("https://issuer.example"),
                Some("example-org/hello"),
                Some("production"),
            )),
        };
        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(99)],
                allowed_issuers: vec!["https://issuer.example".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("untrusted key must be rejected");
        assert!(err.to_string().contains("not trusted"));

        // Also reject when require_signature=true and trusted_public_keys is empty
        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: Vec::new(),
                allowed_issuers: vec!["https://issuer.example".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("empty trusted_public_keys must fail closed when require_signature=true");
        assert!(err.to_string().contains("trusted_public_keys"));
    }

    #[test]
    fn test_verify_artifact_signature_rejects_cross_namespace_replay() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(sign_artifact_claims(
                sha256,
                Some("https://issuer.example"),
                Some("example-org/hello"),
                Some("staging"),
            )),
        };
        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(7)],
                allowed_issuers: vec!["https://issuer.example".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["staging".to_string(), "production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("signature signed for staging must not deploy to production");
        assert!(err
            .to_string()
            .contains("does not match target app namespace"));
    }

    #[test]
    fn test_verify_artifact_signature_rejects_disallowed_repository() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(sign_artifact_claims(
                sha256,
                Some("https://issuer.example"),
                Some("evil/repo"),
                Some("production"),
            )),
        };
        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(7)],
                allowed_issuers: vec!["https://issuer.example".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("repository policy should reject signature");

        assert!(err.to_string().contains("repository claim"));
    }

    #[test]
    fn test_verify_artifact_signature_accepts_cosign_payload_mode() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(sign_cosign_payload(
                sha256,
                "ghcr.io/example-org/hello:latest",
                Some("https://token.actions.githubusercontent.com"),
                Some("example-org/hello"),
                Some("production"),
            )),
        };

        let verification = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(8)],
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect("cosign signature should verify");

        assert!(verification.verified);
        assert_eq!(verification.algorithm.as_deref(), Some("cosign-ed25519"));
        assert_eq!(
            verification.repository.as_deref(),
            Some("example-org/hello")
        );
    }

    #[test]
    fn test_verify_artifact_signature_rejects_cosign_digest_mismatch() {
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
            credential_ref: None,
            signature: Some(sign_cosign_payload(
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                "ghcr.io/example-org/hello:latest",
                Some("https://token.actions.githubusercontent.com"),
                Some("example-org/hello"),
                Some("production"),
            )),
        };

        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(8)],
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_identities: Vec::new(),
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            &artifact,
            Some("production"),
        )
        .expect_err("cosign digest mismatch should be rejected");

        assert!(err.to_string().contains("cosign payload digest mismatch"));
    }

    #[test]
    fn test_sigstore_bundle_does_not_require_dummy_ed25519_and_enforces_allowlists() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(ArtifactSignature {
                algorithm: "sigstore-bundle".to_string(),
                public_key: String::new(),
                signature: String::new(),
                payload: Some("{}".to_string()),
                issuer: Some("https://token.actions.githubusercontent.com".to_string()),
                identity: Some("https://github.com/org/repo/.github/workflows/ci.yml".to_string()),
                repository: None,
                namespace: None,
            }),
        };
        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: Vec::new(),
                allowed_issuers: Vec::new(),
                allowed_identities: Vec::new(),
                allowed_repositories: Vec::new(),
                allowed_namespaces: Vec::new(),
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("sigstore-bundle without issuer/identity allowlists must fail closed");
        assert!(err.to_string().contains("allowed_issuers"));
    }

    #[test]
    fn cosign_rejects_unsigned_outer_metadata_spoofing_when_optional_claims_omitted() {
        let sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let payload = serde_json::json!({
            "critical": {
                "identity": { "docker-reference": "ghcr.io/example-org/hello" },
                "image": { "docker-manifest-digest": format!("sha256:{sha256}") },
                "type": "cosign container image signature"
            },
            "optional": {
                "repository": "example-org/hello"
            }
        })
        .to_string();
        let signing_key = SigningKey::from_bytes(&[9u8; 32]);
        let sig = signing_key.sign(payload.as_bytes());
        let artifact = RemoteArtifactSource {
            url: "https://example.test/app.wasm".to_string(),
            reference: None,
            sha256: sha256.to_string(),
            credential_ref: None,
            signature: Some(ArtifactSignature {
                algorithm: "cosign-ed25519".to_string(),
                public_key: test_pubkey_b64(9),
                signature: STANDARD.encode(sig.to_bytes()),
                payload: Some(payload),
                // Attacker supplies unsigned outer metadata claiming trusted issuer/namespace
                issuer: Some("https://token.actions.githubusercontent.com".to_string()),
                identity: Some("ci-bot".to_string()),
                repository: None,
                namespace: Some("production".to_string()),
            }),
        };

        let err = verify_artifact_signature(
            &SignaturePolicy {
                require_signature: true,
                trusted_public_keys: vec![test_pubkey_b64(9)],
                allowed_issuers: vec!["https://token.actions.githubusercontent.com".to_string()],
                allowed_identities: vec!["ci-bot".to_string()],
                allowed_repositories: vec!["example-org/hello".to_string()],
                allowed_namespaces: vec!["production".to_string()],
            },
            sha256,
            &artifact,
            Some("production"),
        )
        .expect_err("unsigned outer metadata must never satisfy cosign policy claims");
        assert!(err.to_string().contains("unsigned metadata"));
    }
}
