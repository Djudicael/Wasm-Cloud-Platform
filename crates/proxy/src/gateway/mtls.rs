//! RFC 8705 §3 certificate-bound access token (`cnf["x5t#S256"]`) verification
//! and route/endpoint mTLS policy enforcement for the API Gateway.

use common::types::MtlsRequirement;
use subtle::ConstantTimeEq;

use crate::tls::PeerClientCert;

/// Error returned when a request violates a gateway mTLS policy or RFC 8705 §3
/// certificate-bound token check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MtlsAuthError {
    pub status_code: u16,
    pub error_code: &'static str,
    pub message: &'static str,
}

impl std::fmt::Display for MtlsAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.error_code, self.status_code, self.message
        )
    }
}

impl std::error::Error for MtlsAuthError {}

/// Enforce a route- or endpoint-level `MtlsRequirement` against the TLS peer
/// certificate captured on the connection.
pub fn enforce_mtls_requirement(
    requirement: MtlsRequirement,
    peer_cert: Option<&PeerClientCert>,
) -> Result<(), MtlsAuthError> {
    if requirement != MtlsRequirement::None {
        if let Some(cert) = peer_cert {
            if cert.is_expired() {
                return Err(MtlsAuthError {
                    status_code: 401,
                    error_code: "mtls_cert_expired",
                    message: "client certificate has expired; reconnect with a valid certificate",
                });
            }
        }
    }
    match requirement {
        MtlsRequirement::None => Ok(()),
        MtlsRequirement::Present => {
            if peer_cert.is_some() {
                Ok(())
            } else {
                Err(MtlsAuthError {
                    status_code: 401,
                    error_code: "mtls_required",
                    message: "client certificate required for this route",
                })
            }
        }
        MtlsRequirement::Verified => match peer_cert {
            Some(cert) if cert.verified => Ok(()),
            Some(_) => Err(MtlsAuthError {
                status_code: 403,
                error_code: "mtls_unverified",
                message: "CA-verified client certificate required for this route",
            }),
            None => Err(MtlsAuthError {
                status_code: 401,
                error_code: "mtls_required",
                message: "CA-verified client certificate required for this route",
            }),
        },
    }
}

/// Extract the RFC 8705 §3 `cnf["x5t#S256"]` confirmation thumbprint from JWT
/// claims, if present.
///
/// Returns:
/// - `Ok(None)` if the token is a regular bearer token without `cnf.x5t#S256`.
/// - `Ok(Some(thumbprint))` if `cnf.x5t#S256` is a valid non-empty string.
/// - `Err(...)` if `cnf` or `cnf.x5t#S256` is present but malformed (fail-closed).
pub fn extract_cnf_x5t_s256(raw_claims: &serde_json::Value) -> Result<Option<&str>, MtlsAuthError> {
    let Some(cnf) = raw_claims.get("cnf") else {
        return Ok(None);
    };
    if cnf.is_null() {
        return Ok(None);
    }
    let Some(cnf_obj) = cnf.as_object() else {
        return Err(MtlsAuthError {
            status_code: 401,
            error_code: "invalid_token",
            message: "malformed cnf claim in JWT",
        });
    };
    let Some(x5t_val) = cnf_obj.get("x5t#S256") else {
        return Ok(None);
    };
    let Some(thumbprint) = x5t_val.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(MtlsAuthError {
            status_code: 401,
            error_code: "invalid_token",
            message: "malformed cnf.x5t#S256 claim in JWT",
        });
    };
    Ok(Some(thumbprint))
}

/// Verify RFC 8705 §3 certificate-bound JWT confirmation (`cnf["x5t#S256"]`)
/// against the SHA-256 thumbprint of the presented mTLS client certificate.
///
/// - Regular Bearer JWTs (without `cnf.x5t#S256`) pass unchanged.
/// - Certificate-bound JWTs MUST be accompanied by a matching mTLS client
///   certificate (compared in constant time); missing or mismatched certificates
///   are rejected fail-closed with 401.
pub fn verify_jwt_cnf_thumbprint(
    raw_claims: &serde_json::Value,
    peer_x5t_s256: Option<&str>,
) -> Result<(), MtlsAuthError> {
    let Some(expected) = extract_cnf_x5t_s256(raw_claims)? else {
        return Ok(());
    };
    let Some(actual) = peer_x5t_s256 else {
        return Err(MtlsAuthError {
            status_code: 401,
            error_code: "mtls_token_binding_mismatch",
            message: "certificate-bound token requires matching mTLS client certificate",
        });
    };
    if expected.len() == actual.len() && bool::from(expected.as_bytes().ct_eq(actual.as_bytes())) {
        Ok(())
    } else {
        Err(MtlsAuthError {
            status_code: 401,
            error_code: "mtls_token_binding_mismatch",
            message: "client certificate thumbprint does not match token cnf.x5t#S256",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_bearer_jwt_without_cnf_passes_without_client_cert() {
        let claims = serde_json::json!({"sub": "user-1"});
        assert!(verify_jwt_cnf_thumbprint(&claims, None).is_ok());
    }

    #[test]
    fn certificate_bound_jwt_requires_exact_matching_thumbprint() {
        let thumbprint = crate::tls::compute_x5t_s256(b"client-leaf-der");
        let claims = serde_json::json!({
            "sub": "spiffe://cluster.local/ns/agents/app/worker:v4",
            "cnf": { "x5t#S256": thumbprint }
        });

        // Missing client cert -> 401
        let err = verify_jwt_cnf_thumbprint(&claims, None).unwrap_err();
        assert_eq!(err.status_code, 401);

        // Wrong client cert -> 401
        let other = crate::tls::compute_x5t_s256(b"other-client-der");
        let err = verify_jwt_cnf_thumbprint(&claims, Some(&other)).unwrap_err();
        assert_eq!(err.status_code, 401);

        // Exact matching thumbprint -> Ok
        assert!(verify_jwt_cnf_thumbprint(&claims, Some(&thumbprint)).is_ok());

        // Malformed cnf -> 401 fail-closed
        let bad = serde_json::json!({"sub": "u", "cnf": {"x5t#S256": ""}});
        assert_eq!(
            verify_jwt_cnf_thumbprint(&bad, Some(&thumbprint))
                .unwrap_err()
                .status_code,
            401
        );
    }

    #[test]
    fn mtls_requirement_enforces_present_and_verified() {
        let unverified = PeerClientCert::new(b"self-signed".to_vec(), false);
        let verified = PeerClientCert::new(b"ca-signed".to_vec(), true);

        assert!(enforce_mtls_requirement(MtlsRequirement::None, None).is_ok());

        assert_eq!(
            enforce_mtls_requirement(MtlsRequirement::Present, None)
                .unwrap_err()
                .status_code,
            401
        );
        assert!(enforce_mtls_requirement(MtlsRequirement::Present, Some(&unverified)).is_ok());
        assert!(enforce_mtls_requirement(MtlsRequirement::Present, Some(&verified)).is_ok());

        assert_eq!(
            enforce_mtls_requirement(MtlsRequirement::Verified, None)
                .unwrap_err()
                .status_code,
            401
        );
        assert_eq!(
            enforce_mtls_requirement(MtlsRequirement::Verified, Some(&unverified))
                .unwrap_err()
                .status_code,
            403
        );
        assert!(enforce_mtls_requirement(MtlsRequirement::Verified, Some(&verified)).is_ok());
    }
}
