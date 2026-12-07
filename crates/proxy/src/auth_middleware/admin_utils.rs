use common::auth::{validate_production_bearer_token, AuthConfig};
use serde::Deserialize;

/// Request body for token rotation endpoint.
#[derive(Deserialize)]
pub struct RotateTokenRequest {
    /// Which token to rotate: "read" or "write".
    pub token_type: String,

    /// The new token value. If not provided, a random token is generated.
    pub new_token: Option<String>,
}

impl std::fmt::Debug for RotateTokenRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RotateTokenRequest")
            .field("token_type", &self.token_type)
            .field("new_token", &self.new_token.as_ref().map(|_| "[REDACTED]"))
            .finish()
    }
}

/// Validate a token rotation request and return the new token value.
///
/// Returns `Ok(new_token)` if the request is valid, or an error message.
pub fn validate_rotation_request(req: &RotateTokenRequest) -> Result<String, String> {
    if req.token_type != "read" && req.token_type != "write" {
        return Err("token_type must be 'read' or 'write'".to_string());
    }

    let new_token = req
        .new_token
        .clone()
        .unwrap_or_else(AuthConfig::generate_token);

    if new_token.len() < 16 {
        return Err(format!(
            "new token must be at least 16 characters (got {})",
            new_token.len()
        ));
    }

    if new_token
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || !b.is_ascii())
    {
        return Err("new token must contain only printable non-whitespace ASCII characters".into());
    }

    if let Some(first) = new_token.chars().next() {
        if new_token.chars().all(|c| c == first) {
            return Err("new token must not be a repeated-character placeholder".into());
        }
    }

    Ok(new_token)
}

/// Validate a token rotation request against the current [`AuthConfig`].
///
/// Enforces production bearer-token strength when `require_production_strength`
/// is true, and prevents setting `read_token` equal to `write_token`.
pub fn validate_rotation_against_current(
    req: &RotateTokenRequest,
    current: &AuthConfig,
    require_production_strength: bool,
) -> Result<String, String> {
    let new_token = validate_rotation_request(req)?;

    if require_production_strength {
        validate_production_bearer_token(&req.token_type, Some(&new_token))?;
    }

    let other_token = match req.token_type.as_str() {
        "read" => current.write_token.as_deref(),
        "write" => current.read_token.as_deref(),
        _ => None,
    };
    if let Some(other) = other_token {
        if common::crypto::constant_time_eq(new_token.as_bytes(), other.as_bytes()) {
            return Err("read_token and write_token must be distinct".to_string());
        }
    }

    Ok(new_token)
}

/// Check if a config file has overly permissive permissions.
///
/// On Unix, warns if the file is readable by group or others (mode & 0o077 != 0).
/// This prevents accidental exposure of auth tokens in shared environments.
pub fn check_config_file_permissions(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mode = metadata.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{:o}", mode & 0o777),
                    "config file has overly permissive permissions - \
                     other users can read the auth tokens. \
                     Recommended: chmod 600"
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

/// Check if the admin API TLS requirement is satisfied at startup.
///
/// Returns an error if auth is enabled with `require_tls = true` but
/// no TLS certificate is configured for the admin API.
pub fn check_admin_tls_requirement(
    auth_config: &AuthConfig,
    admin_tls_configured: bool,
) -> Result<(), String> {
    if !auth_config.enabled {
        return Ok(());
    }

    if !auth_config.require_tls {
        tracing::warn!(
            "Admin API authentication is enabled but TLS is NOT required. \
             Bearer tokens will be sent over plaintext HTTP. \
             Set auth.require_tls = true in production."
        );
        return Ok(());
    }

    if !admin_tls_configured {
        return Err(
            "Admin API requires TLS when authentication is enabled, \
             but no TLS certificate is configured. \
             Either:\n\
             1. Configure admin.tls_cert / admin.tls_key (or shared proxy.tls_cert / proxy.tls_key) for the admin HTTPS listener\n\
             2. Set auth.require_tls = false (NOT recommended for production)\n\
             3. Disable authentication (auth.enabled = false, NOT recommended)"
                .to_string(),
        );
    }

    Ok(())
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    #[test]
    fn rotation_request_debug_redacts_supplied_token() {
        let sentinel = "p10-secret-sentinel-123456";
        let request = RotateTokenRequest {
            token_type: "write".to_string(),
            new_token: Some(sentinel.to_string()),
        };
        let output = format!("{request:?}");
        assert!(!output.contains(sentinel));
        assert!(output.contains("[REDACTED]"));
    }

    #[test]
    fn rotation_against_current_rejects_duplicate_and_weak_prod_tokens() {
        let read = AuthConfig::generate_token();
        let write = AuthConfig::generate_token();
        let cfg = AuthConfig {
            enabled: true,
            read_token: Some(read.clone()),
            write_token: Some(write.clone()),
            ..Default::default()
        };

        // Rotating read_token to equal write_token must fail
        let dup = RotateTokenRequest {
            token_type: "read".to_string(),
            new_token: Some(write),
        };
        assert!(validate_rotation_against_current(&dup, &cfg, false).is_err());

        // Weak non-64-hex token fails when production strength is required
        let weak = RotateTokenRequest {
            token_type: "write".to_string(),
            new_token: Some("short_but_over_16_chars".to_string()),
        };
        assert!(validate_rotation_against_current(&weak, &cfg, true).is_err());
        assert!(validate_rotation_against_current(&weak, &cfg, false).is_ok());

        // Repeated character placeholder fails even outside production
        let repeated = RotateTokenRequest {
            token_type: "write".to_string(),
            new_token: Some("a".repeat(64)),
        };
        assert!(validate_rotation_against_current(&repeated, &cfg, false).is_err());
    }
}
