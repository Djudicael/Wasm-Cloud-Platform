use common::{error::PlatformError, types::AppConfig};
use secrets::SecretProvider;

pub(crate) async fn resolve_declared(
    config: &AppConfig,
    provider: Option<&dyn SecretProvider>,
) -> Result<Vec<(String, String)>, PlatformError> {
    let mut result = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for key in &config.secret_keys {
        if key.is_empty()
            || key.len() > 256
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || crate::config_validator::RESERVED_VARS.contains(&key.as_str())
            || !seen.insert(key)
        {
            return Err(PlatformError::ConfigValidation(
                "invalid declared secret key".into(),
            ));
        }
        let provider = provider.ok_or_else(|| {
            PlatformError::ConfigValidation("declared secret provider unavailable".into())
        })?;
        let value = provider.get(&config.id, key).await.map_err(|_| {
            PlatformError::ConfigValidation(format!("declared secret unavailable: {key}"))
        })?;
        if value.contains('\0') {
            return Err(PlatformError::ConfigValidation(
                "secret cannot be an environment value".into(),
            ));
        }
        result.push((key.clone(), value));
    }
    Ok(result)
}

/// Resolve host-managed outbound mTLS PEM material from `SecretProvider`.
///
/// Private key bytes are kept strictly on the host inside `OutboundMtlsMaterial`
/// and are never added to the guest WASI environment variables.
pub(crate) async fn resolve_outbound_mtls(
    config: &AppConfig,
    provider: Option<&dyn SecretProvider>,
) -> Result<Option<runtime::executor::OutboundMtlsMaterial>, PlatformError> {
    let Some(mtls) = config
        .policy
        .as_ref()
        .and_then(|policy| policy.network.as_ref())
        .and_then(|net| net.outbound_mtls.as_ref())
    else {
        return Ok(None);
    };
    let validated = mtls
        .validate_and_canonicalize()
        .map_err(PlatformError::ConfigValidation)?;
    let provider = provider.ok_or_else(|| {
        PlatformError::ConfigValidation("outbound_mtls secret provider unavailable".into())
    })?;
    let client_cert_pem = provider
        .get(&config.id, &validated.client_cert_secret)
        .await
        .map_err(|_| {
            PlatformError::ConfigValidation(format!(
                "outbound_mtls client_cert_secret unavailable: {}",
                validated.client_cert_secret
            ))
        })?
        .into_bytes();
    let client_key_pem = provider
        .get(&config.id, &validated.client_key_secret)
        .await
        .map_err(|_| {
            PlatformError::ConfigValidation(format!(
                "outbound_mtls client_key_secret unavailable: {}",
                validated.client_key_secret
            ))
        })?
        .into_bytes();
    let server_ca_pem = match validated.server_ca_secret.as_deref() {
        Some(key) => Some(
            provider
                .get(&config.id, key)
                .await
                .map_err(|_| {
                    PlatformError::ConfigValidation(format!(
                        "outbound_mtls server_ca_secret unavailable: {key}"
                    ))
                })?
                .into_bytes(),
        ),
        None => None,
    };

    Ok(Some(runtime::executor::OutboundMtlsMaterial {
        client_cert_pem,
        client_key_pem,
        server_ca_pem,
        allowed_hosts: validated.allowed_hosts,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn declared_values_are_scoped_ephemeral_and_refreshed_on_spawn() {
        let directory = tempfile::tempdir().unwrap();
        let store = storage::Store::open(&directory.path().join("state.redb")).unwrap();
        let provider = secrets::LocalSecretProvider::new(
            store.clone(),
            secrets::crypto::SymmetricKey::generate(),
        );
        let mut config = AppConfig::default_for(common::types::AppId("agents/worker:v1".into()));
        config.secret_keys = vec!["MODEL_API_KEY".into()];
        provider
            .set(&config.id, "MODEL_API_KEY", "first-private-value")
            .await
            .unwrap();
        provider
            .set(&config.id, "DATABASE_URL", "must-not-be-injected")
            .await
            .unwrap();
        store.save_config(&config).unwrap();
        assert_eq!(
            resolve_declared(&config, Some(&provider)).await.unwrap(),
            vec![("MODEL_API_KEY".into(), "first-private-value".into())]
        );
        provider
            .set(&config.id, "MODEL_API_KEY", "rotated-private-value")
            .await
            .unwrap();
        assert_eq!(
            resolve_declared(&config, Some(&provider)).await.unwrap()[0].1,
            "rotated-private-value"
        );
        assert!(
            !serde_json::to_string(&store.load_config(&config.id).unwrap().unwrap())
                .unwrap()
                .contains("private-value")
        );
        config.id = common::types::AppId("agents/other:v1".into());
        assert!(resolve_declared(&config, Some(&provider)).await.is_err());
    }
    #[tokio::test]
    async fn missing_provider_and_reserved_keys_fail_closed() {
        let mut config = AppConfig::default_for(common::types::AppId("agents/worker:v1".into()));
        assert!(resolve_declared(&config, None).await.unwrap().is_empty());
        for key in ["MISSING", "PORT", "BAD=KEY", ""] {
            config.secret_keys = vec![key.into()];
            assert!(resolve_declared(&config, None).await.is_err());
        }
    }

    #[tokio::test]
    async fn outbound_mtls_secrets_stay_on_host_and_fail_closed_when_missing() {
        let directory = tempfile::tempdir().unwrap();
        let store = storage::Store::open(&directory.path().join("state.redb")).unwrap();
        let provider =
            secrets::LocalSecretProvider::new(store, secrets::crypto::SymmetricKey::generate());
        let mut config = AppConfig::default_for(common::types::AppId("agents/relay:v1".into()));
        config.policy = Some(common::policy::PolicyConfig {
            network: Some(common::policy::NetworkPolicyConfig {
                outbound_mtls: Some(common::policy::OutboundMtlsPolicy {
                    client_cert_secret: "MTLS_CLIENT_CERT".into(),
                    client_key_secret: "MTLS_CLIENT_KEY".into(),
                    server_ca_secret: Some("MTLS_SERVER_CA".into()),
                    allowed_hosts: vec!["MTLS.IDP.EXAMPLE".into()],
                }),
                ..Default::default()
            }),
            ..Default::default()
        });

        // Missing secrets fail closed.
        assert!(resolve_outbound_mtls(&config, Some(&provider))
            .await
            .is_err());

        provider
            .set(&config.id, "MTLS_CLIENT_CERT", "CERT_PEM")
            .await
            .unwrap();
        provider
            .set(&config.id, "MTLS_CLIENT_KEY", "PRIVATE_KEY_PEM")
            .await
            .unwrap();
        provider
            .set(&config.id, "MTLS_SERVER_CA", "CA_PEM")
            .await
            .unwrap();

        let resolved = resolve_outbound_mtls(&config, Some(&provider))
            .await
            .unwrap()
            .expect("outbound mTLS material should resolve");
        assert_eq!(resolved.client_cert_pem, b"CERT_PEM");
        assert_eq!(resolved.client_key_pem, b"PRIVATE_KEY_PEM");
        assert_eq!(
            resolved.server_ca_pem.as_deref(),
            Some(b"CA_PEM".as_slice())
        );
        assert_eq!(resolved.allowed_hosts, vec!["mtls.idp.example"]);

        // Debug representation must redact private key bytes.
        let dbg = format!("{resolved:?}");
        assert!(!dbg.contains("PRIVATE_KEY_PEM"));

        // Guest environment variables remain empty (no private key exposure to WASI guest).
        assert!(resolve_declared(&config, Some(&provider))
            .await
            .unwrap()
            .is_empty());
    }
}
