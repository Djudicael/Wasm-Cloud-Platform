//! Auth config reload support for the node admin surface.

use std::sync::Arc;

/// Reload admin auth config, artifact peer tokens, and mTLS client CA bundles
/// from disk on SIGHUP.
///
/// Enforces production auth invariants (`enabled && require_tls` plus random
/// 64-hex production tokens) so a SIGHUP reload can never downgrade a hardened
/// production node.
pub(crate) fn setup_sighup_handler(
    auth_config: Arc<tokio::sync::RwLock<common::auth::AuthConfig>>,
    artifact_peer_tokens: Arc<
        tokio::sync::RwLock<Vec<storage::artifact_server::ArtifactPeerTokenConfig>>,
    >,
    config_path: Option<String>,
    mtls_reloaders: Vec<proxy::tls::MtlsCaReloader>,
    production_mode: bool,
) {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};

        tokio::spawn(async move {
            let mut stream = match signal(SignalKind::hangup()) {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!(error = %e, "failed to install SIGHUP handler");
                    return;
                }
            };
            loop {
                stream.recv().await;

                for reloader in &mtls_reloaders {
                    if let Err(e) = reloader.reload() {
                        tracing::error!(
                            error = %e,
                            "mTLS client CA reload failed - keeping active verifier"
                        );
                    }
                }

                if let Some(ref path) = config_path {
                    tracing::info!("SIGHUP received - reloading auth config from file");

                    match config::load_config(
                        Some(std::path::Path::new(path)),
                        &config::CliOverrides::default(),
                    ) {
                        Ok(new_config) => {
                            let new_auth: common::auth::AuthConfig = new_config.auth.clone().into();
                            if production_mode {
                                if !new_auth.enabled || !new_auth.require_tls {
                                    tracing::error!(
                                        "SIGHUP auth reload rejected in production: auth.enabled and auth.require_tls must remain true"
                                    );
                                    continue;
                                }
                                if let Err(e) = common::auth::validate_production_bearer_token(
                                    "auth.write_token",
                                    new_auth.write_token.as_deref(),
                                ) {
                                    tracing::error!(
                                        error = %e,
                                        "SIGHUP auth reload rejected in production: invalid write_token"
                                    );
                                    continue;
                                }
                                if new_auth.read_token.is_some() {
                                    if let Err(e) = common::auth::validate_production_bearer_token(
                                        "auth.read_token",
                                        new_auth.read_token.as_deref(),
                                    ) {
                                        tracing::error!(
                                            error = %e,
                                            "SIGHUP auth reload rejected in production: invalid read_token"
                                        );
                                        continue;
                                    }
                                }
                            }
                            if let Err(e) = new_auth.validate() {
                                tracing::error!(
                                    error = %e,
                                    "auth config in file is invalid - keeping current config"
                                );
                            } else {
                                let new_write_token = new_auth.write_token.clone();
                                {
                                    let mut auth = auth_config.write().await;
                                    *auth = new_auth;
                                }
                                {
                                    let mut tokens = artifact_peer_tokens.write().await;
                                    tokens.clear();
                                    if let Some(token) = new_write_token {
                                        tokens.push(
                                            storage::artifact_server::ArtifactPeerTokenConfig::new(
                                                token, None, true, true,
                                            ),
                                        );
                                    }
                                }
                                tracing::info!(
                                    "auth config and artifact peer tokens reloaded from file"
                                );
                            }
                        }
                        Err(e) => {
                            tracing::error!(
                                error = %e,
                                "auth config reload failed admission - keeping current config"
                            );
                        }
                    }
                } else {
                    tracing::warn!("SIGHUP received but no config file path - cannot reload auth");
                }
            }
        });
    }
    #[cfg(not(unix))]
    {
        let _ = (
            auth_config,
            artifact_peer_tokens,
            config_path,
            mtls_reloaders,
            production_mode,
        );
    }
}
