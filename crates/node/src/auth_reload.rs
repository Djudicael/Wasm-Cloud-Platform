//! Auth config reload support for the node admin surface.

use std::sync::Arc;

/// Reload admin auth config and mTLS client CA bundles from disk on SIGHUP.
///
/// This keeps token rotation, CA rotation, and auth policy changes out of the
/// main startup path while preserving the current signal-driven behavior.
pub(crate) fn setup_sighup_handler(
    auth_config: Arc<tokio::sync::RwLock<common::auth::AuthConfig>>,
    config_path: Option<String>,
    mtls_reloaders: Vec<proxy::tls::MtlsCaReloader>,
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
                            if let Err(e) = new_auth.validate() {
                                tracing::error!(
                                    error = %e,
                                    "auth config in file is invalid - keeping current config"
                                );
                            } else {
                                let mut auth = auth_config.write().await;
                                *auth = new_auth;
                                tracing::info!("auth config reloaded from file");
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
        let _ = (auth_config, config_path);
    }
}
