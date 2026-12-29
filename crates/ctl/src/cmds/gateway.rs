// crates/ctl/src/cmds/gateway.rs
use anyhow::Result;
use clap::{Args, Subcommand};
use colored::Colorize;
use common::types::{AppId, GatewayRouteConfig};
use messaging::{events::Event, NatsBus};

#[derive(Args)]
pub struct GatewayArgs {
    #[command(subcommand)]
    pub action: GatewayAction,
}

#[derive(Subcommand)]
pub enum GatewayAction {
    /// Set authentication policy for a route
    SetAuth {
        app_id: String,
        #[arg(long, default_value = "none")]
        policy: String,
        #[arg(long, value_delimiter = ',')]
        roles: Vec<String>,
        #[arg(long)]
        client_id: Option<String>,
    },
    /// Set CORS policy for a route
    SetCors {
        app_id: String,
        #[arg(long, value_delimiter = ',')]
        origins: Vec<String>,
        #[arg(long)]
        credentials: bool,
        #[arg(long, default_value = "86400")]
        max_age: u32,
    },
    /// Set rate limit for a route
    SetRateLimit {
        app_id: String,
        #[arg(long)]
        rps: u32,
        #[arg(long)]
        burst: u32,
        #[arg(long)]
        distributed: bool,
    },
    /// Set circuit breaker config for a route
    SetCircuitBreaker {
        app_id: String,
        #[arg(long, default_value = "5")]
        failure_threshold: u32,
        #[arg(long, default_value = "30")]
        reset_timeout: u32,
    },
    /// Set mTLS policy and internal workload mTLS forwarding for a route
    SetMtls {
        app_id: String,
        /// Route-level mTLS requirement: none | present | verified
        #[arg(long, default_value = "none")]
        mtls: String,
        /// Inject host-managed SPIFFE Client-Cert on internal_gateway calls to this app
        #[arg(long)]
        forward_workload_mtls: bool,
    },
    /// Show gateway config for a route
    Show { app_id: String },
    /// Remove gateway config for a route (revert to public)
    Reset { app_id: String },
}

pub async fn run(
    args: GatewayArgs,
    bus: &NatsBus,
    node_api: &str,
    http: &reqwest::Client,
) -> Result<()> {
    match args.action {
        GatewayAction::SetAuth {
            app_id,
            policy,
            roles,
            client_id,
        } => {
            let app_id = parse_app_id(&app_id)?;
            let auth = match policy.as_str() {
                "none" => common::types::AuthPolicy::None,
                "authenticated" => common::types::AuthPolicy::Authenticated,
                "roles" => common::types::AuthPolicy::Roles {
                    allowed_roles: roles,
                    client_id,
                },
                other => anyhow::bail!("unknown auth policy: {}", other),
            };
            let mut config = fetch_existing_gateway_config(node_api, http, &app_id).await?;
            config.auth = auth;
            publish_config_update(bus, app_id, config).await
        }
        GatewayAction::SetCors {
            app_id,
            origins,
            credentials,
            max_age,
        } => {
            let app_id = parse_app_id(&app_id)?;
            let cors = common::types::CorsPolicy {
                allowed_origins: origins,
                allowed_methods: common::types::CorsPolicy::default_methods(),
                allowed_headers: common::types::CorsPolicy::default_headers(),
                expose_headers: vec![],
                allow_credentials: credentials,
                max_age_secs: max_age,
            };
            let mut config = fetch_existing_gateway_config(node_api, http, &app_id).await?;
            config.cors = Some(cors);
            publish_config_update(bus, app_id, config).await
        }
        GatewayAction::SetRateLimit {
            app_id,
            rps,
            burst,
            distributed,
        } => {
            let app_id = parse_app_id(&app_id)?;
            let rate_limit = common::types::RouteRateLimit {
                requests_per_second: rps,
                burst_capacity: burst,
                distributed,
            };
            let mut config = fetch_existing_gateway_config(node_api, http, &app_id).await?;
            config.rate_limit = Some(rate_limit);
            publish_config_update(bus, app_id, config).await
        }
        GatewayAction::SetCircuitBreaker {
            app_id,
            failure_threshold,
            reset_timeout,
        } => {
            let app_id = parse_app_id(&app_id)?;
            let cb = common::types::CircuitBreakerConfig {
                failure_threshold,
                reset_timeout_secs: reset_timeout,
                failure_criteria: common::types::FailureCriteria::ServerErrors,
            };
            let mut config = fetch_existing_gateway_config(node_api, http, &app_id).await?;
            config.circuit_breaker = Some(cb);
            publish_config_update(bus, app_id, config).await
        }
        GatewayAction::SetMtls {
            app_id,
            mtls,
            forward_workload_mtls,
        } => {
            let app_id = parse_app_id(&app_id)?;
            let mtls_req = match mtls.trim().to_ascii_lowercase().as_str() {
                "none" => common::types::MtlsRequirement::None,
                "present" => common::types::MtlsRequirement::Present,
                "verified" => common::types::MtlsRequirement::Verified,
                other => anyhow::bail!(
                    "unknown mTLS requirement '{other}'; expected none | present | verified"
                ),
            };
            let mut config = fetch_existing_gateway_config(node_api, http, &app_id).await?;
            config.mtls = mtls_req;
            config.forward_workload_mtls = forward_workload_mtls;
            publish_config_update(bus, app_id, config).await
        }
        GatewayAction::Show { app_id } => {
            let url = format!("{}/admin/gateway/{}", node_api, app_id);
            let resp = http.get(&url).send().await?;
            if resp.status().is_success() {
                let body: serde_json::Value = resp.json().await?;
                println!("{}", serde_json::to_string_pretty(&body)?);
            } else {
                anyhow::bail!("Failed to fetch gateway config: {}", resp.status());
            }
            Ok(())
        }
        GatewayAction::Reset { app_id } => {
            let app_id = parse_app_id(&app_id)?;
            let event = Event::GatewayConfigRemove {
                app_id: app_id.clone(),
            };
            bus.publish(&event).await?;
            println!(
                "{} Gateway config removed for {}",
                "✓".green(),
                app_id.0.cyan()
            );
            Ok(())
        }
    }
}

/// Fetch the currently persisted `GatewayRouteConfig` from the node admin API
/// so partial `wasm-ctl gateway set-*` mutations never silently wipe existing
/// `auth`, `mtls`, `cors`, `rate_limit`, `circuit_breaker`, or `endpoints`.
///
/// Fails closed on non-404 HTTP errors or malformed envelopes.
async fn fetch_existing_gateway_config(
    node_api: &str,
    http: &reqwest::Client,
    app_id: &AppId,
) -> Result<GatewayRouteConfig> {
    let url = format!("{}/admin/gateway/{}", node_api, app_id.0);
    let resp =
        http.get(&url).send().await.map_err(|e| {
            anyhow::anyhow!("failed to fetch existing gateway config from {url}: {e}")
        })?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(GatewayRouteConfig::default());
    }
    if !resp.status().is_success() {
        anyhow::bail!(
            "refusing to overwrite gateway config: GET {} returned {}",
            url,
            resp.status()
        );
    }
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| anyhow::anyhow!("failed to parse existing gateway config envelope: {e}"))?;
    parse_gateway_config_envelope(body)
}

fn parse_gateway_config_envelope(body: serde_json::Value) -> Result<GatewayRouteConfig> {
    if let Some(inner) = body.get("config") {
        serde_json::from_value::<GatewayRouteConfig>(inner.clone())
            .map_err(|e| anyhow::anyhow!("invalid gateway config inside admin envelope: {e}"))
    } else {
        serde_json::from_value::<GatewayRouteConfig>(body)
            .map_err(|e| anyhow::anyhow!("invalid gateway config JSON response: {e}"))
    }
}

fn parse_app_id(s: &str) -> Result<AppId> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 2 {
        anyhow::bail!("app_id must be <name>:<version>");
    }
    Ok(AppId::new(parts[0], parts[1]))
}

async fn publish_config_update(
    bus: &NatsBus,
    app_id: AppId,
    config: GatewayRouteConfig,
) -> Result<()> {
    let event = Event::GatewayConfigUpdate {
        app_id: app_id.clone(),
        config,
    };
    bus.publish(&event).await?;
    println!(
        "{} Gateway config updated for {}",
        "✓".green(),
        app_id.0.cyan()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{GatewayAction, GatewayArgs};
    use clap::Parser;

    #[derive(Parser)]
    struct GatewayCliTestHarness {
        #[command(flatten)]
        args: GatewayArgs,
    }

    #[test]
    fn test_set_rate_limit_defaults_to_node_local() {
        let parsed = GatewayCliTestHarness::parse_from([
            "wasm-ctl",
            "set-rate-limit",
            "api:v1",
            "--rps",
            "100",
            "--burst",
            "20",
        ]);

        match parsed.args.action {
            GatewayAction::SetRateLimit { distributed, .. } => assert!(!distributed),
            other => panic!(
                "expected SetRateLimit, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    #[test]
    fn test_set_rate_limit_requires_explicit_distributed_opt_in() {
        let parsed = GatewayCliTestHarness::parse_from([
            "wasm-ctl",
            "set-rate-limit",
            "api:v1",
            "--rps",
            "100",
            "--burst",
            "20",
            "--distributed",
        ]);

        match parsed.args.action {
            GatewayAction::SetRateLimit { distributed, .. } => assert!(distributed),
            other => panic!(
                "expected SetRateLimit, got {:?}",
                std::mem::discriminant(&other)
            ),
        }
    }

    #[test]
    fn parse_gateway_config_envelope_preserves_existing_auth_and_mtls() {
        let envelope = serde_json::json!({
            "app_id": "api:v1",
            "config": {
                "auth": "authenticated",
                "mtls": "verified",
                "forward_workload_mtls": true
            }
        });
        let cfg = super::parse_gateway_config_envelope(envelope).unwrap();
        assert_eq!(cfg.auth, common::types::AuthPolicy::Authenticated);
        assert_eq!(cfg.mtls, common::types::MtlsRequirement::Verified);
        assert!(cfg.forward_workload_mtls);
    }
}
