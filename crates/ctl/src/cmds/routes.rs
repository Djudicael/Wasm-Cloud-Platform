// crates/ctl/src/cmds/routes.rs
use anyhow::Result;
use clap::{Args, Subcommand};
use colored::Colorize;
use common::types::{AppId, Route};
use messaging::{events::Event, NatsBus};

#[derive(Args)]
pub struct RoutesArgs {
    #[command(subcommand)]
    cmd: RoutesCmd,
}

#[derive(Subcommand)]
enum RoutesCmd {
    /// Add a new route
    Add {
        /// Host header to match (e.g. "api.myapp.com")
        #[arg(long)]
        host: String,
        /// Target app ID (e.g. "api-users:v2" or "product/app-api:v1")
        #[arg(long)]
        app: String,
        /// Path prefix to match (default "/")
        #[arg(long, default_value = "/")]
        path_prefix: String,
        /// Strip the matched path prefix before forwarding upstream
        #[arg(long, default_value_t = false)]
        strip_prefix: bool,
    },
    /// Remove an existing route (all prefixes for host when --path-prefix is omitted)
    Remove {
        #[arg(long)]
        host: String,
        /// Optional path prefix to remove without affecting other prefixes on the same host
        #[arg(long)]
        path_prefix: Option<String>,
    },
    /// List all routes (fetched from node API)
    List,
}

pub async fn run(args: RoutesArgs, bus: &NatsBus) -> Result<()> {
    match args.cmd {
        RoutesCmd::Add {
            host,
            app,
            path_prefix,
            strip_prefix,
        } => {
            let app_id = AppId::new_validate(&app)
                .map_err(|e| anyhow::anyhow!("invalid app ID '{app}': {e}"))?;
            let now = common::types::next_route_timestamp_ms();
            let event = Event::RouteAdd {
                route: Route {
                    host: host.clone(),
                    app_id,
                    path_prefix: path_prefix.clone(),
                    strip_prefix,
                    created_at: now,
                    updated_at: now,
                },
            };
            bus.publish(&event).await?;
            println!(
                "{} Route added: {}{} → {}",
                "✓".green(),
                host.cyan(),
                path_prefix.cyan(),
                app.yellow()
            );
        }
        RoutesCmd::Remove { host, path_prefix } => {
            bus.publish(&Event::RouteRemove {
                host: host.clone(),
                path_prefix: path_prefix.clone(),
            })
            .await?;
            match path_prefix {
                Some(prefix) => println!(
                    "{} Route removed: {}{}",
                    "✓".green(),
                    host.cyan(),
                    prefix.cyan()
                ),
                None => println!("{} Route removed: {}", "✓".green(), host.cyan()),
            }
        }
        RoutesCmd::List => {
            println!("Use `wasm-ctl status` to fetch routes from the node API");
        }
    }
    Ok(())
}
