use anyhow::Result;
use remotedesk_common::config::load_toml_or_default;
use remotedesk_server::{start_server, ServerConfig};
use std::path::PathBuf;
use tracing::info;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("server.toml"));

    let cfg: ServerConfig = load_toml_or_default(&cfg_path)?;
    let (addr, handle) = start_server(cfg).await?;
    info!(%addr, "RemoteDesk rendezvous & relay server running");

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
        }
        res = handle => {
            res??;
        }
    }
    Ok(())
}
