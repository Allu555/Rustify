use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// QUIC rendezvous & relay listen address.
    pub bind_addr: SocketAddr,
    /// UDP STUN-style address reflection listen address.
    pub stun_addr: SocketAddr,
    /// Path to SQLite database file.
    pub db_path: PathBuf,
    /// Optional path to TLS certificate (PEM). Generated if missing.
    pub cert_path: Option<PathBuf>,
    /// Optional path to TLS private key (PKCS8 PEM). Generated if missing.
    pub key_path: Option<PathBuf>,
    /// Seconds before an idle peer without heartbeats is marked offline.
    pub heartbeat_timeout_secs: u64,
    /// Token bucket refill rate (requests/sec per IP).
    pub rate_limit_per_sec: f64,
    /// Token bucket burst capacity per IP.
    pub rate_limit_burst: f64,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            bind_addr: "0.0.0.0:21116"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 21116))),
            stun_addr: "0.0.0.0:21117"
                .parse()
                .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 21117))),
            db_path: PathBuf::from("remotedesk-server.db"),
            cert_path: None,
            key_path: None,
            heartbeat_timeout_secs: 60,
            rate_limit_per_sec: 120.0,
            rate_limit_burst: 300.0,
        }
    }
}
