use anyhow::Result;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

const STUN_REQ_MAGIC: &[u8; 8] = b"RDSTUN01";
const STUN_RSP_MAGIC: &[u8; 8] = b"RDSTUNOK";

/// Lightweight UDP STUN-style endpoint reflector.
/// Client sends `RDSTUN01` + 8-byte nonce; server replies `RDSTUNOK` + nonce + observed SocketAddr string.
pub async fn run_stun_reflector(bind_addr: SocketAddr) -> Result<()> {
    let socket = UdpSocket::bind(bind_addr).await?;
    let mut buf = [0u8; 256];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((len, peer_addr)) => {
                if len >= 16 && &buf[..8] == STUN_REQ_MAGIC {
                    let mut reply = Vec::with_capacity(64);
                    reply.extend_from_slice(STUN_RSP_MAGIC);
                    reply.extend_from_slice(&buf[8..16]);
                    let addr_str = peer_addr.to_string();
                    reply.extend_from_slice(addr_str.as_bytes());
                    if let Err(e) = socket.send_to(&reply, peer_addr).await {
                        debug!(?peer_addr, error = %e, "stun reply send failed");
                    }
                }
            }
            Err(e) => {
                warn!(error = %e, "stun recv_from error");
            }
        }
    }
}
