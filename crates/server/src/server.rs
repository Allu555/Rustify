use crate::config::ServerConfig;
use crate::rate_limit::IpRateLimiter;
use crate::store::DeviceStore;
use crate::stun::run_stun_reflector;
use anyhow::{Context, Result};
use quinn::{Endpoint, RecvStream, SendStream, ServerConfig as QuinnServerConfig};
use remotedesk_common::{
    encode_frame, try_decode_frame, verify_signature, DeviceId, SignalingMessage,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, RwLock};
use tracing::{debug, info, warn};

#[derive(Clone)]
struct ConnectedPeer {
    public_key: [u8; 32],
    observed_addr: SocketAddr,
    last_heartbeat: Instant,
    tx: mpsc::Sender<SignalingMessage>,
}

struct ServerState {
    store: DeviceStore,
    peers: RwLock<HashMap<DeviceId, ConnectedPeer>>,
    rate_limiter: Mutex<IpRateLimiter>,
}

/// Start the QUIC rendezvous + encrypted-blind relay server and STUN reflector.
/// Returns the bound QUIC `SocketAddr` and a `JoinHandle` for the server task.
pub async fn start_server(
    cfg: ServerConfig,
) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
    let store = DeviceStore::open(&cfg.db_path)?;
    let state = Arc::new(ServerState {
        store,
        peers: RwLock::new(HashMap::new()),
        rate_limiter: Mutex::new(IpRateLimiter::new(
            cfg.rate_limit_per_sec,
            cfg.rate_limit_burst,
        )),
    });

    let (certs, key) = load_or_generate_tls(&cfg)?;
    let mut crypto = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("build rustls server config")?;
    crypto.alpn_protocols = vec![b"remotedesk-sig/1".to_vec()];

    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(crypto)
        .map_err(|e| anyhow::anyhow!("quinn tls config: {e}"))?;
    let mut server_config = QuinnServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        Duration::from_secs(cfg.heartbeat_timeout_secs.max(30))
            .try_into()
            .unwrap_or_default(),
    ));
    server_config.transport_config(Arc::new(transport));

    let endpoint = Endpoint::server(server_config, cfg.bind_addr)?;
    let local_addr = endpoint.local_addr()?;
    info!(%local_addr, stun_addr = %cfg.stun_addr, "RemoteDesk server listening");

    if !local_addr.ip().is_loopback() {
        let p1 = local_addr.port();
        let p2 = cfg.stun_addr.port();
        tokio::spawn(async move {
            if let Some(ext_ip) = crate::upnp::try_upnp_forward(&[p1, p2]).await {
                info!(
                    share_server = %format!("{ext_ip}:{p1}"),
                    share_stun = %format!("{ext_ip}:{p2}"),
                    "UPnP active: external users can connect using these addresses"
                );
            }
        });
    }

    let stun_addr = cfg.stun_addr;
    tokio::spawn(async move {
        if let Err(e) = run_stun_reflector(stun_addr).await {
            warn!(error = %e, "STUN reflector exited");
        }
    });

    // Spawn reaper for stale peers
    let reaper_state = Arc::clone(&state);
    let timeout = Duration::from_secs(cfg.heartbeat_timeout_secs);
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(15));
        loop {
            interval.tick().await;
            let now = Instant::now();
            let mut peers = reaper_state.peers.write().await;
            peers.retain(|id, peer| {
                let alive = now.duration_since(peer.last_heartbeat) < timeout;
                if !alive {
                    debug!(device_id = %id, "evicted stale peer");
                }
                alive
            });
        }
    });

    let handle = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                match incoming.await {
                    Ok(conn) => {
                        if let Err(e) = handle_connection(conn, st).await {
                            debug!(error = %e, "peer connection ended");
                        }
                    }
                    Err(e) => {
                        debug!(error = %e, "incoming QUIC handshake failed");
                    }
                }
            });
        }
        Ok(())
    });

    Ok((local_addr, handle))
}

async fn handle_connection(conn: quinn::Connection, state: Arc<ServerState>) -> Result<()> {
    let remote_addr = conn.remote_address();
    let (mut send, mut recv) = conn.accept_bi().await?;
    let (tx, mut rx) = mpsc::channel::<SignalingMessage>(256);

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let frame = match encode_frame(&msg) {
                Ok(f) => f,
                Err(_) => break,
            };
            if write_all_frame(&mut send, &frame).await.is_err() {
                break;
            }
        }
    });

    let mut read_buf = Vec::with_capacity(8192);
    let mut registered_id: Option<DeviceId> = None;

    loop {
        match read_chunk(&mut recv, &mut read_buf).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }

        loop {
            match try_decode_frame::<SignalingMessage>(&read_buf) {
                Ok(Some((msg, consumed))) => {
                    read_buf.drain(..consumed);
                    {
                        let mut limiter = state.rate_limiter.lock().await;
                        if !limiter.allow(remote_addr.ip()) {
                            let _ = tx
                                .send(SignalingMessage::Error {
                                    code: 429,
                                    message: "rate limit exceeded".into(),
                                })
                                .await;
                            continue;
                        }
                    }
                    if let Err(e) =
                        dispatch_message(msg, remote_addr, &tx, &state, &mut registered_id).await
                    {
                        let _ = tx
                            .send(SignalingMessage::Error {
                                code: 400,
                                message: e.to_string(),
                            })
                            .await;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    warn!(%remote_addr, error = %e, "invalid signaling frame");
                    writer_task.abort();
                    return Ok(());
                }
            }
        }
    }

    if let Some(id) = registered_id {
        state.peers.write().await.remove(&id);
    }
    writer_task.abort();
    Ok(())
}

async fn dispatch_message(
    msg: SignalingMessage,
    remote_addr: SocketAddr,
    tx: &mpsc::Sender<SignalingMessage>,
    state: &Arc<ServerState>,
    registered_id: &mut Option<DeviceId>,
) -> Result<()> {
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    match msg {
        SignalingMessage::Register {
            device_id,
            public_key,
            timestamp_ms,
            local_addrs: _,
            signature,
        } => {
            if DeviceId::from_public_key(&public_key) != device_id {
                anyhow::bail!("device_id does not match public_key");
            }
            let signed_payload = register_sign_bytes(device_id, &public_key, timestamp_ms);
            verify_signature(&public_key, &signed_payload, &signature.0)?;

            if !state
                .store
                .upsert_device(device_id, &public_key, now_ms, remote_addr)?
            {
                anyhow::bail!("device_id already bound to another key");
            }

            let peer = ConnectedPeer {
                public_key,
                observed_addr: remote_addr,
                last_heartbeat: Instant::now(),
                tx: tx.clone(),
            };
            state.peers.write().await.insert(device_id, peer);
            *registered_id = Some(device_id);

            let _ = tx
                .send(SignalingMessage::RegisterAck {
                    observed_addr: remote_addr,
                    server_time_ms: now_ms,
                })
                .await;
        }
        SignalingMessage::Heartbeat {
            device_id,
            timestamp_ms,
            signature,
        } => {
            let pk = state
                .store
                .get_public_key(device_id)?
                .ok_or_else(|| anyhow::anyhow!("unknown device"))?;
            let payload = heartbeat_sign_bytes(device_id, timestamp_ms);
            verify_signature(&pk, &payload, &signature.0)?;
            state.store.touch_device(device_id, now_ms, remote_addr)?;

            if let Some(peer) = state.peers.write().await.get_mut(&device_id) {
                peer.last_heartbeat = Instant::now();
                peer.observed_addr = remote_addr;
            }
            let _ = tx
                .send(SignalingMessage::HeartbeatAck {
                    observed_addr: remote_addr,
                })
                .await;
        }
        SignalingMessage::ConnectRequest {
            from_device,
            from_public_key,
            target_device,
            session_id,
            viewer_addrs,
            timestamp_ms,
            signature,
        } => {
            let payload = connect_sign_bytes(from_device, target_device, session_id, timestamp_ms);
            verify_signature(&from_public_key, &payload, &signature.0)?;

            let target_tx = {
                let peers = state.peers.read().await;
                peers.get(&target_device).map(|p| p.tx.clone())
            };
            let Some(target_tx) = target_tx else {
                let _ = tx
                    .send(SignalingMessage::Error {
                        code: 404,
                        message: format!("target device {target_device} is offline"),
                    })
                    .await;
                return Ok(());
            };

            let mut addrs = viewer_addrs;
            if !addrs.contains(&remote_addr) {
                addrs.push(remote_addr);
            }
            let _ = target_tx
                .send(SignalingMessage::IncomingConnection {
                    session_id,
                    peer_device: from_device,
                    peer_public_key: from_public_key,
                    peer_addrs: addrs,
                    relay_fallback: true,
                })
                .await;
        }
        SignalingMessage::ConnectResponse {
            session_id,
            from_device,
            target_device,
            accepted,
            mut host_addrs,
            use_relay,
        } => {
            let peers = state.peers.read().await;
            let host_pk = peers
                .get(&from_device)
                .map(|p| p.public_key)
                .unwrap_or([0u8; 32]);
            if !host_addrs.contains(&remote_addr) {
                host_addrs.push(remote_addr);
            }
            if let Some(viewer) = peers.get(&target_device) {
                if accepted {
                    let _ = viewer
                        .tx
                        .send(SignalingMessage::PeerEndpoints {
                            session_id,
                            peer_device: from_device,
                            peer_public_key: host_pk,
                            peer_addrs: host_addrs,
                            use_relay,
                        })
                        .await;
                } else {
                    let _ = viewer
                        .tx
                        .send(SignalingMessage::Error {
                            code: 403,
                            message: "connection declined by host".into(),
                        })
                        .await;
                }
            }
        }
        SignalingMessage::RelayPacket {
            session_id,
            from_device,
            target_device,
            ciphertext,
        } => {
            // Blind relay: forward ciphertext without ever inspecting or decrypting it.
            let target_tx = {
                let peers = state.peers.read().await;
                peers.get(&target_device).map(|p| p.tx.clone())
            };
            if let Some(target_tx) = target_tx {
                let _ = target_tx
                    .send(SignalingMessage::RelayPacket {
                        session_id,
                        from_device,
                        target_device,
                        ciphertext,
                    })
                    .await;
            }
        }
        SignalingMessage::RegisterAck { .. }
        | SignalingMessage::HeartbeatAck { .. }
        | SignalingMessage::IncomingConnection { .. }
        | SignalingMessage::PeerEndpoints { .. }
        | SignalingMessage::Error { .. } => {}
    }
    Ok(())
}

pub fn register_sign_bytes(device_id: DeviceId, pk: &[u8; 32], timestamp_ms: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 32 + 8);
    v.extend_from_slice(&device_id.0.to_le_bytes());
    v.extend_from_slice(pk);
    v.extend_from_slice(&timestamp_ms.to_le_bytes());
    v
}

pub fn heartbeat_sign_bytes(device_id: DeviceId, timestamp_ms: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(12);
    v.extend_from_slice(&device_id.0.to_le_bytes());
    v.extend_from_slice(&timestamp_ms.to_le_bytes());
    v
}

pub fn connect_sign_bytes(
    from: DeviceId,
    target: DeviceId,
    session_id: u64,
    timestamp_ms: u64,
) -> Vec<u8> {
    let mut v = Vec::with_capacity(24);
    v.extend_from_slice(&from.0.to_le_bytes());
    v.extend_from_slice(&target.0.to_le_bytes());
    v.extend_from_slice(&session_id.to_le_bytes());
    v.extend_from_slice(&timestamp_ms.to_le_bytes());
    v
}

async fn write_all_frame(send: &mut SendStream, data: &[u8]) -> Result<()> {
    send.write_all(data).await?;
    Ok(())
}

async fn read_chunk(recv: &mut RecvStream, buf: &mut Vec<u8>) -> Result<usize> {
    let mut tmp = [0u8; 8192];
    match recv.read(&mut tmp).await? {
        Some(n) => {
            buf.extend_from_slice(&tmp[..n]);
            Ok(n)
        }
        None => Ok(0),
    }
}

fn load_or_generate_tls(
    cfg: &ServerConfig,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    if let (Some(cert_path), Some(key_path)) = (&cfg.cert_path, &cfg.key_path) {
        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read(cert_path)?;
            let key_pem = std::fs::read(key_path)?;
            let cert = CertificateDer::from(cert_pem);
            let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pem));
            return Ok((vec![cert], key));
        }
    }
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "remotedesk".into()])?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));
    Ok((vec![cert_der], key_der))
}
