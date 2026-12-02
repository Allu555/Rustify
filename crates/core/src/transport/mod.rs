use anyhow::{Context, Result};
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream};
use remotedesk_common::{
    encode_frame, try_decode_frame, DeviceId, DeviceIdentity, SignalingMessage,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const STUN_REQ_MAGIC: &[u8; 8] = b"RDSTUN01";
const STUN_RSP_MAGIC: &[u8; 8] = b"RDSTUNOK";

/// Discover our external NAT-mapped address via the server's STUN-style UDP reflector.
pub async fn discover_external_addr(stun_server: SocketAddr) -> Result<SocketAddr> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    let mut req = [0u8; 16];
    req[..8].copy_from_slice(STUN_REQ_MAGIC);
    let nonce: u64 = rand::random();
    req[8..16].copy_from_slice(&nonce.to_le_bytes());

    sock.send_to(&req, stun_server).await?;
    let mut buf = [0u8; 128];
    let (len, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
        .await
        .context("STUN request timed out")??;
    if len < 16 || &buf[..8] != STUN_RSP_MAGIC || buf[8..16] != req[8..16] {
        anyhow::bail!("invalid STUN response");
    }
    let addr_str = std::str::from_utf8(&buf[16..len])?;
    let addr: SocketAddr = addr_str.parse()?;
    Ok(addr)
}

/// Enumerate local non-loopback IPv4 addresses for LAN/direct hole-punching candidates.
pub fn local_candidate_addrs(port: u16) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("8.8.8.8:80").is_ok() {
            if let Ok(local) = sock.local_addr() {
                out.push(SocketAddr::new(local.ip(), port));
            }
        }
    }
    if out.is_empty() {
        out.push(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    out
}

/// Build a `quinn::ClientConfig` that accepts self-signed server certs (authentication is
/// performed at the E2E Noise + Ed25519 layer above QUIC).
pub fn build_insecure_quinn_client_config() -> Result<ClientConfig> {
    let mut crypto = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"remotedesk-sig/1".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|e| anyhow::anyhow!("quinn client tls config: {e}"))?;
    Ok(ClientConfig::new(Arc::new(quic_crypto)))
}

#[derive(Debug)]
struct AcceptAnyServerCert;

impl ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![
            SignatureScheme::ED25519,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA256,
        ]
    }
}

/// Active signaling connection to the rendezvous/relay server.
pub struct SignalingClient {
    tx: mpsc::Sender<SignalingMessage>,
    pub incoming_rx: mpsc::Receiver<SignalingMessage>,
    pub observed_addr: Option<SocketAddr>,
    _endpoint: Endpoint,
}

impl SignalingClient {
    pub async fn connect_and_register(
        server_addr: SocketAddr,
        stun_addr: Option<SocketAddr>,
        identity: &DeviceIdentity,
    ) -> Result<Self> {
        let mut endpoint = Endpoint::client("0.0.0.0:0".parse()?)?;
        endpoint.set_default_client_config(build_insecure_quinn_client_config()?);

        let conn = endpoint
            .connect(server_addr, "remotedesk")?
            .await
            .context("connect to rendezvous server")?;
        let (mut send, mut recv) = conn.open_bi().await?;

        let mut local_addrs = local_candidate_addrs(endpoint.local_addr()?.port());
        if let Some(stun) = stun_addr {
            if let Ok(ext) = discover_external_addr(stun).await {
                if !local_addrs.contains(&ext) {
                    local_addrs.push(ext);
                }
            }
        }

        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut sign_buf = Vec::with_capacity(44);
        sign_buf.extend_from_slice(&identity.device_id().0.to_le_bytes());
        sign_buf.extend_from_slice(&identity.public_key_bytes());
        sign_buf.extend_from_slice(&now_ms.to_le_bytes());
        let sig = identity.sign(&sign_buf);

        let reg = SignalingMessage::Register {
            device_id: identity.device_id(),
            public_key: identity.public_key_bytes(),
            timestamp_ms: now_ms,
            local_addrs,
            signature: remotedesk_common::SignatureBytes(sig),
        };
        let frame = encode_frame(&reg)?;
        send.write_all(&frame).await?;

        let (out_tx, mut out_rx) = mpsc::channel::<SignalingMessage>(256);
        let (in_tx, in_rx) = mpsc::channel::<SignalingMessage>(256);

        tokio::spawn(async move {
            while let Some(msg) = out_rx.recv().await {
                if let Ok(bytes) = encode_frame(&msg) {
                    if write_frame(&mut send, &bytes).await.is_err() {
                        break;
                    }
                }
            }
        });

        tokio::spawn(async move {
            let mut buf = Vec::with_capacity(8192);
            loop {
                let mut tmp = [0u8; 8192];
                match recv.read(&mut tmp).await {
                    Ok(Some(n)) => buf.extend_from_slice(&tmp[..n]),
                    _ => break,
                }
                loop {
                    match try_decode_frame::<SignalingMessage>(&buf) {
                        Ok(Some((msg, consumed))) => {
                            buf.drain(..consumed);
                            if in_tx.send(msg).await.is_err() {
                                return;
                            }
                        }
                        Ok(None) => break,
                        Err(_) => return,
                    }
                }
            }
        });

        Ok(Self {
            tx: out_tx,
            incoming_rx: in_rx,
            observed_addr: None,
            _endpoint: endpoint,
        })
    }

    pub fn sender(&self) -> mpsc::Sender<SignalingMessage> {
        self.tx.clone()
    }

    pub async fn send(&self, msg: SignalingMessage) -> Result<()> {
        self.tx
            .send(msg)
            .await
            .map_err(|_| anyhow::anyhow!("signaling channel closed"))
    }

    pub fn spawn_heartbeat(&self, identity: DeviceIdentity) {
        let tx = self.tx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(20));
            loop {
                interval.tick().await;
                let now_ms = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64;
                let mut payload = Vec::with_capacity(12);
                payload.extend_from_slice(&identity.device_id().0.to_le_bytes());
                payload.extend_from_slice(&now_ms.to_le_bytes());
                let sig = identity.sign(&payload);
                if tx
                    .send(SignalingMessage::Heartbeat {
                        device_id: identity.device_id(),
                        timestamp_ms: now_ms,
                        signature: remotedesk_common::SignatureBytes(sig),
                    })
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
    }

    /// Build a signed `ConnectRequest` targeting `target_device`.
    pub fn build_connect_request(
        identity: &DeviceIdentity,
        target_device: DeviceId,
        session_id: u64,
        viewer_addrs: Vec<SocketAddr>,
    ) -> SignalingMessage {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut payload = Vec::with_capacity(24);
        payload.extend_from_slice(&identity.device_id().0.to_le_bytes());
        payload.extend_from_slice(&target_device.0.to_le_bytes());
        payload.extend_from_slice(&session_id.to_le_bytes());
        payload.extend_from_slice(&now_ms.to_le_bytes());
        let sig = identity.sign(&payload);
        SignalingMessage::ConnectRequest {
            from_device: identity.device_id(),
            from_public_key: identity.public_key_bytes(),
            target_device,
            session_id,
            viewer_addrs,
            timestamp_ms: now_ms,
            signature: remotedesk_common::SignatureBytes(sig),
        }
    }
}

async fn write_frame(send: &mut SendStream, bytes: &[u8]) -> Result<()> {
    send.write_all(bytes).await?;
    Ok(())
}

/// Abstract bidirectional packet transport for an E2E session (either direct QUIC P2P or
/// encrypted-blind relay through the server).
pub struct RelayChannel {
    session_id: u64,
    local_device: DeviceId,
    remote_device: DeviceId,
    sig_tx: mpsc::Sender<SignalingMessage>,
    rx: mpsc::Receiver<Vec<u8>>,
}

impl RelayChannel {
    pub fn new(
        session_id: u64,
        local_device: DeviceId,
        remote_device: DeviceId,
        sig_tx: mpsc::Sender<SignalingMessage>,
        rx: mpsc::Receiver<Vec<u8>>,
    ) -> Self {
        Self {
            session_id,
            local_device,
            remote_device,
            sig_tx,
            rx,
        }
    }

    pub async fn send_packet(&self, ciphertext: Vec<u8>) -> Result<()> {
        self.sig_tx
            .send(SignalingMessage::RelayPacket {
                session_id: self.session_id,
                from_device: self.local_device,
                target_device: self.remote_device,
                ciphertext,
            })
            .await
            .map_err(|_| anyhow::anyhow!("relay channel closed"))
    }

    pub async fn recv_packet(&mut self) -> Option<Vec<u8>> {
        self.rx.recv().await
    }
}

/// Attempt UDP hole-punching / direct QUIC connection to any of `candidates`.
/// Falls back to `RelayChannel` if direct P2P cannot be established within `timeout`.
pub async fn try_direct_quic_connect(
    candidates: &[SocketAddr],
    timeout: Duration,
) -> Option<quinn::Connection> {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().ok()?).ok()?;
    endpoint
        .set_default_client_config(build_insecure_quinn_client_config().ok()?);
    for &addr in candidates {
        if let Ok(connecting) = endpoint.connect(addr, "remotedesk") {
            if let Ok(Ok(conn)) = tokio::time::timeout(timeout, connecting).await {
                return Some(conn);
            }
        }
    }
    None
}

/// Read length-prefixed raw packets on a QUIC stream (used for direct P2P mode).
pub async fn read_quic_packet(recv: &mut RecvStream) -> Result<Option<Vec<u8>>> {
    let mut len_buf = [0u8; 4];
    match recv.read_exact(&mut len_buf).await {
        Ok(()) => {}
        Err(quinn::ReadExactError::FinishedEarly(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > remotedesk_common::MAX_FRAME_SIZE {
        anyhow::bail!("quic packet exceeds max frame size");
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf).await?;
    Ok(Some(buf))
}

/// Write a length-prefixed raw packet on a QUIC stream.
pub async fn write_quic_packet(send: &mut SendStream, data: &[u8]) -> Result<()> {
    let len = (data.len() as u32).to_le_bytes();
    send.write_all(&len).await?;
    send.write_all(data).await?;
    Ok(())
}
