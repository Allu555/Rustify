use crate::capture::{CapturedFrame, Capturer};
use crate::codec::{
    AdaptiveQuality, DecodedFrame, DeltaZstdDecoder, DeltaZstdEncoder, EncodedPacket,
    OpenH264VideoDecoder, OpenH264VideoEncoder, VideoDecoder, VideoEncoder,
};
use crate::input::InputInjector;
use crate::transport::RelayChannel;
use anyhow::Result;
use remotedesk_common::{
    encode_frame, try_decode_frame, verify_password, verify_signature, AuthPayload,
    AuthRateLimiter, DeviceId, DeviceIdentity, MonitorInfo, NoiseHandshake, SessionCipher,
    SessionMessage, SessionPermissions, SignatureBytes, VideoCodec,
};
use std::fs::File;
use std::io::Write;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, Mutex, RwLock};

/// Consent decision returned by the host UI or unattended policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsentDecision {
    Accept,
    Decline,
}

/// Host authentication policy.
#[derive(Clone)]
pub struct HostAuthPolicy {
    pub unattended_password_hash: Option<String>,
    pub one_time_password: Option<String>,
}

/// Perform the Noise XX handshake + Ed25519 mutual authentication as Host (responder).
pub async fn host_handshake_and_auth(
    channel: &mut RelayChannel,
    identity: &DeviceIdentity,
    policy: &HostAuthPolicy,
    rate_limiter: &Arc<Mutex<AuthRateLimiter>>,
    monitors: Vec<MonitorInfo>,
    mut consent_callback: impl FnMut(DeviceId, [u8; 32], String) -> ConsentDecision,
) -> Result<(SessionCipher, DeviceId, [u8; 32], SessionPermissions)> {
    let (mut noise, _) = NoiseHandshake::new_responder()?;

    // Step 1: Receive initiator -> responder
    let pkt1 = channel
        .recv_packet()
        .await
        .ok_or_else(|| anyhow::anyhow!("peer closed during handshake step 1"))?;
    let (msg1, _) = try_decode_frame::<SessionMessage>(&pkt1)?
        .ok_or_else(|| anyhow::anyhow!("incomplete handshake step 1"))?;
    let (peer_pk, peer_id) = match msg1 {
        SessionMessage::HandshakeStep {
            step: 1,
            payload,
            ed25519_pubkey,
            signature,
        } => {
            verify_signature(&ed25519_pubkey, &payload, &signature.0)?;
            noise.read_message(&payload)?;
            (ed25519_pubkey, DeviceId::from_public_key(&ed25519_pubkey))
        }
        _ => anyhow::bail!("expected HandshakeStep 1"),
    };

    // Step 2: Send responder -> initiator
    let m2 = noise.write_message(&identity.public_key_bytes())?;
    let sig2 = identity.sign(&m2);
    let frame2 = encode_frame(&SessionMessage::HandshakeStep {
        step: 2,
        payload: m2,
        ed25519_pubkey: identity.public_key_bytes(),
        signature: SignatureBytes(sig2),
    })?;
    channel.send_packet(frame2).await?;

    // Step 3: Receive initiator -> responder
    let pkt3 = channel
        .recv_packet()
        .await
        .ok_or_else(|| anyhow::anyhow!("peer closed during handshake step 3"))?;
    let (msg3, _) = try_decode_frame::<SessionMessage>(&pkt3)?
        .ok_or_else(|| anyhow::anyhow!("incomplete handshake step 3"))?;
    match msg3 {
        SessionMessage::HandshakeStep {
            step: 3,
            payload,
            ed25519_pubkey,
            signature,
        } => {
            if ed25519_pubkey != peer_pk {
                anyhow::bail!("peer public key changed mid-handshake");
            }
            verify_signature(&ed25519_pubkey, &payload, &signature.0)?;
            noise.read_message(&payload)?;
        }
        _ => anyhow::bail!("expected HandshakeStep 3"),
    }

    let mut cipher = noise.into_session_cipher(false)?;

    // Encrypted Auth exchange
    let auth_pkt = channel
        .recv_packet()
        .await
        .ok_or_else(|| anyhow::anyhow!("peer closed before auth"))?;
    let plain = cipher.decrypt(&auth_pkt)?;
    let (auth_msg, _) = try_decode_frame::<SessionMessage>(&plain)?
        .ok_or_else(|| anyhow::anyhow!("invalid auth frame"))?;

    let peer_key = peer_id.0.to_string();
    {
        let mut rl = rate_limiter.lock().await;
        rl.check_allowed(&peer_key)?;
    }

    let (accepted, reason): (bool, String) = match auth_msg {
        SessionMessage::Auth(AuthPayload::PasswordAuth { password }) => {
            if let Some(hash) = &policy.unattended_password_hash {
                if verify_password(&password, hash)? {
                    rate_limiter.lock().await.record_success(&peer_key);
                    (true, "unattended password accepted".into())
                } else {
                    rate_limiter.lock().await.record_failure(&peer_key);
                    (false, "invalid unattended password".into())
                }
            } else {
                (false, "unattended access is not configured".into())
            }
        }
        SessionMessage::Auth(AuthPayload::OneTimePasswordAuth { otp }) => {
            if let Some(expected) = &policy.one_time_password {
                if !otp.is_empty() && otp == *expected {
                    rate_limiter.lock().await.record_success(&peer_key);
                    (true, "one-time password accepted".into())
                } else {
                    rate_limiter.lock().await.record_failure(&peer_key);
                    (false, "invalid one-time password".into())
                }
            } else {
                (false, "one-time password not active".into())
            }
        }
        SessionMessage::Auth(AuthPayload::InteractiveConsentRequest { viewer_name }) => {
            match consent_callback(peer_id, peer_pk, viewer_name) {
                ConsentDecision::Accept => (true, "accepted by host user".into()),
                ConsentDecision::Decline => (false, "declined by host user".into()),
            }
        }
        _ => (false, "unexpected auth message".into()),
    };

    let perms = SessionPermissions::default();
    let result_frame = encode_frame(&SessionMessage::AuthResult {
        accepted,
        reason: reason.clone(),
        permissions: perms,
        monitors,
    })?;
    let ct = cipher.encrypt(&result_frame)?;
    channel.send_packet(ct).await?;

    if !accepted {
        anyhow::bail!("session rejected: {reason}");
    }

    Ok((cipher, peer_id, peer_pk, perms))
}

/// Perform the Noise XX handshake + Ed25519 mutual authentication as Viewer (initiator).
pub async fn viewer_handshake_and_auth(
    channel: &mut RelayChannel,
    identity: &DeviceIdentity,
    expected_host_id: DeviceId,
    auth: AuthPayload,
) -> Result<(SessionCipher, [u8; 32], SessionPermissions, Vec<MonitorInfo>)> {
    let (mut noise, _) = NoiseHandshake::new_initiator()?;

    // Step 1: initiator -> responder
    let m1 = noise.write_message(&identity.public_key_bytes())?;
    let sig1 = identity.sign(&m1);
    let frame1 = encode_frame(&SessionMessage::HandshakeStep {
        step: 1,
        payload: m1,
        ed25519_pubkey: identity.public_key_bytes(),
        signature: SignatureBytes(sig1),
    })?;
    channel.send_packet(frame1).await?;

    // Step 2: receive responder -> initiator
    let pkt2 = channel
        .recv_packet()
        .await
        .ok_or_else(|| anyhow::anyhow!("host closed during handshake step 2"))?;
    let (msg2, _) = try_decode_frame::<SessionMessage>(&pkt2)?
        .ok_or_else(|| anyhow::anyhow!("incomplete handshake step 2"))?;
    let host_pk = match msg2 {
        SessionMessage::HandshakeStep {
            step: 2,
            payload,
            ed25519_pubkey,
            signature,
        } => {
            if DeviceId::from_public_key(&ed25519_pubkey) != expected_host_id {
                anyhow::bail!("host public key does not match target DeviceId");
            }
            verify_signature(&ed25519_pubkey, &payload, &signature.0)?;
            noise.read_message(&payload)?;
            ed25519_pubkey
        }
        _ => anyhow::bail!("expected HandshakeStep 2"),
    };

    // Step 3: initiator -> responder
    let m3 = noise.write_message(b"auth-ready")?;
    let sig3 = identity.sign(&m3);
    let frame3 = encode_frame(&SessionMessage::HandshakeStep {
        step: 3,
        payload: m3,
        ed25519_pubkey: identity.public_key_bytes(),
        signature: SignatureBytes(sig3),
    })?;
    channel.send_packet(frame3).await?;

    let mut cipher = noise.into_session_cipher(true)?;

    // Send encrypted Auth payload
    let auth_frame = encode_frame(&SessionMessage::Auth(auth))?;
    let ct = cipher.encrypt(&auth_frame)?;
    channel.send_packet(ct).await?;

    // Wait for AuthResult
    let res_pkt = channel
        .recv_packet()
        .await
        .ok_or_else(|| anyhow::anyhow!("host closed before AuthResult"))?;
    let plain = cipher.decrypt(&res_pkt)?;
    let (res_msg, _) = try_decode_frame::<SessionMessage>(&plain)?
        .ok_or_else(|| anyhow::anyhow!("invalid AuthResult"))?;

    match res_msg {
        SessionMessage::AuthResult {
            accepted,
            reason,
            permissions,
            monitors,
        } => {
            if !accepted {
                anyhow::bail!("host rejected session: {reason}");
            }
            Ok((cipher, host_pk, permissions, monitors))
        }
        _ => anyhow::bail!("expected AuthResult"),
    }
}

/// Optional local-only session recorder writing raw encoded frames to `.rdrec`.
pub struct LocalSessionRecorder {
    file: File,
}

impl LocalSessionRecorder {
    pub fn create(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = File::create(path)?;
        file.write_all(b"RDREC001")?;
        Ok(Self { file })
    }

    pub fn write_frame(&mut self, msg: &SessionMessage) -> Result<()> {
        let bytes = encode_frame(msg)?;
        self.file.write_all(&bytes)?;
        Ok(())
    }
}

/// Parameters for running a host session loop.
pub struct HostSessionParams {
    pub permissions: Arc<RwLock<SessionPermissions>>,
    pub use_h264: bool,
    pub control_rx: mpsc::Receiver<SessionMessage>,
    pub event_tx: mpsc::Sender<SessionMessage>,
}

/// Run a host session loop (capture -> encode -> encrypt -> send; recv -> decrypt -> inject/dispatch).
/// Capture and encoding run on a dedicated thread so input injection is never stalled by frame encoding.
pub async fn run_host_session(
    mut channel: RelayChannel,
    mut cipher: SessionCipher,
    mut capturer: Box<dyn Capturer>,
    mut injector: Box<dyn InputInjector>,
    params: HostSessionParams,
) -> Result<()> {
    let HostSessionParams {
        permissions,
        use_h264,
        mut control_rx,
        event_tx,
    } = params;

    let monitors = capturer.list_monitors().unwrap_or_default();
    let active_monitor_id = Arc::new(std::sync::atomic::AtomicU32::new(
        monitors.first().map(|m| m.id).unwrap_or(0),
    ));
    let target_bitrate = Arc::new(std::sync::atomic::AtomicU32::new(4_000_000));
    let target_fps = Arc::new(std::sync::atomic::AtomicU16::new(30));
    let force_key = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let monitor_changed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let view_allowed = Arc::new(std::sync::atomic::AtomicBool::new(true));

    let (frame_tx, mut frame_rx) = mpsc::channel::<SessionMessage>(2);

    let cap_mon_id = Arc::clone(&active_monitor_id);
    let cap_mon_changed = Arc::clone(&monitor_changed);
    let cap_bitrate = Arc::clone(&target_bitrate);
    let cap_fps = Arc::clone(&target_fps);
    let cap_force_key = Arc::clone(&force_key);
    let cap_stop = Arc::clone(&stop_flag);
    let cap_view = Arc::clone(&view_allowed);

    let capture_thread = std::thread::spawn(move || {
        let mut encoder: Box<dyn VideoEncoder> = if use_h264 {
            Box::new(OpenH264VideoEncoder::new(4_000_000))
        } else {
            Box::new(DeltaZstdEncoder::new())
        };
        let mut frame_id = 0u64;
        while !cap_stop.load(std::sync::atomic::Ordering::Relaxed) {
            let fps = cap_fps.load(std::sync::atomic::Ordering::Relaxed).max(5);
            let frame_budget = Duration::from_micros(1_000_000 / fps as u64);
            let t0 = std::time::Instant::now();

            if cap_mon_changed.swap(false, std::sync::atomic::Ordering::AcqRel) {
                let id = cap_mon_id.load(std::sync::atomic::Ordering::Relaxed);
                let _ = capturer.select_monitor(id);
                encoder.force_keyframe();
            }
            if cap_force_key.swap(false, std::sync::atomic::Ordering::AcqRel) {
                encoder.force_keyframe();
            }
            encoder.set_bitrate_bps(cap_bitrate.load(std::sync::atomic::Ordering::Relaxed));

            if cap_view.load(std::sync::atomic::Ordering::Relaxed) {
                if let Ok(Some(CapturedFrame {
                    monitor_id,
                    width,
                    height,
                    rgba,
                })) = capturer.capture_frame()
                {
                    if let Ok(pkt) = encoder.encode(width, height, &rgba) {
                        let ts = SystemTime::now()
                            .duration_since(UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let msg = SessionMessage::VideoFrame {
                            frame_id,
                            monitor_id,
                            width: pkt.width,
                            height: pkt.height,
                            codec: pkt.codec,
                            is_keyframe: pkt.is_keyframe,
                            timestamp_ms: ts,
                            data: pkt.data,
                        };
                        frame_id = frame_id.wrapping_add(1);
                        let _ = frame_tx.try_send(msg);
                    }
                }
            }

            let elapsed = t0.elapsed();
            if elapsed < frame_budget {
                std::thread::sleep(frame_budget - elapsed);
            }
        }
    });

    let mut quality = AdaptiveQuality::default();

    loop {
        let perms = *permissions.read().await;
        view_allowed.store(perms.view_screen, std::sync::atomic::Ordering::Relaxed);

        tokio::select! {
            biased;
            pkt = channel.recv_packet() => {
                let Some(pkt) = pkt else { break; };
                let Ok(plain) = cipher.decrypt(&pkt) else { continue; };
                let Ok(Some((msg, _))) = try_decode_frame::<SessionMessage>(&plain) else { continue; };
                match msg {
                    SessionMessage::Input(ev) => {
                        if perms.control_input {
                            let cur_mon = active_monitor_id.load(std::sync::atomic::Ordering::Relaxed);
                            let mon = monitors.iter().find(|m| m.id == cur_mon);
                            let _ = injector.inject(&ev, mon);
                        }
                    }
                    SessionMessage::SelectMonitor(id) => {
                        active_monitor_id.store(id, std::sync::atomic::Ordering::Relaxed);
                        monitor_changed.store(true, std::sync::atomic::Ordering::Release);
                    }
                    SessionMessage::QualityFeedback { rtt_ms, loss_permille, .. } => {
                        quality.update(rtt_ms, loss_permille);
                        target_bitrate.store(quality.bitrate_bps, std::sync::atomic::Ordering::Relaxed);
                        target_fps.store(quality.target_fps, std::sync::atomic::Ordering::Relaxed);
                    }
                    SessionMessage::KeyRotate { .. } => {
                        cipher.rotate_keys();
                    }
                    SessionMessage::Ping { nonce, sent_ms } => {
                        let pong = SessionMessage::Pong { nonce, sent_ms };
                        if let Ok(raw) = encode_frame(&pong) {
                            if let Ok(ct) = cipher.encrypt(&raw) {
                                let _ = channel.send_packet(ct).await;
                            }
                        }
                    }
                    SessionMessage::Disconnect { .. } => {
                        let _ = event_tx.send(msg).await;
                        break;
                    }
                    other => {
                        let _ = event_tx.send(other).await;
                    }
                }
            }
            Some(ctrl) = control_rx.recv() => {
                let rotate_after = matches!(ctrl, SessionMessage::KeyRotate { .. });
                let is_disconnect = matches!(ctrl, SessionMessage::Disconnect { .. });
                if let Ok(raw) = encode_frame(&ctrl) {
                    if let Ok(ct) = cipher.encrypt(&raw) {
                        let _ = channel.send_packet(ct).await;
                    }
                }
                if rotate_after {
                    cipher.rotate_keys();
                }
                if is_disconnect {
                    break;
                }
            }
            Some(frame_msg) = frame_rx.recv() => {
                if let Ok(raw) = encode_frame(&frame_msg) {
                    if let Ok(ct) = cipher.encrypt(&raw) {
                        if channel.send_packet(ct).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    }

    stop_flag.store(true, std::sync::atomic::Ordering::Relaxed);
    let _ = capture_thread.join();
    Ok(())
}

/// Helper to decode a `VideoFrame` into `DecodedFrame` using the matching codec decoder.
pub struct MultiCodecDecoder {
    h264: Option<OpenH264VideoDecoder>,
    zstd: DeltaZstdDecoder,
}

impl Default for MultiCodecDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl MultiCodecDecoder {
    pub fn new() -> Self {
        Self {
            h264: OpenH264VideoDecoder::new().ok(),
            zstd: DeltaZstdDecoder::new(),
        }
    }

    pub fn decode_frame(
        &mut self,
        codec: VideoCodec,
        is_keyframe: bool,
        width: u32,
        height: u32,
        data: Vec<u8>,
    ) -> Result<Option<DecodedFrame>> {
        let pkt = EncodedPacket {
            codec,
            is_keyframe,
            width,
            height,
            data,
        };
        match codec {
            VideoCodec::H264 => {
                if let Some(dec) = &mut self.h264 {
                    dec.decode(&pkt)
                } else {
                    anyhow::bail!("OpenH264 decoder unavailable")
                }
            }
            VideoCodec::Vp9Fallback | VideoCodec::RawZstd => self.zstd.decode(&pkt),
        }
    }
}
