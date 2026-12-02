use remotedesk_common::{
    encode_frame, try_decode_frame, AuthPayload, AuthRateLimiter, DeviceId, DeviceIdentity,
    InputEvent, MonitorInfo, SessionMessage, SessionPermissions, SignalingMessage, VideoCodec,
};
use remotedesk_core::capture::create_capturer;
use remotedesk_core::chat::ChatEntry;
use remotedesk_core::clipboard::{ArboardClipboard, ClipboardProvider};
use remotedesk_core::codec::DecodedFrame;
use remotedesk_core::config::AppConfig;
use remotedesk_core::files::FileTransferManager;
use remotedesk_core::input::create_injector;
use remotedesk_core::session::{
    host_handshake_and_auth, run_host_session, viewer_handshake_and_auth, ConsentDecision,
    HostAuthPolicy, HostSessionParams, MultiCodecDecoder,
};
use remotedesk_core::transport::{local_candidate_addrs, RelayChannel, SignalingClient};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, Mutex, RwLock};
use tracing::{info, warn};

/// Commands sent from the egui UI thread to the async backend.
pub enum UiCommand {
    ConnectToPeer {
        target: DeviceId,
        auth: AuthPayload,
    },
    DisconnectViewer,
    DisconnectHost,
    SendInput(InputEvent),
    SelectMonitor(u32),
    UpdateHostPermissions(SessionPermissions),
    SendChat(String),
    SendFile(PathBuf),
    RespondConsent {
        session_id: u64,
        decision: ConsentDecision,
    },
    RotateKeys,
    SetOneTimePassword(Option<String>),
    UpdateConfig(Box<AppConfig>),
    ReconnectServer,
}

/// Events pushed from the async backend to the egui UI thread.
pub enum BackendEvent {
    ServerStatus {
        connected: bool,
        message: String,
    },
    IncomingConsentPrompt {
        session_id: u64,
        peer_id: DeviceId,
        peer_fingerprint: String,
        viewer_name: String,
    },
    HostSessionStarted {
        peer_id: DeviceId,
        permissions: SessionPermissions,
    },
    HostSessionEnded(String),
    ViewerConnected {
        host_id: DeviceId,
        host_pubkey: [u8; 32],
        fingerprint: String,
        permissions: SessionPermissions,
        monitors: Vec<MonitorInfo>,
    },
    ViewerFrame {
        frame: DecodedFrame,
        codec: VideoCodec,
    },
    ViewerStats {
        rtt_ms: u32,
        fps: u16,
        bitrate_kbps: u32,
        codec: VideoCodec,
    },
    ViewerPermissionsUpdated(SessionPermissions),
    ViewerDisconnected(String),
    ChatReceived(ChatEntry),
    FileProgressUpdated(Vec<remotedesk_core::files::TransferProgress>),
}

pub struct BackendHandle {
    pub cmd_tx: mpsc::Sender<UiCommand>,
    pub evt_rx: std::sync::mpsc::Receiver<BackendEvent>,
}

async fn resolve_socket_addr(addr: &str) -> Option<SocketAddr> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        return Some(sa);
    }
    tokio::net::lookup_host(addr).await.ok()?.next()
}

async fn try_connect_signaling(
    cfg: &AppConfig,
    identity: &DeviceIdentity,
    evt_tx: &std::sync::mpsc::Sender<BackendEvent>,
) -> Option<SignalingClient> {
    let Some(server_addr) = resolve_socket_addr(&cfg.server_addr).await else {
        let _ = evt_tx.send(BackendEvent::ServerStatus {
            connected: false,
            message: format!("Invalid server address: {}", cfg.server_addr),
        });
        return None;
    };
    let stun_addr = resolve_socket_addr(&cfg.stun_addr).await;

    match SignalingClient::connect_and_register(server_addr, stun_addr, identity).await {
        Ok(s) => {
            s.spawn_heartbeat(identity.clone());
            let _ = evt_tx.send(BackendEvent::ServerStatus {
                connected: true,
                message: format!("Connected to {server_addr}"),
            });
            Some(s)
        }
        Err(e) => {
            let _ = evt_tx.send(BackendEvent::ServerStatus {
                connected: false,
                message: format!("Offline ({e})"),
            });
            None
        }
    }
}

pub fn spawn_backend(
    identity: DeviceIdentity,
    initial_cfg: AppConfig,
    cfg_path: PathBuf,
) -> BackendHandle {
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<UiCommand>(256);
    let (evt_tx, evt_rx) = std::sync::mpsc::channel::<BackendEvent>();

    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
        {
            Ok(r) => r,
            Err(e) => {
                let _ = evt_tx.send(BackendEvent::ServerStatus {
                    connected: false,
                    message: format!("tokio init error: {e}"),
                });
                return;
            }
        };

        rt.block_on(async move {
            let mut cfg = initial_cfg;
            let rate_limiter = Arc::new(Mutex::new(AuthRateLimiter::default()));
            let host_permissions = Arc::new(RwLock::new(SessionPermissions::default()));
            let one_time_password: Arc<RwLock<Option<String>>> = Arc::new(RwLock::new(None));
            let pending_consents: Arc<Mutex<HashMap<u64, oneshot::Sender<ConsentDecision>>>> =
                Arc::new(Mutex::new(HashMap::new()));

            let mut signaling = try_connect_signaling(&cfg, &identity, &evt_tx).await;
            let mut reconnect_tick = tokio::time::interval(Duration::from_secs(5));
            reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

            let mut relay_sessions: HashMap<u64, mpsc::Sender<Vec<u8>>> = HashMap::new();
            let mut viewer_ctrl_tx: Option<mpsc::Sender<SessionMessage>> = None;
            let mut host_ctrl_tx: Option<mpsc::Sender<SessionMessage>> = None;
            let file_mgr = Arc::new(Mutex::new(FileTransferManager::new(
                cfg.download_dir.clone(),
            )));
            let mut pending_viewer_connect: Option<(u64, DeviceId, AuthPayload)> = None;

            loop {
                tokio::select! {
                    Some(cmd) = cmd_rx.recv() => {
                        match cmd {
                            UiCommand::ConnectToPeer { target, auth } => {
                                if let Some(sig) = &signaling {
                                    let sid: u64 = rand::random();
                                    pending_viewer_connect = Some((sid, target, auth));
                                    let req = SignalingClient::build_connect_request(
                                        &identity,
                                        target,
                                        sid,
                                        local_candidate_addrs(0),
                                    );
                                    let _ = sig.send(req).await;
                                } else {
                                    let _ = evt_tx.send(BackendEvent::ViewerDisconnected(
                                        "Not connected to rendezvous server".into(),
                                    ));
                                }
                            }
                            UiCommand::DisconnectViewer => {
                                if let Some(tx) = viewer_ctrl_tx.take() {
                                    let _ = tx.send(SessionMessage::Disconnect { reason: "user disconnected".into() }).await;
                                }
                            }
                            UiCommand::DisconnectHost => {
                                if let Some(tx) = host_ctrl_tx.take() {
                                    let _ = tx.send(SessionMessage::Disconnect { reason: "host ended session".into() }).await;
                                }
                            }
                            UiCommand::SendInput(ev) => {
                                if let Some(tx) = &viewer_ctrl_tx {
                                    let _ = tx.try_send(SessionMessage::Input(ev));
                                }
                            }
                            UiCommand::SelectMonitor(id) => {
                                if let Some(tx) = &viewer_ctrl_tx {
                                    let _ = tx.send(SessionMessage::SelectMonitor(id)).await;
                                }
                            }
                            UiCommand::UpdateHostPermissions(perms) => {
                                *host_permissions.write().await = perms;
                                if let Some(tx) = &host_ctrl_tx {
                                    let _ = tx.send(SessionMessage::PermissionsUpdate(perms)).await;
                                }
                            }
                            UiCommand::SendChat(text) => {
                                let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                                let msg = SessionMessage::Chat {
                                    sender_name: cfg.device_name.clone(),
                                    timestamp_ms: ts,
                                    text,
                                };
                                if let Some(tx) = &viewer_ctrl_tx {
                                    let _ = tx.send(msg.clone()).await;
                                } else if let Some(tx) = &host_ctrl_tx {
                                    let _ = tx.send(msg).await;
                                }
                            }
                            UiCommand::SendFile(path) => {
                                let mut fm = file_mgr.lock().await;
                                if let Ok(offer) = fm.create_offer(&path) {
                                    let msg = SessionMessage::FileTransfer(offer);
                                    if let Some(tx) = &viewer_ctrl_tx {
                                        let _ = tx.send(msg).await;
                                    } else if let Some(tx) = &host_ctrl_tx {
                                        let _ = tx.send(msg).await;
                                    }
                                    let _ = evt_tx.send(BackendEvent::FileProgressUpdated(fm.list_progress()));
                                }
                            }
                            UiCommand::RespondConsent { session_id, decision } => {
                                if let Some(tx) = pending_consents.lock().await.remove(&session_id) {
                                    let _ = tx.send(decision);
                                }
                            }
                            UiCommand::RotateKeys => {
                                let msg = SessionMessage::KeyRotate { new_epoch: 1 };
                                if let Some(tx) = &viewer_ctrl_tx {
                                    let _ = tx.send(msg).await;
                                } else if let Some(tx) = &host_ctrl_tx {
                                    let _ = tx.send(msg).await;
                                }
                            }
                            UiCommand::SetOneTimePassword(otp) => {
                                *one_time_password.write().await = otp;
                            }
                            UiCommand::UpdateConfig(new_cfg) => {
                                let addr_changed = cfg.server_addr != new_cfg.server_addr
                                    || cfg.stun_addr != new_cfg.stun_addr;
                                cfg = *new_cfg;
                                let _ = cfg.save(&cfg_path);
                                if addr_changed || signaling.is_none() {
                                    signaling = try_connect_signaling(&cfg, &identity, &evt_tx).await;
                                }
                            }
                            UiCommand::ReconnectServer => {
                                signaling = try_connect_signaling(&cfg, &identity, &evt_tx).await;
                            }
                        }
                    }
                    _ = reconnect_tick.tick(), if signaling.is_none() => {
                        signaling = try_connect_signaling(&cfg, &identity, &evt_tx).await;
                    }
                    sig_msg = async {
                        if let Some(sig) = &mut signaling {
                            sig.incoming_rx.recv().await
                        } else {
                            tokio::time::sleep(Duration::from_secs(3600)).await;
                            None
                        }
                    } => {
                        let Some(msg) = sig_msg else { continue; };
                        match msg {
                            SignalingMessage::IncomingConnection { session_id, peer_device, .. } => {
                                let Some(sig) = &signaling else { continue; };
                                let resp = SignalingMessage::ConnectResponse {
                                    session_id,
                                    from_device: identity.device_id(),
                                    target_device: peer_device,
                                    accepted: true,
                                    host_addrs: local_candidate_addrs(0),
                                    use_relay: true,
                                };
                                let _ = sig.send(resp).await;

                                let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(256);
                                relay_sessions.insert(session_id, pkt_tx);
                                let mut channel = RelayChannel::new(
                                    session_id,
                                    identity.device_id(),
                                    peer_device,
                                    sig.sender(),
                                    pkt_rx,
                                );

                                let (h_ctrl_tx, h_ctrl_rx) = mpsc::channel::<SessionMessage>(128);
                                host_ctrl_tx = Some(h_ctrl_tx);
                                let id_clone = identity.clone();
                                let policy = HostAuthPolicy {
                                    unattended_password_hash: cfg.unattended_password_hash.clone(),
                                    one_time_password: one_time_password.read().await.clone(),
                                };
                                let rl = Arc::clone(&rate_limiter);
                                let perms_arc = Arc::clone(&host_permissions);
                                let consents = Arc::clone(&pending_consents);
                                let ui_tx = evt_tx.clone();

                                tokio::spawn(async move {
                                    let capturer = match create_capturer() {
                                        Ok(c) => c,
                                        Err(e) => {
                                            warn!(error = %e, "failed to init capturer");
                                            let _ = ui_tx.send(BackendEvent::HostSessionEnded(
                                                format!("Screen capture unavailable: {e}"),
                                            ));
                                            return;
                                        }
                                    };
                                    let injector = match create_injector() {
                                        Ok(i) => i,
                                        Err(e) => {
                                            warn!(error = %e, "failed to init injector");
                                            let _ = ui_tx.send(BackendEvent::HostSessionEnded(
                                                format!("Input injection unavailable: {e}"),
                                            ));
                                            return;
                                        }
                                    };
                                    let monitors = capturer.list_monitors().unwrap_or_default();
                                    let hs = host_handshake_and_auth(
                                        &mut channel,
                                        &id_clone,
                                        &policy,
                                        &rl,
                                        monitors,
                                        |pid, pk, viewer_name| {
                                            let (tx, rx) = oneshot::channel();
                                            if let Ok(mut map) = consents.try_lock() {
                                                map.insert(session_id, tx);
                                            }
                                            let fp = remotedesk_common::format_fingerprint(&pk);
                                            let _ = ui_tx.send(BackendEvent::IncomingConsentPrompt {
                                                session_id,
                                                peer_id: pid,
                                                peer_fingerprint: fp,
                                                viewer_name,
                                            });
                                            tokio::task::block_in_place(|| {
                                                rx.blocking_recv()
                                                    .unwrap_or(ConsentDecision::Decline)
                                            })
                                        },
                                    )
                                    .await;

                                    match hs {
                                        Ok((cipher, pid, _pk, perms)) => {
                                            *perms_arc.write().await = perms;
                                            let _ = ui_tx.send(BackendEvent::HostSessionStarted {
                                                peer_id: pid,
                                                permissions: perms,
                                            });
                                            let (ev_tx, _ev_rx) = mpsc::channel(64);
                                            let _ = run_host_session(
                                                channel,
                                                cipher,
                                                capturer,
                                                injector,
                                                HostSessionParams {
                                                    permissions: perms_arc,
                                                    use_h264: false,
                                                    control_rx: h_ctrl_rx,
                                                    event_tx: ev_tx,
                                                },
                                            ).await;
                                            let _ = ui_tx.send(BackendEvent::HostSessionEnded("Session ended".into()));
                                        }
                                        Err(e) => {
                                            let _ = ui_tx.send(BackendEvent::HostSessionEnded(e.to_string()));
                                        }
                                    }
                                });
                            }
                            SignalingMessage::PeerEndpoints { session_id, peer_device, .. } => {
                                let Some((pending_sid, target, auth)) = pending_viewer_connect.take() else { continue; };
                                if pending_sid != session_id { continue; }
                                let Some(sig) = &signaling else { continue; };
                                let (pkt_tx, pkt_rx) = mpsc::channel::<Vec<u8>>(256);
                                relay_sessions.insert(session_id, pkt_tx);
                                let mut channel = RelayChannel::new(
                                    session_id,
                                    identity.device_id(),
                                    peer_device,
                                    sig.sender(),
                                    pkt_rx,
                                );
                                let (v_ctrl_tx, mut v_ctrl_rx) = mpsc::channel::<SessionMessage>(256);
                                viewer_ctrl_tx = Some(v_ctrl_tx);
                                let id_clone = identity.clone();
                                let ui_tx = evt_tx.clone();
                                let fm_arc = Arc::clone(&file_mgr);

                                tokio::spawn(async move {
                                    match viewer_handshake_and_auth(&mut channel, &id_clone, target, auth).await {
                                        Ok((mut cipher, host_pk, perms, monitors)) => {
                                            let fp = remotedesk_common::format_fingerprint(&host_pk);
                                            let _ = ui_tx.send(BackendEvent::ViewerConnected {
                                                host_id: target,
                                                host_pubkey: host_pk,
                                                fingerprint: fp,
                                                permissions: perms,
                                                monitors,
                                            });
                                            let mut decoder = MultiCodecDecoder::new();
                                            let mut clipboard = ArboardClipboard::new().ok();
                                            let mut clip_interval = tokio::time::interval(Duration::from_millis(500));
                                            let mut ping_interval = tokio::time::interval(Duration::from_secs(2));
                                            let mut last_rtt_ms = 0u32;
                                            let mut frames_this_sec = 0u16;
                                            let mut bytes_this_sec = 0usize;
                                            let mut stat_tick = std::time::Instant::now();

                                            loop {
                                                tokio::select! {
                                                    _ = clip_interval.tick() => {
                                                        if let Some(cb) = &mut clipboard {
                                                            if let Ok(Some((payload, hash))) = cb.read_if_changed() {
                                                                let msg = SessionMessage::Clipboard {
                                                                    origin_device: id_clone.device_id(),
                                                                    content_hash: hash,
                                                                    payload,
                                                                };
                                                                if let Ok(raw) = encode_frame(&msg) {
                                                                    if let Ok(ct) = cipher.encrypt(&raw) {
                                                                        let _ = channel.send_packet(ct).await;
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                    _ = ping_interval.tick() => {
                                                        let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                                                        let ping = SessionMessage::Ping { nonce: rand::random(), sent_ms: now_ms };
                                                        if let Ok(raw) = encode_frame(&ping) {
                                                            if let Ok(ct) = cipher.encrypt(&raw) {
                                                                let _ = channel.send_packet(ct).await;
                                                            }
                                                        }
                                                    }
                                                    Some(ctrl) = v_ctrl_rx.recv() => {
                                                        let is_disc = matches!(ctrl, SessionMessage::Disconnect { .. });
                                                        let rotate = matches!(ctrl, SessionMessage::KeyRotate { .. });
                                                        if let Ok(raw) = encode_frame(&ctrl) {
                                                            if let Ok(ct) = cipher.encrypt(&raw) {
                                                                let _ = channel.send_packet(ct).await;
                                                            }
                                                        }
                                                        if rotate { cipher.rotate_keys(); }
                                                        if is_disc { break; }
                                                    }
                                                    pkt = channel.recv_packet() => {
                                                        let Some(pkt) = pkt else { break; };
                                                        let Ok(plain) = cipher.decrypt(&pkt) else { continue; };
                                                        let Ok(Some((msg, _))) = try_decode_frame::<SessionMessage>(&plain) else { continue; };
                                                        match msg {
                                                            SessionMessage::VideoFrame { width, height, codec, is_keyframe, data, .. } => {
                                                                bytes_this_sec += data.len();
                                                                frames_this_sec += 1;
                                                                if let Ok(Some(frame)) = decoder.decode_frame(codec, is_keyframe, width, height, data) {
                                                                    let _ = ui_tx.send(BackendEvent::ViewerFrame { frame, codec });
                                                                }
                                                                if stat_tick.elapsed() >= Duration::from_secs(1) {
                                                                    let _ = ui_tx.send(BackendEvent::ViewerStats {
                                                                        rtt_ms: last_rtt_ms,
                                                                        fps: frames_this_sec,
                                                                        bitrate_kbps: (bytes_this_sec as u32 * 8) / 1000,
                                                                        codec,
                                                                    });
                                                                    frames_this_sec = 0;
                                                                    bytes_this_sec = 0;
                                                                    stat_tick = std::time::Instant::now();
                                                                }
                                                            }
                                                            SessionMessage::Pong { sent_ms, .. } => {
                                                                let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
                                                                last_rtt_ms = now_ms.saturating_sub(sent_ms) as u32;
                                                            }
                                                            SessionMessage::PermissionsUpdate(p) => {
                                                                let _ = ui_tx.send(BackendEvent::ViewerPermissionsUpdated(p));
                                                            }
                                                            SessionMessage::Chat { sender_name, timestamp_ms, text } => {
                                                                let _ = ui_tx.send(BackendEvent::ChatReceived(ChatEntry {
                                                                    sender_name,
                                                                    timestamp_ms,
                                                                    text,
                                                                    is_local: false,
                                                                }));
                                                            }
                                                            SessionMessage::Clipboard { origin_device, content_hash, payload } => {
                                                                if origin_device != id_clone.device_id() {
                                                                    if let Some(cb) = &mut clipboard {
                                                                        let _ = cb.write_remote(&payload, content_hash);
                                                                    }
                                                                }
                                                            }
                                                            SessionMessage::FileTransfer(ft) => {
                                                                let mut fm = fm_arc.lock().await;
                                                                if let Ok(Some(reply)) = fm.handle_message(ft) {
                                                                    if let Ok(raw) = encode_frame(&SessionMessage::FileTransfer(reply)) {
                                                                        if let Ok(ct) = cipher.encrypt(&raw) {
                                                                            let _ = channel.send_packet(ct).await;
                                                                        }
                                                                    }
                                                                }
                                                                let _ = ui_tx.send(BackendEvent::FileProgressUpdated(fm.list_progress()));
                                                            }
                                                            SessionMessage::KeyRotate { .. } => {
                                                                cipher.rotate_keys();
                                                            }
                                                            SessionMessage::Disconnect { reason } => {
                                                                let _ = ui_tx.send(BackendEvent::ViewerDisconnected(reason));
                                                                break;
                                                            }
                                                            _ => {}
                                                        }
                                                    }
                                                }
                                            }
                                            info!("viewer session loop ended");
                                        }
                                        Err(e) => {
                                            let _ = ui_tx.send(BackendEvent::ViewerDisconnected(e.to_string()));
                                        }
                                    }
                                });
                            }
                            SignalingMessage::RelayPacket { session_id, ciphertext, .. } => {
                                if let Some(tx) = relay_sessions.get(&session_id) {
                                    let _ = tx.try_send(ciphertext);
                                }
                            }
                            SignalingMessage::Error { message, .. } => {
                                let _ = evt_tx.send(BackendEvent::ViewerDisconnected(message));
                            }
                            _ => {}
                        }
                    }
                }
            }
        });
    });

    BackendHandle { cmd_tx, evt_rx }
}
