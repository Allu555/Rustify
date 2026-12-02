use crate::identity::{DeviceId, SignatureBytes};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

pub const PROTOCOL_VERSION: u16 = 1;

/// Live session permissions that the host can toggle at any time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPermissions {
    pub view_screen: bool,
    pub control_input: bool,
    pub clipboard_sync: bool,
    pub file_transfer: bool,
    pub audio_stream: bool,
}

impl Default for SessionPermissions {
    fn default() -> Self {
        Self {
            view_screen: true,
            control_input: true,
            clipboard_sync: true,
            file_transfer: true,
            audio_stream: true,
        }
    }
}

impl SessionPermissions {
    pub fn view_only() -> Self {
        Self {
            view_screen: true,
            control_input: false,
            clipboard_sync: false,
            file_transfer: false,
            audio_stream: true,
        }
    }
}

/// Video codec identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum VideoCodec {
    H264,
    Vp9Fallback,
    RawZstd,
}

/// Video scaling modes in the viewer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ScalingMode {
    #[default]
    Fit,
    Original,
    Stretch,
}

/// Monitor descriptor sent by the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    pub id: u32,
    pub name: String,
    pub width: u32,
    pub height: u32,
    pub x: i32,
    pub y: i32,
    pub is_primary: bool,
}

/// Rendezvous & Relay signaling messages exchanged with the server.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SignalingMessage {
    /// Register or refresh device presence on the server.
    Register {
        device_id: DeviceId,
        public_key: [u8; 32],
        timestamp_ms: u64,
        local_addrs: Vec<SocketAddr>,
        signature: SignatureBytes,
    },
    RegisterAck {
        observed_addr: SocketAddr,
        server_time_ms: u64,
    },
    /// Signed periodic presence heartbeat.
    Heartbeat {
        device_id: DeviceId,
        timestamp_ms: u64,
        signature: SignatureBytes,
    },
    HeartbeatAck {
        observed_addr: SocketAddr,
    },
    /// Viewer requests connection brokering to target host.
    ConnectRequest {
        from_device: DeviceId,
        from_public_key: [u8; 32],
        target_device: DeviceId,
        session_id: u64,
        viewer_addrs: Vec<SocketAddr>,
        timestamp_ms: u64,
        signature: SignatureBytes,
    },
    /// Server forwards incoming connection request to host.
    IncomingConnection {
        session_id: u64,
        peer_device: DeviceId,
        peer_public_key: [u8; 32],
        peer_addrs: Vec<SocketAddr>,
        relay_fallback: bool,
    },
    /// Host responds with its reachable endpoints and whether it wants relay or P2P.
    ConnectResponse {
        session_id: u64,
        from_device: DeviceId,
        target_device: DeviceId,
        accepted: bool,
        host_addrs: Vec<SocketAddr>,
        use_relay: bool,
    },
    /// Server tells viewer how to reach host (P2P hole punch candidates + relay option).
    PeerEndpoints {
        session_id: u64,
        peer_device: DeviceId,
        peer_public_key: [u8; 32],
        peer_addrs: Vec<SocketAddr>,
        use_relay: bool,
    },
    /// Blind encrypted relay packet: server forwards `ciphertext` without inspecting it.
    RelayPacket {
        session_id: u64,
        from_device: DeviceId,
        target_device: DeviceId,
        ciphertext: Vec<u8>,
    },
    /// Error from server.
    Error { code: u16, message: String },
}

/// Mouse button enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
    Back,
    Forward,
}

/// Input events sent from viewer to host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum InputEvent {
    MouseMove {
        /// Normalized coordinates in `[0.0, 1.0]` relative to active monitor.
        x_norm: f32,
        y_norm: f32,
    },
    MouseButton {
        button: MouseButton,
        pressed: bool,
    },
    MouseWheel {
        delta_x: f32,
        delta_y: f32,
    },
    Key {
        /// USB HID / platform-independent scancode or virtual key name.
        scancode: u32,
        /// Optional Unicode character for layout-independent typing.
        unicode: Option<char>,
        pressed: bool,
    },
    /// Request Ctrl+Alt+Del Secure Attention Sequence on Windows (handled by service).
    SendCtrlAltDel,
}

/// Clipboard payload synchronized bidirectionally.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ClipboardPayload {
    Text(String),
    ImageRgba {
        width: u32,
        height: u32,
        rgba: Vec<u8>,
    },
    FileList(Vec<String>),
}

/// File transfer control and chunk messages.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum FileTransferMessage {
    Offer {
        transfer_id: u64,
        filename: String,
        total_bytes: u64,
        blake3_total: [u8; 32],
        chunk_size: u32,
    },
    Accept {
        transfer_id: u64,
        resume_offset: u64,
    },
    Reject {
        transfer_id: u64,
        reason: String,
    },
    Chunk {
        transfer_id: u64,
        offset: u64,
        blake3_chunk: [u8; 32],
        data: Vec<u8>,
    },
    Pause {
        transfer_id: u64,
    },
    Resume {
        transfer_id: u64,
        offset: u64,
    },
    Cancel {
        transfer_id: u64,
    },
    Complete {
        transfer_id: u64,
        verified: bool,
    },
}

/// Authentication method used to authorize a session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum AuthPayload {
    InteractiveConsentRequest { viewer_name: String },
    PasswordAuth { password: String },
    OneTimePasswordAuth { otp: String },
}

/// Top-level end-to-end encrypted session message (inside Noise/ChaCha20-Poly1305).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum SessionMessage {
    /// Noise handshake bytes (sent before SessionCipher is established).
    HandshakeStep {
        step: u8,
        payload: Vec<u8>,
        ed25519_pubkey: [u8; 32],
        signature: SignatureBytes,
    },
    /// Authentication challenge/response after Noise handshake completes.
    Auth(AuthPayload),
    AuthResult {
        accepted: bool,
        reason: String,
        permissions: SessionPermissions,
        monitors: Vec<MonitorInfo>,
    },
    /// Key rotation notification (both sides ratchet keys after this message).
    KeyRotate { new_epoch: u32 },
    /// Live permission update from host.
    PermissionsUpdate(SessionPermissions),
    /// Select active monitor on host.
    SelectMonitor(u32),
    /// Encoded video frame.
    VideoFrame {
        frame_id: u64,
        monitor_id: u32,
        width: u32,
        height: u32,
        codec: VideoCodec,
        is_keyframe: bool,
        timestamp_ms: u64,
        data: Vec<u8>,
    },
    /// Encoded audio frame (Opus / PCM).
    AudioFrame {
        seq: u32,
        sample_rate: u32,
        channels: u16,
        timestamp_ms: u64,
        data: Vec<u8>,
    },
    /// Input event from viewer.
    Input(InputEvent),
    /// Clipboard sync message with BLAKE3 hash for loop prevention.
    Clipboard {
        origin_device: DeviceId,
        content_hash: [u8; 32],
        payload: ClipboardPayload,
    },
    /// File transfer message.
    FileTransfer(FileTransferMessage),
    /// In-session text chat.
    Chat {
        sender_name: String,
        timestamp_ms: u64,
        text: String,
    },
    /// RTT measurement ping/pong.
    Ping { nonce: u64, sent_ms: u64 },
    Pong { nonce: u64, sent_ms: u64 },
    /// Network quality feedback from viewer to host for adaptive bitrate.
    QualityFeedback {
        rtt_ms: u32,
        loss_permille: u16,
        fps: u16,
    },
    /// Graceful disconnect.
    Disconnect { reason: String },
}
