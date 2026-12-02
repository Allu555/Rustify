pub mod auth;
pub mod config;
pub mod crypto;
pub mod error;
pub mod framing;
pub mod identity;
pub mod protocol;

pub use auth::{generate_one_time_password, hash_password, verify_password, AuthRateLimiter};
pub use crypto::{NoiseHandshake, ReplayWindow, SessionCipher};
pub use error::{CommonError, Result};
pub use framing::{encode_frame, try_decode_frame, MAX_FRAME_SIZE};
pub use identity::{
    format_fingerprint, verify_signature, DeviceId, DeviceIdentity, SignatureBytes,
};
pub use protocol::{
    AuthPayload, ClipboardPayload, FileTransferMessage, InputEvent, MonitorInfo, MouseButton,
    ScalingMode, SessionMessage, SessionPermissions, SignalingMessage, VideoCodec,
    PROTOCOL_VERSION,
};
