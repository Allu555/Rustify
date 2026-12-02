use thiserror::Error;

/// Unified error type for `remotedesk-common`.
#[derive(Debug, Error)]
pub enum CommonError {
    #[error("invalid identity key material: {0}")]
    InvalidKey(String),

    #[error("signature verification failed")]
    SignatureInvalid,

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("noise handshake error: {0}")]
    Handshake(String),

    #[error("replay or out-of-window packet detected (seq={0})")]
    ReplayDetected(u64),

    #[error("authentication failed")]
    AuthFailed,

    #[error("account temporarily locked due to too many failed attempts; retry in {retry_after_secs}s")]
    RateLimited { retry_after_secs: u64 },

    #[error("invalid frame: {0}")]
    InvalidFrame(String),

    #[error("unsupported protocol version: {0}")]
    UnsupportedVersion(u16),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CommonError>;
