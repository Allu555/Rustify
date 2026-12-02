use crate::error::{CommonError, Result};
use crate::protocol::PROTOCOL_VERSION;
use bytes::{BufMut, BytesMut};
use serde::{de::DeserializeOwned, Serialize};

/// Maximum single frame size: 16 MiB (prevents OOM on malformed length prefixes).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;

/// Magic bytes `"RD"` + version u16 + length u32 = 8-byte header.
const FRAME_MAGIC: [u8; 2] = *b"RD";
const HEADER_LEN: usize = 8;

/// Encode a serializable message into a versioned, length-prefixed frame.
pub fn encode_frame<T: Serialize>(msg: &T) -> Result<Vec<u8>> {
    let payload = bincode::serialize(msg)
        .map_err(|e| CommonError::Serialization(format!("bincode serialize: {e}")))?;
    if payload.len() > MAX_FRAME_SIZE {
        return Err(CommonError::InvalidFrame(format!(
            "frame payload {} exceeds max {}",
            payload.len(),
            MAX_FRAME_SIZE
        )));
    }
    let mut buf = BytesMut::with_capacity(HEADER_LEN + payload.len());
    buf.put_slice(&FRAME_MAGIC);
    buf.put_u16_le(PROTOCOL_VERSION);
    buf.put_u32_le(payload.len() as u32);
    buf.put_slice(&payload);
    Ok(buf.to_vec())
}

/// Attempt to decode a single frame from a byte slice.
/// Returns `Ok(Some((msg, bytes_consumed)))` if a complete frame is present,
/// `Ok(None)` if more bytes are needed, or `Err` if the header/payload is invalid.
pub fn try_decode_frame<T: DeserializeOwned>(buf: &[u8]) -> Result<Option<(T, usize)>> {
    if buf.len() < HEADER_LEN {
        return Ok(None);
    }
    if buf[0..2] != FRAME_MAGIC {
        return Err(CommonError::InvalidFrame("invalid frame magic".into()));
    }
    let version = u16::from_le_bytes([buf[2], buf[3]]);
    if version != PROTOCOL_VERSION {
        return Err(CommonError::UnsupportedVersion(version));
    }
    let len = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
    if len > MAX_FRAME_SIZE {
        return Err(CommonError::InvalidFrame(format!(
            "frame length {len} exceeds maximum {MAX_FRAME_SIZE}"
        )));
    }
    let total = HEADER_LEN + len;
    if buf.len() < total {
        return Ok(None);
    }
    let msg = bincode::deserialize::<T>(&buf[HEADER_LEN..total])
        .map_err(|e| CommonError::Serialization(format!("bincode deserialize: {e}")))?;
    Ok(Some((msg, total)))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::protocol::SessionMessage;
    use proptest::prelude::*;

    #[test]
    fn roundtrip_frame() {
        let msg = SessionMessage::Ping {
            nonce: 42,
            sent_ms: 123456,
        };
        let encoded = encode_frame(&msg).expect("encode");
        let (decoded, consumed): (SessionMessage, usize) =
            try_decode_frame(&encoded).expect("decode").expect("some");
        assert_eq!(consumed, encoded.len());
        assert!(matches!(
            decoded,
            SessionMessage::Ping {
                nonce: 42,
                sent_ms: 123456
            }
        ));
    }

    proptest! {
        #[test]
        fn fuzz_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = try_decode_frame::<SessionMessage>(&data);
        }
    }
}
