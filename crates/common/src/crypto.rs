use crate::error::{CommonError, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use snow::{Builder, HandshakeState};
use zeroize::Zeroize;

const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";

/// Replay-protected 64-bit sequence window (64-packet sliding bitmap).
#[derive(Debug, Clone)]
pub struct ReplayWindow {
    highest_seq: u64,
    bitmap: u64,
    initialized: bool,
}

impl Default for ReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow {
    pub fn new() -> Self {
        Self {
            highest_seq: 0,
            bitmap: 0,
            initialized: false,
        }
    }

    /// Check and record sequence number `seq`. Rejects duplicates or packets older than 64 behind head.
    pub fn check_and_accept(&mut self, seq: u64) -> Result<()> {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }

        if seq > self.highest_seq {
            let shift = seq - self.highest_seq;
            if shift >= 64 {
                self.bitmap = 1;
            } else {
                self.bitmap = (self.bitmap << shift) | 1;
            }
            self.highest_seq = seq;
            return Ok(());
        }

        let diff = self.highest_seq - seq;
        if diff >= 64 {
            return Err(CommonError::ReplayDetected(seq));
        }

        let mask = 1u64 << diff;
        if (self.bitmap & mask) != 0 {
            return Err(CommonError::ReplayDetected(seq));
        }

        self.bitmap |= mask;
        Ok(())
    }
}

/// Noise XX handshake wrapper that yields an authenticated, replay-protected E2E cipher.
pub struct NoiseHandshake {
    state: HandshakeState,
}

impl NoiseHandshake {
    /// Create a Noise XX initiator (viewer) with a fresh ephemeral/static X25519 keypair.
    pub fn new_initiator() -> Result<(Self, [u8; 32])> {
        let builder = Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|e| CommonError::Handshake(format!("pattern: {e}")))?,
        );
        let keypair = builder
            .generate_keypair()
            .map_err(|e| CommonError::Handshake(format!("keygen: {e}")))?;
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&keypair.public);
        let state = builder
            .local_private_key(&keypair.private)
            .build_initiator()
            .map_err(|e| CommonError::Handshake(format!("build initiator: {e}")))?;
        Ok((Self { state }, pub_bytes))
    }

    /// Create a Noise XX responder (host) with a fresh static X25519 keypair.
    pub fn new_responder() -> Result<(Self, [u8; 32])> {
        let builder = Builder::new(
            NOISE_PATTERN
                .parse()
                .map_err(|e| CommonError::Handshake(format!("pattern: {e}")))?,
        );
        let keypair = builder
            .generate_keypair()
            .map_err(|e| CommonError::Handshake(format!("keygen: {e}")))?;
        let mut pub_bytes = [0u8; 32];
        pub_bytes.copy_from_slice(&keypair.public);
        let state = builder
            .local_private_key(&keypair.private)
            .build_responder()
            .map_err(|e| CommonError::Handshake(format!("build responder: {e}")))?;
        Ok((Self { state }, pub_bytes))
    }

    pub fn is_finished(&self) -> bool {
        self.state.is_handshake_finished()
    }

    pub fn write_message(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; payload.len() + 256];
        let len = self
            .state
            .write_message(payload, &mut buf)
            .map_err(|e| CommonError::Handshake(format!("write_message: {e}")))?;
        buf.truncate(len);
        Ok(buf)
    }

    pub fn read_message(&mut self, message: &[u8]) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; message.len() + 256];
        let len = self
            .state
            .read_message(message, &mut buf)
            .map_err(|e| CommonError::Handshake(format!("read_message: {e}")))?;
        buf.truncate(len);
        Ok(buf)
    }

    /// Finalize the Noise handshake into an E2E `SessionCipher` with directional keys.
    pub fn into_session_cipher(self, is_initiator: bool) -> Result<SessionCipher> {
        let handshake_hash = self.state.get_handshake_hash();
        let mut h_bytes = [0u8; 32];
        let copy_len = handshake_hash.len().min(32);
        h_bytes[..copy_len].copy_from_slice(&handshake_hash[..copy_len]);

        let transport = self
            .state
            .into_transport_mode()
            .map_err(|e| CommonError::Handshake(format!("into_transport: {e}")))?;

        // Derive directional ChaCha20-Poly1305 keys from the Noise handshake hash + role
        // so we can support explicit key rotation and non-blocking concurrent send/recv.
        let mut tx_key = derive_directional_key(&h_bytes, is_initiator, true);
        let mut rx_key = derive_directional_key(&h_bytes, is_initiator, false);
        drop(transport);

        let cipher = SessionCipher::from_keys(tx_key, rx_key);
        tx_key.zeroize();
        rx_key.zeroize();
        h_bytes.zeroize();
        Ok(cipher)
    }
}

fn derive_directional_key(secret: &[u8; 32], is_initiator: bool, is_tx: bool) -> [u8; 32] {
    let label = match (is_initiator, is_tx) {
        (true, true) | (false, false) => b"remotedesk-i2r-v1",
        (true, false) | (false, true) => b"remotedesk-r2i-v1",
    };
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(label);
    *hasher.finalize().as_bytes()
}

/// End-to-end encrypted session cipher with monotonic sequence numbers,
/// sliding-window replay protection, and explicit key rotation.
pub struct SessionCipher {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_seq: u64,
    epoch: u32,
    replay: ReplayWindow,
}

impl Drop for SessionCipher {
    fn drop(&mut self) {
        self.tx_key.zeroize();
        self.rx_key.zeroize();
    }
}

impl SessionCipher {
    pub fn from_keys(tx_key: [u8; 32], rx_key: [u8; 32]) -> Self {
        Self {
            tx_key,
            rx_key,
            tx_seq: 0,
            epoch: 0,
            replay: ReplayWindow::new(),
        }
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// Ratchet both TX and RX keys forward using BLAKE3 key derivation.
    pub fn rotate_keys(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
        let mut next_tx = *blake3::keyed_hash(&self.tx_key, b"remotedesk-rekey-v1").as_bytes();
        let mut next_rx = *blake3::keyed_hash(&self.rx_key, b"remotedesk-rekey-v1").as_bytes();
        self.tx_key.zeroize();
        self.rx_key.zeroize();
        self.tx_key = next_tx;
        self.rx_key = next_rx;
        next_tx.zeroize();
        next_rx.zeroize();
        self.tx_seq = 0;
        self.replay = ReplayWindow::new();
    }

    /// Encrypt plaintext with associated epoch & sequence number.
    /// Output format: `[epoch: u32 LE][seq: u64 LE][ciphertext + 16B tag]`.
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let seq = self.tx_seq;
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| CommonError::Crypto("sequence space exhausted".into()))?;

        let key = Key::from_slice(&self.tx_key);
        let cipher = ChaCha20Poly1305::new(key);

        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..4].copy_from_slice(&self.epoch.to_le_bytes());
        nonce_bytes[4..12].copy_from_slice(&seq.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: &nonce_bytes,
                },
            )
            .map_err(|e| CommonError::Crypto(format!("encrypt failed: {e}")))?;

        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypt and authenticate a packet, enforcing epoch match and replay protection.
    pub fn decrypt(&mut self, packet: &[u8]) -> Result<Vec<u8>> {
        if packet.len() < 12 + 16 {
            return Err(CommonError::InvalidFrame("encrypted packet too short".into()));
        }
        let mut epoch_bytes = [0u8; 4];
        epoch_bytes.copy_from_slice(&packet[..4]);
        let pkt_epoch = u32::from_le_bytes(epoch_bytes);
        if pkt_epoch != self.epoch {
            return Err(CommonError::Crypto(format!(
                "key epoch mismatch: got {pkt_epoch}, expected {}",
                self.epoch
            )));
        }

        let mut seq_bytes = [0u8; 8];
        seq_bytes.copy_from_slice(&packet[4..12]);
        let seq = u64::from_le_bytes(seq_bytes);

        let key = Key::from_slice(&self.rx_key);
        let cipher = ChaCha20Poly1305::new(key);
        let nonce = Nonce::from_slice(&packet[..12]);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &packet[12..],
                    aad: &packet[..12],
                },
            )
            .map_err(|_| CommonError::Crypto("AEAD authentication failed".into()))?;

        self.replay.check_and_accept(seq)?;
        Ok(plaintext)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn noise_xx_and_key_rotation_roundtrip() {
        let (mut init, _) = NoiseHandshake::new_initiator().expect("init");
        let (mut resp, _) = NoiseHandshake::new_responder().expect("resp");

        let m1 = init.write_message(b"hello").expect("m1");
        resp.read_message(&m1).expect("r1");

        let m2 = resp.write_message(b"world").expect("m2");
        init.read_message(&m2).expect("r2");

        let m3 = init.write_message(b"done").expect("m3");
        resp.read_message(&m3).expect("r3");

        assert!(init.is_finished());
        assert!(resp.is_finished());

        let mut c_init = init.into_session_cipher(true).expect("c_init");
        let mut c_resp = resp.into_session_cipher(false).expect("c_resp");

        let ct = c_init.encrypt(b"secret frame").expect("enc");
        assert_eq!(c_resp.decrypt(&ct).expect("dec"), b"secret frame");

        // Replay must fail
        assert!(matches!(
            c_resp.decrypt(&ct),
            Err(CommonError::ReplayDetected(0))
        ));

        // Key rotation
        c_init.rotate_keys();
        c_resp.rotate_keys();
        let ct2 = c_init.encrypt(b"epoch 1").expect("enc2");
        assert_eq!(c_resp.decrypt(&ct2).expect("dec2"), b"epoch 1");
    }
}
