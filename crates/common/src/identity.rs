use crate::error::{CommonError, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::Zeroize;

/// 64-byte Ed25519 signature wrapper with serde support.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureBytes(pub [u8; 64]);

impl Serialize for SignatureBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for SignatureBytes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct SigVisitor;
        impl<'de> serde::de::Visitor<'de> for SigVisitor {
            type Value = SignatureBytes;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("64 bytes")
            }
            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> std::result::Result<Self::Value, E> {
                if v.len() != 64 {
                    return Err(E::invalid_length(v.len(), &self));
                }
                let mut arr = [0u8; 64];
                arr.copy_from_slice(v);
                Ok(SignatureBytes(arr))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut arr = [0u8; 64];
                for (i, slot) in arr.iter_mut().enumerate() {
                    *slot = seq
                        .next_element()?
                        .ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
                }
                Ok(SignatureBytes(arr))
            }
        }
        deserializer.deserialize_bytes(SigVisitor)
    }
}

/// Short 9-digit numeric device ID derived deterministically from an Ed25519 public key.
/// Formatted for display as `XXX XXX XXX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub struct DeviceId(pub u32);

impl DeviceId {
    /// Derive a 9-digit numeric DeviceId in `[100_000_000, 999_999_999]` from a 32-byte public key.
    pub fn from_public_key(pk: &[u8; 32]) -> Self {
        let hash = blake3::hash(pk);
        let bytes = hash.as_bytes();
        let raw = u64::from_le_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let num = (raw % 900_000_000) + 100_000_000;
        Self(num as u32)
    }

    /// Parse a DeviceId from user input, ignoring spaces and hyphens.
    pub fn parse_display(input: &str) -> Result<Self> {
        let cleaned: String = input.chars().filter(|c| c.is_ascii_digit()).collect();
        if cleaned.len() != 9 {
            return Err(CommonError::InvalidKey(format!(
                "device ID must be 9 digits, got {}",
                cleaned.len()
            )));
        }
        let val: u32 = cleaned
            .parse()
            .map_err(|_| CommonError::InvalidKey("invalid numeric device ID".into()))?;
        if !(100_000_000..=999_999_999).contains(&val) {
            return Err(CommonError::InvalidKey("device ID out of range".into()));
        }
        Ok(Self(val))
    }

    /// Format as `XXX XXX XXX` for human display.
    pub fn to_display_string(self) -> String {
        let s = format!("{:09}", self.0);
        format!("{} {} {}", &s[0..3], &s[3..6], &s[6..9])
    }
}

impl fmt::Display for DeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_display_string())
    }
}

/// Persistent Ed25519 identity for a device.
#[derive(Clone)]
pub struct DeviceIdentity {
    signing_key: SigningKey,
    device_id: DeviceId,
}

impl DeviceIdentity {
    /// Generate a fresh Ed25519 keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pk = signing_key.verifying_key().to_bytes();
        let device_id = DeviceId::from_public_key(&pk);
        Self {
            signing_key,
            device_id,
        }
    }

    /// Load an existing identity from disk, or generate and save a new one on first run.
    pub fn load_or_generate(path: &Path) -> Result<Self> {
        if path.exists() {
            let mut raw = fs::read(path)?;
            if raw.len() != 32 {
                raw.zeroize();
                return Err(CommonError::InvalidKey(
                    "identity key file must be 32 bytes".into(),
                ));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&raw);
            raw.zeroize();
            let signing_key = SigningKey::from_bytes(&arr);
            arr.zeroize();
            let pk = signing_key.verifying_key().to_bytes();
            let device_id = DeviceId::from_public_key(&pk);
            return Ok(Self {
                signing_key,
                device_id,
            });
        }

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let id = Self::generate();
        let mut secret = id.signing_key.to_bytes();
        fs::write(path, secret)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perms = fs::Permissions::from_mode(0o600);
            fs::set_permissions(path, perms)?;
        }
        secret.zeroize();
        Ok(id)
    }

    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    pub fn public_key_bytes(&self) -> [u8; 32] {
        self.signing_key.verifying_key().to_bytes()
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Compute a human-readable TOFU fingerprint (8 groups of 4 hex chars from BLAKE3(pubkey)).
    pub fn fingerprint(&self) -> String {
        format_fingerprint(&self.public_key_bytes())
    }

    /// Sign arbitrary payload bytes.
    pub fn sign(&self, message: &[u8]) -> [u8; 64] {
        self.signing_key.sign(message).to_bytes()
    }
}

/// Format a 32-byte public key into a human-verifiable TOFU fingerprint.
pub fn format_fingerprint(public_key: &[u8; 32]) -> String {
    let hash = blake3::hash(public_key);
    let hex_str = hex::encode(&hash.as_bytes()[..16]);
    hex_str
        .as_bytes()
        .chunks(4)
        .filter_map(|c| std::str::from_utf8(c).ok())
        .collect::<Vec<_>>()
        .join("-")
        .to_uppercase()
}

/// Verify an Ed25519 signature given a 32-byte public key and 64-byte signature.
pub fn verify_signature(public_key: &[u8; 32], message: &[u8], sig_bytes: &[u8; 64]) -> Result<()> {
    let vk = VerifyingKey::from_bytes(public_key)
        .map_err(|e| CommonError::InvalidKey(e.to_string()))?;
    let sig = Signature::from_bytes(sig_bytes);
    vk.verify(message, &sig)
        .map_err(|_| CommonError::SignatureInvalid)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn device_id_roundtrip() {
        let id = DeviceIdentity::generate();
        let display = id.device_id().to_display_string();
        let parsed = DeviceId::parse_display(&display).expect("valid id");
        assert_eq!(parsed, id.device_id());
    }

    #[test]
    fn signature_verification() {
        let id = DeviceIdentity::generate();
        let msg = b"remotedesk-presence-heartbeat";
        let sig = id.sign(msg);
        assert!(verify_signature(&id.public_key_bytes(), msg, &sig).is_ok());
        assert!(verify_signature(&id.public_key_bytes(), b"tampered", &sig).is_err());
    }
}
