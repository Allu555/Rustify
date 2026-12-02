use crate::error::{CommonError, Result};
use argon2::password_hash::SaltString;
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use rand::rngs::OsRng;
use rand::Rng;
use std::collections::HashMap;
use std::time::{Duration, Instant};

/// Argon2id parameters tuned for interactive login resistance.
fn argon2_instance() -> Result<Argon2<'static>> {
    let params = Params::new(19 * 1024, 2, 1, None)
        .map_err(|e| CommonError::Crypto(format!("argon2 params: {e}")))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

/// Hash a password using Argon2id with a random 128-bit salt.
pub fn hash_password(password: &str) -> Result<String> {
    if password.is_empty() {
        return Err(CommonError::InvalidKey("password cannot be empty".into()));
    }
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = argon2_instance()?;
    let hash = argon2
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| CommonError::Crypto(format!("argon2 hash: {e}")))?;
    Ok(hash.to_string())
}

/// Verify a password against a stored PHC Argon2id hash string.
pub fn verify_password(password: &str, stored_phc: &str) -> Result<bool> {
    let parsed = PasswordHash::new(stored_phc)
        .map_err(|e| CommonError::Crypto(format!("invalid phc hash: {e}")))?;
    let argon2 = argon2_instance()?;
    Ok(argon2.verify_password(password.as_bytes(), &parsed).is_ok())
}

/// Generate a human-readable 8-character one-time session password.
pub fn generate_one_time_password() -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut rng = OsRng;
    (0..8)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Per-peer brute-force rate limiter with exponential backoff lockout.
#[derive(Debug, Clone)]
struct AttemptState {
    failures: u32,
    locked_until: Option<Instant>,
    last_attempt: Instant,
}

#[derive(Debug)]
pub struct AuthRateLimiter {
    max_attempts_before_lock: u32,
    base_lock_secs: u64,
    max_lock_secs: u64,
    peers: HashMap<String, AttemptState>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self::new(5, 30, 900)
    }
}

impl AuthRateLimiter {
    pub fn new(max_attempts_before_lock: u32, base_lock_secs: u64, max_lock_secs: u64) -> Self {
        Self {
            max_attempts_before_lock,
            base_lock_secs,
            max_lock_secs,
            peers: HashMap::new(),
        }
    }

    /// Check if `peer_key` is currently allowed to attempt authentication.
    pub fn check_allowed(&mut self, peer_key: &str) -> Result<()> {
        let now = Instant::now();
        if let Some(state) = self.peers.get(peer_key) {
            if let Some(until) = state.locked_until {
                if now < until {
                    let retry_after_secs = until.saturating_duration_since(now).as_secs().max(1);
                    return Err(CommonError::RateLimited { retry_after_secs });
                }
            }
        }
        Ok(())
    }

    /// Record a failed authentication attempt for `peer_key`.
    pub fn record_failure(&mut self, peer_key: &str) {
        let now = Instant::now();
        let state = self
            .peers
            .entry(peer_key.to_string())
            .or_insert_with(|| AttemptState {
                failures: 0,
                locked_until: None,
                last_attempt: now,
            });
        state.failures = state.failures.saturating_add(1);
        state.last_attempt = now;
        if state.failures >= self.max_attempts_before_lock {
            let exponent = state
                .failures
                .saturating_sub(self.max_attempts_before_lock)
                .min(10);
            let secs = self
                .base_lock_secs
                .saturating_mul(1u64 << exponent)
                .min(self.max_lock_secs);
            state.locked_until = Some(now + Duration::from_secs(secs));
        }
    }

    /// Clear failure history on successful authentication.
    pub fn record_success(&mut self, peer_key: &str) {
        self.peers.remove(peer_key);
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_hash_and_verify() {
        let hash = hash_password("Sup3rS3cret!").expect("hash");
        assert!(verify_password("Sup3rS3cret!", &hash).expect("verify"));
        assert!(!verify_password("wrong", &hash).expect("verify"));
    }

    #[test]
    fn rate_limiter_locks_after_threshold() {
        let mut limiter = AuthRateLimiter::new(3, 10, 60);
        assert!(limiter.check_allowed("peer-1").is_ok());
        limiter.record_failure("peer-1");
        limiter.record_failure("peer-1");
        assert!(limiter.check_allowed("peer-1").is_ok());
        limiter.record_failure("peer-1");
        assert!(matches!(
            limiter.check_allowed("peer-1"),
            Err(CommonError::RateLimited { .. })
        ));
        limiter.record_success("peer-1");
        assert!(limiter.check_allowed("peer-1").is_ok());
    }
}
