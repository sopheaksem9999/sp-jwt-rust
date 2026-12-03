//! [`SecretHasher`]: `HMAC-SHA256(secret, hash_key)` as 64 lowercase hex, compared in constant
//! time (PHP `Security/SecretHasher`).

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use super::hash_key::{HashKey, HashKeyRepository, HashKeyState};

type HmacSha256 = Hmac<Sha256>;

/// Fixed key and message of the dummy HMAC (never a real secret).
const DUMMY_KEY: &[u8] = b"sp-jwt-rust dummy hash key, not a secret";
const DUMMY_MESSAGE: &[u8] = b"sp-jwt-rust dummy refresh secret";

/// A hash to store plus the id of the key that produced it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashedSecret {
    /// 64 lowercase hex characters.
    pub hash: String,
    pub hash_key_id: String,
}

pub struct SecretHasher {
    keys: Arc<HashKeyRepository>,
    dummy_count: AtomicU64,
    verify_count: AtomicU64,
}

impl std::fmt::Debug for SecretHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretHasher").finish_non_exhaustive()
    }
}

fn hmac_hex(key: &[u8], message: &[u8]) -> String {
    // HMAC accepts keys of any length, so `new_from_slice` cannot fail; fall back to an empty
    // digest (which never verifies) rather than panicking on a request path.
    let Ok(mut mac) = HmacSha256::new_from_slice(key) else {
        return String::new();
    };
    mac.update(message);
    to_hex(&mac.finalize().into_bytes())
}

/// Lowercase hex.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

impl SecretHasher {
    pub fn new(keys: Arc<HashKeyRepository>) -> Self {
        Self {
            keys,
            dummy_count: AtomicU64::new(0),
            verify_count: AtomicU64::new(0),
        }
    }

    /// One HMAC over a fixed key and message; always `false`. Unknown-id paths call it so the
    /// time spent does not reveal whether a row exists.
    pub fn dummy_verify(&self) -> bool {
        self.dummy_count.fetch_add(1, Ordering::Relaxed);
        let computed = hmac_hex(DUMMY_KEY, DUMMY_MESSAGE);
        // Compare against a value that can never match, still in constant time.
        let _ = computed.as_bytes().ct_eq(b"").unwrap_u8();
        false
    }

    /// Number of `dummy_verify` calls (tests).
    #[cfg(feature = "testing")]
    pub fn dummy_verify_count(&self) -> u64 {
        self.dummy_count.load(Ordering::Relaxed)
    }

    /// Number of `verify` calls (tests: with [`dummy_verify_count`](Self::dummy_verify_count) it
    /// says how many HMACs a flow computed, so "same work whatever the failure" is testable).
    #[cfg(feature = "testing")]
    pub fn verify_count(&self) -> u64 {
        self.verify_count.load(Ordering::Relaxed)
    }

    /// Hashes with the active key.
    pub fn hash(&self, secret: &str) -> HashedSecret {
        let key = self.keys.active();
        HashedSecret {
            hash: hmac_hex(key.key().expose().as_bytes(), secret.as_bytes()),
            hash_key_id: key.id.clone(),
        }
    }

    /// Constant-time check of `secret` against `stored_hash`, using the key named by the row's
    /// `hash_key_id` (`None` means the active key). An unknown or compromised key never
    /// verifies, after a dummy HMAC so the timing matches.
    pub fn verify(&self, secret: &str, stored_hash: &str, hash_key_id: Option<&str>) -> bool {
        self.verify_count.fetch_add(1, Ordering::Relaxed);
        let key: Option<&HashKey> = match hash_key_id {
            Some(id) if !id.is_empty() => self.keys.find(id),
            _ => Some(self.keys.active()),
        };
        let Some(key) = key.filter(|k| k.state != HashKeyState::Compromised) else {
            return self.dummy_verify();
        };
        let actual = hmac_hex(key.key().expose().as_bytes(), secret.as_bytes());
        // Equal lengths are required by `ct_eq`'s contract; a length mismatch is a plain false
        // (the length of a stored hash is not secret).
        !actual.is_empty() && bool::from(actual.as_bytes().ct_eq(stored_hash.as_bytes()))
    }
}
