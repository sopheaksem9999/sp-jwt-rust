//! What the two brokers share: subject keys, hashing of a token and its email under one key,
//! metadata bounds and the fixed delivery failure.

use serde_json::Value;

use crate::contracts::JwtSubject;
use crate::error::{SpJwtError, SpJwtResult};
use crate::security::{HashedSecret, SecretHasher};

/// Column limits of `user_type` (255) and `user_id` (64).
const MAX_USER_TYPE_BYTES: usize = 255;
const MAX_USER_ID_BYTES: usize = 64;
/// Largest serialized `metadata` a token row carries.
const MAX_METADATA_BYTES: usize = 4096;

/// The row key of a subject. `InvalidInput { field: "subject" }` when it does not fit the columns.
pub(crate) fn subject_key(subject: &dyn JwtSubject) -> SpJwtResult<(String, String)> {
    let kind = subject.jwt_subject_type().to_owned();
    let id = subject.jwt_subject_id();
    if kind.is_empty()
        || kind.len() > MAX_USER_TYPE_BYTES
        || id.is_empty()
        || id.len() > MAX_USER_ID_BYTES
    {
        return Err(SpJwtError::InvalidInput { field: "subject" });
    }
    Ok((kind, id))
}

pub(crate) fn check_metadata(metadata: &Value) -> SpJwtResult<()> {
    match serde_json::to_vec(metadata) {
        Ok(bytes) if bytes.len() <= MAX_METADATA_BYTES => Ok(()),
        _ => Err(SpJwtError::InvalidInput { field: "metadata" }),
    }
}

/// Hashes `secret` and `email` under the **same** key: both rows of the pair are verified with
/// the one `hash_key_id` the record stores, so a key rotation between the two calls must not
/// split them.
pub(crate) fn hash_pair(
    hasher: &SecretHasher,
    secret: &str,
    email: &str,
) -> SpJwtResult<(HashedSecret, HashedSecret)> {
    for _ in 0..3 {
        let token = hasher.hash(secret);
        let mail = hasher.hash(email);
        if token.hash_key_id == mail.hash_key_id {
            return Ok((token, mail));
        }
    }
    Err(SpJwtError::Crypto("hash key changed while hashing".into()))
}

/// The error of a failed delivery: a fixed kind, never the sender's message.
pub(crate) fn delivery_failed() -> SpJwtError {
    SpJwtError::DeliveryFailed {
        reason: "sender_failed".to_owned(),
    }
}

/// `now + minutes * 60`, saturating; a non-positive TTL is one minute (the validator refuses it).
pub(crate) fn expiry(now: i64, ttl_minutes: i64) -> i64 {
    now.saturating_add(ttl_minutes.max(1).saturating_mul(60))
}
