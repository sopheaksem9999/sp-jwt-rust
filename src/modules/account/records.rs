use std::fmt;

use serde_json::Value;
use uuid::Uuid;

/// `sp_jwt_email_verification_tokens`. Timestamps are unix seconds. Holds hashes only; `Debug`
/// redacts them and the host metadata.
#[derive(Clone, PartialEq, Eq)]
pub struct EmailVerificationRecord {
    pub id: Uuid,
    pub user_type: String,
    pub user_id: String,
    /// HMAC of the normalized (trimmed, ASCII-lowercased) email.
    pub email_hash: String,
    /// `a***@domain`.
    pub email_masked: String,
    pub token_hash: String,
    pub hash_key_id: Option<String>,
    pub metadata: Value,
    pub sent_at: Option<i64>,
    pub verified_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for EmailVerificationRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmailVerificationRecord")
            .field("id", &self.id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("email_hash", &"[redacted]")
            .field("email_masked", &self.email_masked)
            .field("token_hash", &"[redacted]")
            .field("hash_key_id", &self.hash_key_id)
            .field("metadata", &"[redacted]")
            .field("sent_at", &self.sent_at)
            .field("verified_at", &self.verified_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// `sp_jwt_password_reset_tokens`. Like [`EmailVerificationRecord`] with an attempt counter and
/// `used_at` in place of `verified_at`.
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordResetRecord {
    pub id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub email_hash: String,
    pub email_masked: String,
    pub token_hash: String,
    pub hash_key_id: Option<String>,
    pub attempts: u16,
    pub max_attempts: u16,
    pub metadata: Value,
    pub sent_at: Option<i64>,
    pub used_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for PasswordResetRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordResetRecord")
            .field("id", &self.id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("email_hash", &"[redacted]")
            .field("email_masked", &self.email_masked)
            .field("token_hash", &"[redacted]")
            .field("hash_key_id", &self.hash_key_id)
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("metadata", &"[redacted]")
            .field("sent_at", &self.sent_at)
            .field("used_at", &self.used_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl PasswordResetRecord {
    /// The total order that decides which of a subject's rows is older: creation second, then id.
    pub(crate) fn order_key(&self) -> (i64, Uuid) {
        (self.created_at, self.id)
    }
}
