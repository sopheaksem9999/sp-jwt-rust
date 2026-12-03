use std::fmt;

use serde_json::Value;
use uuid::Uuid;

/// `sp_jwt_mfa_challenges`. Timestamps are unix seconds.
#[derive(Clone, PartialEq)]
pub struct MfaChallengeRecord {
    pub id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub session_id: Uuid,
    /// The stored `TokenContext` (`TokenContext::to_json`).
    pub context: Value,
    pub methods: Vec<String>,
    pub completed_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for MfaChallengeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaChallengeRecord")
            .field("id", &self.id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("context", &"[omitted]")
            .field("methods", &self.methods)
            .field("completed_at", &self.completed_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// `sp_jwt_mfa_otp_codes`. Holds hashes only; `Debug` redacts them.
#[derive(Clone, PartialEq, Eq)]
pub struct MfaOtpRecord {
    pub id: Uuid,
    pub challenge_id: Uuid,
    pub channel: String,
    pub destination_hash: String,
    pub destination_masked: String,
    pub code_hash: String,
    pub hash_key_id: Option<String>,
    pub attempts: u16,
    pub max_attempts: u16,
    pub resend_count: u16,
    pub last_sent_at: Option<i64>,
    pub verified_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for MfaOtpRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MfaOtpRecord")
            .field("id", &self.id)
            .field("challenge_id", &self.challenge_id)
            .field("channel", &self.channel)
            .field("destination_hash", &"[redacted]")
            .field("destination_masked", &self.destination_masked)
            .field("code_hash", &"[redacted]")
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("resend_count", &self.resend_count)
            .field("verified_at", &self.verified_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

/// `sp_jwt_totp_factors`. `secret_encrypted` is the cipher payload; `Debug` redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpFactorRecord {
    pub id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub secret_encrypted: String,
    pub confirmed_at: Option<i64>,
    pub last_used_step: Option<i64>,
    pub failed_attempts: u16,
    pub locked_until: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for TotpFactorRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpFactorRecord")
            .field("id", &self.id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("secret_encrypted", &"[redacted]")
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_step", &self.last_used_step)
            .field("failed_attempts", &self.failed_attempts)
            .field("locked_until", &self.locked_until)
            .finish_non_exhaustive()
    }
}

/// `sp_jwt_totp_recovery_codes`: a hash only.
#[derive(Clone, PartialEq, Eq)]
pub struct TotpRecoveryRecord {
    pub id: Uuid,
    pub factor_id: Uuid,
    pub code_hash: String,
    pub hash_key_id: Option<String>,
    pub used_at: Option<i64>,
}

impl fmt::Debug for TotpRecoveryRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpRecoveryRecord")
            .field("id", &self.id)
            .field("factor_id", &self.factor_id)
            .field("code_hash", &"[redacted]")
            .field("used_at", &self.used_at)
            .finish()
    }
}
