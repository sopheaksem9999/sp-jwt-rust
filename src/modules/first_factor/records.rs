use std::fmt;

use uuid::Uuid;

/// `sp_jwt_first_factor_otp_codes`. Timestamps are unix seconds. Holds hashes only; `Debug`
/// redacts them.
#[derive(Clone, PartialEq, Eq)]
pub struct FirstFactorOtpRecord {
    pub id: Uuid,
    pub channel: String,
    pub destination_hash: String,
    pub destination_masked: String,
    pub purpose: String,
    pub requested_type: Option<String>,
    pub code_hash: String,
    /// The hash key that produced both `code_hash` and `destination_hash`.
    pub hash_key_id: String,
    pub attempts: u16,
    pub max_attempts: u16,
    pub last_sent_at: i64,
    pub expires_at: i64,
    pub verified_at: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for FirstFactorOtpRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FirstFactorOtpRecord")
            .field("id", &self.id)
            .field("channel", &self.channel)
            .field("destination_hash", &"[redacted]")
            .field("destination_masked", &self.destination_masked)
            .field("purpose", &self.purpose)
            .field("requested_type", &self.requested_type)
            .field("code_hash", &"[redacted]")
            .field("attempts", &self.attempts)
            .field("max_attempts", &self.max_attempts)
            .field("last_sent_at", &self.last_sent_at)
            .field("expires_at", &self.expires_at)
            .field("verified_at", &self.verified_at)
            .finish_non_exhaustive()
    }
}

impl FirstFactorOtpRecord {
    /// The total order that decides which of several rows is "newest" (and so which one stays
    /// open when resends race): creation second, then id. Ids of new rows are UUIDv7, so
    /// within one process the id order is the creation order.
    pub(crate) fn order_key(&self) -> (i64, Uuid) {
        (self.created_at, self.id)
    }
}
