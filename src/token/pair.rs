use uuid::Uuid;

use crate::secret::Secret;

/// An issued access and refresh token. The tokens are [`Secret`]s (redacted `Debug`); read them
/// with `expose()` to hand them to the client.
#[derive(Debug, Clone)]
pub struct TokenPair {
    pub access_token: Secret,
    /// `"<refresh row uuid>.<64 lowercase hex>"`.
    pub refresh_token: Secret,
    pub access_expires_at: i64,
    pub refresh_expires_at: i64,
    pub access_id: Uuid,
    pub refresh_id: Uuid,
    pub session_id: Uuid,
}

impl TokenPair {
    /// Seconds until the access token expires, never negative (PHP `expiresIn`).
    pub fn expires_in(&self, now: i64) -> i64 {
        self.access_expires_at.saturating_sub(now).max(0)
    }
}
