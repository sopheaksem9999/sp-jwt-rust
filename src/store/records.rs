use std::fmt;

use serde_json::{Map, Value};
use uuid::Uuid;

/// A row of `sp_jwt_access_tokens`. `user_type` holds the stable subject type string
/// (`JwtSubject::jwt_subject_type`), `user_id` the subject id.
#[derive(Debug, Clone, PartialEq)]
pub struct AccessTokenRecord {
    pub id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub session_id: Uuid,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub issuer: String,
    pub audience: Option<String>,
    pub key_id: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

/// A row of `sp_jwt_refresh_tokens`. `Debug` hides `secret_hash`.
#[derive(Clone, PartialEq)]
pub struct RefreshTokenRecord {
    pub id: Uuid,
    pub access_token_id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub session_id: Uuid,
    pub secret_hash: String,
    pub hash_key_id: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub replaced_by_id: Option<Uuid>,
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for RefreshTokenRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenRecord")
            .field("id", &self.id)
            .field("access_token_id", &self.access_token_id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("session_id", &self.session_id)
            .field("secret_hash", &"[redacted]")
            .field("hash_key_id", &self.hash_key_id)
            .field("scopes", &self.scopes)
            .field("claims", &self.claims)
            .field("replaced_by_id", &self.replaced_by_id)
            .field("revoked_at", &self.revoked_at)
            .field("expires_at", &self.expires_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}

/// An access row and the refresh row issued with it.
#[derive(Debug, Clone, PartialEq)]
pub struct IssuedRows {
    pub access: AccessTokenRecord,
    pub refresh: RefreshTokenRecord,
}

/// Result of [`TokenStore::rotate`](super::TokenStore::rotate).
#[derive(Debug, Clone, PartialEq)]
pub enum RotateOutcome {
    /// This caller won: the old refresh row as stored after revocation.
    Rotated {
        old_refresh: RefreshTokenRecord,
    },
    /// The row was already revoked. That is a replay only when `replaced_by_id` is set; a row
    /// revoked by logout/`revoke_*` has none, and the service must check before applying reuse
    /// detection.
    Reused {
        row: RefreshTokenRecord,
    },
    Missing,
}
