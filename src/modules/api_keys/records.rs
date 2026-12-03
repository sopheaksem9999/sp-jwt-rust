use std::fmt;

use serde_json::{Map, Value};
use uuid::Uuid;

/// `sp_jwt_api_keys`. Timestamps are unix seconds. Holds the HMAC of the secret only; `Debug`
/// redacts it.
#[derive(Clone, PartialEq, Eq)]
pub struct ApiKeyRecord {
    pub id: Uuid,
    pub owner_type: String,
    pub owner_id: String,
    pub created_by_type: Option<String>,
    pub created_by_id: Option<String>,
    pub name: String,
    pub prefix: String,
    pub environment: String,
    pub public_id: String,
    pub secret_hash: String,
    pub hash_key_id: Option<String>,
    /// First 18 characters, `...`, last 4 characters of the plaintext key.
    pub key_preview: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    /// `None` allows any address; `Some([])` allows none.
    pub allowed_ips: Option<Vec<String>>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for ApiKeyRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyRecord")
            .field("id", &self.id)
            .field("owner_type", &self.owner_type)
            .field("owner_id", &self.owner_id)
            .field("name", &self.name)
            .field("prefix", &self.prefix)
            .field("environment", &self.environment)
            .field("public_id", &self.public_id)
            .field("secret_hash", &"[redacted]")
            .field("hash_key_id", &self.hash_key_id)
            .field("key_preview", &self.key_preview)
            .field("scopes", &self.scopes)
            .field("allowed_ips", &self.allowed_ips.as_ref().map(Vec::len))
            .field("last_used_at", &self.last_used_at)
            .field("revoked_at", &self.revoked_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

impl ApiKeyRecord {
    /// Whether the key is neither revoked nor expired at `now`.
    pub(crate) fn live_at(&self, now: i64) -> bool {
        self.revoked_at.is_none() && self.expires_at.is_none_or(|e| e > now)
    }
}
