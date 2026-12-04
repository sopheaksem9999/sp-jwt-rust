use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

/// A row of `sp_jwt_devices`. `id` is the opaque internal key (the device token's subject id);
/// `public_id` is the client-visible uuid. `Debug` hides and `Serialize` skips `secret_hash`.
#[derive(Clone, PartialEq, Serialize)]
pub struct DeviceRecord {
    pub id: String,
    pub public_id: Uuid,
    pub platform: String,
    pub name: Option<String>,
    pub client_version: Option<String>,
    #[serde(skip_serializing)]
    pub secret_hash: String,
    pub hash_key_id: Option<String>,
    pub metadata: Map<String, Value>,
    pub attested_at: Option<i64>,
    pub last_seen_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl DeviceRecord {
    pub fn is_revoked(&self) -> bool {
        self.revoked_at.is_some()
    }
}

impl fmt::Debug for DeviceRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceRecord")
            .field("id", &self.id)
            .field("public_id", &self.public_id)
            .field("platform", &self.platform)
            .field("name", &self.name)
            .field("client_version", &self.client_version)
            .field("secret_hash", &"[redacted]")
            .field("hash_key_id", &self.hash_key_id)
            .field("metadata", &self.metadata)
            .field("attested_at", &self.attested_at)
            .field("last_seen_at", &self.last_seen_at)
            .field("revoked_at", &self.revoked_at)
            .field("created_at", &self.created_at)
            .finish()
    }
}
