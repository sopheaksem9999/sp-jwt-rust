//! Storage records of the OAuth server. Timestamps are unix seconds. `Debug` never prints a
//! hash or a hash key id.

use std::fmt;

use serde_json::{Map, Value};
use uuid::Uuid;

#[derive(Clone, PartialEq)]
pub struct OAuthClientRecord {
    pub id: Uuid,
    pub owner_type: Option<String>,
    pub owner_id: Option<String>,
    pub name: String,
    pub confidential: bool,
    pub first_party: bool,
    pub redirect_uris: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub allowed_scopes: Vec<String>,
    pub exchange_subject_clients: Vec<Uuid>,
    pub secret_hash: Option<String>,
    pub hash_key_id: Option<String>,
    pub secret_preview: Option<String>,
    pub revoked_at: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for OAuthClientRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthClientRecord")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("confidential", &self.confidential)
            .field("revoked_at", &self.revoked_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct OAuthAccessRecord {
    pub id: Uuid,
    pub client_id: Uuid,
    pub user_type: Option<String>,
    pub user_id: Option<String>,
    pub grant_type: String,
    pub public_id: String,
    pub secret_hash: String,
    pub hash_key_id: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub family_id: Option<Uuid>,
    pub last_used_at: Option<i64>,
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for OAuthAccessRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthAccessRecord")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("grant_type", &self.grant_type)
            .field("revoked_at", &self.revoked_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct OAuthRefreshRecord {
    pub id: Uuid,
    pub access_token_id: Uuid,
    pub client_id: Uuid,
    pub user_type: Option<String>,
    pub user_id: Option<String>,
    pub public_id: String,
    pub secret_hash: String,
    pub hash_key_id: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub family_id: Option<Uuid>,
    pub replaced_by_id: Option<Uuid>,
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
    pub created_at: i64,
}

impl fmt::Debug for OAuthRefreshRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthRefreshRecord")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("revoked_at", &self.revoked_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq)]
pub struct OAuthCodeRecord {
    pub id: Uuid,
    pub client_id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub code_hash: String,
    pub hash_key_id: Option<String>,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub family_id: Option<Uuid>,
    pub revoked_at: Option<i64>,
    pub expires_at: i64,
}

impl fmt::Debug for OAuthCodeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OAuthCodeRecord")
            .field("id", &self.id)
            .field("client_id", &self.client_id)
            .field("revoked_at", &self.revoked_at)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OAuthConsentRecord {
    pub id: Uuid,
    pub client_id: Uuid,
    pub user_type: String,
    pub user_id: String,
    pub scopes: Vec<String>,
    pub revoked_at: Option<i64>,
}

/// Rows removed (or, in a dry run, that would be removed) by a prune.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneCounts {
    pub access: u64,
    pub refresh: u64,
    pub codes: u64,
    pub device_codes: u64,
}
