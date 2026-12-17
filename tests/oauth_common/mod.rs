//! Shared rig of the OAuth tests: record builders and the storage contract bodies that run on
//! the memory store (Task 2) and on SQLite / PostgreSQL / MySQL (Task 9).
#![allow(dead_code)]

pub mod contract;

use serde_json::{Map, Value};
use sp_jwt_rust::modules::oauth::{
    DeviceStatus, OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord, OAuthConsentRecord,
    OAuthDeviceCodeRecord, OAuthRefreshRecord,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn client_row(n: u128) -> OAuthClientRecord {
    OAuthClientRecord {
        id: id(n),
        owner_type: Some("tenant".into()),
        owner_id: Some("7".into()),
        name: "Acme CLI".into(),
        confidential: true,
        first_party: false,
        redirect_uris: vec!["https://app.example.test/cb".into()],
        allowed_grants: vec!["authorization_code".into(), "refresh_token".into()],
        allowed_scopes: vec!["orders:read".into(), "orders:write".into()],
        exchange_subject_clients: vec![id(99)],
        secret_hash: Some("a".repeat(64)),
        hash_key_id: Some("default".into()),
        secret_preview: Some("ab12...".into()),
        revoked_at: None,
        created_at: NOW,
    }
}

pub fn claims(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut m = Map::new();
    for (k, v) in pairs {
        m.insert((*k).to_owned(), v.clone());
    }
    m
}

pub fn access_row(n: u128, client: u128, public: &str, family: Option<u128>) -> OAuthAccessRecord {
    OAuthAccessRecord {
        id: id(n),
        client_id: id(client),
        user_type: Some("user".into()),
        user_id: Some("42".into()),
        grant_type: "authorization_code".into(),
        public_id: public.into(),
        secret_hash: "b".repeat(64),
        hash_key_id: Some("default".into()),
        scopes: vec!["orders:read".into()],
        claims: claims(&[("tenant", Value::from(7))]),
        resource: None,
        family_id: family.map(id),
        last_used_at: None,
        revoked_at: None,
        expires_at: NOW + 3600,
        created_at: NOW,
    }
}

pub fn refresh_row(
    n: u128,
    access: u128,
    client: u128,
    public: &str,
    family: Option<u128>,
) -> OAuthRefreshRecord {
    OAuthRefreshRecord {
        id: id(n),
        access_token_id: id(access),
        client_id: id(client),
        user_type: Some("user".into()),
        user_id: Some("42".into()),
        public_id: public.into(),
        secret_hash: "c".repeat(64),
        hash_key_id: Some("default".into()),
        scopes: vec!["orders:read".into()],
        claims: Map::new(),
        resource: None,
        family_id: family.map(id),
        replaced_by_id: None,
        revoked_at: None,
        expires_at: NOW + 86_400,
        created_at: NOW,
    }
}

pub fn code_row(n: u128, client: u128) -> OAuthCodeRecord {
    OAuthCodeRecord {
        id: id(n),
        client_id: id(client),
        user_type: "user".into(),
        user_id: "42".into(),
        code_hash: "d".repeat(64),
        hash_key_id: Some("default".into()),
        redirect_uri: "https://app.example.test/cb".into(),
        scopes: vec!["orders:read".into()],
        claims: Map::new(),
        code_challenge: Some("challenge".into()),
        code_challenge_method: Some("S256".into()),
        resource: None,
        family_id: None,
        revoked_at: None,
        expires_at: NOW + 600,
    }
}

pub fn consent_row(n: u128, client: u128, user: &str) -> OAuthConsentRecord {
    OAuthConsentRecord {
        id: id(n),
        client_id: id(client),
        user_type: "user".into(),
        user_id: user.into(),
        scopes: vec!["orders:read".into()],
        revoked_at: None,
    }
}

pub fn device_row(
    n: u128,
    client: u128,
    public: &str,
    user_code_hash: &str,
) -> OAuthDeviceCodeRecord {
    OAuthDeviceCodeRecord {
        id: id(n),
        client_id: id(client),
        device_public_id: public.into(),
        device_secret_hash: "e".repeat(64),
        user_code_hash: user_code_hash.into(),
        hash_key_id: Some("default".into()),
        scopes: vec!["orders:read".into()],
        status: DeviceStatus::Pending,
        user_type: None,
        user_id: None,
        interval_seconds: 5,
        last_polled_at: None,
        consumed_at: None,
        expires_at: NOW + 900,
        created_at: NOW,
    }
}

pub mod rig;

pub mod http_rig;
