//! Shared rig of the SPAPI-45 account tests (verification and reset brokers, store contract).
#![allow(dead_code)]

use serde_json::json;
use sp_jwt_rust::modules::account::{AccountTokenStore, EmailVerificationRecord, PasswordResetRecord};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn email_row(n: u128, user: &str, created: i64, expires: i64) -> EmailVerificationRecord {
    EmailVerificationRecord {
        id: id(n),
        user_type: "user".into(),
        user_id: user.into(),
        email_hash: "e".repeat(64),
        email_masked: "a***@example.com".into(),
        token_hash: "t".repeat(64),
        hash_key_id: Some("default".into()),
        metadata: json!({}),
        sent_at: Some(created),
        verified_at: None,
        expires_at: expires,
        created_at: created,
    }
}

pub fn reset_row(n: u128, user: &str, created: i64, expires: i64) -> PasswordResetRecord {
    PasswordResetRecord {
        id: id(n),
        user_type: "user".into(),
        user_id: user.into(),
        email_hash: "e".repeat(64),
        email_masked: "a***@example.com".into(),
        token_hash: "t".repeat(64),
        hash_key_id: Some("default".into()),
        attempts: 0,
        max_attempts: 5,
        metadata: json!({}),
        sent_at: Some(created),
        used_at: None,
        expires_at: expires,
        created_at: created,
    }
}

/// The behaviour every `AccountTokenStore` implementation must have (memory and SQL).
pub async fn account_store_contract(store: &dyn AccountTokenStore) {
    // email rows: round trip, single-use, expiry
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    assert!(
        store
            .insert_email(email_row(1, "u1", NOW, NOW + 3600))
            .await
            .is_err(),
        "a duplicate id is refused"
    );
    let found = store.find_email(id(1)).await.unwrap().unwrap();
    assert_eq!(found.user_id, "u1");
    assert_eq!(found.verified_at, None);
    assert!(store.find_email(id(99)).await.unwrap().is_none());
    assert!(!store.consume_email(id(1), NOW + 3600).await.unwrap(), "expiry second is rejected");
    assert!(store.consume_email(id(1), NOW + 1).await.unwrap());
    assert!(!store.consume_email(id(1), NOW + 2).await.unwrap());
    assert_eq!(store.find_email(id(1)).await.unwrap().unwrap().verified_at, Some(NOW + 1));

    // reset rows: reserve, release, consume
    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    }
    assert!(!store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    store.release_reset_attempt(id(10)).await.unwrap();
    assert!(store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    assert!(!store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    assert_eq!(store.find_reset(id(10)).await.unwrap().unwrap().attempts, 5);
}
