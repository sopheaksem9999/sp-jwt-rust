//! Shared rig of the SPAPI-43 first-factor OTP tests.
#![allow(dead_code)]

use std::sync::Arc;

use sp_jwt_rust::modules::first_factor::{FirstFactorOtpRecord, FirstFactorOtpStore};
use sp_jwt_rust::testing::test_config;
use sp_jwt_rust::{HashKeyRepository, SecretHasher, SpAlgorithm};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

/// A hasher over the test hash key.
pub fn hasher() -> Arc<SecretHasher> {
    let cfg = test_config(SpAlgorithm::Rs256);
    Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
    )))
}

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// A row of destination `dest` hash, purpose `login`, created at `created`, expiring at
/// `expires`.
pub fn row(n: u128, dest: &str, purpose: &str, created: i64, expires: i64) -> FirstFactorOtpRecord {
    FirstFactorOtpRecord {
        id: id(n),
        channel: "email".into(),
        destination_hash: dest.repeat(64)[..64].to_owned(),
        destination_masked: "a***@example.com".into(),
        purpose: purpose.into(),
        requested_type: None,
        code_hash: "c".repeat(64),
        hash_key_id: "default".into(),
        attempts: 0,
        max_attempts: 5,
        last_sent_at: created,
        expires_at: expires,
        verified_at: None,
        created_at: created,
    }
}

pub fn dest_hash(dest: &str) -> String {
    dest.repeat(64)[..64].to_owned()
}

/// The behaviour every `FirstFactorOtpStore` implementation must have (memory and SQL).
pub async fn ffotp_store_contract(store: &dyn FirstFactorOtpStore) {
    let a = dest_hash("a");
    // insert / find / duplicate
    store
        .insert(row(1, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    assert!(
        store
            .insert(row(1, "a", "login", NOW, NOW + 300))
            .await
            .is_err(),
        "duplicate id"
    );
    assert_eq!(
        store.find(id(1)).await.unwrap(),
        Some(row(1, "a", "login", NOW, NOW + 300))
    );
    assert_eq!(store.find(id(99)).await.unwrap(), None);
    // other purpose / destination / expired / verified rows are never "active"
    store
        .insert(row(2, "a", "signup", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(3, "b", "login", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(4, "a", "login", NOW - 400, NOW - 100))
        .await
        .unwrap();
    let latest = store.latest_active(&a, "login", NOW).await.unwrap();
    assert_eq!(latest.map(|r| r.id), Some(id(1)));
    assert_eq!(
        store
            .latest_active(&a, "signup", NOW)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id(2))
    );
    assert!(
        store
            .latest_active(&a, "other", NOW)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .latest_active(&a, "login", NOW + 300)
            .await
            .unwrap()
            .is_none(),
        "expiry boundary: expires_at > now"
    );
    // newest = (created_at, id): a later second wins, then the larger id
    store
        .insert(row(5, "a", "login", NOW + 1, NOW + 301))
        .await
        .unwrap();
    store
        .insert(row(6, "a", "login", NOW + 1, NOW + 301))
        .await
        .unwrap();
    assert_eq!(
        store
            .latest_active(&a, "login", NOW + 2)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id(6))
    );
    // supersede_older expires strictly older active rows of the same destination+purpose
    let mut changed = store.supersede_older(id(6), NOW + 2).await.unwrap();
    changed.sort();
    assert_eq!(changed, vec![id(1), id(5)]);
    assert_eq!(
        store.find(id(1)).await.unwrap().unwrap().expires_at,
        NOW + 2
    );
    assert_eq!(
        store.find(id(6)).await.unwrap().unwrap().expires_at,
        NOW + 301,
        "the kept row is untouched"
    );
    assert_eq!(
        store.find(id(2)).await.unwrap().unwrap().expires_at,
        NOW + 300,
        "another purpose is untouched"
    );
    assert!(
        store
            .supersede_older(id(6), NOW + 2)
            .await
            .unwrap()
            .is_empty(),
        "already expired rows are not reported twice"
    );
    // a newer row is never touched by an older keeper
    assert!(
        store
            .supersede_older(id(5), NOW + 2)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.find(id(6)).await.unwrap().unwrap().expires_at,
        NOW + 301
    );
    // reserve_attempt: exactly max_attempts times
    for expected in 1..=5u16 {
        assert_eq!(
            store.reserve_attempt(id(6), NOW + 2).await.unwrap(),
            Some(expected)
        );
    }
    assert_eq!(store.reserve_attempt(id(6), NOW + 2).await.unwrap(), None);
    assert_eq!(store.find(id(6)).await.unwrap().unwrap().attempts, 5);
    assert_eq!(
        store.reserve_attempt(id(99), NOW).await.unwrap(),
        None,
        "unknown row"
    );
    assert_eq!(
        store.reserve_attempt(id(2), NOW + 300).await.unwrap(),
        None,
        "expired row"
    );
    // raise_attempts never lowers and never exceeds max_attempts
    assert!(store.raise_attempts(id(2), 3).await.unwrap());
    assert!(!store.raise_attempts(id(2), 2).await.unwrap());
    assert!(!store.raise_attempts(id(2), 3).await.unwrap());
    assert!(store.raise_attempts(id(2), 200).await.unwrap());
    assert_eq!(store.find(id(2)).await.unwrap().unwrap().attempts, 5);
    // consume: single use, only before expiry, then not active
    assert!(!store.consume(id(4), NOW).await.unwrap(), "expired");
    assert!(!store.consume(id(99), NOW).await.unwrap(), "unknown");
    assert!(store.consume(id(3), NOW + 1).await.unwrap());
    assert!(!store.consume(id(3), NOW + 1).await.unwrap(), "single use");
    assert_eq!(
        store.find(id(3)).await.unwrap().unwrap().verified_at,
        Some(NOW + 1)
    );
    assert!(
        store
            .latest_active(&dest_hash("b"), "login", NOW + 1)
            .await
            .unwrap()
            .is_none(),
        "a verified row is not active"
    );
    assert_eq!(
        store.reserve_attempt(id(3), NOW + 1).await.unwrap(),
        None,
        "a verified row takes no attempts"
    );
    // delete is idempotent
    store.delete(id(4)).await.unwrap();
    store.delete(id(4)).await.unwrap();
    assert_eq!(store.find(id(4)).await.unwrap(), None);
}
