//! SPAPI-43 Task 1: `MemoryFirstFactorOtpStore` and the `TestModePolicy`.

mod ffotp_common;

use std::sync::Arc;

use ffotp_common::{NOW, dest_hash, ffotp_store_contract, id, row};
use sp_jwt_rust::modules::first_factor::{
    FirstFactorOtpStore, MemoryFirstFactorOtpStore, TestModePolicy,
};
use sp_jwt_rust::modules::otp::OtpDestination;
use sp_jwt_rust::{AppEnv, Secret, SpFirstFactorOtpConfig, SpJwtConfig};

fn cfg() -> SpFirstFactorOtpConfig {
    SpJwtConfig::default().first_factor_otp
}

#[tokio::test]
async fn insert_find_latest_active_roundtrip_and_ignores_other_purpose_or_destination() {
    ffotp_store_contract(&MemoryFirstFactorOtpStore::default()).await;
}

#[tokio::test]
async fn supersede_expires_active_rows_and_returns_their_ids() {
    let store = MemoryFirstFactorOtpStore::default();
    store
        .insert(row(1, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(2, "a", "login", NOW + 1, NOW + 301))
        .await
        .unwrap();
    store
        .insert(row(3, "a", "login", NOW + 2, NOW + 302))
        .await
        .unwrap();
    let mut ids = store.supersede_older(id(3), NOW + 3).await.unwrap();
    ids.sort();
    assert_eq!(ids, vec![id(1), id(2)]);
    let latest = store
        .latest_active(&dest_hash("a"), "login", NOW + 3)
        .await
        .unwrap();
    assert_eq!(latest.map(|r| r.id), Some(id(3)), "exactly one open row");
}

#[tokio::test]
async fn reserve_attempt_allows_exactly_max_attempts_then_none() {
    let store = MemoryFirstFactorOtpStore::default();
    let mut r = row(1, "a", "login", NOW, NOW + 300);
    r.max_attempts = 3;
    store.insert(r).await.unwrap();
    let mut got = Vec::new();
    for _ in 0..5 {
        got.push(store.reserve_attempt(id(1), NOW).await.unwrap());
    }
    assert_eq!(got, vec![Some(1), Some(2), Some(3), None, None]);
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_concurrent_reserves_return_some_exactly_max_times() {
    for _ in 0..20 {
        let store = Arc::new(MemoryFirstFactorOtpStore::default());
        store
            .insert(row(1, "a", "login", NOW, NOW + 300))
            .await
            .unwrap();
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.reserve_attempt(id(1), NOW).await.unwrap() })
            })
            .collect();
        let mut some = Vec::new();
        for t in tasks {
            if let Some(n) = t.await.unwrap() {
                some.push(n);
            }
        }
        some.sort_unstable();
        assert_eq!(some, vec![1, 2, 3, 4, 5]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_concurrent_consumes_exactly_one_true() {
    for _ in 0..20 {
        let store = Arc::new(MemoryFirstFactorOtpStore::default());
        store
            .insert(row(1, "a", "login", NOW, NOW + 300))
            .await
            .unwrap();
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.consume(id(1), NOW + 1).await.unwrap() })
            })
            .collect();
        let mut wins = 0;
        for t in tasks {
            wins += usize::from(t.await.unwrap());
        }
        assert_eq!(wins, 1);
    }
}

#[tokio::test]
async fn consume_after_expiry_is_false_and_verified_row_is_not_active() {
    let store = MemoryFirstFactorOtpStore::default();
    store
        .insert(row(1, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    assert!(!store.consume(id(1), NOW + 300).await.unwrap());
    assert!(store.consume(id(1), NOW + 299).await.unwrap());
    assert!(
        store
            .latest_active(&dest_hash("a"), "login", NOW + 299)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn store_is_bounded_and_evicts_expired_before_refusing() {
    let store = MemoryFirstFactorOtpStore::new(3);
    store
        .insert(row(1, "a", "login", NOW, NOW + 10))
        .await
        .unwrap();
    store
        .insert(row(2, "a", "login", NOW, NOW + 500))
        .await
        .unwrap();
    store
        .insert(row(3, "b", "login", NOW, NOW + 500))
        .await
        .unwrap();
    // full, but row 1 is expired as of the new row's creation: it is evicted
    store
        .insert(row(4, "c", "login", NOW + 20, NOW + 520))
        .await
        .unwrap();
    assert_eq!(store.len(), 3);
    assert_eq!(store.find(id(1)).await.unwrap(), None);
    // full of live rows: refused, nothing evicted
    assert!(
        store
            .insert(row(5, "d", "login", NOW + 20, NOW + 520))
            .await
            .is_err()
    );
    assert_eq!(store.len(), 3);
    assert!(store.find(id(2)).await.unwrap().is_some());
}

#[test]
fn debug_redacts_hashes() {
    let r = row(1, "a", "login", NOW, NOW + 300);
    let dump = format!("{r:?}");
    assert!(
        !dump.contains(&r.code_hash) && !dump.contains(&r.destination_hash),
        "{dump}"
    );
    assert!(dump.contains("[redacted]"));
}

fn policy(test_mode: bool, env: &str, code: Option<&str>, codes: Option<&str>) -> TestModePolicy {
    let mut c = cfg();
    c.test_mode = test_mode;
    c.test_code = code.map(Secret::new);
    c.test_codes = codes.map(Secret::new);
    TestModePolicy::new(&c, &AppEnv::new(env, false))
}

#[test]
fn test_mode_inactive_in_production_even_when_flag_true() {
    for env in ["production", "prod", "PRODUCTION", " Prod "] {
        let p = policy(true, env, Some("123456"), Some("a@b.c:111111"));
        assert!(!p.active(), "{env}");
        assert!(
            p.code_for(&OtpDestination::email("a@b.c")).is_none(),
            "{env}"
        );
        assert!(
            p.code_for(&OtpDestination::email("x@b.c")).is_none(),
            "{env}"
        );
    }
    let p = policy(true, "local", Some("123456"), None);
    assert!(p.active());
    assert!(!policy(false, "local", Some("123456"), None).active());
    assert!(
        policy(false, "local", Some("123456"), None)
            .code_for(&OtpDestination::email("a@b.c"))
            .is_none()
    );
}

#[test]
fn test_codes_match_normalized_destination_constant_time_and_fall_back_to_test_code() {
    let p = policy(
        true,
        "local",
        Some("999999"),
        Some("Ann@Example.com:111111,+855 12 345 678:222222"),
    );
    let code = |d: OtpDestination| p.code_for(&d).map(|s| s.expose().to_owned());
    assert_eq!(
        code(OtpDestination::email("  ANN@example.COM ")).as_deref(),
        Some("111111")
    );
    assert_eq!(
        code(OtpDestination::phone("+855123 45678", "sms")).as_deref(),
        Some("222222")
    );
    assert_eq!(
        code(OtpDestination::email("bob@example.com")).as_deref(),
        Some("999999")
    );
    // no test_code: an unlisted destination gets no fixed code
    let p = policy(true, "local", None, Some("a@b.c:1"));
    assert!(p.code_for(&OtpDestination::email("z@b.c")).is_none());
    assert_eq!(
        p.code_for(&OtpDestination::email("a@b.c"))
            .unwrap()
            .expose(),
        "1"
    );
    // an empty test_code is no test_code
    let p = policy(true, "local", Some(""), None);
    assert!(p.code_for(&OtpDestination::email("z@b.c")).is_none());
}

#[test]
fn test_codes_parsing_ignores_malformed_pairs_and_trims() {
    let p = policy(
        true,
        "local",
        None,
        Some("a@b.c:1, bad ,+855123:9, :5, x@y.z: ,"),
    );
    let code = |d: OtpDestination| p.code_for(&d).map(|s| s.expose().to_owned());
    assert_eq!(code(OtpDestination::email("a@b.c")).as_deref(), Some("1"));
    assert_eq!(
        code(OtpDestination::phone("+855123", "sms")).as_deref(),
        Some("9")
    );
    assert_eq!(code(OtpDestination::email("x@y.z")), None);
    assert_eq!(code(OtpDestination::email("bad")), None);
}

#[test]
fn test_code_secrets_not_in_debug() {
    let p = policy(true, "local", Some("424242"), Some("a@b.c:737373"));
    let dump = format!("{p:?}");
    assert!(
        !dump.contains("424242") && !dump.contains("737373") && !dump.contains("a@b.c"),
        "{dump}"
    );
}
