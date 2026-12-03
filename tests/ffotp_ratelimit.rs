//! SPAPI-43 Task 2: `RateLimitStore`, `MemoryRateLimitStore` and `FirstFactorOtpRatePolicy`.

mod ffotp_common;

use std::sync::Arc;

use ffotp_common::{NOW, hasher};
use sp_jwt_rust::modules::first_factor::FirstFactorOtpRatePolicy;
use sp_jwt_rust::modules::otp::OtpDestination;
use sp_jwt_rust::security::{LimitSpec, MemoryRateLimitStore, RateLimitStore};
use sp_jwt_rust::{FixedClock, SpFirstFactorOtpConfig, SpJwtConfig, SpJwtError, SpLimitPolicy};

fn cfg() -> SpFirstFactorOtpConfig {
    let mut c = SpJwtConfig::default().first_factor_otp;
    // cooldown off: these tests count plain per-destination sends
    c.resend_cooldown_seconds = 0;
    c
}

fn rig(
    cfg: SpFirstFactorOtpConfig,
) -> (
    FirstFactorOtpRatePolicy,
    Arc<FixedClock>,
    Arc<MemoryRateLimitStore>,
) {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(MemoryRateLimitStore::default());
    let policy = FirstFactorOtpRatePolicy::new(store.clone(), hasher(), cfg, clock.clone());
    (policy, clock, store)
}

fn email(addr: &str) -> OtpDestination {
    OtpDestination::email(addr)
}

fn retry(error: SpJwtError) -> u64 {
    match error {
        SpJwtError::RateLimited { retry_after_secs } => retry_after_secs,
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

#[tokio::test]
async fn exactly_five_sends_per_destination_pass_then_denied_with_remaining_decay_as_retry_after() {
    let (policy, clock, _) = rig(cfg());
    for _ in 0..5 {
        policy
            .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
            .await
            .unwrap();
    }
    clock.advance(100);
    let error = policy
        .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
        .await
        .unwrap_err();
    assert_eq!(retry(error), 3_600 - 100);
}

#[tokio::test]
async fn window_resets_after_decay_minutes() {
    let (policy, clock, _) = rig(cfg());
    for _ in 0..5 {
        policy
            .reserve_send(&email("a@b.c"), "login", None)
            .await
            .unwrap();
    }
    assert!(
        policy
            .reserve_send(&email("a@b.c"), "login", None)
            .await
            .is_err()
    );
    clock.advance(3_599);
    assert!(
        policy
            .reserve_send(&email("a@b.c"), "login", None)
            .await
            .is_err()
    );
    clock.advance(1);
    for _ in 0..5 {
        policy
            .reserve_send(&email("a@b.c"), "login", None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn ip_bucket_independent_from_destination_bucket_and_none_ip_skips_ip_buckets() {
    let mut c = cfg();
    c.limits.request_per_ip = 2;
    let (policy, _, _) = rig(c);
    policy
        .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
        .await
        .unwrap();
    policy
        .reserve_send(&email("b@b.c"), "login", Some("10.0.0.1"))
        .await
        .unwrap();
    assert!(
        policy
            .reserve_send(&email("c@b.c"), "login", Some("10.0.0.1"))
            .await
            .is_err()
    );
    // another IP is not affected, nor is a request with no IP
    policy
        .reserve_send(&email("c@b.c"), "login", Some("10.0.0.2"))
        .await
        .unwrap();
    for n in 0..10 {
        policy
            .reserve_send(&email(&format!("n{n}@b.c")), "login", None)
            .await
            .unwrap();
    }
    // the destination bucket is independent of the IP bucket
    for _ in 0..4 {
        policy
            .reserve_send(&email("z@b.c"), "login", None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn same_destination_different_channel_has_separate_bucket_and_email_case_and_phone_spaces_share_one()
 {
    let (policy, _, store) = rig(cfg());
    for _ in 0..5 {
        policy
            .reserve_send(&email("Ann@Example.com"), "login", None)
            .await
            .unwrap();
    }
    assert!(
        policy
            .reserve_send(&email(" ann@example.com "), "login", None)
            .await
            .is_err()
    );
    // the same text as a phone (sms channel) is a different bucket
    policy
        .reserve_send(
            &OtpDestination::phone("ann@example.com", "sms"),
            "login",
            None,
        )
        .await
        .unwrap();
    for _ in 0..5 {
        policy
            .reserve_send(
                &OtpDestination::phone("+855 12 345 678", "sms"),
                "login",
                None,
            )
            .await
            .unwrap();
    }
    assert!(
        policy
            .reserve_send(&OtpDestination::phone("+85512345678", "sms"), "login", None)
            .await
            .is_err()
    );
    assert!(store.len() >= 3);
}

#[tokio::test]
async fn denial_by_ip_bucket_does_not_consume_a_destination_hit() {
    let mut c = cfg();
    c.limits.request_per_ip = 1;
    let (policy, _, _) = rig(c);
    policy
        .reserve_send(&email("first@b.c"), "login", Some("10.0.0.1"))
        .await
        .unwrap();
    // denied by the IP bucket: must leave the destination bucket untouched
    for _ in 0..10 {
        assert!(
            policy
                .reserve_send(&email("victim@b.c"), "login", Some("10.0.0.1"))
                .await
                .is_err()
        );
    }
    for _ in 0..5 {
        policy
            .reserve_send(&email("victim@b.c"), "login", None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn release_send_returns_the_hits_and_never_goes_below_zero() {
    let (policy, _, _) = rig(cfg());
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(
            policy
                .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
                .await
                .unwrap(),
        );
    }
    assert!(
        policy
            .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
            .await
            .is_err()
    );
    policy.release_send(held.pop().unwrap()).await.unwrap();
    policy
        .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
        .await
        .unwrap();
    assert!(
        policy
            .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
            .await
            .is_err()
    );
    // releasing everything, and then once more, never banks extra allowance
    let again = policy
        .reserve_send(&email("fresh@b.c"), "login", None)
        .await
        .unwrap();
    policy.release_send(again.clone()).await.unwrap();
    policy.release_send(again).await.unwrap();
    for _ in 0..5 {
        policy
            .reserve_send(&email("fresh@b.c"), "login", None)
            .await
            .unwrap();
    }
    assert!(
        policy
            .reserve_send(&email("fresh@b.c"), "login", None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sms_per_project_applies_to_sms_only_and_only_when_configured() {
    let (policy, _, _) = rig(cfg());
    for n in 0..8 {
        policy
            .reserve_send(
                &OtpDestination::phone(&format!("+8551234567{n}"), "sms"),
                "login",
                None,
            )
            .await
            .unwrap();
    }
    let mut c = cfg();
    c.limits.sms_per_project = Some(SpLimitPolicy {
        max_attempts: 2,
        decay_seconds: 60,
    });
    let (policy, clock, _) = rig(c);
    policy
        .reserve_send(&OtpDestination::phone("+85510000001", "sms"), "login", None)
        .await
        .unwrap();
    policy
        .reserve_send(&OtpDestination::phone("+85510000002", "sms"), "login", None)
        .await
        .unwrap();
    let error = policy
        .reserve_send(&OtpDestination::phone("+85510000003", "sms"), "login", None)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 60);
    // email is not counted against the SMS quota
    for n in 0..4 {
        policy
            .reserve_send(&email(&format!("e{n}@b.c")), "login", None)
            .await
            .unwrap();
    }
    clock.advance(60);
    policy
        .reserve_send(&OtpDestination::phone("+85510000003", "sms"), "login", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn send_per_destination_policy_overrides_legacy_count_and_decay() {
    let mut c = cfg();
    c.limits.send_per_destination = Some(SpLimitPolicy {
        max_attempts: 2,
        decay_seconds: 30,
    });
    let (policy, clock, _) = rig(c);
    policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
    policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
    let error = policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 30);
    clock.advance(30);
    policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
    // a nonsensical policy is clamped to at least one attempt and one second
    let mut c = cfg();
    c.limits.send_per_ip = Some(SpLimitPolicy {
        max_attempts: 0,
        decay_seconds: 0,
    });
    let (policy, _, _) = rig(c);
    policy
        .reserve_send(&email("a@b.c"), "login", Some("10.0.0.9"))
        .await
        .unwrap();
    assert!(
        policy
            .reserve_send(&email("b@b.c"), "login", Some("10.0.0.9"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn verify_per_ip_thirty_then_denied() {
    let (policy, clock, _) = rig(cfg());
    for _ in 0..30 {
        policy.hit_verify(Some("10.0.0.1")).await.unwrap();
    }
    let error = policy.hit_verify(Some("10.0.0.1")).await.unwrap_err();
    assert_eq!(retry(error), 3_600);
    policy.hit_verify(Some("10.0.0.2")).await.unwrap();
    policy.hit_verify(None).await.unwrap();
    clock.advance(3_600);
    policy.hit_verify(Some("10.0.0.1")).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn two_hundred_concurrent_reserves_admit_exactly_max() {
    for _ in 0..20 {
        let (policy, _, _) = rig(cfg());
        let policy = Arc::new(policy);
        let tasks: Vec<_> = (0..200)
            .map(|_| {
                let policy = policy.clone();
                tokio::spawn(async move {
                    policy
                        .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
                        .await
                        .is_ok()
                })
            })
            .collect();
        let mut admitted = 0;
        for t in tasks {
            admitted += usize::from(t.await.unwrap());
        }
        assert_eq!(admitted, 5);
    }
}

#[tokio::test]
async fn memory_store_is_bounded_under_100k_distinct_keys_and_evicts_expired_first() {
    let store = MemoryRateLimitStore::new(1_000);
    for n in 0..100_000 {
        let spec = LimitSpec {
            key: format!("k{n}"),
            max: 5,
            decay_secs: 3_600,
        };
        store.hit(&spec, NOW).await.unwrap().unwrap();
    }
    assert!(store.len() <= 1_000, "{}", store.len());
    // expired entries go first: a live key survives a flood of newer short-lived keys
    let store = MemoryRateLimitStore::new(10);
    let live = LimitSpec {
        key: "live".into(),
        max: 1,
        decay_secs: 10_000,
    };
    store.hit(&live, NOW).await.unwrap().unwrap();
    for n in 0..9 {
        let spec = LimitSpec {
            key: format!("short{n}"),
            max: 1,
            decay_secs: 10,
        };
        store.hit(&spec, NOW).await.unwrap().unwrap();
    }
    for n in 0..9 {
        let spec = LimitSpec {
            key: format!("later{n}"),
            max: 1,
            decay_secs: 10,
        };
        store.hit(&spec, NOW + 20).await.unwrap().unwrap();
    }
    assert!(
        store.hit(&live, NOW + 20).await.unwrap().is_err(),
        "the live bucket was not evicted"
    );
    assert!(store.len() <= 10);
}

#[tokio::test]
async fn keys_do_not_contain_the_plaintext_destination() {
    let (policy, _, store) = rig(cfg());
    policy
        .reserve_send(
            &email("secret.person@example.com"),
            "login",
            Some("10.0.0.1"),
        )
        .await
        .unwrap();
    policy
        .reserve_send(&OtpDestination::phone("+85599887766", "sms"), "login", None)
        .await
        .unwrap();
    let keys = store.keys();
    assert!(!keys.is_empty());
    for key in keys {
        assert!(key.starts_with("sp-jwt-ffotp:"), "{key}");
        assert!(
            !key.contains("secret.person")
                && !key.contains("example.com")
                && !key.contains("99887766"),
            "{key}"
        );
    }
    // memory per key is constant: a megabyte destination makes the same key length
    let huge = format!("{}@example.com", "a".repeat(1 << 20));
    let (policy, _, store) = rig(cfg());
    policy
        .reserve_send(&email(&huge), "login", None)
        .await
        .unwrap();
    assert!(store.keys().iter().all(|k| k.len() < 200));
}

#[tokio::test]
async fn probe_hits_count_against_request_per_ip() {
    let mut c = cfg();
    c.limits.request_per_ip = 3;
    let (policy, _, _) = rig(c);
    for _ in 0..3 {
        policy.hit_probe(Some("10.0.0.1")).await.unwrap();
    }
    assert!(policy.hit_probe(Some("10.0.0.1")).await.is_err());
    // sends from that IP share the same bucket
    assert!(
        policy
            .reserve_send(&email("a@b.c"), "login", Some("10.0.0.1"))
            .await
            .is_err()
    );
    policy.hit_probe(None).await.unwrap();
}

#[tokio::test]
async fn cooldown_bucket_admits_one_send_per_destination_and_purpose_per_window() {
    let mut c = cfg();
    c.resend_cooldown_seconds = 60;
    let (policy, clock, _) = rig(c);
    let held = policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
    clock.advance(10);
    let error = policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 50);
    // another purpose or destination is independent
    policy
        .reserve_send(&email("a@b.c"), "signup", None)
        .await
        .unwrap();
    policy
        .reserve_send(&email("b@b.c"), "login", None)
        .await
        .unwrap();
    // a released reservation (failed delivery) arms no cooldown
    policy.release_send(held).await.unwrap();
    policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
    clock.advance(60);
    policy
        .reserve_send(&email("a@b.c"), "login", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn ipv6_addresses_share_one_bucket_per_64_bit_prefix() {
    let mut c = cfg();
    c.limits.request_per_ip = 2;
    let (policy, _, _) = rig(c);
    policy
        .reserve_send(&email("a@b.c"), "login", Some("2001:db8:1:2::1"))
        .await
        .unwrap();
    policy
        .reserve_send(&email("b@b.c"), "login", Some("2001:db8:1:2:ffff::9"))
        .await
        .unwrap();
    assert!(
        policy
            .reserve_send(&email("c@b.c"), "login", Some("2001:db8:1:2:1:2:3:4"))
            .await
            .is_err()
    );
    policy
        .reserve_send(&email("c@b.c"), "login", Some("2001:db8:1:3::1"))
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn hit_on_a_single_bucket_allows_max_then_denies_with_retry_after_and_is_atomic_under_200_tasks()
 {
    let store = Arc::new(MemoryRateLimitStore::default());
    let spec = LimitSpec {
        key: "shared".into(),
        max: 7,
        decay_secs: 120,
    };
    let tasks: Vec<_> = (0..200)
        .map(|_| {
            let (store, spec) = (store.clone(), spec.clone());
            tokio::spawn(async move { store.hit(&spec, NOW).await.unwrap() })
        })
        .collect();
    let (mut ok, mut denied) = (0, Vec::new());
    for t in tasks {
        match t.await.unwrap() {
            Ok(()) => ok += 1,
            Err(retry_after) => denied.push(retry_after),
        }
    }
    assert_eq!(ok, 7);
    assert_eq!(denied.len(), 193);
    assert!(denied.iter().all(|r| *r == 120));
    assert_eq!(store.hit(&spec, NOW + 119).await.unwrap(), Err(1));
    assert_eq!(store.hit(&spec, NOW + 120).await.unwrap(), Ok(()));
}

#[tokio::test]
async fn reserve_is_atomic_across_buckets_and_reports_the_longest_wait() {
    let store = MemoryRateLimitStore::default();
    let short = LimitSpec {
        key: "short".into(),
        max: 1,
        decay_secs: 10,
    };
    let long = LimitSpec {
        key: "long".into(),
        max: 1,
        decay_secs: 500,
    };
    let free = LimitSpec {
        key: "free".into(),
        max: 1,
        decay_secs: 10,
    };
    store.hit(&short, NOW).await.unwrap().unwrap();
    store.hit(&long, NOW).await.unwrap().unwrap();
    let denied = store
        .reserve(&[short.clone(), long.clone(), free.clone()], NOW + 1)
        .await
        .unwrap();
    assert_eq!(denied.unwrap_err(), 499, "the fullest bucket decides");
    assert!(
        store.hit(&free, NOW + 1).await.unwrap().is_ok(),
        "nothing was consumed"
    );
}
