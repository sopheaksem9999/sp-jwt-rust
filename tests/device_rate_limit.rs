//! SPAPI-46 Task 2: the device rate-limit policy over the shared `RateLimitStore`.

use std::net::IpAddr;
use std::sync::Arc;

use sp_jwt_rust::modules::devices::DeviceRateLimit;
use sp_jwt_rust::security::{MemoryRateLimitStore, RateLimitStore};
use sp_jwt_rust::{FixedClock, SpJwtError};

const NOW: i64 = 1_800_000_000;

fn rig(per_minute: i64) -> (DeviceRateLimit, Arc<MemoryRateLimitStore>, Arc<FixedClock>) {
    let store = Arc::new(MemoryRateLimitStore::default());
    let clock = Arc::new(FixedClock::new(NOW));
    (
        DeviceRateLimit::new(store.clone(), per_minute, clock.clone()),
        store,
        clock,
    )
}

fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().unwrap())
}

fn retry(error: SpJwtError) -> u64 {
    match error {
        SpJwtError::RateLimited { retry_after_secs } => retry_after_secs,
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

#[tokio::test]
async fn allows_per_minute_hits_then_denies_with_retry_after_within_the_window() {
    let (limit, _, clock) = rig(2);
    limit.check(ip("203.0.113.1")).await.unwrap();
    clock.advance(10);
    limit.check(ip("203.0.113.1")).await.unwrap();
    let wait = retry(limit.check(ip("203.0.113.1")).await.unwrap_err());
    assert_eq!(wait, 50, "the window started at the first hit");
    assert!((1..=60).contains(&wait));
}

#[tokio::test]
async fn window_resets_after_sixty_seconds_and_ips_are_independent() {
    let (limit, _, clock) = rig(1);
    limit.check(ip("203.0.113.1")).await.unwrap();
    assert!(limit.check(ip("203.0.113.1")).await.is_err());
    limit.check(ip("203.0.113.2")).await.unwrap();
    clock.advance(59);
    assert!(limit.check(ip("203.0.113.1")).await.is_err());
    clock.advance(1);
    limit.check(ip("203.0.113.1")).await.unwrap();
}

#[tokio::test]
async fn missing_ip_uses_one_shared_unknown_bucket() {
    let (limit, store, _) = rig(2);
    limit.check(None).await.unwrap();
    limit.check(None).await.unwrap();
    assert!(limit.check(None).await.is_err());
    assert_eq!(store.keys(), vec!["sp-jwt-devices:ip:unknown".to_owned()]);
    // a real address is not in that bucket
    limit.check(ip("203.0.113.1")).await.unwrap();
}

#[tokio::test]
async fn concurrent_checks_never_exceed_per_minute() {
    let (limit, _, _) = rig(10);
    let limit = Arc::new(limit);
    let barrier = Arc::new(tokio::sync::Barrier::new(200));
    let mut handles = Vec::new();
    for _ in 0..200 {
        let (limit, barrier) = (limit.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            limit.check(ip("203.0.113.9")).await.is_ok()
        }));
    }
    let mut allowed = 0;
    for h in handles {
        if h.await.unwrap() {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 10);
}

#[tokio::test]
async fn key_contains_the_ip_but_nothing_else() {
    let (limit, store, _) = rig(5);
    limit.check(ip("203.0.113.7")).await.unwrap();
    assert_eq!(
        store.keys(),
        vec!["sp-jwt-devices:ip:203.0.113.7".to_owned()]
    );
}

#[tokio::test]
async fn ipv6_addresses_share_one_bucket_per_64_bit_prefix() {
    let (limit, store, _) = rig(1);
    limit.check(ip("2001:db8:1:2::1")).await.unwrap();
    assert!(limit.check(ip("2001:db8:1:2:ffff::9")).await.is_err());
    limit.check(ip("2001:db8:1:3::1")).await.unwrap();
    assert_eq!(store.len(), 2);
}

#[tokio::test]
async fn a_failing_store_is_an_error_not_a_pass() {
    struct Broken;
    impl RateLimitStore for Broken {
        fn reserve<'a>(
            &'a self,
            _: &'a [sp_jwt_rust::security::LimitSpec],
            _: i64,
        ) -> sp_jwt_rust::BoxFuture<
            'a,
            sp_jwt_rust::SpJwtResult<Result<sp_jwt_rust::security::RateReservation, u64>>,
        > {
            Box::pin(async { Err(SpJwtError::Store("down".into())) })
        }
        fn release<'a>(
            &'a self,
            _: &'a sp_jwt_rust::security::RateReservation,
            _: i64,
        ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
            Box::pin(async { Ok(()) })
        }
        fn hit<'a>(
            &'a self,
            _: &'a sp_jwt_rust::security::LimitSpec,
            _: i64,
        ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<Result<(), u64>>> {
            Box::pin(async { Err(SpJwtError::Store("down".into())) })
        }
    }
    let limit = DeviceRateLimit::new(Arc::new(Broken), 5, Arc::new(FixedClock::new(NOW)));
    assert!(matches!(
        limit.check(ip("203.0.113.1")).await,
        Err(SpJwtError::Store(_))
    ));
}
