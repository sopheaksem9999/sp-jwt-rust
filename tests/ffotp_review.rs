//! SPAPI-43 review fixes: one test group per finding.

mod ffotp_common;

use std::sync::Arc;

use ffotp_common::{FfRig, rig};
use sp_jwt_rust::modules::first_factor::{
    FirstFactorOtpBroker, FirstFactorOtpRatePolicy, FirstFactorParts, TestModePolicy,
};
use sp_jwt_rust::modules::otp::OtpSenders;
use sp_jwt_rust::security::MemoryRateLimitStore;
use sp_jwt_rust::{AppEnv, SpJwtError};

const IP: Option<&str> = Some("198.51.100.7");

async fn sent(r: &FfRig) -> (String, String) {
    let s = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    (s.otp_id.to_string(), r.sender.last_code())
}

// I1: a successful verify clears the cooldown.
#[tokio::test]
async fn a_new_request_right_after_a_successful_verify_is_accepted() {
    let r = rig();
    let (id, code) = sent(&r).await;
    r.broker
        .verify(&id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    r.clock.advance(10);
    r.broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .expect("nothing is pending, so no cooldown applies");
}

#[tokio::test]
async fn the_per_destination_send_limit_still_counts_after_a_verify() {
    let r = ffotp_common::rig_with(|c| c.limits.request_per_destination = 2);
    for _ in 0..2 {
        let (id, code) = sent(&r).await;
        r.broker
            .verify(&id, &code, Some(FfRig::dest()), IP)
            .await
            .unwrap();
        r.clock.advance(1);
    }
    assert!(matches!(
        r.broker.request(FfRig::dest(), "login", None, IP).await,
        Err(SpJwtError::RateLimited { .. })
    ));
}

// m22: the row-based cooldown enforces on its own (a fresh limiter, as after a restart).
#[tokio::test]
async fn the_row_based_cooldown_holds_with_a_fresh_rate_limiter() {
    let r = rig();
    sent(&r).await;
    let policy = Arc::new(FirstFactorOtpRatePolicy::new(
        Arc::new(MemoryRateLimitStore::default()),
        r.hasher.clone(),
        r.cfg.clone(),
        r.clock.clone(),
    ));
    let broker = FirstFactorOtpBroker::new(FirstFactorParts {
        store: r.store.clone(),
        policy,
        hasher: r.hasher.clone(),
        senders: OtpSenders::new(None, Some(r.sender.clone())),
        testmode: TestModePolicy::new(&r.cfg, &AppEnv::new("testing", false)),
        resolver: r.resolver.clone(),
        tokens: r.tokens.clone(),
        clock: r.clock.clone(),
        events: r.events.clone(),
        cfg: r.cfg.clone(),
    });
    r.clock.advance(10);
    assert!(matches!(
        broker.request(FfRig::dest(), "login", None, IP).await,
        Err(SpJwtError::RateLimited { .. })
    ));
}

// test_mode is an allow-list on the environment name.
#[test]
fn test_mode_is_active_only_in_an_explicitly_non_production_environment() {
    let mut cfg = ffotp_common::base_cfg();
    cfg.test_mode = true;
    cfg.test_code = Some(sp_jwt_rust::Secret::new("123456"));
    let active = |name: &str| TestModePolicy::new(&cfg, &AppEnv::new(name, false)).active();
    for name in [
        "local",
        "testing",
        "dev",
        "development",
        " Local ",
        "TESTING",
    ] {
        assert!(active(name), "{name}");
    }
    for name in [
        "production",
        "prod",
        "live",
        "prd",
        "staging",
        "prod-eu",
        "",
        "unknown",
        "Production-1",
    ] {
        assert!(!active(name), "{name}");
    }
}

// M6: control characters in the labels are a 422, not a storage error.
#[tokio::test]
async fn control_characters_in_purpose_and_requested_type_are_invalid_input() {
    let r = rig();
    for purpose in ["lo\0gin", "log\nin", "log\u{7f}in", "log\u{85}in"] {
        assert!(matches!(
            r.broker.request(FfRig::dest(), purpose, None, IP).await,
            Err(SpJwtError::InvalidInput { field: "purpose" })
        ));
    }
    for kind in ["a\0b", "a\nb", "a\tb"] {
        assert!(matches!(
            r.broker
                .request(FfRig::dest(), "login", Some(kind), IP)
                .await,
            Err(SpJwtError::InvalidInput {
                field: "requested_type"
            })
        ));
    }
    assert_eq!(r.sender.count(), 0);
    assert!(
        r.store
            .latest_active(&r.dest_hash(&FfRig::dest()), "login", 0)
            .await
            .unwrap()
            .is_none()
    );
}
