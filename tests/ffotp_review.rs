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

// M8a: the locked event is emitted once, at the transition.
#[tokio::test]
async fn the_locked_event_is_emitted_once_not_on_every_refused_attempt() {
    let r = rig();
    let (id, code) = sent(&r).await;
    let bad = if code == "000000" { "000001" } else { "000000" };
    for _ in 0..15 {
        let _ = r.broker.verify(&id, bad, Some(FfRig::dest()), IP).await;
    }
    let locked = r
        .events
        .events()
        .iter()
        .filter(|e| e.name() == "FirstFactorOtpLocked")
        .count();
    assert_eq!(locked, 1);
}

// M8b: a failure to retire older codes after the send does not fail the request.
struct FailingSupersede(Arc<dyn sp_jwt_rust::modules::first_factor::FirstFactorOtpStore>);

macro_rules! delegate {
    ($($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {$(
        fn $name<'a>(&'a self, $($arg: $ty),*) -> sp_jwt_rust::BoxFuture<'a, $ret> {
            self.0.$name($($arg),*)
        }
    )*};
}

impl sp_jwt_rust::modules::first_factor::FirstFactorOtpStore for FailingSupersede {
    delegate! {
        insert(r: sp_jwt_rust::modules::first_factor::FirstFactorOtpRecord) -> sp_jwt_rust::SpJwtResult<()>;
        delete(id: uuid::Uuid) -> sp_jwt_rust::SpJwtResult<()>;
        find(id: uuid::Uuid) -> sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::first_factor::FirstFactorOtpRecord>>;
        raise_attempts(id: uuid::Uuid, n: u16) -> sp_jwt_rust::SpJwtResult<bool>;
        reserve_attempt(id: uuid::Uuid, now: i64) -> sp_jwt_rust::SpJwtResult<Option<u16>>;
        consume(id: uuid::Uuid, now: i64) -> sp_jwt_rust::SpJwtResult<bool>;
    }

    fn latest_active<'a>(
        &'a self,
        h: &'a str,
        p: &'a str,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::first_factor::FirstFactorOtpRecord>>,
    > {
        self.0.latest_active(h, p, now)
    }

    fn supersede_older<'a>(
        &'a self,
        _keep: uuid::Uuid,
        _now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<Vec<uuid::Uuid>>> {
        Box::pin(async { Err(SpJwtError::Store("boom".into())) })
    }
}

#[tokio::test]
async fn a_retire_failure_after_a_delivered_code_still_answers_success() {
    let inner = Arc::new(sp_jwt_rust::modules::first_factor::MemoryFirstFactorOtpStore::default());
    let r = ffotp_common::rig_with_store(Arc::new(FailingSupersede(inner)), |_| {});
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .expect("the code was delivered");
    assert_eq!(r.sender.count(), 1);
    assert!(r.sender.last_code().len() >= 4);
    drop(sent);
}

// M3: the attempt budget is shared by the old and the new code during a resend.
struct HookSender {
    broker: std::sync::OnceLock<Arc<FirstFactorOtpBroker>>,
    old_id: std::sync::Mutex<Option<String>>,
}

impl sp_jwt_rust::modules::otp::OtpChannelSender for HookSender {
    fn send<'a>(
        &'a self,
        d: &'a sp_jwt_rust::modules::otp::OtpDispatch,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        Box::pin(async move {
            // The new code is stored and not yet delivered: guess against both codes.
            let broker = self.broker.get().expect("broker").clone();
            let old = self.old_id.lock().unwrap().clone().expect("old id");
            let new = d.otp_id.to_string();
            let bad = if d.code.expose() == "000000" {
                "000001"
            } else {
                "000000"
            };
            for _ in 0..6 {
                let _ = broker.verify(&old, bad, Some(FfRig::dest()), IP).await;
                let _ = broker.verify(&new, bad, Some(FfRig::dest()), IP).await;
            }
            Ok(())
        })
    }
}

#[tokio::test]
async fn old_and_new_code_share_one_attempt_budget_during_a_resend() {
    let r = rig();
    let (old_id, old_code) = sent(&r).await;
    let bad = if old_code == "000000" {
        "000001"
    } else {
        "000000"
    };
    for _ in 0..3 {
        let _ = r.broker.verify(&old_id, bad, Some(FfRig::dest()), IP).await;
    }
    let hook = Arc::new(HookSender {
        broker: std::sync::OnceLock::new(),
        old_id: std::sync::Mutex::new(Some(old_id.clone())),
    });
    let policy = Arc::new(FirstFactorOtpRatePolicy::new(
        Arc::new(MemoryRateLimitStore::default()),
        r.hasher.clone(),
        r.cfg.clone(),
        r.clock.clone(),
    ));
    let broker = Arc::new(FirstFactorOtpBroker::new(FirstFactorParts {
        store: r.store.clone(),
        policy,
        hasher: r.hasher.clone(),
        senders: OtpSenders::new(None, Some(hook.clone())),
        testmode: TestModePolicy::new(&r.cfg, &AppEnv::new("testing", false)),
        resolver: r.resolver.clone(),
        tokens: r.tokens.clone(),
        clock: r.clock.clone(),
        events: r.events.clone(),
        cfg: r.cfg.clone(),
    }));
    hook.broker.set(broker.clone()).ok();
    let failed_before = r
        .events
        .events()
        .iter()
        .filter(|e| e.name() == "FirstFactorOtpFailed")
        .count();
    r.clock.advance(61);
    broker
        .resend(&old_id, FfRig::dest(), IP)
        .await
        .expect("resent");
    let failed = r
        .events
        .events()
        .iter()
        .filter(|e| e.name() == "FirstFactorOtpFailed")
        .count()
        - failed_before;
    assert!(
        failed <= 2,
        "5 allowed - 3 spent = 2 guesses across old AND new, got {failed}"
    );
}
