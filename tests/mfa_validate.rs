//! SPAPI-42 Task 6: `validation_report` checks of the MFA module, and fail-closed `boot()`.

mod mfa_common;

use std::sync::Arc;

use mfa_common::Capture;
use sp_jwt_rust::console::validate::{
    BoundServices, ValidationContext, ValidationReport, validation_report,
};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, SpJwtRustServiceProvider, StoreKind,
};

const LEAK: &str = "LEAKCHECK-mfa-secret-value";

fn valid_cfg() -> SpJwtConfig {
    let mut c = sp_jwt_rust::testing::test_config(sp_jwt_rust::SpAlgorithm::Rs256);
    c.keys.items.insert(
        "k1".into(),
        sp_jwt_rust::testing::test_keys(sp_jwt_rust::SpAlgorithm::Rs256).item("active"),
    );
    c.keys.active_kid = Some("k1".into());
    c.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(Secret::new("0123456789abcdef0123456789abcdef-hash")),
        },
    );
    c.store = StoreKind::Memory;
    c.issuer = Some("https://issuer.test".into());
    c
}

fn report_with(cfg: &SpJwtConfig, env: &AppEnv, sender: bool) -> ValidationReport {
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    bound.insert("subject_resolver");
    if sender {
        bound.insert("otp_sender");
    }
    validation_report(&ValidationContext {
        cfg,
        env,
        store_kind: cfg.store,
        bound: &bound,
    })
}

fn errors(cfg: &SpJwtConfig, sender: bool) -> Vec<&'static str> {
    report_with(cfg, &AppEnv::new("testing", false), sender)
        .errors
        .iter()
        .map(|e| e.key)
        .collect()
}

#[test]
fn a_valid_mfa_configuration_passes_and_disabled_modules_are_not_checked() {
    let mut c = valid_cfg();
    assert!(
        errors(&c, false).is_empty(),
        "defaults: {:?}",
        errors(&c, false)
    );
    // Nonsense in a module that is switched off is not an error.
    c.mfa.otp.digits = 0;
    c.mfa.totp.digits = 99;
    assert!(errors(&c, false).is_empty());
    c.mfa.otp.enabled = true;
    c.mfa.totp.enabled = true;
    c.mfa.totp.digits = 6;
    c.mfa.otp.digits = 6;
    c.mfa.totp.encryption_key = Some(mfa_common::totp_key());
    assert!(errors(&c, true).is_empty(), "{:?}", errors(&c, true));
}

#[test]
fn totp_enabled_without_encryption_key_is_an_error_naming_the_key_not_the_value() {
    let mut c = valid_cfg();
    c.mfa.totp.enabled = true;
    assert!(errors(&c, false).contains(&"mfa.totp.encryption_key"));
    // A wrong-sized key is the same error and is never echoed.
    c.mfa.totp.encryption_key = Some(Secret::new(format!("base64:{LEAK}")));
    let r = report_with(&c, &AppEnv::new("testing", false), false);
    assert!(r.errors.iter().any(|e| e.key == "mfa.totp.encryption_key"));
    let shown = format!("{:?} {}", r, r.to_json());
    assert!(!shown.contains(LEAK), "{shown}");
    // APP_KEY is never a fallback: only the dedicated key counts.
    c.mfa.totp.encryption_key = Some(mfa_common::totp_key());
    assert!(!errors(&c, false).contains(&"mfa.totp.encryption_key"));
}

#[test]
fn otp_enabled_without_sender_is_an_error() {
    let mut c = valid_cfg();
    c.mfa.otp.enabled = true;
    assert!(errors(&c, false).contains(&"mfa.otp.sender"));
    assert!(!errors(&c, true).contains(&"mfa.otp.sender"));
}

#[test]
fn digits_out_of_range_zero_ttls_and_max_attempts_zero_are_errors() {
    let bad = |tweak: fn(&mut SpJwtConfig), key: &'static str| {
        let mut c = valid_cfg();
        c.mfa.enabled = true;
        c.mfa.otp.enabled = true;
        c.mfa.totp.enabled = true;
        c.mfa.totp.encryption_key = Some(mfa_common::totp_key());
        tweak(&mut c);
        let keys = errors(&c, true);
        assert!(keys.contains(&key), "{key}: {keys:?}");
    };
    bad(
        |c| c.mfa.challenge_ttl_minutes = 0,
        "mfa.challenge_ttl_minutes",
    );
    bad(
        |c| c.mfa.challenge_ttl_minutes = -1,
        "mfa.challenge_ttl_minutes",
    );
    bad(|c| c.mfa.otp.ttl_minutes = 0, "mfa.otp.ttl_minutes");
    bad(|c| c.mfa.otp.digits = 3, "mfa.otp.digits");
    bad(|c| c.mfa.otp.digits = 11, "mfa.otp.digits");
    bad(|c| c.mfa.otp.max_attempts = 0, "mfa.otp.max_attempts");
    bad(
        |c| c.mfa.otp.resend_cooldown_seconds = -1,
        "mfa.otp.resend_cooldown_seconds",
    );
    bad(|c| c.mfa.totp.digits = 5, "mfa.totp.digits");
    bad(|c| c.mfa.totp.digits = 9, "mfa.totp.digits");
    bad(|c| c.mfa.totp.period = 0, "mfa.totp.period");
    bad(|c| c.mfa.totp.window = -1, "mfa.totp.window");
    bad(|c| c.mfa.totp.window = 11, "mfa.totp.window");
    bad(|c| c.mfa.totp.max_attempts = 0, "mfa.totp.max_attempts");
    bad(
        |c| c.mfa.totp.lockout_minutes = 0,
        "mfa.totp.lockout_minutes",
    );
    bad(|c| c.mfa.totp.recovery_codes = 0, "mfa.totp.recovery_codes");
    bad(
        |c| c.mfa.totp.recovery_codes = 101,
        "mfa.totp.recovery_codes",
    );
    // The edges are fine.
    let mut c = valid_cfg();
    c.mfa.otp.enabled = true;
    c.mfa.otp.digits = 4;
    assert!(errors(&c, true).is_empty());
    c.mfa.otp.digits = 10;
    assert!(errors(&c, true).is_empty());
}

#[test]
fn memory_store_outside_local_testing_is_refused_for_mfa_too() {
    let mut c = valid_cfg();
    c.mfa.enabled = true;
    let prod = AppEnv::new("production", false);
    let r = report_with(&c, &prod, true);
    assert!(
        r.errors.iter().any(|e| e.key == "mfa.store"),
        "{:?}",
        r.errors
    );
    let r = report_with(&c, &AppEnv::new("production", true), true);
    assert!(
        !r.errors.iter().any(|e| e.key == "mfa.store"),
        "{:?}",
        r.errors
    );
    // MFA off: only the token store check speaks.
    c.mfa.enabled = false;
    let r = report_with(&c, &prod, true);
    assert!(!r.errors.iter().any(|e| e.key == "mfa.store"));
}

#[laravel::test]
async fn boot_refuses_otp_without_a_sender_and_accepts_a_registered_one() {
    let builder = |provider: SpJwtRustServiceProvider| {
        test_builder(provider)
            .with_env("SP_JWT_OTP_ENABLED", "true")
            .with_env("SP_JWT_STORE", "memory")
            .create()
    };
    let err = builder(SpJwtRustServiceProvider::new())
        .boot()
        .await
        .expect_err("no sender: fail closed")
        .to_string();
    assert!(err.contains("mfa.otp.sender"), "{err}");
    builder(SpJwtRustServiceProvider::new().with_otp_sender(Arc::new(Capture::default())))
        .boot()
        .await
        .expect("a registered sender boots");
}

#[laravel::test]
async fn boot_refuses_totp_without_a_key_without_echoing_a_bad_one() {
    let err = test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_TOTP_ENABLED", "true")
        .with_env("SP_JWT_TOTP_ENCRYPTION_KEY", format!("base64:{LEAK}"))
        .with_env("SP_JWT_STORE", "memory")
        .create()
        .boot()
        .await
        .expect_err("bad key")
        .to_string();
    assert!(err.contains("mfa.totp.encryption_key"), "{err}");
    assert!(!err.contains(LEAK), "{err}");
}

#[laravel::test]
async fn provider_builds_mfa_brokers_only_for_the_parts_that_are_on() {
    let off = test_builder(SpJwtRustServiceProvider::new()).create();
    assert!(
        off.resolve::<sp_jwt_rust::SpJwtServices>()
            .await
            .mfa
            .is_none()
    );

    let app =
        test_builder(SpJwtRustServiceProvider::new().with_otp_sender(Arc::new(Capture::default())))
            .with_env("SP_JWT_OTP_ENABLED", "true")
            .create();
    let mfa = app
        .resolve::<sp_jwt_rust::SpJwtServices>()
        .await
        .mfa
        .clone()
        .expect("otp is on");
    assert!(mfa.otp.is_some() && mfa.totp.is_none());

    let app = test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_MFA_ENABLED", "true")
        .create();
    let mfa = app
        .resolve::<sp_jwt_rust::SpJwtServices>()
        .await
        .mfa
        .clone()
        .expect("mfa is on");
    assert!(mfa.otp.is_none() && mfa.totp.is_none());
}
