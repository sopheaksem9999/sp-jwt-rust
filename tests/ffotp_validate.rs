//! SPAPI-43 Task 6: `validation_report` checks of the first-factor OTP module.

use sp_jwt_rust::console::validate::{
    BoundServices, ValidationContext, ValidationReport, validation_report,
};
use sp_jwt_rust::{AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, StoreKind};

const LEAK: &str = "LEAKCHECK-ffotp-code-9876";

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
    c.first_factor_otp.enabled = true;
    c.first_factor_otp.user_model = Some("users".into());
    c
}

fn report(cfg: &SpJwtConfig, env: &str, sender: bool, limiter: bool) -> ValidationReport {
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    bound.insert("subject_resolver");
    if sender {
        bound.insert("otp_sender");
    }
    if limiter {
        bound.insert("rate_limit_store");
    }
    validation_report(&ValidationContext {
        cfg,
        env: &AppEnv::new(env, false),
        store_kind: cfg.store,
        bound: &bound,
    })
}

fn errors(cfg: &SpJwtConfig) -> Vec<&'static str> {
    report(cfg, "testing", true, true)
        .errors
        .iter()
        .map(|e| e.key)
        .collect()
}

#[test]
fn a_valid_configuration_has_no_errors_and_a_disabled_module_is_not_checked() {
    assert!(errors(&valid_cfg()).is_empty());
    let mut cfg = valid_cfg();
    cfg.first_factor_otp.enabled = false;
    cfg.first_factor_otp.digits = 99;
    assert!(errors(&cfg).is_empty());
}

#[test]
fn test_mode_in_production_is_an_error_and_outside_production_a_warning_naming_only_the_key() {
    let mut cfg = valid_cfg();
    cfg.first_factor_otp.test_mode = true;
    cfg.first_factor_otp.test_code = Some(Secret::new(LEAK));
    let prod = report(&cfg, "production", false, true);
    assert!(
        prod.errors
            .iter()
            .any(|e| e.key == "first_factor_otp.test_mode")
    );
    for name in ["live", "prd", "staging", "", "prod-eu"] {
        assert!(
            report(&cfg, name, false, true)
                .errors
                .iter()
                .any(|e| e.key == "first_factor_otp.test_mode"),
            "{name}"
        );
    }
    let local = report(&cfg, "testing", false, true);
    assert!(
        local
            .warnings
            .iter()
            .any(|w| w.key == "first_factor_otp.test_mode")
    );
    // a non-digit test code is an error, and the value is never echoed
    assert!(
        local
            .errors
            .iter()
            .any(|e| e.key == "first_factor_otp.test_code")
    );
    let dump = format!("{:?}{:?}", prod, local);
    assert!(!dump.contains(LEAK));
    assert!(!prod.to_json().to_string().contains(LEAK));
}

#[test]
fn enabled_without_a_sender_and_without_test_mode_is_an_error() {
    let cfg = valid_cfg();
    let r = report(&cfg, "testing", false, true);
    assert!(r.errors.iter().any(|e| e.key == "first_factor_otp.sender"));
    let mut cfg = valid_cfg();
    cfg.first_factor_otp.test_mode = true;
    let r = report(&cfg, "testing", false, true);
    assert!(!r.errors.iter().any(|e| e.key == "first_factor_otp.sender"));
}

#[test]
fn out_of_range_numbers_are_errors_naming_their_keys() {
    type Mutate = Box<dyn Fn(&mut SpJwtConfig)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "first_factor_otp.digits",
            Box::new(|c| c.first_factor_otp.digits = 3),
        ),
        (
            "first_factor_otp.digits",
            Box::new(|c| c.first_factor_otp.digits = 11),
        ),
        (
            "first_factor_otp.ttl_minutes",
            Box::new(|c| c.first_factor_otp.ttl_minutes = 0),
        ),
        (
            "first_factor_otp.max_attempts",
            Box::new(|c| c.first_factor_otp.max_attempts = 0),
        ),
        (
            "first_factor_otp.max_attempts",
            Box::new(|c| c.first_factor_otp.max_attempts = 256),
        ),
        (
            "first_factor_otp.resend_cooldown_seconds",
            Box::new(|c| c.first_factor_otp.resend_cooldown_seconds = -1),
        ),
        (
            "first_factor_otp.limits",
            Box::new(|c| c.first_factor_otp.limits.request_per_ip = 0),
        ),
        (
            "first_factor_otp.limits",
            Box::new(|c| c.first_factor_otp.limits.decay_minutes = 0),
        ),
        (
            "first_factor_otp.route_prefix",
            Box::new(|c| c.first_factor_otp.route_prefix = "a b;c".into()),
        ),
        (
            "first_factor_otp.default_scopes",
            Box::new(|c| c.first_factor_otp.default_scopes = vec!["s".into(); 65]),
        ),
        (
            "first_factor_otp.default_scopes",
            Box::new(|c| c.first_factor_otp.default_scopes = vec!["s".repeat(257)]),
        ),
        (
            "first_factor_otp.user_model",
            Box::new(|c| c.first_factor_otp.user_model = Some("users; drop".into())),
        ),
        (
            "first_factor_otp.user_model",
            Box::new(|c| c.first_factor_otp.user_model = None),
        ),
    ];
    for (key, mutate) in cases {
        let mut cfg = valid_cfg();
        mutate(&mut cfg);
        assert!(errors(&cfg).contains(&key), "{key}");
    }
    // boundaries are accepted
    let mut cfg = valid_cfg();
    cfg.first_factor_otp.digits = 4;
    cfg.first_factor_otp.max_attempts = 255;
    cfg.first_factor_otp.default_scopes = vec!["s".repeat(256); 64];
    assert!(errors(&cfg).is_empty());
}

#[test]
fn a_registered_resolver_replaces_the_user_model_requirement() {
    let mut cfg = valid_cfg();
    cfg.first_factor_otp.user_model = None;
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    bound.insert("subject_resolver");
    bound.insert("otp_sender");
    bound.insert("first_factor_resolver");
    bound.insert("rate_limit_store");
    let r = validation_report(&ValidationContext {
        cfg: &cfg,
        env: &AppEnv::new("testing", false),
        store_kind: cfg.store,
        bound: &bound,
    });
    assert!(r.errors.is_empty(), "{:?}", r.errors);
}

#[test]
fn the_memory_limiter_in_production_is_a_warning_and_a_shared_store_silences_it() {
    let mut cfg = valid_cfg();
    cfg.store = StoreKind::Database;
    let warn = |limiter| {
        report(&cfg, "production", true, limiter)
            .warnings
            .iter()
            .any(|w| w.key == "first_factor_otp.limits")
    };
    assert!(warn(false));
    assert!(!warn(true));
    let local = report(&cfg, "testing", true, false);
    assert!(
        local
            .warnings
            .iter()
            .all(|w| w.key != "first_factor_otp.limits")
    );
}

#[test]
fn the_memory_store_outside_local_is_an_error() {
    let cfg = valid_cfg();
    let r = report(&cfg, "production", true, true);
    assert!(r.errors.iter().any(|e| e.key == "first_factor_otp.store"));
}
