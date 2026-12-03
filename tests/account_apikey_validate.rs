//! SPAPI-45 Task 7: `validation_report` checks of the account and API key modules.

use sp_jwt_rust::console::validate::{
    BoundServices, ValidationContext, ValidationReport, validation_report,
};
use sp_jwt_rust::{AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, StoreKind};

const LEAK: &str = "LEAKCHECK-hash-key-material-5432-abcdef";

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
    c.email_verification.enabled = true;
    c.password_reset.enabled = true;
    c.api_keys.enabled = true;
    c
}

fn report_with(cfg: &SpJwtConfig, env: &str, bound: &[&str]) -> ValidationReport {
    let mut services = BoundServices::default();
    services.insert("token_store");
    services.insert("subject_resolver");
    for name in bound {
        services.insert(*name);
    }
    validation_report(&ValidationContext {
        cfg,
        env: &AppEnv::new(env, false),
        store_kind: cfg.store,
        bound: &services,
    })
}

fn report(cfg: &SpJwtConfig) -> ValidationReport {
    report_with(cfg, "testing", &["account_token_store", "api_key_store"])
}

fn errors(cfg: &SpJwtConfig) -> Vec<&'static str> {
    report(cfg).errors.iter().map(|e| e.key).collect()
}

#[test]
fn a_valid_configuration_has_no_errors_and_disabled_modules_are_not_checked() {
    assert!(
        errors(&valid_cfg()).is_empty(),
        "{:?}",
        errors(&valid_cfg())
    );
    let mut cfg = valid_cfg();
    cfg.email_verification.enabled = false;
    cfg.password_reset.enabled = false;
    cfg.api_keys.enabled = false;
    cfg.email_verification.ttl_minutes = 0;
    cfg.password_reset.max_attempts = 0;
    cfg.api_keys.prefix = "Bad_Prefix".into();
    assert!(errors(&cfg).is_empty());
}

#[test]
fn ttls_and_max_attempts_out_of_range_are_errors() {
    type Mutate = Box<dyn Fn(&mut SpJwtConfig)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "email_verification.ttl_minutes",
            Box::new(|c| c.email_verification.ttl_minutes = 0),
        ),
        (
            "email_verification.ttl_minutes",
            Box::new(|c| c.email_verification.ttl_minutes = -5),
        ),
        (
            "password_reset.ttl_minutes",
            Box::new(|c| c.password_reset.ttl_minutes = 0),
        ),
        (
            "password_reset.max_attempts",
            Box::new(|c| c.password_reset.max_attempts = 0),
        ),
        (
            "password_reset.max_attempts",
            Box::new(|c| c.password_reset.max_attempts = 256),
        ),
    ];
    for (key, mutate) in cases {
        let mut cfg = valid_cfg();
        mutate(&mut cfg);
        assert!(errors(&cfg).contains(&key), "{key}");
    }
    let mut cfg = valid_cfg();
    cfg.password_reset.max_attempts = 255;
    cfg.password_reset.ttl_minutes = 1;
    assert!(errors(&cfg).is_empty());
}

#[test]
fn api_keys_enabled_with_underscore_or_dot_in_prefix_or_environment_is_an_error() {
    for bad in [
        "a_b",
        "a.b",
        "",
        "UPPER",
        "with space",
        "ünï",
        &"a".repeat(31),
    ] {
        let mut cfg = valid_cfg();
        cfg.api_keys.prefix = bad.into();
        assert!(errors(&cfg).contains(&"api_keys.prefix"), "{bad:?}");
        let mut cfg = valid_cfg();
        cfg.api_keys.environment = bad.into();
        assert!(errors(&cfg).contains(&"api_keys.environment"), "{bad:?}");
    }
    let mut cfg = valid_cfg();
    cfg.api_keys.prefix = "a1".repeat(15);
    cfg.api_keys.environment = "sandbox2".into();
    assert!(errors(&cfg).is_empty());
}

#[test]
fn never_expires_false_with_zero_max_ttl_and_no_default_is_an_error() {
    let mut cfg = valid_cfg();
    cfg.api_keys.allow_never_expires = false;
    cfg.api_keys.max_ttl_days = 0;
    cfg.api_keys.default_ttl_days = None;
    assert!(errors(&cfg).contains(&"api_keys.allow_never_expires"));
    // a default, a cap, or an explicit never-expires each make it valid
    cfg.api_keys.default_ttl_days = Some(30);
    assert!(errors(&cfg).is_empty());
    cfg.api_keys.default_ttl_days = None;
    cfg.api_keys.max_ttl_days = 90;
    assert!(errors(&cfg).is_empty());
    cfg.api_keys.max_ttl_days = 0;
    cfg.api_keys.allow_never_expires = true;
    assert!(errors(&cfg).is_empty());
    // a non-positive default and a negative cap are errors
    cfg.api_keys.default_ttl_days = Some(0);
    assert!(errors(&cfg).contains(&"api_keys.default_ttl_days"));
    cfg.api_keys.default_ttl_days = Some(-3);
    assert!(errors(&cfg).contains(&"api_keys.default_ttl_days"));
    cfg.api_keys.default_ttl_days = None;
    cfg.api_keys.max_ttl_days = -1;
    assert!(errors(&cfg).contains(&"api_keys.max_ttl_days"));
}

#[test]
fn public_id_length_and_secret_bytes_out_of_range_are_errors() {
    for (len, ok) in [
        (7, false),
        (8, true),
        (64, true),
        (65, false),
        (0, false),
        (-1, false),
    ] {
        let mut cfg = valid_cfg();
        cfg.api_keys.public_id_length = len;
        assert_eq!(
            !errors(&cfg).contains(&"api_keys.public_id_length"),
            ok,
            "{len}"
        );
    }
    for (bytes, ok) in [(15, false), (16, true), (64, true), (65, false), (0, false)] {
        let mut cfg = valid_cfg();
        cfg.api_keys.secret_bytes = bytes;
        assert_eq!(
            !errors(&cfg).contains(&"api_keys.secret_bytes"),
            ok,
            "{bytes}"
        );
    }
}

#[test]
fn hash_key_missing_when_any_account_or_api_key_module_is_enabled_is_an_error_without_echoing_values()
 {
    for toggle in 0..3 {
        let mut cfg = valid_cfg();
        cfg.email_verification.enabled = toggle == 0;
        cfg.password_reset.enabled = toggle == 1;
        cfg.api_keys.enabled = toggle == 2;
        cfg.hash_keys.items.clear();
        let r = report(&cfg);
        assert!(
            r.errors.iter().any(|e| e.key.starts_with("hash_keys")),
            "module {toggle}"
        );
    }
    let mut cfg = valid_cfg();
    cfg.hash_keys.items.get_mut("default").unwrap().key = Some(Secret::new(LEAK));
    cfg.hash_keys.items.get_mut("default").unwrap().state = "nonsense".into();
    cfg.api_keys.prefix = LEAK.to_lowercase();
    let r = report(&cfg);
    assert!(!r.errors.is_empty());
    let dump = format!("{r:?}{}", r.to_json());
    assert!(!dump.contains(LEAK) && !dump.contains(&LEAK.to_lowercase()));
}

#[test]
fn memory_stores_outside_local_testing_are_refused_for_these_modules() {
    let cfg = valid_cfg();
    let bound = ["account_token_store", "api_key_store"];
    let prod = report_with(&cfg, "production", &bound);
    for key in [
        "email_verification.store",
        "password_reset.store",
        "api_keys.store",
    ] {
        assert!(prod.errors.iter().any(|e| e.key == key), "{key}");
    }
    let local = report_with(&cfg, "local", &bound);
    assert!(local.errors.is_empty());
    // a database store is never refused
    let mut db = valid_cfg();
    db.store = StoreKind::Database;
    assert!(
        !report_with(&db, "production", &bound)
            .errors
            .iter()
            .any(|e| e.key.ends_with(".store"))
    );
}

#[test]
fn modules_without_their_store_bound_are_errors() {
    let cfg = valid_cfg();
    let none = report_with(&cfg, "testing", &[]);
    let keys: Vec<_> = none.errors.iter().map(|e| e.key).collect();
    assert!(keys.contains(&"email_verification.store"), "{keys:?}");
    assert!(keys.contains(&"password_reset.store"), "{keys:?}");
    assert!(keys.contains(&"api_keys.store"), "{keys:?}");
}
