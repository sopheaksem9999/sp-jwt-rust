//! SPAPI-38 Task 6: `validation_report`, `sp-jwt:validate` and fail-closed `boot()`.

use laravel::testing::prelude::*;
use serde_json::json;
use sp_jwt_rust::console::validate::{
    BoundServices, ValidationContext, ValidationReport, validation_report,
};
use sp_jwt_rust::testing::{TEST_ENV, test_builder};
use sp_jwt_rust::{
    AppEnv, Secret, Severity, SpHashKeyItemConfig, SpJwtConfig, SpJwtRustServiceProvider, StoreKind,
};

const LONG_KEY: &str = "0123456789abcdef0123456789abcdef-LEAKCHECK";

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
            key: Some(Secret::new(LONG_KEY)),
        },
    );
    c.store = StoreKind::Memory;
    c.issuer = Some("https://issuer.test".into());
    c
}

fn report(cfg: &SpJwtConfig, env: &AppEnv) -> ValidationReport {
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    bound.insert("subject_resolver");
    validation_report(&ValidationContext {
        cfg,
        env,
        store_kind: cfg.store,
        bound: &bound,
    })
}

fn error_keys(r: &ValidationReport) -> Vec<&'static str> {
    r.errors.iter().map(|e| e.key).collect()
}

#[test]
fn validate_passes_on_valid_testing_config() {
    let r = report(&valid_cfg(), &AppEnv::new("testing", false));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
    assert_eq!(r.to_json()["status"], "ok");
}

#[test]
fn validate_reports_empty_active_kid_short_hash_key_and_bad_ttls_without_echoing_values() {
    let mut c = valid_cfg();
    c.keys.active_kid = Some("   ".into());
    c.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(Secret::new("SHORTSECRET")),
        },
    );
    c.access_ttl_minutes = 0;
    c.clock_skew_seconds = 301;
    let r = report(&c, &AppEnv::new("testing", false));
    let keys = error_keys(&r);
    assert!(keys.contains(&"keys.active_kid"));
    assert!(keys.contains(&"hash_keys.items.<active_id>.key"));
    assert!(keys.contains(&"access_ttl_minutes"));
    assert!(keys.contains(&"clock_skew_seconds"));
    let json = r.to_json().to_string();
    assert!(!json.contains("SHORTSECRET"));
    assert!(!json.contains("301"));
    assert!(!format!("{r:?}").contains("SHORTSECRET"));

    // missing item / missing key altogether
    let mut c = valid_cfg();
    c.hash_keys.active_id = "rotated".into();
    assert!(
        error_keys(&report(&c, &AppEnv::new("testing", false))).contains(&"hash_keys.active_id")
    );
    let mut c = valid_cfg();
    c.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: None,
        },
    );
    assert!(
        error_keys(&report(&c, &AppEnv::new("testing", false)))
            .contains(&"hash_keys.items.<active_id>.key")
    );
}

#[test]
fn validate_json_shape_is_status_errors_warnings_and_memory_store_refused_outside_local_testing() {
    let r = report(&valid_cfg(), &AppEnv::new("production", false));
    let j = r.to_json();
    assert_eq!(j["status"], "error");
    assert!(j["errors"].is_array());
    assert!(j["warnings"].is_array());
    assert_eq!(j["errors"][0]["key"], "store");
    assert!(j["errors"][0]["message"].is_string());
    assert!(j["errors"][0].get("severity").is_some());
    assert_eq!(j.as_object().map(|o| o.len()), Some(3));
    assert!(
        report(&valid_cfg(), &AppEnv::new("production", true))
            .errors
            .is_empty()
    );
    assert!(
        report(&valid_cfg(), &AppEnv::new("local", false))
            .errors
            .is_empty()
    );
    // memory allowed by acknowledgment still warns
    assert!(
        report(&valid_cfg(), &AppEnv::new("production", true))
            .warnings
            .iter()
            .any(|w| w.key == "store" && w.severity == Severity::Warning)
    );
}

#[test]
fn database_store_needs_a_bound_store_and_unknown_algorithm_is_an_error() {
    let mut c = valid_cfg();
    c.store = StoreKind::Database;
    let none = BoundServices::default();
    let r = validation_report(&ValidationContext {
        cfg: &c,
        env: &AppEnv::new("production", false),
        store_kind: StoreKind::Database,
        bound: &none,
    });
    assert!(error_keys(&r).contains(&"store"));
    let mut c = valid_cfg();
    c.algorithm = "none".into();
    assert!(error_keys(&report(&c, &AppEnv::new("testing", false))).contains(&"algorithm"));
    c.algorithm = "EdDSA".into();
    assert!(!error_keys(&report(&c, &AppEnv::new("testing", false))).contains(&"algorithm"));
}

#[test]
fn report_json_roundtrip_shape() {
    let r = ValidationReport::default();
    assert_eq!(
        r.to_json(),
        json!({"status": "ok", "errors": [], "warnings": []})
    );
}

fn warn_only_app() -> Application {
    // no issuer configured -> a warning, not an error
    test_builder(SpJwtRustServiceProvider::new()).create()
}

#[laravel::test(app = warn_only_app)]
async fn validate_command_prints_json_and_succeeds_with_only_warnings(app: Application) {
    app.command("sp-jwt:validate --json")
        .await
        .assert_successful()
        .assert_output_contains("\"status\":\"ok\"")
        .assert_output_missing("test-only-hash-key");
    app.command("sp-jwt:validate").await.assert_successful();
    let _ = TEST_ENV;
}

fn bad_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_envs([
            ("SP_JWT_ACTIVE_KID", ""),
            ("SP_JWT_REFRESH_HASH_KEY", "SUPERSECRET-short"),
            ("SP_JWT_ACCESS_TTL_MINUTES", "0"),
        ])
        .create()
}

#[laravel::test]
async fn boot_fails_closed_naming_keys_never_values() {
    let err = bad_app()
        .boot()
        .await
        .expect_err("boot must fail closed")
        .to_string();
    assert!(err.contains("SpJwtRustServiceProvider"));
    assert!(err.contains("keys.active_kid"));
    assert!(err.contains("access_ttl_minutes"));
    assert!(!err.contains("SUPERSECRET"));
}

#[test]
fn insecure_refresh_cookie_warns_in_production_and_none_without_secure_is_an_error() {
    let key = "token_endpoints.refresh_cookie.secure";
    let mut c = valid_cfg();
    c.token_endpoints.refresh_cookie.secure = false;
    let prod = AppEnv::new("production", true);
    let r = report(&c, &prod);
    assert!(r.warnings.iter().any(|w| w.key == key));
    assert!(!error_keys(&r).contains(&key));
    // not production: quiet
    assert!(
        !report(&c, &AppEnv::new("local", false))
            .warnings
            .iter()
            .any(|w| w.key == key)
    );
    // none + !secure is an error everywhere
    c.token_endpoints.refresh_cookie.same_site = "none".into();
    assert!(error_keys(&report(&c, &AppEnv::new("local", false))).contains(&key));
    // secure cookie: nothing
    let ok = valid_cfg();
    let r = report(&ok, &prod);
    assert!(!r.warnings.iter().any(|w| w.key == key));
}

#[test]
fn validate_checks_every_hash_key_and_a_compromised_active_key() {
    let env = AppEnv::new("testing", false);
    // a short legacy key and an unknown state are errors; the active key stays valid
    let mut c = valid_cfg();
    c.hash_keys.items.insert(
        "old".into(),
        SpHashKeyItemConfig {
            state: "legacy".into(),
            key: Some(Secret::new("SHORTLEGACY")),
        },
    );
    let r = report(&c, &env);
    assert!(error_keys(&r).contains(&"hash_keys.items.<id>.key"));
    assert!(!format!("{r:?}").contains("SHORTLEGACY"));
    // a well-formed legacy key passes
    c.hash_keys.items.insert(
        "old".into(),
        SpHashKeyItemConfig {
            state: "legacy".into(),
            key: Some(Secret::new(LONG_KEY)),
        },
    );
    assert!(report(&c, &env).errors.is_empty());
    // unknown state
    c.hash_keys.items.get_mut("old").unwrap().state = "retired-ish".into();
    assert!(error_keys(&report(&c, &env)).contains(&"hash_keys.items.<id>.state"));
    // compromised active key
    let mut c = valid_cfg();
    c.hash_keys.items.get_mut("default").unwrap().state = "compromised".into();
    assert!(error_keys(&report(&c, &env)).contains(&"hash_keys.active_id"));
}

#[test]
fn validate_reports_a_missing_subject_resolver_and_passes_once_bound() {
    let cfg = SpJwtConfig::default();
    let env = AppEnv::new("testing", false);
    let report = |bound: &BoundServices| {
        validation_report(&ValidationContext {
            cfg: &cfg,
            env: &env,
            store_kind: cfg.store,
            bound,
        })
    };
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    assert!(
        report(&bound)
            .errors
            .iter()
            .any(|e| e.key == "subject_resolver")
    );
    bound.insert("subject_resolver");
    assert!(
        !report(&bound)
            .errors
            .iter()
            .any(|e| e.key == "subject_resolver")
    );
}
