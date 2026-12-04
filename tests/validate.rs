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
fn insecure_refresh_cookie_is_an_error_outside_test_environments_and_none_without_secure_always() {
    let key = "token_endpoints.refresh_cookie.secure";
    let mut c = valid_cfg();
    c.token_endpoints.refresh_cookie.secure = false;
    c.token_endpoints.refresh_transport = sp_jwt_rust::RefreshTransport::Cookie;
    let prod = AppEnv::new("production", true);
    let r = report(&c, &prod);
    assert!(error_keys(&r).contains(&key));
    // an allow-list: staging and an unknown name refuse too
    assert!(error_keys(&report(&c, &AppEnv::new("staging", false))).contains(&key));
    assert!(error_keys(&report(&c, &AppEnv::new("", false))).contains(&key));
    // test environments: quiet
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
    assert!(!error_keys(&r).contains(&key));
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

// --- SPAPI-41: token_endpoints checks (cookie, CSRF, prefix, envelope) ------------------

fn endpoints_cfg() -> SpJwtConfig {
    let mut c = valid_cfg();
    c.token_endpoints.enabled = true;
    c
}

fn report_with_envelopes(cfg: &SpJwtConfig, names: &[&str]) -> ValidationReport {
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    bound.insert("subject_resolver");
    for name in names {
        bound.insert(format!("response_envelope:{name}"));
    }
    validation_report(&ValidationContext {
        cfg,
        env: &AppEnv::new("testing", false),
        store_kind: cfg.store,
        bound: &bound,
    })
}

#[test]
fn enabled_token_endpoints_with_defaults_validate_clean() {
    let r = report(&endpoints_cfg(), &AppEnv::new("testing", false));
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    assert!(r.warnings.is_empty(), "{:?}", r.warnings);
}

#[test]
fn token_endpoint_cookie_and_prefix_settings_are_checked_when_enabled_without_echoing_values() {
    const SECRETISH: &str = "evil;value-LEAKCHECK";
    for (key, edit) in [
        (
            "token_endpoints.refresh_cookie.name",
            Box::new(|c: &mut SpJwtConfig| {
                c.token_endpoints.refresh_cookie.name = SECRETISH.into();
            }) as Box<dyn Fn(&mut SpJwtConfig)>,
        ),
        (
            "token_endpoints.refresh_cookie.domain",
            Box::new(|c| c.token_endpoints.refresh_cookie.domain = Some(SECRETISH.into())),
        ),
        (
            "token_endpoints.refresh_cookie.path",
            Box::new(|c| c.token_endpoints.refresh_cookie.path = Some(SECRETISH.into())),
        ),
        (
            "token_endpoints.csrf.header",
            Box::new(|c| c.token_endpoints.csrf.header = SECRETISH.into()),
        ),
        (
            "token_endpoints.csrf.cookie",
            Box::new(|c| c.token_endpoints.csrf.cookie = SECRETISH.into()),
        ),
        (
            "token_endpoints.route_prefix",
            Box::new(|c| c.token_endpoints.route_prefix = SECRETISH.into()),
        ),
    ] {
        let mut c = endpoints_cfg();
        edit(&mut c);
        let r = report(&c, &AppEnv::new("testing", false));
        assert!(error_keys(&r).contains(&key), "{key}: {:?}", r.errors);
        assert!(!r.to_json().to_string().contains("LEAKCHECK"), "{key}");
        // the same settings are ignored while the endpoints are off
        c.token_endpoints.enabled = false;
        let r = report(&c, &AppEnv::new("testing", false));
        assert!(!error_keys(&r).contains(&key), "{key} (disabled)");
    }
}

#[test]
fn csrf_cookie_name_equal_to_the_refresh_cookie_name_is_an_error() {
    let mut c = endpoints_cfg();
    c.token_endpoints.csrf.cookie = c.token_endpoints.refresh_cookie.name.clone();
    let r = report(&c, &AppEnv::new("testing", false));
    assert!(error_keys(&r).contains(&"token_endpoints.csrf.cookie"));
}

#[test]
fn unregistered_custom_envelope_fails_closed_and_a_registered_one_passes() {
    let mut c = endpoints_cfg();
    c.token_endpoints.response_envelope = sp_jwt_rust::ResponseEnvelopeMode::Custom("acme".into());
    let r = report_with_envelopes(&c, &[]);
    assert!(error_keys(&r).contains(&"token_endpoints.response_envelope"));
    assert!(!r.to_json().to_string().contains("acme"));
    let r = report_with_envelopes(&c, &["acme"]);
    assert!(r.errors.is_empty(), "{:?}", r.errors);
    // an envelope registered under another name does not satisfy it
    assert!(!report_with_envelopes(&c, &["other"]).errors.is_empty());
    // built-in modes need no registration
    for mode in [
        sp_jwt_rust::ResponseEnvelopeMode::Raw,
        sp_jwt_rust::ResponseEnvelopeMode::Laravel,
        sp_jwt_rust::ResponseEnvelopeMode::SpApi,
    ] {
        c.token_endpoints.response_envelope = mode;
        assert!(report_with_envelopes(&c, &[]).errors.is_empty());
    }
}

#[test]
fn unknown_transport_and_same_site_warn() {
    let mut c = endpoints_cfg();
    c.token_endpoints.refresh_transport_raw = "bogus".into();
    c.token_endpoints.refresh_cookie.same_site = "bogus".into();
    let r = report(&c, &AppEnv::new("testing", false));
    let warning_keys: Vec<_> = r.warnings.iter().map(|w| w.key).collect();
    assert!(warning_keys.contains(&"token_endpoints.refresh_transport"));
    assert!(warning_keys.contains(&"token_endpoints.refresh_cookie.same_site"));
}

#[test]
fn csrf_disabled_in_cookie_mode_warns() {
    let mut c = endpoints_cfg();
    c.token_endpoints.refresh_transport = sp_jwt_rust::RefreshTransport::Cookie;
    c.token_endpoints.csrf.enabled = false;
    let r = report(&c, &AppEnv::new("testing", false));
    assert!(
        r.warnings
            .iter()
            .any(|w| w.key == "token_endpoints.csrf.enabled"),
        "{:?}",
        r.warnings
    );
    // body transport with CSRF off is fine (CSRF only protects cookie-borne requests)
    c.token_endpoints.refresh_transport = sp_jwt_rust::RefreshTransport::Body;
    assert!(
        !report(&c, &AppEnv::new("testing", false))
            .warnings
            .iter()
            .any(|w| w.key == "token_endpoints.csrf.enabled")
    );
}

#[laravel::test]
async fn boot_refuses_an_invalid_cookie_setting_without_echoing_it() {
    let err = test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true")
        .with_env("SP_JWT_REFRESH_COOKIE_NAME", "bad name;LEAKCHECK")
        .create()
        .boot()
        .await
        .expect_err("an invalid cookie name must fail boot closed")
        .to_string();
    assert!(err.contains("token_endpoints.refresh_cookie.name"), "{err}");
    assert!(!err.contains("LEAKCHECK"), "{err}");
}

#[laravel::test]
async fn boot_refuses_an_unregistered_custom_envelope_and_accepts_a_registered_one() {
    let builder = |provider: SpJwtRustServiceProvider| {
        test_builder(provider)
            .with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true")
            .with_env("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "acme")
            .create()
    };
    let err = builder(SpJwtRustServiceProvider::new())
        .boot()
        .await
        .expect_err("unregistered envelope")
        .to_string();
    assert!(err.contains("token_endpoints.response_envelope"), "{err}");

    struct Acme;
    impl sp_jwt_rust::http::ResponseEnvelope for Acme {
        fn wrap(&self, payload: serde_json::Value) -> serde_json::Value {
            json!({ "acme": payload })
        }
        fn error(&self, _status: u16, message: &str) -> serde_json::Value {
            json!({ "acme": message })
        }
    }
    builder(
        SpJwtRustServiceProvider::new().with_response_envelope("acme", std::sync::Arc::new(Acme)),
    )
    .boot()
    .await
    .expect("registered envelope boots");
}
