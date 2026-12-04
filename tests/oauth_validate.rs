//! SPAPI-47b Task 12: `validation_report` checks of the OAuth server and fail-closed `boot()`.

use sp_jwt_rust::console::validate::{BoundServices, ValidationContext, validation_report};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, SpJwtRustServiceProvider, StoreKind,
};

const LEAK: &str = "LEAK-config-value";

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
    c.oauth_server.enabled = true;
    c.oauth_server.pkce_strict = true;
    c.oauth_server.issuer = Some("https://issuer.test".into());
    c
}

/// `(error keys, warning keys, everything printed)` for `cfg` in `env`.
fn report(cfg: &SpJwtConfig, env: &str) -> (Vec<&'static str>, Vec<&'static str>, String) {
    let mut bound = BoundServices::default();
    for n in ["token_store", "subject_resolver"] {
        bound.insert(n);
    }
    let r = validation_report(&ValidationContext {
        cfg,
        env: &AppEnv::new(env, false),
        store_kind: cfg.store,
        bound: &bound,
    });
    let shown = format!("{r:?} {}", r.to_json());
    (
        r.errors.iter().map(|e| e.key).collect(),
        r.warnings.iter().map(|e| e.key).collect(),
        shown,
    )
}

type Mutate = Box<dyn Fn(&mut SpJwtConfig)>;

#[test]
fn defaults_pass_clean_and_a_disabled_module_is_not_checked() {
    let (errors, warnings, _) = report(&valid_cfg(), "testing");
    assert!(errors.is_empty(), "{errors:?}");
    assert!(warnings.is_empty(), "{warnings:?}");

    let mut c = valid_cfg();
    c.oauth_server.enabled = false;
    c.oauth_server.route_prefix = String::new();
    c.oauth_server.access_token_ttl_minutes = 0;
    c.oauth_server.pkce_strict = false;
    c.oauth_server.device.enabled = true;
    c.oauth_server.device.verification_uri = None;
    let (errors, warnings, _) = report(&c, "testing");
    assert!(
        errors.iter().all(|k| !k.starts_with("oauth_server")),
        "{errors:?}"
    );
    assert!(
        warnings.iter().all(|k| !k.starts_with("oauth_server")),
        "{warnings:?}"
    );
}

#[test]
fn each_bad_setting_is_an_error_naming_the_key_not_the_value() {
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "oauth_server.route_prefix",
            Box::new(|c| c.oauth_server.route_prefix = String::new()),
        ),
        (
            "oauth_server.route_prefix",
            Box::new(|c| c.oauth_server.route_prefix = format!("a/../{LEAK}")),
        ),
        (
            "oauth_server.route_prefix",
            Box::new(|c| c.oauth_server.route_prefix = format!("a/{{id}}{LEAK}")),
        ),
        (
            "oauth_server.access_token_ttl_minutes",
            Box::new(|c| c.oauth_server.access_token_ttl_minutes = 0),
        ),
        (
            "oauth_server.access_token_ttl_minutes",
            Box::new(|c| c.oauth_server.access_token_ttl_minutes = 1441),
        ),
        (
            "oauth_server.refresh_token_ttl_days",
            Box::new(|c| c.oauth_server.refresh_token_ttl_days = 0),
        ),
        (
            "oauth_server.refresh_token_ttl_days",
            Box::new(|c| c.oauth_server.refresh_token_ttl_days = 366),
        ),
        (
            "oauth_server.auth_code_ttl_minutes",
            Box::new(|c| c.oauth_server.auth_code_ttl_minutes = 61),
        ),
        (
            "oauth_server.auth_code_ttl_minutes",
            Box::new(|c| c.oauth_server.auth_code_ttl_minutes = 0),
        ),
    ];
    for (key, mutate) in cases {
        let mut c = valid_cfg();
        mutate(&mut c);
        let (errors, _, shown) = report(&c, "testing");
        assert!(errors.contains(&key), "{key}: {errors:?}");
        assert!(!shown.contains(LEAK), "{shown}");
    }
    // the boundaries themselves are fine
    for mutate in [
        Box::new(|c: &mut SpJwtConfig| c.oauth_server.access_token_ttl_minutes = 1) as Mutate,
        Box::new(|c| c.oauth_server.access_token_ttl_minutes = 1440),
        Box::new(|c| c.oauth_server.refresh_token_ttl_days = 1),
        Box::new(|c| c.oauth_server.refresh_token_ttl_days = 365),
    ] {
        let mut c = valid_cfg();
        mutate(&mut c);
        assert!(report(&c, "testing").0.is_empty());
    }
}

#[test]
fn warnings_name_the_key_and_never_fail_the_report() {
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "oauth_server.auth_code_ttl_minutes",
            Box::new(|c| c.oauth_server.auth_code_ttl_minutes = 11),
        ),
        (
            "oauth_server.pkce_strict",
            Box::new(|c| c.oauth_server.pkce_strict = false),
        ),
        (
            "oauth_server.require_pkce_for_public_clients",
            Box::new(|c| c.oauth_server.require_pkce_for_public_clients = false),
        ),
        (
            "oauth_server.legacy_responses",
            Box::new(|c| c.oauth_server.legacy_responses = true),
        ),
        (
            "oauth_server.issuer",
            Box::new(|c| c.oauth_server.issuer = None),
        ),
        (
            "oauth_server.token_exchange.max_depth",
            Box::new(|c| {
                c.oauth_server.token_exchange.enabled = true;
                c.oauth_server.token_exchange.max_depth = 3;
            }),
        ),
    ];
    for (key, mutate) in cases {
        let mut c = valid_cfg();
        // pkce_strict defaults to true here so only the mutated setting warns
        c.oauth_server.pkce_strict = true;
        mutate(&mut c);
        if key == "oauth_server.pkce_strict" {
            c.oauth_server.pkce_strict = false;
        }
        let (errors, warnings, _) = report(&c, "testing");
        assert!(warnings.contains(&key), "{key}: {warnings:?}");
        assert!(errors.is_empty(), "{key}: {errors:?}");
    }
}

#[test]
fn public_clients_without_pkce_is_an_error_only_when_pkce_is_lax_in_production() {
    let mut c = valid_cfg();
    c.oauth_server.require_pkce_for_public_clients = false;
    c.oauth_server.pkce_strict = false;
    assert!(
        report(&c, "production")
            .0
            .contains(&"oauth_server.require_pkce_for_public_clients")
    );
    assert!(
        !report(&c, "testing")
            .0
            .contains(&"oauth_server.require_pkce_for_public_clients")
    );
    c.oauth_server.pkce_strict = true;
    assert!(
        !report(&c, "production")
            .0
            .contains(&"oauth_server.require_pkce_for_public_clients")
    );
}

#[test]
fn device_checks_run_only_when_the_device_grant_is_enabled() {
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "oauth_server.device.verification_uri",
            Box::new(|c| c.oauth_server.device.verification_uri = None),
        ),
        (
            "oauth_server.device.verification_uri",
            Box::new(|c| c.oauth_server.device.verification_uri = Some(String::new())),
        ),
        (
            "oauth_server.device.verification_uri",
            Box::new(|c| {
                c.oauth_server.device.verification_uri = Some(format!("http://{LEAK}.test/device"))
            }),
        ),
        (
            "oauth_server.device.verification_uri",
            Box::new(|c| {
                c.oauth_server.device.verification_uri = Some(format!("ftp://{LEAK}.test/device"))
            }),
        ),
        (
            "oauth_server.device.interval_seconds",
            Box::new(|c| c.oauth_server.device.interval_seconds = 0),
        ),
        (
            "oauth_server.device.interval_seconds",
            Box::new(|c| c.oauth_server.device.interval_seconds = 61),
        ),
        (
            "oauth_server.device.ttl_minutes",
            Box::new(|c| c.oauth_server.device.ttl_minutes = 0),
        ),
        (
            "oauth_server.device.ttl_minutes",
            Box::new(|c| c.oauth_server.device.ttl_minutes = 61),
        ),
        (
            "oauth_server.device.max_user_code_attempts",
            Box::new(|c| c.oauth_server.device.max_user_code_attempts = 0),
        ),
        (
            "oauth_server.device.max_user_code_attempts",
            Box::new(|c| c.oauth_server.device.max_user_code_attempts = 21),
        ),
    ];
    for (key, mutate) in cases {
        let mut c = valid_cfg();
        c.oauth_server.device.enabled = true;
        c.oauth_server.device.verification_uri = Some("https://issuer.test/device".into());
        mutate(&mut c);
        let (errors, _, shown) = report(&c, "testing");
        assert!(errors.contains(&key), "{key}: {errors:?}");
        assert!(!shown.contains(LEAK), "{shown}");
        c.oauth_server.device.enabled = false;
        assert!(!report(&c, "testing").0.contains(&key), "{key} when off");
    }
    // https and loopback http are fine
    for uri in [
        "https://issuer.test/device",
        "http://127.0.0.1:8080/device",
        "http://localhost/device",
    ] {
        let mut c = valid_cfg();
        c.oauth_server.device.enabled = true;
        c.oauth_server.device.verification_uri = Some(uri.into());
        assert!(report(&c, "testing").0.is_empty(), "{uri}");
    }
}

#[test]
fn token_exchange_depth_is_bounded() {
    for (depth, error, warning) in [
        (0, true, false),
        (1, false, false),
        (2, false, false),
        (3, false, true),
        (5, false, true),
        (6, true, false),
        (-1, true, false),
    ] {
        let mut c = valid_cfg();
        c.oauth_server.token_exchange.enabled = true;
        c.oauth_server.token_exchange.max_depth = depth;
        let (errors, warnings, _) = report(&c, "testing");
        let key = "oauth_server.token_exchange.max_depth";
        assert_eq!(errors.contains(&key), error, "depth {depth}");
        assert_eq!(warnings.contains(&key), warning, "depth {depth}");
        c.oauth_server.token_exchange.enabled = false;
        let (errors, warnings, _) = report(&c, "testing");
        assert!(
            !errors.contains(&key) && !warnings.contains(&key),
            "off, depth {depth}"
        );
    }
}

#[test]
fn the_memory_store_in_production_needs_the_acknowledgement() {
    let c = valid_cfg();
    let run = |env: &str, ack: bool| {
        let mut bound = BoundServices::default();
        for n in ["token_store", "subject_resolver"] {
            bound.insert(n);
        }
        let r = validation_report(&ValidationContext {
            cfg: &c,
            env: &AppEnv::new(env, ack),
            store_kind: StoreKind::Memory,
            bound: &bound,
        });
        r.errors.iter().any(|e| e.key == "oauth_server.enabled")
    };
    assert!(run("production", false));
    assert!(!run("production", true));
    assert!(!run("testing", false));
}

#[laravel::test]
async fn boot_refuses_a_bad_oauth_setting_and_only_warns_on_a_lax_one() {
    let build = |extra: &[(&str, &str)]| {
        let mut b = test_builder(SpJwtRustServiceProvider::new())
            .with_env("SP_JWT_OAUTH_SERVER_ENABLED", "true")
            .with_env("SP_JWT_STORE", "memory");
        for (k, v) in extra {
            b = b.with_env(*k, *v);
        }
        b.create()
    };
    let err = build(&[("SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES", "0")])
        .boot()
        .await
        .expect_err("fail closed")
        .to_string();
    assert!(
        err.contains("oauth_server.access_token_ttl_minutes"),
        "{err}"
    );
    let err = build(&[
        ("SP_JWT_OAUTH_DEVICE_ENABLED", "true"),
        (
            "SP_JWT_OAUTH_DEVICE_VERIFICATION_URI",
            "http://evil.example.test/device",
        ),
    ])
    .boot()
    .await
    .expect_err("fail closed")
    .to_string();
    assert!(
        err.contains("oauth_server.device.verification_uri"),
        "{err}"
    );
    assert!(!err.contains("evil.example"), "{err}");
    // a lax-but-allowed setting boots
    build(&[
        ("SP_JWT_OAUTH_LEGACY_RESPONSES", "true"),
        ("SP_JWT_OAUTH_AUTH_CODE_TTL_MINUTES", "30"),
    ])
    .boot()
    .await
    .expect("warnings do not stop the boot");
}

#[test]
fn the_verification_uri_check_matches_the_runtime_check() {
    // each of these is refused when a device authorization is built, so boot must refuse them
    let long = format!("https://issuer.test/{}", "a".repeat(2_100));
    for uri in [
        "https://issuer.test\\device",
        "https:///issuer.test/device",
        long.as_str(),
        "https://issuer.test/device#",
        "http://127.0.0.2/device",
        "https://user:pw@issuer.test/device",
        "https://issuer.test/de vice",
    ] {
        let mut c = valid_cfg();
        c.oauth_server.device.enabled = true;
        c.oauth_server.device.verification_uri = Some(uri.into());
        let (errors, _, shown) = report(&c, "testing");
        assert!(
            errors.contains(&"oauth_server.device.verification_uri"),
            "{uri}: {errors:?}"
        );
        assert!(!shown.contains("pw@"), "{shown}");
    }
    for uri in [
        "https://issuer.test/device",
        "http://[::1]:8080/device",
        "http://localhost/d",
    ] {
        let mut c = valid_cfg();
        c.oauth_server.device.enabled = true;
        c.oauth_server.device.verification_uri = Some(uri.into());
        assert!(report(&c, "testing").0.is_empty(), "{uri}");
    }
}
