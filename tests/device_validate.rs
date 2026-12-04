//! SPAPI-46 Task 7: `validation_report` checks of the devices module, and fail-closed `boot()`.

use sp_jwt_rust::console::validate::{BoundServices, ValidationContext, validation_report};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, SpJwtRustServiceProvider, StoreKind,
};

const LEAK: &str = "LEAK-platform-name";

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

fn errors(cfg: &SpJwtConfig, bound_names: &[&str]) -> (Vec<&'static str>, String) {
    let mut bound = BoundServices::default();
    for n in ["token_store", "subject_resolver"]
        .iter()
        .chain(bound_names)
    {
        bound.insert(*n);
    }
    let r = validation_report(&ValidationContext {
        cfg,
        env: &AppEnv::new("testing", false),
        store_kind: cfg.store,
        bound: &bound,
    });
    let shown = format!("{:?} {}", r, r.to_json());
    (r.errors.iter().map(|e| e.key).collect(), shown)
}

#[test]
fn defaults_pass_and_a_disabled_module_is_not_checked() {
    let mut c = valid_cfg();
    c.devices.rate_limit_per_minute = 0;
    c.devices.attestation_required = true;
    c.devices.default_scopes = vec!["*".into()];
    assert!(errors(&c, &[]).0.is_empty(), "disabled module: not checked");
    c.devices = valid_cfg().devices;
    c.devices.enabled = true;
    assert!(errors(&c, &["session_store"]).0.is_empty());
}

#[test]
fn each_bad_setting_is_an_error_naming_the_key_not_the_value() {
    type Mutate = Box<dyn Fn(&mut SpJwtConfig)>;
    let cases: Vec<(&str, Mutate)> = vec![
        (
            "devices.route_prefix",
            Box::new(|c| c.devices.route_prefix = "a/{id}".into()),
        ),
        (
            "devices.rate_limit.per_minute",
            Box::new(|c| c.devices.rate_limit_per_minute = 0),
        ),
        (
            "devices.rate_limit.per_minute",
            Box::new(|c| c.devices.rate_limit_per_minute = 10_001),
        ),
        (
            "devices.platforms",
            Box::new(|c| c.devices.platforms = vec![]),
        ),
        (
            "devices.platforms",
            Box::new(|c| c.devices.platforms = vec!["  ".into()]),
        ),
        (
            "devices.platforms",
            Box::new(|c| c.devices.platforms = vec![format!("{LEAK}{}", "p".repeat(40))]),
        ),
        (
            "devices.platforms",
            Box::new(|c| c.devices.platforms = vec![format!(" {LEAK}")]),
        ),
        (
            "devices.default_scopes",
            Box::new(|c| c.devices.default_scopes = vec!["*".into()]),
        ),
        (
            "devices.attestation.required",
            Box::new(|c| c.devices.attestation_required = true),
        ),
    ];
    for (key, mutate) in cases {
        let mut c = valid_cfg();
        c.devices.enabled = true;
        mutate(&mut c);
        let (keys, shown) = errors(&c, &["session_store"]);
        assert!(keys.contains(&key), "{key}: {keys:?}");
        assert!(!shown.contains(LEAK), "{shown}");
    }
    let mut c = valid_cfg();
    c.devices.enabled = true;
    c.devices.attestation_required = true;
    assert!(
        !errors(&c, &["session_store", "attestation_verifier"])
            .0
            .contains(&"devices.attestation.required")
    );
}

#[test]
fn devices_need_a_session_store_and_disabled_token_endpoints_warn() {
    let mut c = valid_cfg();
    c.devices.enabled = true;
    assert!(errors(&c, &[]).0.contains(&"devices.enabled"));
    c.token_endpoints.enabled = false;
    let (_, shown) = errors(&c, &["session_store"]);
    assert!(shown.contains("token_endpoints.enabled"), "{shown}");
}

#[laravel::test]
async fn boot_refuses_required_attestation_without_a_verifier() {
    let build = |provider: SpJwtRustServiceProvider| {
        test_builder(provider)
            .with_env("SP_JWT_DEVICES_ENABLED", "true")
            .with_env("SP_JWT_DEVICES_ATTESTATION_REQUIRED", "true")
            .with_env("SP_JWT_STORE", "memory")
            .create()
    };
    let err = build(SpJwtRustServiceProvider::new())
        .boot()
        .await
        .expect_err("fail closed")
        .to_string();
    assert!(err.contains("devices.attestation.required"), "{err}");
}

#[test]
fn production_with_the_memory_limiter_warns_and_a_bound_store_does_not() {
    let mut c = valid_cfg();
    c.devices.enabled = true;
    let run = |bound_names: &[&str], production: bool| {
        let mut bound = BoundServices::default();
        for n in ["token_store", "subject_resolver", "session_store"]
            .iter()
            .chain(bound_names)
        {
            bound.insert(*n);
        }
        let r = validation_report(&ValidationContext {
            cfg: &c,
            env: &AppEnv::new(if production { "production" } else { "testing" }, false),
            store_kind: c.store,
            bound: &bound,
        });
        r.warnings
            .iter()
            .any(|w| w.key == "devices.rate_limit.per_minute")
    };
    assert!(run(&[], true));
    assert!(!run(&["rate_limit_store"], true));
    assert!(!run(&[], false));
}
