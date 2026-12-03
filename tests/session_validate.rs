//! SPAPI-44 Task 5: `validation_report` checks of the sessions module, and fail-closed `boot()`.

mod session_common;

use sp_jwt_rust::console::validate::{BoundServices, ValidationContext, validation_report};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AppEnv, Secret, SpHashKeyItemConfig, SpJwtConfig, SpJwtRustServiceProvider, StoreKind,
};

const LEAK: &str = "LEAK-middleware-name";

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
    assert!(errors(&c, &[]).0.is_empty());
    c.session_routes.route_prefix = "bad prefix{".into();
    c.session_routes.middleware = vec![LEAK.into()];
    assert!(errors(&c, &[]).0.is_empty(), "disabled routes: not checked");
    c.session_routes.enabled = true;
    c.session_routes.route_prefix = "auth/sessions".into();
    c.session_routes.middleware.clear();
    assert!(errors(&c, &["session_store"]).0.is_empty());
}

#[test]
fn an_invalid_route_prefix_is_an_error() {
    let mut c = valid_cfg();
    c.session_routes.enabled = true;
    c.session_routes.route_prefix = "a/{id}".into();
    assert!(
        errors(&c, &["session_store"])
            .0
            .contains(&"session_routes.route_prefix")
    );
}

#[test]
fn an_unbound_middleware_name_is_an_error_naming_the_key_not_the_value() {
    let mut c = valid_cfg();
    c.session_routes.enabled = true;
    c.session_routes.middleware = vec![LEAK.into()];
    let (keys, shown) = errors(&c, &["session_store"]);
    assert!(keys.contains(&"session_routes.middleware"), "{keys:?}");
    assert!(!shown.contains(LEAK), "{shown}");
    let bound = format!("middleware:{LEAK}");
    assert!(errors(&c, &["session_store", &bound]).0.is_empty());
}

#[test]
fn enabled_routes_and_new_device_event_each_need_a_session_store() {
    let mut c = valid_cfg();
    c.session_routes.enabled = true;
    assert!(errors(&c, &[]).0.contains(&"session_routes.enabled"));
    assert!(
        !errors(&c, &["session_store"])
            .0
            .contains(&"session_routes.enabled")
    );
    let mut c = valid_cfg();
    c.new_device_event = true;
    assert!(errors(&c, &[]).0.contains(&"new_device_event"));
    assert!(
        !errors(&c, &["session_store"])
            .0
            .contains(&"new_device_event")
    );
}

#[laravel::test]
async fn boot_refuses_an_unregistered_middleware_without_echoing_its_name() {
    let build = |provider: SpJwtRustServiceProvider| {
        test_builder(provider)
            .with_env("SP_JWT_SESSION_ROUTES_ENABLED", "true")
            .with_env("SP_JWT_STORE", "memory")
            .with_config(|config, _| {
                config
                    .section_mut::<SpJwtConfig>()
                    .session_routes
                    .middleware = vec![LEAK.to_owned()];
            })
            .create()
    };
    let err = build(SpJwtRustServiceProvider::new())
        .boot()
        .await
        .expect_err("fail closed")
        .to_string();
    assert!(err.contains("session_routes.middleware"), "{err}");
    assert!(!err.contains(LEAK), "{err}");
    let ok = build(
        SpJwtRustServiceProvider::new().with_named_middleware(LEAK, std::sync::Arc::new(Pass)),
    );
    ok.boot().await.expect("registered name boots");
}

struct Pass;
impl laravel::http::Middleware for Pass {
    async fn handle(
        &self,
        request: laravel::http::Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        Ok(next.run(request).await)
    }
}
