//! SPAPI-39 Task 2: the JWKS route.
#![cfg(feature = "jwks")]

use std::sync::{Arc, OnceLock};

use laravel::testing::prelude::*;
use serde_json::Value;
use sp_jwt_rust::testing::{second_rsa_test_keys, test_builder, test_config};
use sp_jwt_rust::{
    ConfigSigningKeyRepository, SigningKeyRepository, SpAlgorithm, SpJwtRustServiceProvider,
    register_jwks_route,
};

fn kids(body: &Value) -> Vec<String> {
    body["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap().to_owned())
        .collect()
}

// --- through the provider (env-configured active key) -------------------------------------

fn provider_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new()).create()
}

#[laravel::test(app = provider_app)]
async fn get_jwks_returns_200_json_keys_array(app: Application) {
    let res = app.get("/.well-known/sp-jwt-auth/jwks.json").await;
    res.assert_ok();
    assert_eq!(res.header("content-type").unwrap(), "application/json");
    assert_eq!(res.header("cache-control").unwrap(), "public, max-age=300");
    assert!(res.header("set-cookie").is_none());
    let body: Value = res.json();
    assert_eq!(kids(&body), ["test-key"]);
    assert_eq!(body["keys"][0]["kty"], "RSA");
    assert_eq!(body["keys"][0]["alg"], "RS256");
}

#[laravel::test(app = provider_app)]
async fn post_to_jwks_is_405(app: Application) {
    let res = app.post("/.well-known/sp-jwt-auth/jwks.json").await;
    assert_eq!(res.status().as_u16(), 405);
}

#[laravel::test(app = provider_app)]
async fn jwks_response_has_no_set_cookie_and_no_private_marker_in_body(app: Application) {
    let res = app.get("/.well-known/sp-jwt-auth/jwks.json").await;
    assert!(res.header("set-cookie").is_none());
    let text = res.text();
    for marker in ["PRIVATE", "BEGIN", "\"d\"", "\"p\"", "\"q\""] {
        assert!(!text.contains(marker), "{marker}");
    }
}

fn disabled_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_JWKS_ENABLED", "false")
        .create()
}

#[laravel::test(app = disabled_app)]
async fn route_absent_when_jwks_disabled_404(app: Application) {
    app.get("/.well-known/sp-jwt-auth/jwks.json")
        .await
        .assert_not_found();
}

fn custom_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_JWKS_ROUTE", "/keys/public.json")
        .with_env("SP_JWT_JWKS_CACHE_SECONDS", "0")
        .create()
}

#[laravel::test(app = custom_app)]
async fn custom_route_path_is_honored(app: Application) {
    let res = app.get("/keys/public.json").await;
    res.assert_ok();
    assert_eq!(res.header("cache-control").unwrap(), "public, max-age=0");
    app.get("/.well-known/sp-jwt-auth/jwks.json")
        .await
        .assert_not_found();
}

// --- direct registration with a repository the test can mutate ----------------------------

fn repo() -> &'static Arc<ConfigSigningKeyRepository> {
    static REPO: OnceLock<Arc<ConfigSigningKeyRepository>> = OnceLock::new();
    REPO.get_or_init(|| {
        let mut cfg = test_config(SpAlgorithm::Rs256);
        cfg.keys
            .items
            .insert("old-key".into(), second_rsa_test_keys().item("previous"));
        Arc::new(ConfigSigningKeyRepository::new(&cfg).unwrap())
    })
}

fn direct_app() -> Application {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.jwks_route = "/direct/jwks.json".into();
    let repo = repo().clone();
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_JWKS_ENABLED", "false")
        .with_routing(move |routing, _| {
            routing.routes(move |route| {
                register_jwks_route(route, repo, &cfg.keys);
            });
        })
        .create()
}

#[laravel::test(app = direct_app)]
async fn compromised_kid_disappears_from_jwks_after_flush(app: Application) {
    let body: Value = app.get("/direct/jwks.json").await.json();
    assert_eq!(kids(&body), ["test-key", "old-key"]);

    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys
        .items
        .insert("old-key".into(), second_rsa_test_keys().item("previous"));
    cfg.keys.compromised_kids = vec!["old-key".into()];
    repo().reconfigure(&cfg).unwrap();
    repo().flush();

    let body: Value = app.get("/direct/jwks.json").await.json();
    assert_eq!(kids(&body), ["test-key"]);
}
