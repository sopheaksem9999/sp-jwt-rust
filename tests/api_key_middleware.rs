//! SPAPI-45 Task 6: `AuthenticateApiKey`, `RequireApiKeyScope`, `RequireAnyApiKeyScope`.

mod api_key_common;
mod common;

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use api_key_common::{SpyStore, ctx};
use common::http_rig::{builder_with, handles, issue};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;
use sp_jwt_rust::Clock;
use sp_jwt_rust::guards::{
    AuthenticateApiKey, AuthenticateJwt, RequireAnyApiKeyScope, RequireApiKeyScope,
};
use sp_jwt_rust::modules::api_keys::{
    ApiKeyContext, ApiKeyPrincipal, ApiKeyService, MemoryApiKeyStore,
};

thread_local! {
    static SPY: RefCell<Option<Arc<SpyStore>>> = const { RefCell::new(None) };
}

fn spy() -> Arc<SpyStore> {
    SPY.with(|s| s.borrow().clone().expect("an app was built on this thread"))
}

async fn ok() -> &'static str {
    "ok"
}

async fn whoami(request: laravel::http::Request) -> String {
    request.extension::<ApiKeyPrincipal>().map_or_else(
        || "none".to_owned(),
        |p| format!("owner={}/{}", p.owner_type, p.owner_id),
    )
}

async fn ip_handler(request: laravel::http::Request) -> String {
    sp_jwt_rust::http::client_ip(&request).map_or_else(|| "none".to_owned(), |ip| ip.to_string())
}

fn routed(env: &[(&str, &str)], trust: bool) -> Application {
    let mut env_all = vec![("SP_JWT_API_KEYS_ENABLED", "true")];
    env_all.extend_from_slice(env);
    let store = SpyStore::new(Arc::new(MemoryApiKeyStore::new(1_000)));
    SPY.with(|s| *s.borrow_mut() = Some(store.clone()));
    builder_with(&env_all, move |p| p.with_api_key_store(store))
        .with_middleware(move |middleware, _| {
            if trust {
                middleware.trust_proxies(["10.0.0.0/8"]);
            }
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/authed", ok).middleware(AuthenticateApiKey);
                route.get("/whoami", whoami).middleware(AuthenticateApiKey);
                route.get("/ip", ip_handler).middleware(AuthenticateApiKey);
                route
                    .get("/all", ok)
                    .middleware(AuthenticateApiKey)
                    .middleware(RequireApiKeyScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any", ok)
                    .middleware(AuthenticateApiKey)
                    .middleware(RequireAnyApiKeyScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any-empty", ok)
                    .middleware(AuthenticateApiKey)
                    .middleware(RequireAnyApiKeyScope::new(Vec::<String>::new()));
                route
                    .get("/all-empty", ok)
                    .middleware(AuthenticateApiKey)
                    .middleware(RequireApiKeyScope::new(Vec::<String>::new()));
                route
                    .get("/exact", ok)
                    .middleware(AuthenticateApiKey)
                    .middleware(RequireApiKeyScope::new(["orders"]));
                // scope middleware with no authentication in front: never a pass
                route
                    .get("/bare-all", ok)
                    .middleware(RequireApiKeyScope::new(["orders:read"]));
                route
                    .get("/bare-any", ok)
                    .middleware(RequireAnyApiKeyScope::new(["orders:read"]));
                route.get("/jwt-only", ok).middleware(AuthenticateJwt);
            });
        })
        .create()
}

fn app() -> Application {
    routed(&[], false)
}
fn envelope_app() -> Application {
    routed(
        &[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")],
        false,
    )
}
fn trusted_app() -> Application {
    routed(&[], true)
}

async fn service(app: &Application) -> Arc<ApiKeyService> {
    app.resolve::<ApiKeyService>().await.into()
}

async fn key_with(app: &Application, scopes: &[&str]) -> String {
    key_ctx(app, |c| {
        c.scopes = scopes.iter().map(|s| (*s).to_owned()).collect()
    })
    .await
}

async fn key_ctx(app: &Application, tweak: impl FnOnce(&mut ApiKeyContext)) -> String {
    let mut c = ctx("1");
    tweak(&mut c);
    service(app)
        .await
        .create_api_key(c)
        .await
        .unwrap()
        .plaintext_key
        .expose()
        .to_owned()
}

async fn get(app: &Application, path: &str, key: Option<&str>) -> TestResponse {
    let mut req = app.get(path);
    if let Some(k) = key {
        req = req.header("authorization", format!("Bearer {k}"));
    }
    req.await
}

fn status(res: &TestResponse) -> u16 {
    res.status().as_u16()
}

#[laravel::test(app = app)]
async fn missing_blank_non_bearer_and_garbage_are_401_without_a_store_read(app: Application) {
    let res = get(&app, "/authed", None).await;
    assert_eq!(status(&res), 401);
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
    for header in [
        "Bearer garbage",
        "Bearer ",
        "Bearer",
        "Basic abc",
        "garbage",
        "",
        "Bearer spak_live_short",
        "Bearer a.b.c",
    ] {
        let res = app.get("/authed").header("authorization", header).await;
        assert_eq!(status(&res), 401, "{header:?}");
    }
    assert_eq!(
        spy().finds.load(Ordering::SeqCst),
        0,
        "malformed keys never reach the store"
    );
}

#[laravel::test(app = app)]
async fn oversized_header_is_401_before_the_service(app: Application) {
    let huge = format!("Bearer spak_live_{}", "a".repeat(17 * 1024));
    let res = app.get("/authed").header("authorization", huge).await;
    assert_eq!(status(&res), 401);
    assert_eq!(spy().finds.load(Ordering::SeqCst), 0);
}

#[laravel::test(app = app)]
async fn valid_key_passes_and_stores_the_principal(app: Application) {
    let key = key_with(&app, &["orders:read"]).await;
    let res = get(&app, "/authed", Some(&key)).await;
    assert_eq!(status(&res), 200);
    assert_eq!(res.text(), "ok");
    let res = get(&app, "/whoami", Some(&key)).await;
    assert_eq!(res.text(), "owner=tenant/1");
    // an unauthenticated route handler sees no principal
    assert_eq!(spy().finds.load(Ordering::SeqCst), 2);
}

#[laravel::test(app = app)]
async fn revoked_expired_and_wrong_secret_keys_are_401(app: Application) {
    let svc = service(&app).await;
    let made = svc.create_api_key(ctx("1")).await.unwrap();
    let key = made.plaintext_key.expose().to_owned();
    assert_eq!(status(&get(&app, "/authed", Some(&key)).await), 200);
    // wrong secret, right public id
    let (head, _) = key.rsplit_once('.').unwrap();
    let forged = format!("{head}.{}", "A".repeat(43));
    assert_eq!(status(&get(&app, "/authed", Some(&forged)).await), 401);
    svc.revoke_api_key(made.api_key.id).await.unwrap();
    assert_eq!(status(&get(&app, "/authed", Some(&key)).await), 401);

    let expiring = key_ctx(&app, |c| {
        c.expires_at = Some(handles().clock.now_unix() + 60)
    })
    .await;
    assert_eq!(status(&get(&app, "/authed", Some(&expiring)).await), 200);
    handles().clock.advance(61);
    assert_eq!(status(&get(&app, "/authed", Some(&expiring)).await), 401);
}

#[laravel::test(app = app)]
async fn require_scope_needs_all_scopes_403_otherwise(app: Application) {
    let both = key_with(&app, &["orders:read", "orders:write"]).await;
    let one = key_with(&app, &["orders:read"]).await;
    let none = key_with(&app, &["other"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&both)).await), 200);
    let res = get(&app, "/all", Some(&one)).await;
    assert_eq!(status(&res), 403);
    assert_eq!(res.json(), json!({ "message": "Forbidden." }));
    assert_eq!(status(&get(&app, "/all", Some(&none)).await), 403);
    let more = key_with(&app, &["orders:read", "orders:write", "x"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&more)).await), 200);
}

#[laravel::test(app = app)]
async fn require_any_scope_needs_one_and_empty_list_is_403(app: Application) {
    let one = key_with(&app, &["orders:write"]).await;
    let none = key_with(&app, &["other"]).await;
    let wildcard = key_with(&app, &["*"]).await;
    assert_eq!(status(&get(&app, "/any", Some(&one)).await), 200);
    assert_eq!(status(&get(&app, "/any", Some(&none)).await), 403);
    assert_eq!(status(&get(&app, "/any-empty", Some(&wildcard)).await), 403);
    assert_eq!(status(&get(&app, "/any-empty", Some(&one)).await), 403);
    // PHP parity: an empty `all` list passes for an authenticated key
    assert_eq!(status(&get(&app, "/all-empty", Some(&none)).await), 200);
    // authentication still comes first
    assert_eq!(status(&get(&app, "/any-empty", None).await), 401);
    assert_eq!(status(&get(&app, "/all-empty", None).await), 401);
}

#[laravel::test(app = app)]
async fn wildcard_scope_passes_and_matching_is_exact_and_case_sensitive(app: Application) {
    let wildcard = key_with(&app, &["*"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&wildcard)).await), 200);
    assert_eq!(status(&get(&app, "/any", Some(&wildcard)).await), 200);
    let prefix = key_with(&app, &["orders:read", "orders:writ"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&prefix)).await), 403);
    let upper = key_with(&app, &["ORDERS"]).await;
    assert_eq!(status(&get(&app, "/exact", Some(&upper)).await), 403);
    let longer = key_with(&app, &["orders:read"]).await;
    assert_eq!(status(&get(&app, "/exact", Some(&longer)).await), 403);
    let exact = key_with(&app, &["orders"]).await;
    assert_eq!(status(&get(&app, "/exact", Some(&exact)).await), 200);
}

#[laravel::test(app = app)]
async fn bare_scope_middleware_without_authentication_is_never_a_pass(app: Application) {
    let key = key_with(&app, &["orders:read"]).await;
    assert_eq!(status(&get(&app, "/bare-all", Some(&key)).await), 403);
    assert_eq!(status(&get(&app, "/bare-any", Some(&key)).await), 403);
    assert_eq!(status(&get(&app, "/bare-all", None).await), 403);
}

#[laravel::test(app = app)]
async fn unauthenticated_is_401_before_forbidden(app: Application) {
    assert_eq!(status(&get(&app, "/all", None).await), 401);
    assert_eq!(status(&get(&app, "/any", None).await), 401);
    let none = key_with(&app, &["other"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&none)).await), 403);
}

#[laravel::test(app = envelope_app)]
async fn failure_bodies_follow_the_response_envelope(app: Application) {
    let res = get(&app, "/authed", None).await;
    assert_eq!(status(&res), 401);
    assert_eq!(res.json()["success"], json!(false));
    assert_eq!(res.json()["message"], json!("Unauthenticated."));
    let none = key_with(&app, &["other"]).await;
    let res = get(&app, "/all", Some(&none)).await;
    assert_eq!(status(&res), 403);
    assert_eq!(res.json()["message"], json!("Forbidden."));
}

#[laravel::test(app = app)]
async fn allowed_ips_use_the_real_peer_ip_and_ignore_spoofed_headers(app: Application) {
    let key = key_ctx(&app, |c| c.allowed_ips = Some(vec!["198.51.100.9".into()])).await;
    let ok_peer = app
        .get("/authed")
        .with_ip([198, 51, 100, 9])
        .header("authorization", format!("Bearer {key}"))
        .await;
    assert_eq!(status(&ok_peer), 200);
    // another peer claiming the allowed address in X-Forwarded-For is rejected
    let spoof = app
        .get("/authed")
        .with_ip([203, 0, 113, 7])
        .header("x-forwarded-for", "198.51.100.9")
        .header("authorization", format!("Bearer {key}"))
        .await;
    assert_eq!(status(&spoof), 401);
    // a request with no known peer is never allowed by a list
    let unknown = get(&app, "/authed", Some(&key)).await;
    assert_eq!(status(&unknown), 401);
}

#[laravel::test(app = trusted_app)]
async fn allowed_ips_follow_a_trusted_proxy(app: Application) {
    let key = key_ctx(&app, |c| c.allowed_ips = Some(vec!["192.0.2.50".into()])).await;
    let via_proxy = app
        .get("/authed")
        .with_ip([10, 1, 2, 3])
        .header("x-forwarded-for", "192.0.2.50")
        .header("authorization", format!("Bearer {key}"))
        .await;
    assert_eq!(status(&via_proxy), 200);
    let wrong = app
        .get("/authed")
        .with_ip([10, 1, 2, 3])
        .header("x-forwarded-for", "192.0.2.51")
        .header("authorization", format!("Bearer {key}"))
        .await;
    assert_eq!(status(&wrong), 401);
}

#[laravel::test(app = app)]
async fn jwt_and_api_key_bearers_do_not_cross(app: Application) {
    let key = key_with(&app, &["orders:read"]).await;
    let pair = issue(&app, "1").await;
    // a JWT on an API-key route
    assert_eq!(
        status(&get(&app, "/authed", Some(pair.access_token.expose())).await),
        401
    );
    // an API key on a JWT route
    assert_eq!(status(&get(&app, "/jwt-only", Some(&key)).await), 401);
    assert_eq!(
        status(&get(&app, "/jwt-only", Some(pair.access_token.expose())).await),
        200
    );
}

#[laravel::test(app = app)]
async fn each_authenticated_request_dispatches_api_key_used(app: Application) {
    let key = key_with(&app, &["orders:read"]).await;
    let before = handles()
        .events
        .events()
        .iter()
        .filter(|e| e.name() == "ApiKeyUsed")
        .count();
    for _ in 0..3 {
        assert_eq!(status(&get(&app, "/authed", Some(&key)).await), 200);
    }
    let after = handles()
        .events
        .events()
        .iter()
        .filter(|e| e.name() == "ApiKeyUsed")
        .count();
    assert_eq!(after - before, 3);
}

#[laravel::test(app = app)]
async fn scope_middleware_reuses_the_principal_without_a_second_lookup(app: Application) {
    let key = key_with(&app, &["orders:read", "orders:write"]).await;
    let before = spy().finds.load(Ordering::SeqCst);
    assert_eq!(status(&get(&app, "/all", Some(&key)).await), 200);
    assert_eq!(spy().finds.load(Ordering::SeqCst) - before, 1);
}
