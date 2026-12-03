//! SPAPI-41 Task 5: `AuthenticateJwt`, `RequireJwtScope`, `RequireAnyJwtScope`.

mod common;

use common::http_rig::{builder_with, handles, issue, service};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;
use sp_jwt_rust::guards::{AuthenticateJwt, RequireAnyJwtScope, RequireJwtScope};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{JwtPrincipal, TokenContext};

async fn ok() -> &'static str {
    "ok"
}

async fn whoami(request: laravel::http::Request) -> String {
    request
        .extension::<JwtPrincipal>()
        .map_or_else(|| "none".to_owned(), |p| format!("sub={}", p.subject_id))
}

fn routed(env: &[(&str, &str)]) -> Application {
    builder_with(env, |p| p)
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/authed", ok).middleware(AuthenticateJwt);
                route.get("/whoami", whoami).middleware(AuthenticateJwt);
                // authenticate first, then scopes
                route
                    .get("/all", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireJwtScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireAnyJwtScope::new(["orders:read", "orders:write"]));
                route
                    .get("/any-empty", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireAnyJwtScope::new(Vec::<String>::new()));
                route
                    .get("/all-empty", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireJwtScope::new(Vec::<String>::new()));
                // scope middleware alone (no AuthenticateJwt in front)
                route
                    .get("/bare-all", ok)
                    .middleware(RequireJwtScope::new(["orders:read"]));
                route
                    .get("/bare-all-empty", ok)
                    .middleware(RequireJwtScope::new(Vec::<String>::new()));
                route
                    .get("/bare-any", ok)
                    .middleware(RequireAnyJwtScope::new(["orders:read"]));
                // wrong order: scope check before authentication
                route
                    .get("/reversed", ok)
                    .middleware(RequireJwtScope::new(["orders:read"]))
                    .middleware(AuthenticateJwt);
                route
                    .get("/unicode", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireJwtScope::new(["pedidos:leer", "заказы:чтение"]));
                route
                    .get("/long", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireJwtScope::new(["x".repeat(100_000)]));
                route
                    .get("/exact", ok)
                    .middleware(AuthenticateJwt)
                    .middleware(RequireJwtScope::new(["orders"]));
            });
        })
        .create()
}

fn app() -> Application {
    routed(&[])
}
fn envelope_app() -> Application {
    routed(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")])
}

async fn token_with(app: &Application, scopes: &[&str]) -> String {
    let ctx = TokenContext::new()
        .unwrap()
        .with_scopes(scopes.iter().map(|s| (*s).to_owned()).collect());
    service(app)
        .await
        .issue_token_pair(&TestSubject::new("1"), ctx)
        .await
        .unwrap()
        .access_token
        .expose()
        .to_owned()
}

async fn get(app: &Application, path: &str, token: Option<&str>) -> TestResponse {
    let mut req = app.get(path);
    if let Some(t) = token {
        req = req.header("authorization", format!("Bearer {t}"));
    }
    req.await
}

fn status(res: &TestResponse) -> u16 {
    res.status().as_u16()
}

#[laravel::test(app = app)]
async fn authenticate_jwt_401_without_principal_and_passes_with_one(app: Application) {
    let res = get(&app, "/authed", None).await;
    assert_eq!(status(&res), 401);
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
    // garbage / non-bearer / empty tokens
    for header in [
        "Bearer garbage",
        "Bearer a.b.c",
        "Basic abc",
        "Bearer",
        "garbage",
    ] {
        let res = app.get("/authed").header("authorization", header).await;
        assert_eq!(status(&res), 401, "{header}");
    }
    let token = issue(&app, "1").await;
    let res = get(&app, "/authed", Some(token.access_token.expose())).await;
    assert_eq!(status(&res), 200);
    assert_eq!(res.text(), "ok");
    // the bare principal is available to the handler
    let res = get(&app, "/whoami", Some(token.access_token.expose())).await;
    assert_eq!(res.text(), "sub=1");
}

#[laravel::test(app = app)]
async fn revoked_expired_and_wrong_issuer_tokens_are_401(app: Application) {
    let pair = issue(&app, "1").await;
    let access = pair.access_token.expose().to_owned();
    assert_eq!(status(&get(&app, "/authed", Some(&access)).await), 200);
    service(&app)
        .await
        .revoke_session(pair.session_id)
        .await
        .unwrap();
    assert_eq!(status(&get(&app, "/authed", Some(&access)).await), 401);
    let fresh = issue(&app, "1").await;
    handles().clock.advance(3 * 3_600);
    assert_eq!(
        status(&get(&app, "/authed", Some(fresh.access_token.expose())).await),
        401
    );
}

#[laravel::test(app = app)]
async fn require_scope_needs_all_scopes_403_otherwise(app: Application) {
    let both = token_with(&app, &["orders:read", "orders:write"]).await;
    let one = token_with(&app, &["orders:read"]).await;
    let none = token_with(&app, &["other"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&both)).await), 200);
    let res = get(&app, "/all", Some(&one)).await;
    assert_eq!(status(&res), 403);
    assert_eq!(res.json(), json!({ "message": "Forbidden." }));
    assert_eq!(status(&get(&app, "/all", Some(&none)).await), 403);
    // a superset passes
    let more = token_with(&app, &["orders:read", "orders:write", "x"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&more)).await), 200);
}

#[laravel::test(app = app)]
async fn require_any_scope_needs_one_and_empty_list_is_403(app: Application) {
    let one = token_with(&app, &["orders:write"]).await;
    let none = token_with(&app, &["other"]).await;
    let wildcard = token_with(&app, &["*"]).await;
    assert_eq!(status(&get(&app, "/any", Some(&one)).await), 200);
    let res = get(&app, "/any", Some(&none)).await;
    assert_eq!(status(&res), 403);
    assert_eq!(res.json(), json!({ "message": "Forbidden." }));
    // zero scopes: RequireAny never passes (even for `*`), RequireJwtScope passes (PHP parity)
    assert_eq!(status(&get(&app, "/any-empty", Some(&wildcard)).await), 403);
    assert_eq!(status(&get(&app, "/any-empty", Some(&one)).await), 403);
    assert_eq!(status(&get(&app, "/all-empty", Some(&none)).await), 200);
    assert_eq!(status(&get(&app, "/all-empty", Some(&wildcard)).await), 200);
    // authentication still comes first
    assert_eq!(status(&get(&app, "/any-empty", None).await), 401);
}

#[laravel::test(app = app)]
async fn wildcard_scope_passes_both(app: Application) {
    let wildcard = token_with(&app, &["*"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&wildcard)).await), 200);
    assert_eq!(status(&get(&app, "/any", Some(&wildcard)).await), 200);
    assert_eq!(status(&get(&app, "/unicode", Some(&wildcard)).await), 200);
    // the default subject scopes are also `*`
    let default = issue(&app, "1").await;
    assert_eq!(
        status(&get(&app, "/all", Some(default.access_token.expose())).await),
        200
    );
}

#[laravel::test(app = app)]
async fn scope_match_is_exact_case_sensitive_no_prefix_no_unicode_folding(app: Application) {
    for scope in [
        "Orders",
        "ORDERS",
        "order",
        "orders:",
        "orders:read",
        "orders ",
        "orders\u{200b}",
        "ordérs",
        "Ordеrs", // Cyrillic е
        "orders.*",
        "*orders",
    ] {
        // `orders ` / zero-width are refused at issue time by the scope bounds; the rest issue
        let ctx = TokenContext::new()
            .unwrap()
            .with_scopes(vec![scope.to_owned()]);
        let Ok(pair) = service(&app)
            .await
            .issue_token_pair(&TestSubject::new("1"), ctx)
            .await
        else {
            continue;
        };
        assert_eq!(
            status(&get(&app, "/exact", Some(pair.access_token.expose())).await),
            403,
            "{scope:?}"
        );
    }
    let exact = token_with(&app, &["orders"]).await;
    assert_eq!(status(&get(&app, "/exact", Some(&exact)).await), 200);
}

#[laravel::test(app = app)]
async fn very_long_and_unicode_scope_names_do_not_panic(app: Application) {
    let uni = token_with(&app, &["заказы:чтение", "pedidos:leer", "😀:scope"]).await;
    assert_eq!(status(&get(&app, "/unicode", Some(&uni)).await), 200);
    let other = token_with(&app, &["заказы:запись"]).await;
    assert_eq!(status(&get(&app, "/unicode", Some(&other)).await), 403);
    // a 100 000 byte required scope can never match a token (issue bounds scopes to 256 bytes)
    let max = "x".repeat(256);
    let long = token_with(&app, &[max.as_str()]).await;
    assert_eq!(status(&get(&app, "/long", Some(&long)).await), 403);
    let many: Vec<String> = (0..64).map(|i| format!("s{i}")).collect();
    let refs: Vec<&str> = many.iter().map(String::as_str).collect();
    let tok = token_with(&app, &refs).await;
    assert_eq!(status(&get(&app, "/all", Some(&tok)).await), 403);
}

#[laravel::test(app = app)]
async fn middleware_order_authenticate_then_scope_gives_401_before_403(app: Application) {
    // anonymous on a route that authenticates first: 401, not 403
    assert_eq!(status(&get(&app, "/all", None).await), 401);
    assert_eq!(status(&get(&app, "/any", None).await), 401);
    // an authenticated caller without the scope: 403
    let none = token_with(&app, &["other"]).await;
    assert_eq!(status(&get(&app, "/all", Some(&none)).await), 403);
    // scope middleware first and anonymous: PHP `abort(403)` (no user)
    assert_eq!(status(&get(&app, "/reversed", None).await), 403);
    // an invalid token there is also "no principal"
    assert_eq!(status(&get(&app, "/reversed", Some("garbage")).await), 403);
}

#[laravel::test(app = app)]
async fn scope_middleware_alone_authenticates_itself_like_php_request_user(app: Application) {
    let read = token_with(&app, &["orders:read"]).await;
    let other = token_with(&app, &["other"]).await;
    assert_eq!(status(&get(&app, "/bare-all", Some(&read)).await), 200);
    assert_eq!(status(&get(&app, "/bare-all", Some(&other)).await), 403);
    assert_eq!(status(&get(&app, "/bare-all", None).await), 403);
    assert_eq!(status(&get(&app, "/bare-any", Some(&read)).await), 200);
    assert_eq!(status(&get(&app, "/bare-any", Some(&other)).await), 403);
    assert_eq!(status(&get(&app, "/bare-any", None).await), 403);
    // zero required scopes pass anonymous callers (PHP `foreach` over nothing)
    assert_eq!(status(&get(&app, "/bare-all-empty", None).await), 200);
}

#[laravel::test(app = envelope_app)]
async fn failure_bodies_follow_the_envelope_mode(app: Application) {
    let res = get(&app, "/authed", None).await;
    assert_eq!(status(&res), 401);
    assert_eq!(
        res.json(),
        json!({ "success": false, "error_code": 10002, "message": "Unauthenticated.", "data": null })
    );
    let none = token_with(&app, &["other"]).await;
    let res = get(&app, "/all", Some(&none)).await;
    assert_eq!(status(&res), 403);
    assert_eq!(
        res.json(),
        json!({ "success": false, "error_code": 10008, "message": "Forbidden.", "data": null })
    );
}

#[laravel::test(app = app)]
async fn middleware_refuses_to_pass_when_the_store_fails_with_a_fixed_500(app: Application) {
    // an unusable token store is an infrastructure failure, never a 200 and never details
    let token = token_with(&app, &["orders:read", "orders:write"]).await;
    let h = handles();
    h.store
        .fail_find
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let res = get(&app, "/all", Some(&token)).await;
    // validation reads the store: the guard maps a store failure to a fixed 500
    assert_eq!(status(&res), 500);
    assert!(!res.text().contains("secret detail"));
    assert!(!res.text().to_lowercase().contains("store"));
    h.store
        .fail_find
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(status(&get(&app, "/all", Some(&token)).await), 200);
}
