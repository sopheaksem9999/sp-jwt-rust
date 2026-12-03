//! SPAPI-41 Task 4: `POST /{prefix}/token/revoke`, driven through the app's HTTP test client.

mod common;

use common::http_rig::{
    CSRF, NOW, app_with, cookie_header, handles, is_cleared, issue, service, set_cookies,
};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::json;
use sp_jwt_rust::{SpJwtEvent, TokenPair};

const URL: &str = "/auth/token/revoke";
const REFRESH: &str = "/auth/token/refresh";

fn body_app() -> Application {
    app_with(&[])
}
fn cookie_app() -> Application {
    app_with(&[("SP_JWT_REFRESH_TRANSPORT", "cookie")])
}
fn both_app() -> Application {
    app_with(&[("SP_JWT_REFRESH_TRANSPORT", "both")])
}
fn envelope_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")])
}
fn laravel_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "laravel")])
}

async fn by_bearer(app: &Application, access: &str) -> TestResponse {
    app.post(URL)
        .header("authorization", format!("Bearer {access}"))
        .await
}

async fn by_body(app: &Application, refresh: &str) -> TestResponse {
    app.post(URL)
        .json(json!({ "refresh_token": refresh }))
        .await
}

async fn by_cookie(app: &Application, refresh: &str) -> TestResponse {
    app.post(URL)
        .header("cookie", cookie_header(refresh))
        .header("x-sp-csrf", CSRF)
        .await
}

async fn refresh_works(app: &Application, pair: &TokenPair) -> bool {
    app.post(REFRESH)
        .json(json!({ "refresh_token": pair.refresh_token.expose() }))
        .await
        .status()
        .as_u16()
        == 200
}

async fn access_works(app: &Application, pair: &TokenPair) -> bool {
    service(app)
        .await
        .validate_access_token(pair.access_token.expose())
        .await
        .is_ok()
}

fn unauthenticated(res: &TestResponse) {
    res.assert_unauthorized();
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
}

// --- bearer ----------------------------------------------------------------------------

#[laravel::test(app = body_app)]
async fn bearer_session_is_revoked_and_returns_empty_object_200(app: Application) {
    let pair = issue(&app, "1").await;
    let other_session = issue(&app, "1").await;
    let res = by_bearer(&app, pair.access_token.expose()).await;
    res.assert_ok();
    assert_eq!(res.text(), "{}");
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert!(set_cookies(&res).is_empty());
    // the caller's session is gone, a second session of the same subject is not
    assert!(!access_works(&app, &pair).await);
    assert!(access_works(&app, &other_session).await);
    assert!(handles().events.events().iter().any(
        |e| matches!(e, SpJwtEvent::SessionRevoked { session_id } if *session_id == pair.session_id)
    ));
}

#[laravel::test(app = body_app)]
async fn after_revoke_access_token_and_refresh_token_are_rejected(app: Application) {
    let pair = issue(&app, "1").await;
    by_bearer(&app, pair.access_token.expose())
        .await
        .assert_ok();
    assert!(!access_works(&app, &pair).await);
    assert!(!refresh_works(&app, &pair).await);
    // the revoked access token no longer authenticates a second revoke
    unauthenticated(&by_bearer(&app, pair.access_token.expose()).await);
}

#[laravel::test(app = body_app)]
async fn bearer_wins_over_a_body_token_of_another_session(app: Application) {
    let a = issue(&app, "1").await;
    let b = issue(&app, "1").await;
    by_bearer_with_body(&app, a.access_token.expose(), b.refresh_token.expose())
        .await
        .assert_ok();
    assert!(!access_works(&app, &a).await);
    assert!(access_works(&app, &b).await);
    assert!(refresh_works(&app, &b).await);
}

async fn by_bearer_with_body(app: &Application, access: &str, refresh: &str) -> TestResponse {
    app.post(URL)
        .header("authorization", format!("Bearer {access}"))
        .json(json!({ "refresh_token": refresh }))
        .await
}

#[laravel::test(app = body_app)]
async fn expired_access_token_with_body_refresh_token_still_logs_out(app: Application) {
    let pair = issue(&app, "1").await;
    // access token (15 minutes) expired, refresh token (60 days) alive
    handles().clock.set(NOW + 2 * 3_600);
    assert!(!access_works(&app, &pair).await);
    let res = by_bearer_with_body(
        &app,
        pair.access_token.expose(),
        pair.refresh_token.expose(),
    )
    .await;
    res.assert_ok();
    assert!(!refresh_works(&app, &pair).await);
    // and without any bearer, the body token alone works too
    let pair = issue(&app, "1").await;
    by_body(&app, pair.refresh_token.expose()).await.assert_ok();
    assert!(!refresh_works(&app, &pair).await);
}

#[laravel::test(app = body_app)]
async fn bearer_with_garbage_falls_back_to_the_refresh_token_and_alone_is_401(app: Application) {
    let pair = issue(&app, "1").await;
    for bearer in [
        "garbage",
        "a.b.c",
        "",
        "Bearer",
        "x".repeat(20_000).as_str(),
    ] {
        let res = app
            .post(URL)
            .header("authorization", format!("Bearer {bearer}"))
            .await;
        unauthenticated(&res);
    }
    assert!(access_works(&app, &pair).await);
    let res = by_bearer_with_body(&app, "garbage", pair.refresh_token.expose()).await;
    res.assert_ok();
    assert!(!access_works(&app, &pair).await);
}

// --- body / no credentials -------------------------------------------------------------

#[laravel::test(app = body_app)]
async fn wrong_secret_refresh_token_is_401_and_revokes_nothing(app: Application) {
    let pair = issue(&app, "1").await;
    let id = pair
        .refresh_token
        .expose()
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    for token in [
        format!("{id}.{}", "0".repeat(64)),
        format!("{id}.{}", "f".repeat(64)),
        id.clone(),
        "garbage".to_owned(),
        "00000000-0000-0000-0000-000000000000.".to_owned() + &"a".repeat(64),
    ] {
        unauthenticated(&by_body(&app, &token).await);
    }
    assert!(access_works(&app, &pair).await);
    assert!(refresh_works(&app, &pair).await);
}

#[laravel::test(app = body_app)]
async fn no_bearer_no_token_is_401(app: Application) {
    let res = app.post(URL).await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    // body-mode revoke has no validation: a missing, empty or non-string token is a plain 401
    for body in [
        json!({}),
        json!({ "refresh_token": "" }),
        json!({ "refresh_token": 12 }),
        json!({ "refresh_token": null }),
        json!([1]),
    ] {
        unauthenticated(&app.post(URL).json(&body).await);
    }
}

#[laravel::test(app = body_app)]
async fn malformed_and_oversize_input_never_500(app: Application) {
    let pair = issue(&app, "1").await;
    // invalid JSON next to a good bearer: the bearer decides
    let res = app
        .post(URL)
        .header(
            "authorization",
            format!("Bearer {}", pair.access_token.expose()),
        )
        .header("content-type", "application/json")
        .body(b"{not json".to_vec())
        .await;
    res.assert_ok();
    // invalid JSON alone is a plain 401
    let res = app
        .post(URL)
        .header("content-type", "application/json")
        .body(b"{not json".to_vec())
        .await;
    unauthenticated(&res);
    // 413
    let huge = json!({ "refresh_token": "a".repeat(1 << 20) }).to_string();
    let res = app
        .post(URL)
        .header("content-type", "application/json")
        .body(huge.into_bytes())
        .await;
    assert_eq!(res.status().as_u16(), 413);
    // odd token text
    for token in ["\u{0}", "ünï", "💥", "a.b.c", "../../x"] {
        assert_eq!(
            by_body(&app, token).await.status().as_u16(),
            401,
            "{token:?}"
        );
    }
}

#[laravel::test(app = body_app)]
async fn body_mode_ignores_the_refresh_cookie(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    assert!(refresh_works(&app, &pair).await);
}

// --- cookie ----------------------------------------------------------------------------

#[laravel::test(app = cookie_app)]
async fn cookie_refresh_revoke_requires_csrf_403_on_mismatch(app: Application) {
    let pair = issue(&app, "1").await;
    let token = pair.refresh_token.expose().to_owned();
    for (cookie, header) in [
        (format!("sp_refresh_token={token}; sp_csrf={CSRF}"), None),
        (format!("sp_refresh_token={token}"), Some(CSRF)),
        (
            format!("sp_refresh_token={token}; sp_csrf={CSRF}"),
            Some("csrf-value-0123456780"),
        ),
        (format!("sp_refresh_token={token}; sp_csrf="), Some("")),
        (
            format!("sp_refresh_token={token}; sp_csrf={CSRF}; sp_csrf={CSRF}"),
            Some(CSRF),
        ),
    ] {
        let mut req = app.post(URL).header("cookie", cookie.as_str());
        if let Some(h) = header {
            req = req.header("x-sp-csrf", h);
        }
        let res = req.await;
        assert_eq!(res.status().as_u16(), 403, "{cookie} / {header:?}");
        assert_eq!(res.json(), json!({ "message": "CSRF token mismatch." }));
        assert!(set_cookies(&res).is_empty());
    }
    // nothing was revoked, and with a matching header it is
    assert!(access_works(&app, &pair).await);
    let res = by_cookie(&app, &token).await;
    res.assert_ok();
    assert_eq!(res.text(), "{}");
    assert!(!access_works(&app, &pair).await);
    let cleared = set_cookies(&res);
    assert_eq!(cleared.len(), 2);
    assert!(cleared.iter().all(|l| is_cleared(l)));
}

#[laravel::test(app = cookie_app)]
async fn already_revoked_refresh_token_in_cookie_mode_is_200_idempotent_and_clears_cookies(
    app: Application,
) {
    let pair = issue(&app, "1").await;
    by_cookie(&app, pair.refresh_token.expose())
        .await
        .assert_ok();
    // PHP `revokeSessionByRefreshToken` verifies the secret only: a second logout is 200
    let res = by_cookie(&app, pair.refresh_token.expose()).await;
    res.assert_ok();
    assert_eq!(set_cookies(&res).len(), 2);
    assert!(set_cookies(&res).iter().all(|l| is_cleared(l)));
}

#[laravel::test(app = cookie_app)]
async fn unknown_or_wrong_secret_cookie_token_is_401_but_still_clears_cookies(app: Application) {
    let pair = issue(&app, "1").await;
    let id = pair
        .refresh_token
        .expose()
        .split('.')
        .next()
        .unwrap()
        .to_owned();
    for token in [
        format!("{id}.{}", "0".repeat(64)),
        "garbage".to_owned(),
        "00000000-0000-0000-0000-000000000000.".to_owned() + &"a".repeat(64),
    ] {
        let res = by_cookie(&app, &token).await;
        unauthenticated(&res);
        let lines = set_cookies(&res);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines.iter().all(|l| is_cleared(l)));
    }
    // nothing was revoked
    assert!(access_works(&app, &pair).await);
}

#[laravel::test(app = cookie_app)]
async fn revoke_in_cookie_mode_ignores_body_token(app: Application) {
    let pair = issue(&app, "1").await;
    // body token only, no cookie: 401 and nothing happens
    let res = by_body(&app, pair.refresh_token.expose()).await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    assert!(access_works(&app, &pair).await);
    // a cookie token plus a body token of another session: only the cookie's session dies
    let other = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .json(json!({ "refresh_token": other.refresh_token.expose() }))
        .await;
    res.assert_ok();
    assert!(!access_works(&app, &pair).await);
    assert!(access_works(&app, &other).await);
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_bearer_revoke_also_clears_the_cookies_the_request_carried(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header(
            "authorization",
            format!("Bearer {}", pair.access_token.expose()),
        )
        .header("cookie", cookie_header("whatever"))
        .await;
    res.assert_ok();
    assert_eq!(set_cookies(&res).len(), 2);
    // a bearer-only request that carried no refresh cookie sets none
    let pair = issue(&app, "1").await;
    let res = by_bearer(&app, pair.access_token.expose()).await;
    res.assert_ok();
    assert!(set_cookies(&res).is_empty());
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_no_credentials_is_401_without_cookie_changes(app: Application) {
    let res = app.post(URL).await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
}

#[laravel::test(app = both_app)]
async fn both_mode_body_token_wins_without_csrf_and_still_clears_a_carried_cookie(
    app: Application,
) {
    let body_pair = issue(&app, "1").await;
    let cookie_pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(cookie_pair.refresh_token.expose()))
        .json(json!({ "refresh_token": body_pair.refresh_token.expose() }))
        .await;
    res.assert_ok();
    assert!(!access_works(&app, &body_pair).await);
    // the cookie's own session was not the one revoked (PHP parity), but the browser drops it
    assert!(access_works(&app, &cookie_pair).await);
    assert_eq!(set_cookies(&res).len(), 2);
    // cookie only needs CSRF in both mode
    let res = app
        .post(URL)
        .header("cookie", cookie_header(cookie_pair.refresh_token.expose()))
        .await;
    assert_eq!(res.status().as_u16(), 403);
}

// --- envelopes and routing -------------------------------------------------------------

#[laravel::test(app = envelope_app)]
async fn sp_laravel_api_envelope_wraps_empty_success_payload(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_bearer(&app, pair.access_token.expose()).await;
    res.assert_ok();
    // PHP wraps an empty PHP array, which encodes as `[]`
    assert_eq!(
        res.json(),
        json!({ "success": true, "error_code": 0, "data": [] })
    );
    let res = app.post(URL).await;
    res.assert_unauthorized();
    assert_eq!(
        res.json(),
        json!({ "success": false, "error_code": 10002, "message": "Unauthenticated.", "data": null })
    );
}

#[laravel::test(app = laravel_app)]
async fn laravel_envelope_wraps_in_data(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_bearer(&app, pair.access_token.expose()).await;
    res.assert_ok();
    assert_eq!(res.json(), json!({ "data": [] }));
}

#[laravel::test(app = body_app)]
async fn get_method_405(app: Application) {
    assert_eq!(app.get(URL).await.status().as_u16(), 405);
}

#[laravel::test(app = body_app)]
async fn revoke_of_one_subject_never_touches_another(app: Application) {
    let mine = issue(&app, "1").await;
    let theirs = issue(&app, "2").await;
    by_bearer(&app, mine.access_token.expose())
        .await
        .assert_ok();
    assert!(access_works(&app, &theirs).await);
    assert!(refresh_works(&app, &theirs).await);
}

#[laravel::test(app = body_app)]
async fn logged_out_refresh_token_is_401_on_refresh_over_http(app: Application) {
    let pair = issue(&app, "1").await;
    let other = issue(&app, "1").await;
    app.post(URL)
        .json(json!({ "refresh_token": pair.refresh_token.expose() }))
        .await
        .assert_ok();
    let res = app
        .post("/auth/token/refresh")
        .json(json!({ "refresh_token": pair.refresh_token.expose() }))
        .await;
    assert_eq!(res.status().as_u16(), 401);
    // an unrelated session is untouched
    app.post("/auth/token/refresh")
        .json(json!({ "refresh_token": other.refresh_token.expose() }))
        .await
        .assert_ok();
}
