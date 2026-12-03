//! SPAPI-41 Task 3: `POST /{prefix}/token/refresh`, driven through the app's HTTP test client.

mod common;

use std::sync::Arc;

use common::http_rig::{
    CSRF, NOW, app_with, builder_with, cookie_header, cookie_named, cookie_value, handles,
    is_cleared, issue, service, set_cookies,
};
use laravel::http::{IntoResponse, Request};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::{SpJwtEvent, TokenPair};

const URL: &str = "/auth/token/refresh";

fn body_app() -> Application {
    app_with(&[])
}
fn cookie_app() -> Application {
    app_with(&[("SP_JWT_REFRESH_TRANSPORT", "cookie")])
}
fn cookie_nocsrf_app() -> Application {
    app_with(&[
        ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
        ("SP_JWT_REFRESH_CSRF_ENABLED", "false"),
    ])
}
fn both_app() -> Application {
    app_with(&[("SP_JWT_REFRESH_TRANSPORT", "both")])
}
fn envelope_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")])
}
fn laravel_envelope_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "laravel")])
}
fn disabled_app() -> Application {
    // endpoints are off by default: do not turn them on
    sp_jwt_rust::testing::test_app()
}
fn prefix_app() -> Application {
    app_with(&[
        ("SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX", "/api/v1/"),
        ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
    ])
}
fn bogus_transport_app() -> Application {
    app_with(&[("SP_JWT_REFRESH_TRANSPORT", "bogus")])
}
fn revoke_user_app() -> Application {
    app_with(&[("SP_JWT_REUSE_DETECTION", "revoke_user")])
}

async fn ip_handler(request: Request) -> impl IntoResponse {
    sp_jwt_rust::http::client_ip(&request).map_or_else(|| "none".to_owned(), |ip| ip.to_string())
}

fn ip_app() -> Application {
    builder_with(&[], |p| p)
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/ip", ip_handler);
            });
        })
        .create()
}
fn trusted_ip_app() -> Application {
    builder_with(&[], |p| p)
        .with_middleware(|middleware, _| {
            middleware.trust_proxies(["10.0.0.0/8"]);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/ip", ip_handler);
            });
        })
        .create()
}

async fn by_body(app: &Application, token: &str) -> TestResponse {
    app.post(URL).json(json!({ "refresh_token": token })).await
}

async fn by_cookie(app: &Application, token: &str) -> TestResponse {
    app.post(URL)
        .header("cookie", cookie_header(token))
        .header("x-sp-csrf", CSRF)
        .await
}

fn refresh_of(pair: &TokenPair) -> String {
    pair.refresh_token.expose().to_owned()
}

fn unauthenticated(res: &TestResponse) {
    res.assert_unauthorized();
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
}

fn csrf_mismatch(res: &TestResponse) {
    assert_eq!(res.status().as_u16(), 403);
    assert_eq!(res.json(), json!({ "message": "CSRF token mismatch." }));
    // a CSRF failure must not touch the cookies
    assert!(set_cookies(res).is_empty());
}

// --- body transport --------------------------------------------------------------------

#[laravel::test(app = body_app)]
async fn body_mode_success_returns_pair_with_refresh_token_and_no_set_cookie(app: Application) {
    let first = issue(&app, "1").await;
    let res = by_body(&app, first.refresh_token.expose()).await;
    res.assert_ok();
    let body = res.json();
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["expires_in"], 900);
    let access = body["access_token"].as_str().unwrap();
    let refresh = body["refresh_token"].as_str().unwrap();
    assert_ne!(refresh, first.refresh_token.expose());
    assert_ne!(access, first.access_token.expose());
    assert!(set_cookies(&res).is_empty());
    assert!(res.header("x-sp-csrf").is_none());
    assert_eq!(res.header("cache-control"), Some("no-store"));
    // the new access token works, the old refresh token is consumed
    assert!(
        service(&app)
            .await
            .validate_access_token(access)
            .await
            .is_ok()
    );
    // and the new one rotates again
    by_body(&app, refresh).await.assert_ok();
    unauthenticated(&by_body(&app, first.refresh_token.expose()).await);
}

#[laravel::test(app = body_app)]
async fn body_mode_missing_or_empty_refresh_token_is_422_with_errors_map(app: Application) {
    let required = json!({
        "message": "The refresh token field is required.",
        "errors": { "refresh_token": ["The refresh token field is required."] },
    });
    for body in [
        json!({}),
        json!({ "refresh_token": "" }),
        json!({ "refresh_token": "   " }),
        json!({ "refresh_token": null }),
        json!({ "other": "x" }),
        json!([1, 2]),
        json!("a string"),
    ] {
        let res = app.post(URL).json(&body).await;
        assert_eq!(res.status().as_u16(), 422, "{body}");
        assert_eq!(res.json(), required, "{body}");
    }
    // no body at all
    let res = app.post(URL).await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(res.json(), required);
    // wrong types
    for body in [
        json!({ "refresh_token": 123 }),
        json!({ "refresh_token": true }),
        json!({ "refresh_token": ["a"] }),
        json!({ "refresh_token": { "a": 1 } }),
    ] {
        let res = app.post(URL).json(&body).await;
        assert_eq!(res.status().as_u16(), 422, "{body}");
        assert_eq!(
            res.json()["errors"]["refresh_token"][0],
            "The refresh token field must be a string.",
            "{body}"
        );
    }
}

#[laravel::test(app = body_app)]
async fn body_mode_ignores_a_valid_refresh_cookie(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(set_cookies(&res).is_empty());
    // the token was not consumed
    by_body(&app, pair.refresh_token.expose()).await.assert_ok();
    // a body token wins over a (stale) cookie in body mode
    let other = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header("garbage"))
        .json(json!({ "refresh_token": other.refresh_token.expose() }))
        .await;
    res.assert_ok();
}

#[laravel::test(app = body_app)]
async fn unknown_transport_value_behaves_as_body(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_body(&app, pair.refresh_token.expose()).await;
    res.assert_ok();
    assert!(res.json().get("refresh_token").is_some());
    assert!(set_cookies(&res).is_empty());
}

#[laravel::test(app = bogus_transport_app)]
async fn bogus_transport_config_value_is_body_mode(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_body(&app, pair.refresh_token.expose()).await;
    res.assert_ok();
    assert!(res.json().get("refresh_token").is_some());
    assert!(set_cookies(&res).is_empty());
    // a cookie-only request is not accepted
    let pair = issue(&app, "1").await;
    assert_eq!(
        by_cookie(&app, pair.refresh_token.expose())
            .await
            .status()
            .as_u16(),
        422
    );
}

// --- cookie transport ------------------------------------------------------------------

#[laravel::test(app = cookie_app)]
async fn cookie_mode_success_sets_refresh_and_csrf_cookies_and_omits_refresh_token_from_body(
    app: Application,
) {
    let first = issue(&app, "1").await;
    let res = by_cookie(&app, first.refresh_token.expose()).await;
    res.assert_ok();
    let body = res.json();
    assert!(body.get("refresh_token").is_none());
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["access_token"].as_str().is_some());

    let refresh = cookie_named(&res, "sp_refresh_token").expect("refresh cookie");
    let csrf = cookie_named(&res, "sp_csrf").expect("csrf cookie");
    let new_token = cookie_value(&refresh);
    assert_ne!(new_token, first.refresh_token.expose());
    assert!(
        !res.text().contains(&new_token),
        "the token must not be in the body"
    );
    for flag in ["HttpOnly", "Secure", "SameSite=Strict", "Path=/auth/token"] {
        assert!(refresh.contains(flag), "{refresh}");
    }
    assert!(!refresh.contains("Domain="), "{refresh}");
    assert!(csrf.contains("Path=/") && !csrf.contains("Path=/auth"));
    assert!(!csrf.contains("HttpOnly"));
    // the CSRF response header equals the cookie
    assert_eq!(res.header("x-sp-csrf").unwrap(), cookie_value(&csrf));
    assert_eq!(cookie_value(&csrf).len(), 64);
    // the cookie value is a working refresh token
    by_cookie(&app, &new_token).await.assert_ok();
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_ignores_body_refresh_token_and_never_echoes_it(app: Application) {
    let body_token = issue(&app, "1").await;
    let cookie_token = issue(&app, "1").await;
    // body token only: nothing from the cookie => 401, body token untouched
    let res = app
        .post(URL)
        .json(json!({ "refresh_token": body_token.refresh_token.expose() }))
        .await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    // both present: the cookie is rotated, the body token is neither consumed nor echoed
    let res = app
        .post(URL)
        .header("cookie", cookie_header(cookie_token.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .json(json!({ "refresh_token": body_token.refresh_token.expose() }))
        .await;
    res.assert_ok();
    assert!(!res.text().contains(body_token.refresh_token.expose()));
    assert!(
        set_cookies(&res)
            .iter()
            .all(|l| !l.contains(body_token.refresh_token.expose()))
    );
    assert!(res.json().get("refresh_token").is_none());
    // the cookie token was consumed (replay fails), the body token still works as a cookie
    assert_eq!(
        by_cookie(&app, cookie_token.refresh_token.expose())
            .await
            .status()
            .as_u16(),
        401
    );
    by_cookie(&app, body_token.refresh_token.expose())
        .await
        .assert_ok();
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_without_csrf_header_is_403_csrf_token_mismatch_and_token_not_rotated(
    app: Application,
) {
    let pair = issue(&app, "1").await;
    let token = pair.refresh_token.expose();
    let res = app.post(URL).header("cookie", cookie_header(token)).await;
    csrf_mismatch(&res);
    // the same token with the header still works: rotation did not happen
    by_cookie(&app, token).await.assert_ok();
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_csrf_mismatch_403_and_disabled_csrf_allows(app: Application) {
    let pair = issue(&app, "1").await;
    let token = pair.refresh_token.expose().to_owned();
    let with_cookie = |extra: &str| format!("sp_refresh_token={token}; {extra}");

    // header missing / cookie missing / header != cookie / equal but empty / different length
    // / duplicate csrf cookies / header repeated
    let cases: Vec<(String, Option<&str>)> = vec![
        (with_cookie(&format!("sp_csrf={CSRF}")), None),
        (format!("sp_refresh_token={token}"), Some(CSRF)),
        (
            with_cookie(&format!("sp_csrf={CSRF}")),
            Some("csrf-value-0123456780"),
        ),
        (with_cookie("sp_csrf="), Some("")),
        (with_cookie(&format!("sp_csrf={CSRF}")), Some("csrf-value")),
        (
            with_cookie(&format!("sp_csrf={CSRF}")),
            Some("csrf-value-0123456789-longer"),
        ),
        (
            with_cookie(&format!("sp_csrf={CSRF}; sp_csrf={CSRF}")),
            Some(CSRF),
        ),
        (
            with_cookie(&format!("sp_csrf={CSRF}")),
            Some("CSRF-VALUE-0123456789"),
        ),
    ];
    for (cookie, header) in cases {
        let mut req = app.post(URL).header("cookie", cookie.as_str());
        if let Some(h) = header {
            req = req.header("x-sp-csrf", h);
        }
        let res = req.await;
        assert_eq!(res.status().as_u16(), 403, "{cookie} / {header:?}");
        assert_eq!(res.json(), json!({ "message": "CSRF token mismatch." }));
    }
    // none of the failures consumed the token
    by_cookie(&app, &token).await.assert_ok();
}

#[laravel::test(app = cookie_nocsrf_app)]
async fn csrf_disabled_needs_no_header_and_sets_no_csrf_cookie(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header(
            "cookie",
            format!("sp_refresh_token={}", pair.refresh_token.expose()),
        )
        .await;
    res.assert_ok();
    assert!(cookie_named(&res, "sp_refresh_token").is_some());
    assert!(cookie_named(&res, "sp_csrf").is_none());
    assert!(res.header("x-sp-csrf").is_none());
}

#[laravel::test(app = cookie_app)]
async fn cookie_mode_no_cookie_is_401_message_unauthenticated(app: Application) {
    let res = app.post(URL).await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    // an empty or duplicated refresh cookie is "no cookie" as well
    for cookie in [
        "sp_refresh_token=".to_owned(),
        "sp_refresh_token=a; sp_refresh_token=b".to_owned(),
        format!("sp_refresh_token={}", "a".repeat(600)),
    ] {
        let res = app
            .post(URL)
            .header("cookie", format!("{cookie}; sp_csrf={CSRF}"))
            .header("x-sp-csrf", CSRF)
            .await;
        unauthenticated(&res);
    }
}

#[laravel::test(app = cookie_app)]
async fn duplicate_refresh_cookie_never_picks_one(app: Application) {
    let a = issue(&app, "1").await;
    let b = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header(
            "cookie",
            format!(
                "sp_refresh_token={}; sp_refresh_token={}; sp_csrf={CSRF}",
                a.refresh_token.expose(),
                b.refresh_token.expose()
            ),
        )
        .header("x-sp-csrf", CSRF)
        .await;
    unauthenticated(&res);
    // neither was consumed
    by_cookie(&app, a.refresh_token.expose()).await.assert_ok();
    by_cookie(&app, b.refresh_token.expose()).await.assert_ok();
}

#[laravel::test(app = cookie_app)]
async fn invalid_token_in_cookie_mode_401_and_clears_both_cookies(app: Application) {
    for token in [
        "garbage".to_owned(),
        "00000000-0000-0000-0000-000000000000.".to_owned() + &"0".repeat(64),
    ] {
        let res = by_cookie(&app, &token).await;
        unauthenticated(&res);
        let lines = set_cookies(&res);
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(is_cleared(&cookie_named(&res, "sp_refresh_token").unwrap()));
        assert!(is_cleared(&cookie_named(&res, "sp_csrf").unwrap()));
        assert!(
            cookie_named(&res, "sp_refresh_token")
                .unwrap()
                .contains("Path=/auth/token")
        );
        assert!(cookie_named(&res, "sp_csrf").unwrap().contains("Path=/;"));
    }
}

// --- both transport --------------------------------------------------------------------

#[laravel::test(app = both_app)]
async fn both_mode_body_wins_without_csrf_and_cookie_present_is_not_rotated(app: Application) {
    let body_pair = issue(&app, "1").await;
    let cookie_pair = issue(&app, "1").await;
    // no CSRF header, and a cookie that is not even a valid token: the body path does not care
    let res = app
        .post(URL)
        .header("cookie", cookie_header(cookie_pair.refresh_token.expose()))
        .json(json!({ "refresh_token": body_pair.refresh_token.expose() }))
        .await;
    res.assert_ok();
    // the body token was rotated...
    unauthenticated(&by_body(&app, body_pair.refresh_token.expose()).await);
    // ...the request's cookie token was not consumed
    let still = by_cookie(&app, cookie_pair.refresh_token.expose()).await;
    still.assert_ok();
}

#[laravel::test(app = both_app)]
async fn both_mode_cookie_only_requires_csrf_and_returns_refresh_token_in_body_and_cookie(
    app: Application,
) {
    let pair = issue(&app, "1").await;
    let token = pair.refresh_token.expose();
    let res = app.post(URL).header("cookie", cookie_header(token)).await;
    csrf_mismatch(&res);
    let res = by_cookie(&app, token).await;
    res.assert_ok();
    let body_token = res.json()["refresh_token"].as_str().unwrap().to_owned();
    let cookie_token = cookie_value(&cookie_named(&res, "sp_refresh_token").unwrap());
    assert_eq!(body_token, cookie_token);
    assert!(cookie_named(&res, "sp_csrf").is_some());
}

#[laravel::test(app = both_app)]
async fn both_mode_empty_body_token_falls_back_to_the_cookie(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .json(json!({ "refresh_token": "" }))
        .await;
    res.assert_ok();
    // a non-string body value is not a token either
    let pair = issue(&app, "1").await;
    let res = app
        .post(URL)
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .json(json!({ "refresh_token": 5 }))
        .await;
    res.assert_ok();
}

#[laravel::test(app = both_app)]
async fn both_mode_body_failure_never_sets_or_clears_cookies(app: Application) {
    let res = app
        .post(URL)
        .header("cookie", cookie_header("whatever"))
        .json(json!({ "refresh_token": "invalid-token" }))
        .await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
    // while a failed cookie-borne refresh clears them
    let res = by_cookie(&app, "invalid-token").await;
    unauthenticated(&res);
    assert_eq!(set_cookies(&res).len(), 2);
}

#[laravel::test(app = body_app)]
async fn body_mode_failure_never_sets_cookies(app: Application) {
    let res = by_body(&app, "invalid-token").await;
    unauthenticated(&res);
    assert!(set_cookies(&res).is_empty());
}

// --- replay and concurrency ------------------------------------------------------------

#[laravel::test(app = body_app)]
async fn replay_of_rotated_token_401_revokes_session_and_new_access_token_then_fails(
    app: Application,
) {
    let first = issue(&app, "1").await;
    let rotated = by_body(&app, first.refresh_token.expose()).await.json();
    let new_access = rotated["access_token"].as_str().unwrap().to_owned();
    let new_refresh = rotated["refresh_token"].as_str().unwrap().to_owned();
    let tokens = service(&app).await;
    assert!(tokens.validate_access_token(&new_access).await.is_ok());

    // replay of the consumed token: 401, and the whole session dies
    unauthenticated(&by_body(&app, first.refresh_token.expose()).await);
    assert!(tokens.validate_access_token(&new_access).await.is_err());
    unauthenticated(&by_body(&app, &new_refresh).await);
    let events = handles().events.events();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, SpJwtEvent::RefreshTokenReuseDetected { .. }))
    );
}

#[laravel::test(app = cookie_app)]
async fn replay_in_cookie_mode_401_clears_cookies_and_revokes_the_session(app: Application) {
    let first = issue(&app, "1").await;
    let res = by_cookie(&app, first.refresh_token.expose()).await;
    res.assert_ok();
    let new_access = res.json()["access_token"].as_str().unwrap().to_owned();
    let new_cookie = cookie_value(&cookie_named(&res, "sp_refresh_token").unwrap());
    let replay = by_cookie(&app, first.refresh_token.expose()).await;
    unauthenticated(&replay);
    assert!(is_cleared(
        &cookie_named(&replay, "sp_refresh_token").unwrap()
    ));
    assert!(
        service(&app)
            .await
            .validate_access_token(&new_access)
            .await
            .is_err()
    );
    unauthenticated(&by_cookie(&app, &new_cookie).await);
}

#[laravel::test(app = revoke_user_app)]
async fn replay_with_revoke_user_policy_kills_the_other_sessions_too(app: Application) {
    let victim_other_session = issue(&app, "1").await;
    let stranger = issue(&app, "2").await;
    let first = issue(&app, "1").await;
    by_body(&app, first.refresh_token.expose())
        .await
        .assert_ok();
    unauthenticated(&by_body(&app, first.refresh_token.expose()).await);
    unauthenticated(&by_body(&app, victim_other_session.refresh_token.expose()).await);
    // another subject is untouched
    by_body(&app, stranger.refresh_token.expose())
        .await
        .assert_ok();
}

#[laravel::test(app = body_app)]
async fn fifty_concurrent_refreshes_exactly_one_200(app: Application) {
    let pair = issue(&app, "1").await;
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles_ = Vec::new();
    for _ in 0..50 {
        let app = app.clone();
        let barrier = barrier.clone();
        let token = refresh_of(&pair);
        handles_.push(laravel::task::spawn(async move {
            barrier.wait().await;
            let res = by_body(&app, &token).await;
            (res.status().as_u16(), res.json())
        }));
    }
    let mut ok = Vec::new();
    let mut denied = 0;
    for h in handles_ {
        let (status, body) = h.await.unwrap();
        match status {
            200 => ok.push(body),
            401 => {
                assert_eq!(body, json!({ "message": "Unauthenticated." }));
                denied += 1;
            }
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!((ok.len(), denied), (1, 49));
    // the reuse policy then revoked the session: the winner's tokens are gone as well
    let winner = &ok[0];
    let tokens = service(&app).await;
    assert!(
        tokens
            .validate_access_token(winner["access_token"].as_str().unwrap())
            .await
            .is_err(),
        "reuse detection (revoke_session) kills the winner's session"
    );
}

#[laravel::test(app = cookie_app)]
async fn fifty_concurrent_cookie_refreshes_exactly_one_valid_cookie(app: Application) {
    let pair = issue(&app, "1").await;
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles_ = Vec::new();
    for _ in 0..50 {
        let app = app.clone();
        let barrier = barrier.clone();
        let token = refresh_of(&pair);
        handles_.push(laravel::task::spawn(async move {
            barrier.wait().await;
            let res = by_cookie(&app, &token).await;
            (
                res.status().as_u16(),
                cookie_named(&res, "sp_refresh_token"),
            )
        }));
    }
    let (mut ok, mut denied, mut set_by_winner, mut cleared_by_losers) = (0, 0, 0, 0);
    for h in handles_ {
        let (status, cookie) = h.await.unwrap();
        match status {
            200 => {
                ok += 1;
                set_by_winner += usize::from(cookie.as_deref().is_some_and(|c| !is_cleared(c)));
            }
            401 => {
                denied += 1;
                cleared_by_losers += usize::from(cookie.as_deref().is_some_and(is_cleared));
            }
            other => panic!("unexpected status {other}"),
        }
    }
    assert_eq!(
        (ok, denied, set_by_winner, cleared_by_losers),
        (1, 49, 1, 49)
    );
}

// --- envelopes -------------------------------------------------------------------------

#[laravel::test(app = envelope_app)]
async fn envelope_sp_laravel_api_wraps_success_and_failure_is_401_with_10002(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_body(&app, pair.refresh_token.expose()).await;
    res.assert_ok();
    let body = res.json();
    assert_eq!(body["success"], true);
    assert_eq!(body["error_code"], 0);
    assert_eq!(body["data"]["token_type"], "Bearer");
    assert!(body["data"]["refresh_token"].is_string());

    let res = by_body(&app, "invalid-token").await;
    res.assert_unauthorized();
    assert_eq!(
        res.json(),
        json!({ "success": false, "error_code": 10002, "message": "Unauthenticated.", "data": null })
    );
    // the 422 stays Laravel-validation shaped (as PHP)
    let res = app.post(URL).json(json!({})).await;
    assert_eq!(res.status().as_u16(), 422);
    assert!(res.json()["errors"]["refresh_token"].is_array());
}

#[laravel::test(app = laravel_envelope_app)]
async fn envelope_laravel_wraps_success_in_data(app: Application) {
    let pair = issue(&app, "1").await;
    let res = by_body(&app, pair.refresh_token.expose()).await;
    res.assert_ok();
    let body = res.json();
    assert_eq!(body["data"]["token_type"], "Bearer");
    assert!(body.get("access_token").is_none());
    unauthenticated(&by_body(&app, "invalid-token").await);
}

// --- malformed and huge input ----------------------------------------------------------

#[laravel::test(app = body_app)]
async fn non_json_body_and_wrong_types_are_422_not_500_and_oversize_body_413(app: Application) {
    let pair = issue(&app, "1").await;
    let token = pair.refresh_token.expose().to_owned();
    // invalid JSON under a JSON content type
    for raw in [
        "not json at all",
        "{",
        "{\"refresh_token\":",
        "\u{0}\u{1}\u{2}",
    ] {
        let res = app
            .post(URL)
            .header("content-type", "application/json")
            .body(raw.as_bytes().to_vec())
            .await;
        assert_eq!(res.status().as_u16(), 422, "{raw:?}");
    }
    // a valid JSON body without a content type is not read (Laravel reads no input either)
    let res = app
        .post(URL)
        .body(json!({ "refresh_token": token }).to_string().into_bytes())
        .await;
    assert_eq!(res.status().as_u16(), 422);
    // the token is still unused
    by_body(&app, &token).await.assert_ok();

    // 1 MiB and just over 16 KiB: 413; the limit is applied before any parsing
    for size in [1 << 20, 16 * 1024 + 1] {
        let huge = json!({ "refresh_token": "a".repeat(size) }).to_string();
        let res = app
            .post(URL)
            .header("content-type", "application/json")
            .body(huge.into_bytes())
            .await;
        assert_eq!(res.status().as_u16(), 413, "size {size}");
    }
    // a refresh token that is huge but within the body limit is a plain 401
    let res = by_body(&app, &"a".repeat(8 * 1024)).await;
    unauthenticated(&res);
}

#[laravel::test(app = body_app)]
async fn refresh_token_with_nul_unicode_or_odd_shape_is_401_never_500(app: Application) {
    for token in [
        "\u{0}",
        "abc\u{0}def",
        "ünïcödé-token",
        "💥.💥",
        "../../etc/passwd",
        "'; DROP TABLE sp_jwt_refresh_tokens; --",
        "00000000-0000-0000-0000-000000000000.zz",
        "a.b.c",
    ] {
        let res = by_body(&app, token).await;
        assert_eq!(res.status().as_u16(), 401, "{token:?}");
        assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
    }
}

#[laravel::test(app = body_app)]
async fn token_in_the_query_string_is_not_read(app: Application) {
    let pair = issue(&app, "1").await;
    let res = app
        .post(format!(
            "{URL}?refresh_token={}",
            pair.refresh_token.expose()
        ))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    by_body(&app, pair.refresh_token.expose()).await.assert_ok();
}

#[laravel::test(app = body_app)]
async fn expired_refresh_token_is_401(app: Application) {
    let pair = issue(&app, "1").await;
    handles().clock.set(NOW + 61 * 86_400);
    unauthenticated(&by_body(&app, pair.refresh_token.expose()).await);
}

#[laravel::test(app = body_app)]
async fn deleted_subject_is_401(app: Application) {
    let pair = issue(&app, "1").await;
    handles().resolver.remove("user", "1");
    unauthenticated(&by_body(&app, pair.refresh_token.expose()).await);
}

// --- routing ---------------------------------------------------------------------------

#[laravel::test(app = disabled_app)]
async fn routes_absent_when_endpoints_disabled_404(app: Application) {
    app.post(URL).await.assert_not_found();
    app.post("/auth/token/revoke").await.assert_not_found();
}

#[laravel::test(app = prefix_app)]
async fn prefix_is_honored_and_cookie_path_follows_it(app: Application) {
    app.post(URL).await.assert_not_found();
    let pair = issue(&app, "1").await;
    let res = app
        .post("/api/v1/token/refresh")
        .header("cookie", cookie_header(pair.refresh_token.expose()))
        .header("x-sp-csrf", CSRF)
        .await;
    res.assert_ok();
    assert!(
        cookie_named(&res, "sp_refresh_token")
            .unwrap()
            .contains("Path=/api/v1/token")
    );
}

#[laravel::test(app = body_app)]
async fn get_method_405(app: Application) {
    assert_eq!(app.get(URL).await.status().as_u16(), 405);
}

#[laravel::test(app = ip_app)]
async fn client_ip_uses_the_peer_address_and_ignores_a_forged_x_forwarded_for_without_a_trusted_proxy(
    app: Application,
) {
    let res = app
        .get("/ip")
        .with_ip([10, 1, 2, 3])
        .header("x-forwarded-for", "203.0.113.7")
        .await;
    assert_eq!(res.text(), "10.1.2.3");
    let res = app.get("/ip").with_ip([198, 51, 100, 9]).await;
    assert_eq!(res.text(), "198.51.100.9");
}

#[laravel::test(app = trusted_ip_app)]
async fn client_ip_follows_a_trusted_proxy_but_only_from_that_proxy(app: Application) {
    let res = app
        .get("/ip")
        .with_ip([10, 0, 0, 1])
        .header("x-forwarded-for", "203.0.113.7")
        .await;
    assert_eq!(res.text(), "203.0.113.7");
    // the same header from a peer outside the trusted network is ignored
    let res = app
        .get("/ip")
        .with_ip([192, 0, 2, 44])
        .header("x-forwarded-for", "203.0.113.7")
        .await;
    assert_eq!(res.text(), "192.0.2.44");
}

#[laravel::test(app = body_app)]
async fn failure_responses_never_contain_token_text(app: Application) {
    let token = "0b3d6f1e-1b0e-4c53-9a2a-6f1d1a1d1a1d.".to_owned() + &"ab".repeat(32);
    let res = by_body(&app, &token).await;
    assert!(!res.text().contains(&token));
    assert!(!format!("{:?}", res.headers()).contains(&token));
    let _: Value = res.json();
}
