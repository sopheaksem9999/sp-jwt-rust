//! SPAPI-43 Task 5: the `/otp` routes through the application's HTTP test client.

mod ffotp_common;

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ffotp_common::{Capture, NOW, StubResolver};
use laravel::foundation::ApplicationBuilder;
use laravel::http::{IntoResponse, Request};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::modules::first_factor::FirstFactorUserSerializer;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{FixedClock, JwtSubject, SpJwtRustServiceProvider};

#[derive(Clone)]
struct Handles {
    sender: Arc<Capture>,
    resolver: Arc<StubResolver>,
    clock: Arc<FixedClock>,
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("an app was built on this thread"))
}

struct NameSerializer;
impl FirstFactorUserSerializer for NameSerializer {
    fn serialize(&self, subject: &dyn JwtSubject) -> Value {
        json!({ "id": subject.jwt_subject_id(), "kind": "custom" })
    }
}

fn builder(env: &[(&str, &str)]) -> ApplicationBuilder {
    let sender = Arc::new(Capture::default());
    let resolver = Arc::new(StubResolver::default().with_user("ann@example.test", "7"));
    let clock = Arc::new(FixedClock::new(NOW));
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            sender: sender.clone(),
            resolver: resolver.clone(),
            clock: clock.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_otp_sender(sender)
        .with_first_factor_user_resolver(resolver)
        .with_first_factor_user_serializer(Arc::new(NameSerializer));
    let mut b = test_builder(provider).with_env("SP_JWT_FFOTP_ENABLED", "true");
    for (k, v) in env {
        b = b.with_env(*k, *v);
    }
    b
}

fn app() -> Application {
    builder(&[]).create()
}
fn cookie_app() -> Application {
    builder(&[("SP_JWT_REFRESH_TRANSPORT", "cookie")]).create()
}
fn laravel_app() -> Application {
    builder(&[("SP_JWT_FFOTP_RESPONSE_ENVELOPE", "laravel")]).create()
}
fn sp_app() -> Application {
    builder(&[("SP_JWT_FFOTP_RESPONSE_ENVELOPE", "sp-laravel-api")]).create()
}
fn prefix_app() -> Application {
    builder(&[("SP_JWT_FFOTP_ROUTE_PREFIX", "/api/login/")]).create()
}
fn disabled_app() -> Application {
    builder(&[("SP_JWT_FFOTP_ENABLED", "false")]).create()
}
fn tight_app() -> Application {
    builder(&[
        ("SP_JWT_FFOTP_LIMIT_REQUEST_IP", "2"),
        ("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", "0"),
    ])
    .create()
}
async fn ip_handler(request: Request) -> impl IntoResponse {
    sp_jwt_rust::http::client_ip(&request).map_or_else(|| "none".to_owned(), |ip| ip.to_string())
}
fn trusted_app() -> Application {
    builder(&[
        ("SP_JWT_FFOTP_LIMIT_REQUEST_IP", "2"),
        ("SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION", "100"),
        ("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", "0"),
    ])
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

fn req(dest: &str) -> Value {
    json!({ "destination": dest, "channel": "email", "purpose": "login" })
}

async fn request(app: &Application, dest: &str) -> TestResponse {
    app.post("/otp/request").json(req(dest)).await
}

async fn verify_with(app: &Application, otp_id: &str, code: &str) -> TestResponse {
    app.post("/otp/verify")
        .json(json!({ "otp_id": otp_id, "code": code,
                       "destination": "ann@example.test", "channel": "email" }))
        .await
}

#[laravel::test(app = app)]
async fn request_202_body_has_otp_id_destination_masked_expires_in_and_no_code(app: Application) {
    let res = request(&app, "ann@example.test").await;
    assert_eq!(res.status().as_u16(), 202);
    let body = res.json();
    assert!(body["otp_id"].as_str().is_some());
    assert_eq!(body["destination_masked"], "a***@example.test");
    assert_eq!(body["expires_in"], 300);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let code = handles().sender.last_code();
    assert!(!res.text().contains(&code));
    assert_eq!(body.as_object().unwrap().len(), 3);
}

#[laravel::test(app = app)]
async fn missing_or_invalid_fields_are_422_laravel_shaped(app: Application) {
    let res = app.post("/otp/request").json(json!({})).await;
    assert_eq!(res.status().as_u16(), 422);
    let body = res.json();
    assert_eq!(
        body["message"],
        "The destination field is required. (and 2 more errors)"
    );
    assert_eq!(
        body["errors"]["channel"][0],
        "The channel field is required."
    );
    let res = app
        .post("/otp/request")
        .json(json!({
            "destination": "x".repeat(256), "channel": "push", "purpose": "p".repeat(51),
            "requested_type": 5
        }))
        .await;
    let body = res.json();
    assert_eq!(
        body["errors"]["destination"][0],
        "The destination field must not be greater than 255 characters."
    );
    assert_eq!(
        body["errors"]["channel"][0],
        "The selected channel is invalid."
    );
    assert_eq!(
        body["errors"]["purpose"][0],
        "The purpose field must not be greater than 50 characters."
    );
    assert_eq!(
        body["errors"]["requested_type"][0],
        "The requested type field must be a string."
    );
    assert_eq!(handles().sender.count(), 0);
}

#[laravel::test(app = app)]
async fn resend_and_resend_by_destination_202_and_422_messages_match_php(app: Application) {
    let first = request(&app, "ann@example.test").await.json();
    let id = first["otp_id"].as_str().unwrap().to_owned();
    handles().clock.advance(61);
    let res = app
        .post("/otp/resend")
        .json(json!({ "otp_id": id, "destination": "ann@example.test", "channel": "email" }))
        .await;
    assert_eq!(res.status().as_u16(), 202);
    handles().clock.advance(61);
    let res = app
        .post("/otp/resend-by-destination")
        .json(req("ann@example.test"))
        .await;
    assert_eq!(res.status().as_u16(), 202);
    assert_eq!(handles().sender.count(), 3);

    let res = app
        .post("/otp/resend")
        .json(json!({ "otp_id": id, "destination": "bob@example.test", "channel": "email" }))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(
        res.json(),
        json!({ "message": "Destination does not match the challenge." })
    );
    let res = app
        .post("/otp/resend-by-destination")
        .json(req("nobody@example.test"))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(
        res.json(),
        json!({ "message": "No active challenge for destination and purpose." })
    );
    let res = app
        .post("/otp/request")
        .json(
            json!({ "destination": "a@b.test", "channel": "email", "purpose": "login",
                       "requested_type": "ghost" }),
        )
        .await;
    // an empty allowlist accepts any type
    assert_eq!(res.status().as_u16(), 202);
}

#[laravel::test(app = cookie_app)]
async fn verify_200_returns_pair_and_sets_refresh_cookie_per_transport_and_csrf_header(
    app: Application,
) {
    let id = request(&app, "ann@example.test").await.json()["otp_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let code = handles().sender.last_code();
    let res = verify_with(&app, &id, &code).await;
    res.assert_ok();
    let body = res.json();
    assert!(body["access_token"].as_str().is_some());
    assert_eq!(body["token_type"], "Bearer");
    assert!(body.get("refresh_token").is_none());
    assert!(body.get("user").is_none());
    let cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    assert!(cookies.iter().any(|c| c.starts_with("sp_refresh_token=")));
    assert!(cookies.iter().any(|c| c.starts_with("sp_csrf=")));
    assert!(res.header("x-sp-csrf").is_some());
    assert_eq!(res.header("cache-control"), Some("no-store"));
}

#[laravel::test(app = app)]
async fn verify_body_transport_returns_refresh_token_in_body_and_no_cookie(app: Application) {
    let id = request(&app, "ann@example.test").await.json()["otp_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = verify_with(&app, &id, &handles().sender.last_code()).await;
    res.assert_ok();
    assert!(res.json()["refresh_token"].as_str().is_some());
    assert!(res.headers().get_all("set-cookie").iter().next().is_none());
    assert_eq!(handles().resolver.resolves.load(Ordering::SeqCst), 1);
}

#[laravel::test(app = app)]
async fn verify_wrong_code_is_401_unauthenticated_body(app: Application) {
    let id = request(&app, "ann@example.test").await.json()["otp_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = verify_with(&app, &id, "000000").await;
    res.assert_unauthorized();
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
    let res = verify_with(&app, "not-a-uuid", "000000").await;
    res.assert_unauthorized();
    let res = app
        .post("/otp/verify")
        .json(json!({ "otp_id": id, "code": "1".repeat(11) }))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(
        res.json()["errors"]["code"][0],
        "The code field must not be greater than 10 characters."
    );
}

#[laravel::test(app = tight_app)]
async fn rate_limited_request_is_429_with_retry_after_header(app: Application) {
    request(&app, "a@example.test").await.assert_status(202);
    request(&app, "b@example.test").await.assert_status(202);
    let res = request(&app, "c@example.test").await;
    assert_eq!(res.status().as_u16(), 429);
    let retry: u64 = res.header("retry-after").unwrap().parse().unwrap();
    assert!(retry > 0 && retry <= 3600);
    assert_eq!(res.json(), json!({ "message": "Too Many Attempts." }));
    assert_eq!(handles().sender.count(), 2);
}

#[laravel::test(app = laravel_app)]
async fn envelope_laravel_wraps_data_and_non_raw_verify_includes_user_from_serializer(
    app: Application,
) {
    let res = request(&app, "ann@example.test").await;
    assert_eq!(res.status().as_u16(), 202);
    let id = res.json()["data"]["otp_id"].as_str().unwrap().to_owned();
    let res = app
        .post("/otp/verify")
        .json(json!({ "otp_id": id, "code": handles().sender.last_code(),
                       "destination": "ann@example.test", "channel": "email" }))
        .await;
    res.assert_ok();
    let data = &res.json()["data"];
    assert_eq!(data["user"], json!({ "id": "7", "kind": "custom" }));
    assert!(data["access_token"].as_str().is_some());
}

#[laravel::test(app = sp_app)]
async fn envelope_sp_laravel_api_wraps_success_and_failures_use_failure_body(app: Application) {
    let res = request(&app, "ann@example.test").await;
    let body = res.json();
    assert_eq!(body["success"], true);
    assert_eq!(body["error_code"], 0);
    let id = body["data"]["otp_id"].as_str().unwrap().to_owned();
    let res = verify_with(&app, &id, "000000").await;
    res.assert_unauthorized();
    assert_eq!(
        res.json(),
        json!({ "success": false, "error_code": 10002, "message": "Unauthenticated.", "data": null })
    );
}

#[laravel::test(app = prefix_app)]
async fn prefix_is_honored(app: Application) {
    app.post("/otp/request")
        .json(req("a@b.test"))
        .await
        .assert_not_found();
    let res = app.post("/api/login/request").json(req("a@b.test")).await;
    assert_eq!(res.status().as_u16(), 202);
}

#[laravel::test(app = disabled_app)]
async fn routes_absent_404_when_module_disabled(app: Application) {
    for path in ["request", "resend", "resend-by-destination", "verify"] {
        app.post(format!("/otp/{path}"))
            .json(json!({}))
            .await
            .assert_not_found();
    }
}

#[laravel::test(app = app)]
async fn get_method_405_and_oversize_body_413_and_non_json_422_not_500(app: Application) {
    assert_eq!(app.get("/otp/request").await.status().as_u16(), 405);
    let res = app
        .post("/otp/request")
        .json(json!({ "destination": "x".repeat(20_000), "channel": "email", "purpose": "l" }))
        .await;
    assert_eq!(res.status().as_u16(), 413);
    let res = app
        .post("/otp/request")
        .header("content-type", "text/plain")
        .body(req("a@b.test").to_string())
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let res = app
        .post("/otp/request")
        .header("content-type", "application/json")
        .body("{not json")
        .await;
    assert_eq!(res.status().as_u16(), 422);
    assert_eq!(handles().sender.count(), 0);
}

#[laravel::test(app = app)]
async fn delivery_failure_is_502_with_reason_and_no_row_left(app: Application) {
    handles().sender.fail.store(true, Ordering::SeqCst);
    let res = request(&app, "ann@example.test").await;
    assert_eq!(res.status().as_u16(), 502);
    assert!(!res.text().contains("SECRET"));
    assert!(!res.text().contains("gateway.invalid"));
    handles().sender.fail.store(false, Ordering::SeqCst);
    // no row was left: there is no challenge to resend
    let res = app
        .post("/otp/resend-by-destination")
        .json(req("ann@example.test"))
        .await;
    assert_eq!(res.status().as_u16(), 422);
}

#[laravel::test(app = trusted_app)]
async fn client_ip_comes_from_trusted_proxy_logic_and_spoofed_xff_does_not_change_bucket(
    app: Application,
) {
    // Spoofed X-Forwarded-For from an untrusted peer is ignored: the third request is limited
    // although every request claims a different address.
    for (n, dest) in ["a", "b"].iter().enumerate() {
        let res = app
            .post("/otp/request")
            .with_ip([198, 51, 100, 9])
            .header("x-forwarded-for", format!("203.0.113.{n}"))
            .json(req(&format!("{dest}@example.test")))
            .await;
        assert_eq!(res.status().as_u16(), 202);
    }
    let res = app
        .post("/otp/request")
        .with_ip([198, 51, 100, 9])
        .header("x-forwarded-for", "203.0.113.99")
        .json(req("c@example.test"))
        .await;
    assert_eq!(res.status().as_u16(), 429);
    // Through a trusted proxy the reported client address is the bucket.
    let res = app
        .post("/otp/request")
        .with_ip([10, 1, 2, 3])
        .header("x-forwarded-for", "192.0.2.50")
        .json(req("d@example.test"))
        .await;
    assert_eq!(res.status().as_u16(), 202);
}

#[laravel::test(app = app)]
async fn sender_message_text_never_appears_in_any_response(app: Application) {
    let mut bodies = vec![];
    let r = request(&app, "ann@example.test").await;
    let id = r.json()["otp_id"].as_str().unwrap().to_owned();
    bodies.push(r.text());
    let code = handles().sender.last_code();
    bodies.push(verify_with(&app, &id, "000000").await.text());
    bodies.push(
        app.post("/otp/resend-by-destination")
            .json(req("ann@example.test"))
            .await
            .text(),
    );
    bodies.push(verify_with(&app, &id, &code).await.text());
    for body in bodies {
        assert!(!body.contains(&code) || body.contains("access_token"));
        assert!(!body.contains("verification code"));
    }
}

#[laravel::test(app = app)]
async fn verify_without_destination_and_channel_is_422_and_spends_nothing(app: Application) {
    let id = request(&app, "ann@example.test").await.json()["otp_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let code = handles().sender.last_code();
    for body in [
        json!({ "otp_id": id, "code": code }),
        json!({ "otp_id": id, "code": code, "destination": "ann@example.test" }),
    ] {
        let res = app.post("/otp/verify").json(body).await;
        assert_eq!(res.status().as_u16(), 422);
        assert_eq!(
            res.json(),
            json!({ "message": "Destination is not valid." })
        );
    }
    assert_eq!(handles().resolver.resolves.load(Ordering::SeqCst), 0);
    verify_with(&app, &id, &code).await.assert_ok();
}
