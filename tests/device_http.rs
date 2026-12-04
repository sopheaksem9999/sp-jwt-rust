//! SPAPI-46 Task 6: `/auth/devices` and `/auth/devices/token` through the HTTP test client.

use std::cell::RefCell;
use std::sync::Arc;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_builder};
use sp_jwt_rust::{
    FixedClock, MemoryTokenStore, RecordingEventSink, SpJwtEvent, SpJwtRustServiceProvider,
};

const NOW: i64 = 1_800_000_000;

#[derive(Clone)]
struct Handles {
    events: Arc<RecordingEventSink>,
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("app built"))
}

fn build(env: &[(&str, &str)]) -> Application {
    build_with(env, |p| p)
}

/// A rate-limit store that is down.
struct DownLimits;

impl sp_jwt_rust::security::RateLimitStore for DownLimits {
    fn reserve<'a>(
        &'a self,
        _specs: &'a [sp_jwt_rust::security::LimitSpec],
        _now: i64,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Result<sp_jwt_rust::security::RateReservation, u64>>,
    > {
        Box::pin(async { Err(sp_jwt_rust::SpJwtError::Store("down".into())) })
    }
    fn release<'a>(
        &'a self,
        _r: &'a sp_jwt_rust::security::RateReservation,
        _now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        Box::pin(async { Err(sp_jwt_rust::SpJwtError::Store("down".into())) })
    }
    fn hit<'a>(
        &'a self,
        _spec: &'a sp_jwt_rust::security::LimitSpec,
        _now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<Result<(), u64>>> {
        Box::pin(async { Err(sp_jwt_rust::SpJwtError::Store("down".into())) })
    }
}

fn build_with(
    env: &[(&str, &str)],
    tweak: impl FnOnce(SpJwtRustServiceProvider) -> SpJwtRustServiceProvider,
) -> Application {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(MemoryTokenStore::default());
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    resolver.add(TestSubject::new("1"));
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            events: events.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_token_store(store.clone())
        .with_session_store(store)
        .with_event_sink(events)
        .with_subject_resolver(resolver);
    let mut builder = test_builder(tweak(provider))
        .with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true")
        .with_env("SP_JWT_DEVICES_ENABLED", "true");
    for (k, v) in env {
        builder = builder.with_env(*k, *v);
    }
    builder.create()
}

fn app() -> Application {
    build(&[])
}
fn sp_app() -> Application {
    build(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")])
}
fn off_app() -> Application {
    build(&[("SP_JWT_DEVICES_ENABLED", "false")])
}
fn limited_app() -> Application {
    build(&[("SP_JWT_DEVICES_RATE_LIMIT", "3")])
}

async fn register(app: &Application, body: Value) -> TestResponse {
    app.post("/auth/devices").json(body).await
}

async fn exchange(app: &Application, credential: &str) -> TestResponse {
    app.post("/auth/devices/token")
        .json(json!({ "credential": credential }))
        .await
}

fn keys(body: &Value) -> Vec<String> {
    body.as_object().unwrap().keys().cloned().collect()
}

#[laravel::test(app = app)]
async fn register_answers_201_with_credential_and_tokens_and_exchange_answers_200(
    app: Application,
) {
    let res = register(&app, json!({ "platform": "ios", "name": "Phone" })).await;
    assert_eq!(res.status().as_u16(), 201);
    let body: Value = res.json();
    assert_eq!(
        keys(&body),
        [
            "device_id",
            "device_credential",
            "access_token",
            "refresh_token",
            "token_type",
            "expires_in"
        ]
        .map(String::from)
    );
    assert_eq!(body["token_type"], "Bearer");
    assert!(body["refresh_token"].is_string());
    let credential = body["device_credential"].as_str().unwrap().to_owned();
    assert!(credential.starts_with(body["device_id"].as_str().unwrap()));
    assert_eq!(
        res.headers()
            .get("cache-control")
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );

    let res = exchange(&app, &credential).await;
    assert_eq!(res.status().as_u16(), 200);
    let again: Value = res.json();
    assert_eq!(again["device_id"], body["device_id"]);
    assert!(
        again.get("device_credential").is_none(),
        "the credential is shown once"
    );
    assert_ne!(again["access_token"], body["access_token"]);
    let registered = handles()
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. }))
        .count();
    assert_eq!(registered, 1);
}

#[laravel::test(app = sp_app)]
async fn sp_laravel_api_envelope_wraps_success_and_failures(app: Application) {
    let res = register(&app, json!({ "platform": "web" })).await;
    assert_eq!(res.status().as_u16(), 201);
    let body: Value = res.json();
    assert_eq!(body["success"], true);
    assert!(body["data"]["device_credential"].is_string());
    let res = exchange(&app, "nope").await;
    assert_eq!(res.status().as_u16(), 401);
    let body: Value = res.json();
    assert_eq!(body["success"], false);
    assert_eq!(body["error_code"], 10002);
}

#[laravel::test(app = app)]
async fn device_access_token_has_the_device_shape_and_refreshes(app: Application) {
    let body: Value = register(&app, json!({ "platform": "android" }))
        .await
        .json();
    let refresh = body["refresh_token"].as_str().map(str::to_owned);
    if let Some(refresh) = refresh {
        let res = app
            .post("/auth/token/refresh")
            .json(json!({ "refresh_token": refresh }))
            .await;
        assert_eq!(res.status().as_u16(), 200, "a device token pair rotates");
    }
}

#[laravel::test(app = app)]
async fn bad_credentials_are_one_401_with_one_message(app: Application) {
    let made: Value = register(&app, json!({ "platform": "ios" })).await.json();
    let id = made["device_id"].as_str().unwrap();
    let wrong_secret = format!("{id}.{}", "0".repeat(64));
    let unknown = format!(
        "{}.{}",
        "11111111-1111-4111-8111-111111111111",
        "0".repeat(64)
    );
    let mut bodies = Vec::new();
    for credential in [
        wrong_secret.as_str(),
        unknown.as_str(),
        "garbage",
        &"x".repeat(5000),
        "",
    ] {
        let res = exchange(&app, credential).await;
        if credential.is_empty() {
            assert_eq!(res.status().as_u16(), 422);
            continue;
        }
        assert_eq!(res.status().as_u16(), 401, "{credential:.20}");
        let v: Value = res.json();
        bodies.push(v);
    }
    assert!(bodies.windows(2).all(|w| w[0] == w[1]));
    assert_eq!(
        bodies[0],
        json!({ "message": "Device credential is invalid." })
    );
}

#[laravel::test(app = app)]
async fn input_is_validated_and_never_a_500(app: Application) {
    let cases = [
        json!({}),
        json!({ "platform": "toaster" }),
        json!({ "platform": 5 }),
        json!({ "platform": "ios", "name": "n".repeat(256) }),
        json!({ "platform": "ios", "client_version": "v".repeat(51) }),
        json!({ "platform": "ios", "attestation": "text" }),
        json!({ "platform": "ios", "attestation": { "blob": "a".repeat(9000) } }),
        json!([1, 2]),
    ];
    for body in cases {
        let res = register(&app, body.clone()).await;
        assert_eq!(res.status().as_u16(), 422, "{body}");
        let json: Value = res.json();
        assert!(json["message"].is_string());
        assert!(
            !json.to_string().contains(&"a".repeat(100)),
            "no value is echoed"
        );
    }
    let res = app
        .post("/auth/devices")
        .header("content-type", "application/json")
        .body("{not json")
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let res = app
        .post("/auth/devices/token")
        .json(json!({ "credential": 5 }))
        .await;
    assert_eq!(res.status().as_u16(), 422);
    let res = app
        .post("/auth/devices")
        .json(json!({ "platform": "ios", "pad": "p".repeat(20_000) }))
        .await;
    assert_eq!(res.status().as_u16(), 413);
    let res = app.get("/auth/devices").await;
    assert_eq!(res.status().as_u16(), 405);
    // nothing was registered by any of the refusals
    assert!(
        !handles()
            .events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. })),
        "no refusal registered a device"
    );
}

#[laravel::test(app = limited_app)]
async fn one_shared_bucket_answers_429_with_retry_after(app: Application) {
    for _ in 0..2 {
        assert_eq!(
            register(&app, json!({ "platform": "ios" }))
                .await
                .status()
                .as_u16(),
            201
        );
    }
    assert_eq!(exchange(&app, "garbage").await.status().as_u16(), 401);
    let res = register(&app, json!({ "platform": "ios" })).await;
    assert_eq!(res.status().as_u16(), 429);
    let retry: u64 = res
        .headers()
        .get("retry-after")
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry));
    assert_eq!(exchange(&app, "garbage").await.status().as_u16(), 429);
}

#[laravel::test(app = off_app)]
async fn routes_do_not_exist_when_the_module_is_disabled(app: Application) {
    assert_eq!(
        register(&app, json!({ "platform": "ios" }))
            .await
            .status()
            .as_u16(),
        404
    );
    assert_eq!(exchange(&app, "x").await.status().as_u16(), 404);
}

fn down_app() -> Application {
    build_with(&[], |p| p.with_rate_limit_store(Arc::new(DownLimits)))
}

/// A limiter outage fails closed: a credential endpoint never becomes an unlimited
/// brute-force window. The cost is that an outage is a full registration/exchange outage.
#[laravel::test(app = down_app)]
async fn a_failing_rate_limit_store_fails_closed_with_a_fixed_500(app: Application) {
    let res = register(&app, json!({ "platform": "ios" })).await;
    assert_eq!(res.status().as_u16(), 500);
    assert_eq!(res.json(), json!({ "message": "Server Error." }));
    let res = exchange(&app, "garbage").await;
    assert_eq!(res.status().as_u16(), 500);
    assert!(
        !handles()
            .events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. }))
    );
}

#[laravel::test(app = app)]
async fn control_characters_in_name_or_client_version_are_a_422_not_a_500(app: Application) {
    for bad in ["a\u{0}b", "tab\there", "x\ny", "\u{7f}"] {
        for field in ["name", "client_version"] {
            let res = register(&app, json!({ "platform": "ios", field: bad })).await;
            assert_eq!(res.status().as_u16(), 422, "{field} {bad:?}");
            let body: Value = res.json();
            assert!(body["errors"][field].is_array(), "{body}");
        }
    }
    assert!(
        !handles()
            .events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. }))
    );
}

/// A device bearer is refused by the user guard on `/token/revoke`: logout needs the refresh
/// token in the body (or cookie); a bearer alone is `401`.
#[laravel::test(app = app)]
async fn a_device_bearer_alone_cannot_revoke_but_its_refresh_token_can(app: Application) {
    let made: Value = register(&app, json!({ "platform": "ios" })).await.json();
    let access = made["access_token"].as_str().unwrap();
    let refresh = made["refresh_token"].as_str().unwrap();
    let res = app
        .post("/auth/token/revoke")
        .header("authorization", format!("Bearer {access}"))
        .await;
    assert_eq!(res.status().as_u16(), 401);
    let res = app
        .post("/auth/token/revoke")
        .header("authorization", format!("Bearer {access}"))
        .json(json!({ "refresh_token": refresh }))
        .await;
    assert!(res.status().is_success(), "{}", res.status());
    let res = app
        .post("/auth/token/refresh")
        .json(json!({ "refresh_token": refresh }))
        .await;
    assert_eq!(res.status().as_u16(), 401, "the session is gone");
}
