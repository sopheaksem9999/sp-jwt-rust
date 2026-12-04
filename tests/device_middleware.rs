//! SPAPI-46 Task 7: device tokens against every guard. A device token must never pass where a
//! user is expected, and a user token must never pass where a device is expected.

mod device_common;

use std::cell::RefCell;
use std::sync::Arc;

use device_common::CountingDevices;
use laravel::auth::Authenticate;
use laravel::http::Request;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use sp_jwt_rust::guards::{AuthenticateJwt, RequireAnyJwtScope, RequireJwtScope};
use sp_jwt_rust::modules::devices::{
    AuthenticateDevice, AuthenticateUserOrDevice, DevicePrincipal, DeviceRegistration,
    DeviceService, DeviceStore,
};
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_builder};
use sp_jwt_rust::{
    FixedClock, JwtGuard, JwtPrincipal, MemoryTokenStore, RecordingEventSink,
    SpJwtRustServiceProvider, TokenContext, TokenPair, TokenService,
};

const NOW: i64 = 1_800_000_000;

#[derive(Clone)]
struct Handles {
    clock: Arc<FixedClock>,
    devices: Arc<CountingDevices>,
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("app built"))
}

async fn ok() -> &'static str {
    "ok"
}

async fn whoami(request: Request) -> String {
    let device = request
        .extension::<DevicePrincipal>()
        .map(|d| d.device.public_id.to_string());
    let user = request
        .extension::<JwtPrincipal>()
        .map(|p| p.subject_id.clone());
    format!("device={device:?} user={user:?}")
}

fn build(env: &[(&str, &str)]) -> Application {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(MemoryTokenStore::default());
    let devices = Arc::new(CountingDevices::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    resolver.add(TestSubject::new("1"));
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            clock: clock.clone(),
            devices: devices.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_token_store(store.clone())
        .with_session_store(store)
        .with_event_sink(Arc::new(RecordingEventSink::new()))
        .with_device_store(devices)
        .with_subject_resolver(resolver);
    let mut builder = test_builder(provider)
        .with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true")
        .with_env("SP_JWT_SESSION_ROUTES_ENABLED", "true")
        .with_env("SP_JWT_DEVICES_ENABLED", "true");
    for (k, v) in env {
        builder = builder.with_env(*k, *v);
    }
    builder
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/device", whoami).middleware(AuthenticateDevice);
                route
                    .get("/either", whoami)
                    .middleware(AuthenticateUserOrDevice);
                route.get("/user", whoami).middleware(AuthenticateJwt);
                route
                    .get("/guard", ok)
                    .middleware(Authenticate::via::<JwtGuard>());
                route
                    .get("/scope-all", ok)
                    .middleware(RequireJwtScope::new(["device"]));
                route
                    .get("/scope-any", ok)
                    .middleware(RequireAnyJwtScope::new(["device"]));
                // an earlier middleware left a device-typed principal behind: still refused
                route
                    .get("/planted", ok)
                    .middleware(PlantDevicePrincipal)
                    .middleware(RequireJwtScope::new(["device"]));
                route
                    .get("/planted-authed", ok)
                    .middleware(PlantDevicePrincipal)
                    .middleware(AuthenticateJwt);
                // a device middleware in front of a scope check does not make the device a user
                route
                    .get("/device-then-scope", ok)
                    .middleware(AuthenticateDevice)
                    .middleware(RequireJwtScope::new(["device"]));
            });
        })
        .create()
}

/// Stores a bare `JwtPrincipal` of subject type `device` in the request extensions, as a
/// careless host middleware might.
struct PlantDevicePrincipal;

impl laravel::http::Middleware for PlantDevicePrincipal {
    async fn handle(
        &self,
        mut request: Request,
        next: laravel::http::Next,
    ) -> laravel::Result<laravel::http::Response> {
        request.extensions_mut().insert(JwtPrincipal {
            subject_id: "planted".into(),
            subject_type: "device".into(),
            session_id: uuid::Uuid::new_v4(),
            token_id: uuid::Uuid::new_v4(),
            scopes: vec!["device".into()],
            claims: serde_json::Map::new(),
        });
        Ok(next.run(request).await)
    }
}

fn app() -> Application {
    build(&[])
}
fn throttled_app() -> Application {
    build(&[("SP_JWT_LAST_USED_INTERVAL_MINUTES", "5")])
}

async fn devices(app: &Application) -> Arc<DeviceService> {
    app.resolve::<DeviceService>().await.into()
}

async fn device_pair(app: &Application) -> (TokenPair, String) {
    let (pair, public_id, _) = device_row(app).await;
    (pair, public_id)
}

async fn device_row(app: &Application) -> (TokenPair, String, String) {
    let made = devices(app)
        .await
        .register(DeviceRegistration::new("ios"))
        .await
        .unwrap();
    (
        made.tokens,
        made.device.public_id.to_string(),
        made.device.id,
    )
}

async fn user_pair(app: &Application) -> TokenPair {
    let tokens: Arc<TokenService> = app.resolve::<TokenService>().await.into();
    tokens
        .issue_token_pair(&TestSubject::new("1"), TokenContext::new().unwrap())
        .await
        .unwrap()
}

async fn get(app: &Application, path: &str, pair: &TokenPair) -> TestResponse {
    app.get(path)
        .header(
            "authorization",
            format!("Bearer {}", pair.access_token.expose()),
        )
        .await
}

#[laravel::test(app = app)]
async fn a_device_token_authenticates_a_device_route_without_a_bare_user_principal(
    app: Application,
) {
    let (pair, public_id) = device_pair(&app).await;
    let res = get(&app, "/device", &pair).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        res.text(),
        format!("device=Some(\"{public_id}\") user=None")
    );
}

#[laravel::test(app = app)]
async fn a_device_token_is_refused_by_every_user_guard(app: Application) {
    let (pair, _) = device_pair(&app).await;
    for path in ["/user", "/guard"] {
        assert_eq!(
            get(&app, path, &pair).await.status().as_u16(),
            401,
            "{path}"
        );
    }
    // scope routes: the device holds the `device` scope, which must not matter
    for path in ["/scope-all", "/scope-any", "/device-then-scope"] {
        assert_eq!(
            get(&app, path, &pair).await.status().as_u16(),
            403,
            "{path}"
        );
    }
    // the user session routes
    for path in ["/auth/sessions"] {
        assert_eq!(
            get(&app, path, &pair).await.status().as_u16(),
            401,
            "{path}"
        );
    }
}

#[laravel::test(app = app)]
async fn a_user_token_is_refused_by_the_device_guard_and_accepted_where_either_is_allowed(
    app: Application,
) {
    let pair = user_pair(&app).await;
    assert_eq!(get(&app, "/device", &pair).await.status().as_u16(), 401);
    let res = get(&app, "/either", &pair).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.text(), "device=None user=Some(\"1\")");
    assert_eq!(get(&app, "/user", &pair).await.status().as_u16(), 200);
    let (dpair, public_id) = device_pair(&app).await;
    let res = get(&app, "/either", &dpair).await;
    assert_eq!(
        res.text(),
        format!("device=Some(\"{public_id}\") user=None")
    );
}

#[laravel::test(app = app)]
async fn a_revoked_device_with_a_live_token_is_unauthenticated(app: Application) {
    let (pair, _, id) = device_row(&app).await;
    assert_eq!(get(&app, "/device", &pair).await.status().as_u16(), 200);
    // the row is revoked behind the token service's back: the token itself is still live
    assert!(handles().devices.inner.revoke(&id, NOW).await.unwrap());
    for path in ["/device", "/either"] {
        assert_eq!(
            get(&app, path, &pair).await.status().as_u16(),
            401,
            "{path}"
        );
    }
}

#[laravel::test(app = app)]
async fn a_missing_malformed_or_oversized_bearer_never_reaches_a_store(app: Application) {
    let _ = device_pair(&app).await;
    let before = handles().devices.total();
    let long = format!("Bearer {}", "a".repeat(20_000));
    let headers: [Option<&str>; 6] = [
        None,
        Some(""),
        Some("Bearer"),
        Some("Basic abc"),
        Some("Bearer not.a.jwt"),
        Some(long.as_str()),
    ];
    for path in ["/device", "/either"] {
        for header in headers {
            let mut req = app.get(path);
            if let Some(h) = header {
                req = req.header("authorization", h);
            }
            assert_eq!(req.await.status().as_u16(), 401, "{path} {header:.20?}");
        }
    }
    assert_eq!(handles().devices.total(), before, "no device store call");
}

#[laravel::test(app = throttled_app)]
async fn last_seen_is_written_at_most_once_per_interval_and_a_failed_write_is_harmless(
    app: Application,
) {
    let (pair, _) = device_pair(&app).await;
    let h = handles();
    let touches = |h: &Handles| h.devices.count("touch");
    let base = touches(&h);
    for _ in 0..5 {
        assert_eq!(get(&app, "/device", &pair).await.status().as_u16(), 200);
    }
    assert_eq!(touches(&h), base, "registration just recorded last_seen");
    h.clock.advance(6 * 60);
    // the access token (default ttl) is still valid after 6 minutes
    for _ in 0..5 {
        assert_eq!(get(&app, "/device", &pair).await.status().as_u16(), 200);
    }
    assert_eq!(touches(&h), base + 1, "one write for the whole interval");
    h.devices
        .fail_touch
        .store(true, std::sync::atomic::Ordering::SeqCst);
    h.clock.advance(6 * 60);
    assert_eq!(
        get(&app, "/device", &pair).await.status().as_u16(),
        200,
        "a failing last_seen write never fails authentication"
    );
    assert_eq!(touches(&h), base + 2);
}

#[laravel::test(app = app)]
async fn a_device_typed_principal_planted_in_the_extensions_is_refused_by_user_guards(
    app: Application,
) {
    let pair = user_pair(&app).await;
    for (path, status) in [("/planted", 403), ("/planted-authed", 401)] {
        assert_eq!(
            get(&app, path, &pair).await.status().as_u16(),
            status,
            "{path}"
        );
    }
}
