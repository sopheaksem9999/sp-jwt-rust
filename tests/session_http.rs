//! SPAPI-44 Task 3: `/auth/sessions` routes through the application's HTTP test client.

mod session_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::http::{Middleware, Next, Request, Response};
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use session_common::http::{app_with, bearer, builder_with, handles, login, login_service, tokens};
use session_common::{NOW, Spec, put};
use sp_jwt_rust::TokenPair;

const BASE: &str = "/auth/sessions";

fn app() -> Application {
    app_with(&[])
}
fn sp_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api")])
}
fn laravel_app() -> Application {
    app_with(&[("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "laravel")])
}
fn disabled_app() -> Application {
    app_with(&[("SP_JWT_SESSION_ROUTES_ENABLED", "false")])
}
fn prefix_app() -> Application {
    app_with(&[("SP_JWT_SESSION_ROUTES_PREFIX", "/api/me/sessions/")])
}

async fn get(app: &Application, pair: &TokenPair) -> TestResponse {
    app.get(BASE).header("authorization", bearer(pair)).await
}
async fn delete(app: &Application, path: &str, pair: &TokenPair) -> TestResponse {
    app.delete(path).header("authorization", bearer(pair)).await
}

fn unauthenticated(res: &TestResponse) {
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
}

fn ids(body: &Value) -> Vec<String> {
    body["sessions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id"].as_str().unwrap().to_owned())
        .collect()
}

#[laravel::test(app = app)]
async fn all_four_routes_are_401_without_a_bearer_and_with_garbage_bearer(app: Application) {
    let victim = login(&app, "1", Some("phone")).await;
    let sid = victim.session_id.to_string();
    let routes = [
        ("GET", BASE.to_owned()),
        ("DELETE", BASE.to_owned()),
        ("DELETE", format!("{BASE}/devices/phone")),
        ("DELETE", format!("{BASE}/{sid}")),
    ];
    let headers: [Option<&str>; 7] = [
        None,
        Some("Bearer garbage"),
        Some("Bearer"),
        Some("Basic dXNlcjpwYXNz"),
        Some("Bearer spk_0123456789abcdef0123456789abcdef"),
        Some("bearer eyJhbGciOiJub25lIn0.e30."),
        Some(""),
    ];
    for (method, path) in &routes {
        for header in headers {
            let mut req = match *method {
                "GET" => app.get(path),
                _ => app.delete(path),
            };
            if let Some(h) = header {
                req = req.header("authorization", h);
            }
            let res = req.await;
            unauthenticated(&res);
        }
    }
    assert_eq!(
        handles().spy.total(),
        0,
        "no session query before authentication"
    );
    assert!(
        tokens(&app)
            .await
            .validate_access_token(victim.access_token.expose())
            .await
            .is_ok()
    );
}

#[laravel::test(app = app)]
async fn get_lists_own_sessions_with_php_field_names_iso8601_and_current_flag(app: Application) {
    let phone = login(&app, "1", Some("phone")).await;
    let other = login(&app, "1", None).await;
    let res = get(&app, &phone).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let body = res.json();
    assert_eq!(body.as_object().unwrap().len(), 1);
    let sessions = body["sessions"].as_array().unwrap();
    assert_eq!(sessions.len(), 2);
    let mine = sessions
        .iter()
        .find(|s| s["id"] == phone.session_id.to_string())
        .unwrap();
    assert_eq!(mine["current"], true);
    assert_eq!(mine["device_id"], "phone");
    assert_eq!(mine["device_name"], "A device");
    assert_eq!(mine["ip_address"], Value::Null);
    assert_eq!(mine["user_agent"], Value::Null);
    // the first authenticated call stamps last_used_at (throttled bookkeeping of the guard)
    assert_eq!(mine["last_used_at"], "2027-01-15T08:00:00+00:00");
    assert_eq!(mine["created_at"], "2027-01-15T08:00:00+00:00");
    let mut keys: Vec<_> = mine.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "created_at",
            "current",
            "device_id",
            "device_name",
            "id",
            "ip_address",
            "last_used_at",
            "user_agent"
        ]
    );
    let theirs = sessions
        .iter()
        .find(|s| s["id"] == other.session_id.to_string())
        .unwrap();
    assert_eq!(theirs["current"], false);
    assert_eq!(theirs["last_used_at"], Value::Null);
    // ordered by last use, the active one first
    assert_eq!(sessions[0]["id"], phone.session_id.to_string());
}

#[laravel::test(app = app)]
async fn get_never_includes_other_users_sessions(app: Application) {
    let a = login(&app, "1", None).await;
    let b = login(&app, "2", None).await;
    let svc = login_service(&app, "1").await;
    assert_eq!(
        ids(&get(&app, &a).await.json()),
        vec![a.session_id.to_string()]
    );
    assert_eq!(
        ids(&get(&app, &b).await.json()),
        vec![b.session_id.to_string()]
    );
    assert_eq!(
        ids(&get(&app, &svc).await.json()),
        vec![svc.session_id.to_string()]
    );
}

#[laravel::test(app = app)]
async fn delete_session_of_other_user_is_404_with_same_body_as_unknown_id(app: Application) {
    let a = login(&app, "1", None).await;
    let b = login(&app, "2", None).await;
    let before = handles().spy.count("revoke_owned_session");
    let foreign = delete(&app, &format!("{BASE}/{}", b.session_id), &a).await;
    let unknown = delete(&app, &format!("{BASE}/{}", uuid::Uuid::new_v4()), &a).await;
    assert_eq!(foreign.status().as_u16(), 404);
    assert_eq!(unknown.status().as_u16(), 404);
    assert_eq!(foreign.text(), unknown.text());
    assert_eq!(foreign.text(), r#"{"message":"Not found."}"#);
    assert_eq!(
        foreign.header("content-type"),
        unknown.header("content-type")
    );
    assert_eq!(
        foreign.header("cache-control"),
        unknown.header("cache-control")
    );
    assert_eq!(
        handles().spy.count("revoke_owned_session"),
        before + 2,
        "one statement each"
    );
    // nothing of B changed
    assert!(
        tokens(&app)
            .await
            .validate_access_token(b.access_token.expose())
            .await
            .is_ok()
    );
    assert_eq!(
        ids(&get(&app, &b).await.json()),
        vec![b.session_id.to_string()]
    );
}

#[laravel::test(app = app)]
async fn delete_own_session_200_revoked_true_then_that_sessions_api_calls_and_refresh_are_401(
    app: Application,
) {
    let me = login(&app, "1", None).await;
    let target = login(&app, "1", None).await;
    let res = delete(&app, &format!("{BASE}/{}", target.session_id), &me).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json(), json!({ "revoked": true }));
    assert_eq!(res.header("cache-control"), Some("no-store"));
    unauthenticated(&get(&app, &target).await);
    let refresh = app
        .post("/auth/token/refresh")
        .json(json!({ "refresh_token": target.refresh_token.expose() }))
        .await;
    assert_eq!(refresh.status().as_u16(), 401);
    assert_eq!(
        get(&app, &me).await.status().as_u16(),
        200,
        "the caller's session stays"
    );
    // revoking the current session is allowed and ends the caller's own session
    let own = delete(&app, &format!("{BASE}/{}", me.session_id), &me).await;
    assert_eq!(own.status().as_u16(), 200);
    unauthenticated(&get(&app, &me).await);
}

#[laravel::test(app = app)]
async fn delete_root_revokes_others_keeps_caller_alive_and_leaves_other_users_untouched(
    app: Application,
) {
    let me = login(&app, "1", None).await;
    let a = login(&app, "1", None).await;
    let b = login(&app, "1", None).await;
    let other = login(&app, "2", None).await;
    let res = app.delete(BASE).header("authorization", bearer(&me)).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json(), json!({ "revoked": true }));
    unauthenticated(&get(&app, &a).await);
    unauthenticated(&get(&app, &b).await);
    assert_eq!(get(&app, &me).await.status().as_u16(), 200);
    assert_eq!(get(&app, &other).await.status().as_u16(), 200);
    // a session already revoked is not a caller any more
    let again = app.delete(BASE).header("authorization", bearer(&a)).await;
    unauthenticated(&again);
}

#[laravel::test(app = app)]
async fn delete_device_revokes_sessions_of_device_and_404_for_unknown_or_foreign_device(
    app: Application,
) {
    let me = login(&app, "1", Some("laptop")).await;
    let p1 = login(&app, "1", Some("my phone")).await;
    let p2 = login(&app, "1", Some("my phone")).await;
    let other = login(&app, "2", Some("their phone")).await;
    // an encoded space: the id is the decoded value
    let res = delete(&app, &format!("{BASE}/devices/my%20phone"), &me).await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    assert_eq!(res.json(), json!({ "revoked": true }));
    unauthenticated(&get(&app, &p1).await);
    unauthenticated(&get(&app, &p2).await);
    assert_eq!(get(&app, &me).await.status().as_u16(), 200);
    // gone devices stay known to their owner (idempotent 200), unknown and foreign are 404
    assert_eq!(
        delete(&app, &format!("{BASE}/devices/my%20phone"), &me)
            .await
            .status()
            .as_u16(),
        200
    );
    let unknown = delete(&app, &format!("{BASE}/devices/tablet"), &me).await;
    let foreign = delete(&app, &format!("{BASE}/devices/their%20phone"), &me).await;
    assert_eq!(unknown.status().as_u16(), 404);
    assert_eq!(
        (foreign.status().as_u16(), foreign.text()),
        (404, unknown.text())
    );
    assert_eq!(get(&app, &other).await.status().as_u16(), 200);
    // revoking the device the caller is on ends the caller's own session too
    assert_eq!(
        delete(&app, &format!("{BASE}/devices/laptop"), &me)
            .await
            .status()
            .as_u16(),
        200
    );
    unauthenticated(&get(&app, &me).await);
}

#[laravel::test(app = app)]
async fn malformed_session_id_dotdot_encoded_slash_nul_and_long_device_id_are_404_not_500(
    app: Application,
) {
    let me = login(&app, "1", Some("phone")).await;
    let before = handles().spy.count("revoke_owned_session");
    let long = "a".repeat(10 * 1024);
    for path in [
        format!("{BASE}/not-a-uuid"),
        format!("{BASE}/%2e%2e"),
        format!("{BASE}/..%2F..%2Fetc"),
        format!("{BASE}/%2F"),
        format!("{BASE}/%00"),
        format!("{BASE}/%E2%82%AC%F0%9F%98%80"),
        format!("{BASE}/00000000000000000000000000000000"),
        format!("{BASE}/{long}"),
        format!("{BASE}/devices/%2e%2e"),
        format!("{BASE}/devices/%00"),
        format!("{BASE}/devices/%E2%82%AC"),
        format!("{BASE}/devices/{long}"),
        format!("{BASE}/devices/x%27%20OR%201%3D1%20--"),
    ] {
        let res = delete(&app, &path, &me).await;
        assert_eq!(
            res.status().as_u16(),
            404,
            "{}",
            &path[..path.len().min(60)]
        );
        assert_eq!(res.text(), r#"{"message":"Not found."}"#);
    }
    assert_eq!(
        handles().spy.count("revoke_owned_session"),
        before,
        "malformed ids never reach the store"
    );
    assert_eq!(get(&app, &me).await.status().as_u16(), 200);
}

#[laravel::test(app = app)]
async fn wrong_methods_405_and_trailing_slash_behaviour_matches_prefix_trim(app: Application) {
    let me = login(&app, "1", None).await;
    let sid = me.session_id.to_string();
    for res in [
        app.post(BASE).header("authorization", bearer(&me)).await,
        app.put(BASE).header("authorization", bearer(&me)).await,
        app.patch(format!("{BASE}/{sid}"))
            .header("authorization", bearer(&me))
            .await,
        app.get(format!("{BASE}/{sid}"))
            .header("authorization", bearer(&me))
            .await,
        app.get(format!("{BASE}/devices/phone"))
            .header("authorization", bearer(&me))
            .await,
    ] {
        assert_eq!(res.status().as_u16(), 405);
    }
    assert_eq!(
        get(&app, &me).await.status().as_u16(),
        200,
        "nothing was revoked"
    );
    // a trailing slash is the same route (the framework normalises it), guard included
    let slashed = app
        .get("/auth/sessions/")
        .header("authorization", bearer(&me))
        .await;
    assert_eq!(slashed.status().as_u16(), 200);
    unauthenticated(&app.get("/auth/sessions/").await);
    unauthenticated(&app.delete("/auth/sessions/").await);
    assert_eq!(
        app.delete(format!("{BASE}/{sid}/")).await.status().as_u16(),
        401
    );
}

#[laravel::test(app = sp_app)]
async fn envelope_sp_laravel_api_wraps_success_and_404_uses_failure_body(app: Application) {
    let me = login(&app, "1", None).await;
    let list = get(&app, &me).await.json();
    assert_eq!(list["success"], true);
    assert_eq!(list["error_code"], 0);
    assert_eq!(list["data"]["sessions"].as_array().unwrap().len(), 1);
    let revoked = app
        .delete(BASE)
        .header("authorization", bearer(&me))
        .await
        .json();
    assert_eq!(
        revoked,
        json!({ "success": true, "error_code": 0, "data": { "revoked": true } })
    );
    let missing = app
        .delete(format!("{BASE}/{}", uuid::Uuid::new_v4()))
        .header("authorization", bearer(&me))
        .await;
    assert_eq!(missing.status().as_u16(), 404);
    assert_eq!(
        missing.json(),
        json!({ "success": false, "error_code": 10000, "message": "Not found.", "data": null })
    );
    let anon = app.get(BASE).await;
    assert_eq!(anon.status().as_u16(), 401);
    assert_eq!(anon.json()["error_code"], 10002);
}

#[laravel::test(app = laravel_app)]
async fn envelope_laravel_wraps_data(app: Application) {
    let me = login(&app, "1", None).await;
    let list = get(&app, &me).await.json();
    assert_eq!(list["data"]["sessions"].as_array().unwrap().len(), 1);
    let missing = app
        .delete(format!("{BASE}/devices/none"))
        .header("authorization", bearer(&me))
        .await;
    assert_eq!(missing.json(), json!({ "message": "Not found." }));
}

#[laravel::test(app = disabled_app)]
async fn routes_absent_when_disabled(app: Application) {
    let me = login(&app, "1", None).await;
    assert_eq!(get(&app, &me).await.status().as_u16(), 404);
    assert_eq!(delete(&app, BASE, &me).await.status().as_u16(), 404);
    assert!(handles().spy.total() == 0);
}

#[laravel::test(app = prefix_app)]
async fn prefix_is_honored_and_slashes_are_trimmed(app: Application) {
    let me = login(&app, "1", None).await;
    let other = login(&app, "1", None).await;
    let res = app
        .get("/api/me/sessions")
        .header("authorization", bearer(&me))
        .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json()["sessions"].as_array().unwrap().len(), 2);
    assert_eq!(
        get(&app, &me).await.status().as_u16(),
        404,
        "the default path is not mounted"
    );
    let del = app
        .delete(format!("/api/me/sessions/{}", other.session_id))
        .header("authorization", bearer(&me))
        .await;
    assert_eq!(del.status().as_u16(), 200);
}

static RAN: AtomicUsize = AtomicUsize::new(0);
static SAW_PRINCIPAL: AtomicUsize = AtomicUsize::new(0);

struct Probe;
impl Middleware for Probe {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        RAN.fetch_add(1, Ordering::SeqCst);
        if request.extension::<sp_jwt_rust::JwtPrincipal>().is_some() {
            SAW_PRINCIPAL.fetch_add(1, Ordering::SeqCst);
        }
        Ok(next.run(request).await)
    }
}

fn named_app() -> Application {
    builder_with(&[], |p| p.with_named_middleware("probe", Arc::new(Probe)))
        .with_config(|config, _| {
            config
                .section_mut::<sp_jwt_rust::SpJwtConfig>()
                .session_routes
                .middleware = vec!["probe".to_owned()];
        })
        .create()
}

#[laravel::test(app = named_app)]
async fn named_middleware_runs_after_auth(app: Application) {
    RAN.store(0, Ordering::SeqCst);
    SAW_PRINCIPAL.store(0, Ordering::SeqCst);
    let me = login(&app, "1", None).await;
    unauthenticated(&app.get(BASE).await);
    assert_eq!(
        RAN.load(Ordering::SeqCst),
        0,
        "an anonymous request never reaches it"
    );
    assert_eq!(get(&app, &me).await.status().as_u16(), 200);
    assert_eq!(RAN.load(Ordering::SeqCst), 1);
    assert_eq!(
        SAW_PRINCIPAL.load(Ordering::SeqCst),
        1,
        "it runs after the guard"
    );
}

fn unknown_middleware_app() -> Application {
    builder_with(&[], |p| p)
        .with_config(|config, _| {
            config
                .section_mut::<sp_jwt_rust::SpJwtConfig>()
                .session_routes
                .middleware = vec!["nope".to_owned()];
        })
        .create()
}

#[laravel::test(app = unknown_middleware_app)]
async fn unknown_middleware_name_mounts_nothing(app: Application) {
    let me = login(&app, "1", None).await;
    assert_eq!(
        get(&app, &me).await.status().as_u16(),
        404,
        "a route that cannot be guarded is not mounted"
    );
}

#[laravel::test(app = app)]
async fn principal_of_another_subject_type_only_sees_its_own_subject_sessions_and_an_api_key_bearer_is_401(
    app: Application,
) {
    let user = login(&app, "7", None).await;
    let svc = login_service(&app, "7").await;
    assert_eq!(
        ids(&get(&app, &svc).await.json()),
        vec![svc.session_id.to_string()]
    );
    // the same id under another subject type is another owner
    let res = delete(&app, &format!("{BASE}/{}", user.session_id), &svc).await;
    assert_eq!(res.status().as_u16(), 404);
    assert!(
        tokens(&app)
            .await
            .validate_access_token(user.access_token.expose())
            .await
            .is_ok()
    );
    unauthenticated(
        &app.get(BASE)
            .header("authorization", "Bearer spk_live_0123456789abcdef")
            .await,
    );
}

#[laravel::test(app = app)]
async fn expired_access_token_is_401_before_any_store_call(app: Application) {
    let me = login(&app, "1", None).await;
    handles().clock.advance(24 * 3600);
    unauthenticated(&get(&app, &me).await);
    unauthenticated(&delete(&app, BASE, &me).await);
    assert_eq!(handles().spy.total(), 0);
}

#[laravel::test(app = app)]
async fn revoked_access_token_is_401_before_any_store_call(app: Application) {
    let me = login(&app, "1", None).await;
    tokens(&app)
        .await
        .revoke_session(me.session_id)
        .await
        .unwrap();
    unauthenticated(&get(&app, &me).await);
    assert_eq!(handles().spy.total(), 0);
}

#[laravel::test(app = app)]
async fn five_hundred_one_sessions_are_capped_at_five_hundred(app: Application) {
    let me = login(&app, "1", None).await;
    for i in 0..500 {
        put(
            &*handles().store,
            &Spec::new("1", uuid::Uuid::new_v4()).created(NOW - 1000 - i),
        )
        .await;
    }
    let res = get(&app, &me).await;
    let body = res.json();
    let list = body["sessions"].as_array().unwrap();
    assert_eq!(list.len(), 500);
    assert!(
        ids(&body).contains(&me.session_id.to_string()),
        "the newest sessions are kept"
    );
}
