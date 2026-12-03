//! SPAPI-44 Task 6: the sessions part of the contract harness (`CONTRACT_SESSIONS=1`): several
//! sessions of one user, the package routes under `/auth/sessions` and `NewDeviceLogin`.

use std::sync::Arc;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::{ContractEnv, ContractFlags, contract_app_events, seed_contract_user};
use sp_jwt_rust::{RecordingEventSink, SpJwtEvent};

const ISSUER: &str = "http://127.0.0.1:18000";

fn flags() -> ContractFlags {
    ContractFlags {
        sessions: true,
        ..ContractFlags::default()
    }
}

thread_local! {
    static SINK: std::cell::RefCell<Option<Arc<RecordingEventSink>>> = const { std::cell::RefCell::new(None) };
}

fn app() -> Application {
    let sink = Arc::new(RecordingEventSink::new());
    SINK.with(|s| *s.borrow_mut() = Some(sink.clone()));
    contract_app_events(flags(), ISSUER, "body", 0, Some(sink))
}

fn sink() -> Arc<RecordingEventSink> {
    SINK.with(|s| s.borrow().clone().expect("sink"))
}

struct Login {
    access: String,
    refresh: String,
}

async fn login_as(app: &Application, env: &ContractEnv, device: Option<&str>, ua: &str) -> Login {
    let mut req = app
        .post("/auth/login")
        .header("user-agent", ua)
        .json(json!({ "email": env.user_email, "password": env.user_password.expose() }));
    if let Some(device) = device {
        req = req.header("x-contract-device-id", device);
    }
    let res = req.await;
    res.assert_ok();
    let body = res.json();
    Login {
        access: body["token"]["access_token"].as_str().unwrap().to_owned(),
        refresh: body["token"]["refresh_token"].as_str().unwrap().to_owned(),
    }
}

async fn list(app: &Application, who: &Login) -> Vec<Value> {
    let res = app
        .get("/auth/sessions")
        .header("authorization", format!("Bearer {}", who.access))
        .await;
    res.assert_ok();
    res.json()["sessions"].as_array().unwrap().clone()
}

async fn me(app: &Application, who: &Login) -> u16 {
    app.get("/me")
        .header("authorization", format!("Bearer {}", who.access))
        .await
        .status()
        .as_u16()
}

async fn delete(app: &Application, who: &Login, path: &str) -> TestResponse {
    app.delete(path)
        .header("authorization", format!("Bearer {}", who.access))
        .await
}

#[laravel::test(app = app)]
async fn two_logins_list_two_sessions_with_one_current(app: Application) {
    let env = seed_contract_user(&app).await;
    let a = login_as(&app, &env, Some("phone"), "UA-phone").await;
    let b = login_as(&app, &env, Some("laptop"), "UA-laptop").await;
    let seen = list(&app, &b).await;
    // `seed_contract_user` signs the user in once (no device), which is a session too.
    assert_eq!(seen.len(), 3, "{seen:?}");
    let current: Vec<_> = seen.iter().filter(|s| s["current"] == true).collect();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0]["device_id"], "laptop");
    assert_eq!(current[0]["user_agent"], "UA-laptop");
    assert!(seen.iter().any(|s| s["device_id"] == "phone"));
    assert_eq!(me(&app, &a).await, 200);
}

#[laravel::test(app = app)]
async fn revoke_other_session_then_its_tokens_are_401_and_own_still_works(app: Application) {
    let env = seed_contract_user(&app).await;
    let a = login_as(&app, &env, Some("phone"), "UA").await;
    let b = login_as(&app, &env, Some("laptop"), "UA").await;
    let other = list(&app, &b)
        .await
        .into_iter()
        .find(|s| s["device_id"] == "phone")
        .unwrap();
    let id = other["id"].as_str().unwrap();
    delete(&app, &b, &format!("/auth/sessions/{id}"))
        .await
        .assert_ok();
    assert_eq!(me(&app, &a).await, 401);
    let refresh = app
        .post("/auth/refresh")
        .json(json!({ "refresh_token": a.refresh }))
        .await;
    assert_eq!(refresh.status().as_u16(), 401);
    assert_eq!(me(&app, &b).await, 200);
}

#[laravel::test(app = app)]
async fn revoke_others_with_delete_and_no_body_matches_js_package_route_expectation(
    app: Application,
) {
    let env = seed_contract_user(&app).await;
    let a = login_as(&app, &env, None, "UA").await;
    let b = login_as(&app, &env, None, "UA").await;
    let c = login_as(&app, &env, None, "UA").await;
    delete(&app, &c, "/auth/sessions").await.assert_ok();
    assert_eq!(me(&app, &a).await, 401);
    assert_eq!(me(&app, &b).await, 401);
    assert_eq!(me(&app, &c).await, 200);
    assert_eq!(list(&app, &c).await.len(), 1);
}

#[laravel::test(app = app)]
async fn foreign_session_id_is_404(app: Application) {
    let env = seed_contract_user(&app).await;
    let a = login_as(&app, &env, None, "UA").await;
    for id in [
        uuid::Uuid::new_v4().to_string(),
        "not-a-uuid".to_owned(),
        "1' OR '1'='1".to_owned(),
    ] {
        let res = delete(
            &app,
            &a,
            &format!("/auth/sessions/{}", id.replace(' ', "%20")),
        )
        .await;
        assert_eq!(res.status().as_u16(), 404, "{id}");
    }
    assert_eq!(me(&app, &a).await, 200);
    let anonymous = app.get("/auth/sessions").await;
    assert_eq!(anonymous.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn new_device_login_recorded_by_recording_sink_only_for_a_device_not_seen_before(
    app: Application,
) {
    let env = seed_contract_user(&app).await;
    let count = || {
        sink()
            .events()
            .iter()
            .filter(|e| matches!(e, SpJwtEvent::NewDeviceLogin { .. }))
            .count()
    };
    // The seeding sign-in left a history without a device, so the first named device is new.
    assert_eq!(count(), 0, "the seeding sign-in is the first sign-in ever");
    login_as(&app, &env, Some("phone"), "UA").await;
    assert_eq!(count(), 1, "a device the user never used");
    login_as(&app, &env, Some("phone"), "UA").await;
    assert_eq!(count(), 1, "the same device again");
    login_as(&app, &env, Some("tablet"), "UA").await;
    assert_eq!(count(), 2, "a second device");
}
