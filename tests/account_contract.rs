//! SPAPI-45 Task 8: the account and API key routes of the contract harness
//! (`CONTRACT_ACCOUNT=1`, `CONTRACT_API_KEYS=1`).

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::modules::api_keys::{ApiKeyContext, ApiKeyService};
use sp_jwt_rust::testing::{
    CONTRACT_USER_EMAIL, ContractEnv, ContractFlags, contract_app_for, seed_contract_user,
};

const ISSUER: &str = "http://127.0.0.1:18000";
const LOOPBACK: [u8; 4] = [127, 0, 0, 1];

fn app() -> Application {
    contract_app_for(
        ContractFlags {
            account: true,
            api_keys: true,
            ..ContractFlags::default()
        },
        ISSUER,
        "body",
    )
}

fn plain_app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "body")
}

async fn login_as(app: &Application, email: &str, password: &str) -> TestResponse {
    app.post("/auth/login")
        .json(json!({ "email": email, "password": password }))
        .await
}

async fn logged_in(app: &Application) -> (ContractEnv, Value) {
    let env = seed_contract_user(app).await;
    let res = login_as(app, &env.user_email, env.user_password.expose()).await;
    res.assert_ok();
    let body = res.json();
    (env, body)
}

async fn last_token(app: &Application, which: &str) -> Option<String> {
    let res = app
        .get(format!("/__contract/last-{which}-token"))
        .with_ip(LOOPBACK)
        .await;
    (res.status().as_u16() == 200).then(|| res.json()["token"].as_str().unwrap().to_owned())
}

async fn forgot(app: &Application, email: &str) -> TestResponse {
    app.post("/auth/forgot-password")
        .json(json!({ "email": email }))
        .await
}

async fn reset(
    app: &Application,
    token: &str,
    email: &str,
    password: &str,
    confirmation: &str,
) -> TestResponse {
    app.post("/auth/reset-password")
        .json(json!({
            "token": token,
            "email": email,
            "password": password,
            "password_confirmation": confirmation,
        }))
        .await
}

#[laravel::test(app = app)]
async fn forgot_password_answers_identically_for_known_and_unknown_email(app: Application) {
    let known = forgot(&app, CONTRACT_USER_EMAIL).await;
    let known_token = last_token(&app, "reset").await;
    let unknown = forgot(&app, "nobody@example.test").await;
    assert_eq!(known.status().as_u16(), 202);
    assert_eq!(unknown.status().as_u16(), 202);
    assert_eq!(known.json(), json!({ "message": "ok" }));
    assert_eq!(known.json(), unknown.json());
    assert_eq!(known.text(), unknown.text());
    for header in ["content-type", "cache-control"] {
        assert_eq!(known.headers().get(header), unknown.headers().get(header));
    }
    // only the known address produced a token, and the unknown one changed nothing
    assert!(known_token.is_some());
    assert_eq!(last_token(&app, "reset").await, known_token);
    // case and whitespace do not matter for the known address
    assert_eq!(
        forgot(&app, " Contract@Example.TEST ")
            .await
            .status()
            .as_u16(),
        202
    );
    assert_ne!(last_token(&app, "reset").await, known_token);
}

#[laravel::test(app = app)]
async fn forgot_password_validates_input_and_the_token_endpoint_is_loopback_only(app: Application) {
    for body in [
        json!({}),
        json!({ "email": 5 }),
        json!({ "email": "" }),
        json!({ "email": "no-at-sign" }),
    ] {
        let res = app.post("/auth/forgot-password").json(body).await;
        assert_eq!(res.status().as_u16(), 422);
    }
    assert_eq!(
        app.post("/auth/forgot-password").await.status().as_u16(),
        422
    );
    forgot(&app, CONTRACT_USER_EMAIL).await;
    let token = last_token(&app, "reset").await.unwrap();
    // a peer that is not loopback never sees a token
    for ip in [[203, 0, 113, 7], [10, 0, 0, 1]] {
        let res = app.get("/__contract/last-reset-token").with_ip(ip).await;
        assert_eq!(res.status().as_u16(), 404);
        assert!(!res.text().contains(&token));
    }
}

#[laravel::test(app = app)]
async fn reset_password_with_valid_token_revokes_all_sessions_and_token_cannot_be_reused(
    app: Application,
) {
    let (env, body) = logged_in(&app).await;
    let access = body["token"]["access_token"].as_str().unwrap().to_owned();
    let refresh = body["token"]["refresh_token"].as_str().unwrap().to_owned();
    app.get("/me").token(&access).await.assert_ok();
    // a second device
    let (_, second) = logged_in(&app).await;
    let second_access = second["token"]["access_token"].as_str().unwrap().to_owned();

    forgot(&app, &env.user_email).await;
    let token = last_token(&app, "reset").await.unwrap();
    let res = reset(
        &app,
        &token,
        &env.user_email,
        "a-new-Password-1",
        "a-new-Password-1",
    )
    .await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json(), json!({ "message": "ok" }));

    // every session of the subject is gone
    assert_eq!(app.get("/me").token(&access).await.status().as_u16(), 401);
    assert_eq!(
        app.get("/me").token(&second_access).await.status().as_u16(),
        401
    );
    assert_eq!(
        app.post("/auth/token/refresh")
            .json(json!({ "refresh_token": refresh }))
            .await
            .status()
            .as_u16(),
        401
    );
    // the old password is dead (also the empty one), the new one logs in
    assert_eq!(
        login_as(&app, &env.user_email, env.user_password.expose())
            .await
            .status()
            .as_u16(),
        401
    );
    assert_eq!(
        login_as(&app, &env.user_email, "").await.status().as_u16(),
        401
    );
    login_as(&app, &env.user_email, "a-new-Password-1")
        .await
        .assert_ok();
    // single use
    let again = reset(
        &app,
        &token,
        &env.user_email,
        "another-Password-2",
        "another-Password-2",
    )
    .await;
    assert_eq!(again.status().as_u16(), 401);
    assert_eq!(
        login_as(&app, &env.user_email, "another-Password-2")
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test(app = app)]
async fn reset_with_token_for_other_email_is_401_and_changes_nothing(app: Application) {
    let env = seed_contract_user(&app).await;
    forgot(&app, &env.user_email).await;
    let token = last_token(&app, "reset").await.unwrap();
    let res = reset(
        &app,
        &token,
        "nobody@example.test",
        "a-new-Password-1",
        "a-new-Password-1",
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(res.json(), json!({ "message": "Unauthenticated." }));
    login_as(&app, &env.user_email, env.user_password.expose())
        .await
        .assert_ok();
    // the right owner can still use the token
    let ok = reset(
        &app,
        &token,
        &env.user_email,
        "a-new-Password-1",
        "a-new-Password-1",
    )
    .await;
    assert_eq!(ok.status().as_u16(), 200);
}

#[laravel::test(app = app)]
async fn reset_validates_input_and_wrong_tokens_lock_the_real_one(app: Application) {
    let env = seed_contract_user(&app).await;
    forgot(&app, &env.user_email).await;
    let token = last_token(&app, "reset").await.unwrap();
    for (password, confirmation) in [
        ("short", "short"),
        ("a-new-Password-1", "different-Password"),
        ("", ""),
    ] {
        let res = reset(&app, &token, &env.user_email, password, confirmation).await;
        assert_eq!(res.status().as_u16(), 422, "{password}");
    }
    assert_eq!(
        app.post("/auth/reset-password").await.status().as_u16(),
        422
    );
    // five wrong secrets for the real token id lock it, even for the right secret afterwards
    let id = token.split_once('.').unwrap().0;
    for _ in 0..5 {
        let wrong = format!("{id}.{}", "0".repeat(64));
        let res = reset(
            &app,
            &wrong,
            &env.user_email,
            "a-new-Password-1",
            "a-new-Password-1",
        )
        .await;
        assert_eq!(res.status().as_u16(), 401);
    }
    let res = reset(
        &app,
        &token,
        &env.user_email,
        "a-new-Password-1",
        "a-new-Password-1",
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    login_as(&app, &env.user_email, env.user_password.expose())
        .await
        .assert_ok();
}

#[laravel::test(app = app)]
async fn verify_email_valid_then_replay_fails_and_resend_needs_a_bearer(app: Application) {
    assert_eq!(
        app.post("/auth/resend-email-verification")
            .await
            .status()
            .as_u16(),
        401
    );
    let (_env, body) = logged_in(&app).await;
    let access = body["token"]["access_token"].as_str().unwrap().to_owned();
    let res = app
        .post("/auth/resend-email-verification")
        .token(&access)
        .await;
    assert_eq!(res.status().as_u16(), 202);
    let token = last_token(&app, "verification").await.unwrap();
    let ok = app
        .post("/auth/verify-email")
        .json(json!({ "token": token }))
        .await;
    assert_eq!(ok.status().as_u16(), 200);
    let replay = app
        .post("/auth/verify-email")
        .json(json!({ "token": token }))
        .await;
    assert_eq!(replay.status().as_u16(), 401);
    for body in [
        json!({}),
        json!({ "token": "garbage" }),
        json!({ "token": 5 }),
    ] {
        let res = app.post("/auth/verify-email").json(body).await;
        assert!(matches!(res.status().as_u16(), 401 | 422));
    }
}

async fn key_with(app: &Application, scopes: &[&str]) -> (uuid::Uuid, String) {
    let service: std::sync::Arc<ApiKeyService> = app.resolve::<ApiKeyService>().await.into();
    let made = service
        .create_api_key(ApiKeyContext {
            owner_type: "tenant".into(),
            owner_id: "t-1".into(),
            name: "harness".into(),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            claims: serde_json::Map::new(),
            expires_at: None,
            allowed_ips: None,
            created_by_type: None,
            created_by_id: None,
        })
        .await
        .unwrap();
    (made.api_key.id, made.plaintext_key.expose().to_owned())
}

async fn ping(app: &Application, key: Option<&str>) -> TestResponse {
    let mut req = app.get("/integrations/ping");
    if let Some(key) = key {
        req = req.header("authorization", format!("Bearer {key}"));
    }
    req.await
}

#[laravel::test(app = app)]
async fn api_key_route_200_with_scope_403_without_401_with_revoked_and_rotated_old_key(
    app: Application,
) {
    let env = seed_contract_user(&app).await;
    let seeded = env
        .api_key
        .as_ref()
        .expect("the seeded key")
        .expose()
        .to_owned();
    assert!(seeded.starts_with("spak_live_"));
    let res = ping(&app, Some(&seeded)).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.json()["message"], "pong");
    assert_eq!(ping(&app, None).await.status().as_u16(), 401);
    assert_eq!(ping(&app, Some("garbage")).await.status().as_u16(), 401);

    let (_, no_scope) = key_with(&app, &["other"]).await;
    let res = ping(&app, Some(&no_scope)).await;
    assert_eq!(res.status().as_u16(), 403);
    assert_eq!(res.json(), json!({ "message": "Forbidden." }));
    let (_, wildcard) = key_with(&app, &["*"]).await;
    assert_eq!(ping(&app, Some(&wildcard)).await.status().as_u16(), 200);

    let service: std::sync::Arc<ApiKeyService> = app.resolve::<ApiKeyService>().await.into();
    let (id, key) = key_with(&app, &["ping"]).await;
    assert_eq!(ping(&app, Some(&key)).await.status().as_u16(), 200);
    let rotated = service.rotate_api_key(id).await.unwrap();
    assert_eq!(ping(&app, Some(&key)).await.status().as_u16(), 401);
    assert_eq!(
        ping(&app, Some(rotated.plaintext_key.expose()))
            .await
            .status()
            .as_u16(),
        200
    );
    service.revoke_api_key(rotated.api_key.id).await.unwrap();
    assert_eq!(
        ping(&app, Some(rotated.plaintext_key.expose()))
            .await
            .status()
            .as_u16(),
        401
    );
    // a JWT is not an API key
    let (_, body) = logged_in(&app).await;
    let jwt = body["token"]["access_token"].as_str().unwrap();
    assert_eq!(ping(&app, Some(jwt)).await.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn env_lines_carry_the_api_key_only_when_enabled(app: Application) {
    let env = seed_contract_user(&app).await;
    assert!(
        env.lines()
            .iter()
            .any(|l| l.starts_with("SP_CONTRACT_API_KEY=spak_live_"))
    );
    let dbg = format!("{env:?}");
    assert!(!dbg.contains(env.api_key.as_ref().unwrap().expose()));
}

#[laravel::test(app = plain_app)]
async fn without_the_flags_none_of_the_routes_exist_and_no_key_is_printed(app: Application) {
    for path in [
        "/auth/forgot-password",
        "/auth/reset-password",
        "/auth/resend-email-verification",
        "/auth/verify-email",
    ] {
        assert_eq!(app.post(path).await.status().as_u16(), 404, "{path}");
    }
    assert_eq!(app.get("/integrations/ping").await.status().as_u16(), 404);
    assert_eq!(
        app.get("/__contract/last-reset-token")
            .with_ip(LOOPBACK)
            .await
            .status()
            .as_u16(),
        404
    );
    let env = seed_contract_user(&app).await;
    assert!(env.api_key.is_none());
    assert!(!env.lines().iter().any(|l| l.contains("API_KEY")));
}
