//! SPAPI-42 Task 7: the MFA part of the contract harness (`CONTRACT_MFA=1`): the host-style
//! second-factor routes the client suites call.

mod mfa_common;

use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use mfa_common::{PERIOD, code_at_step};
use serde_json::{Value, json};
use sp_jwt_rust::SpJwtServices;
use sp_jwt_rust::testing::{
    CONTRACT_MFA_EMAIL, ContractEnv, ContractFlags, TestSubject, contract_app_for,
    contract_app_mfa, seed_contract_user,
};

const ISSUER: &str = "http://127.0.0.1:18000";

fn flags() -> ContractFlags {
    ContractFlags {
        mfa: true,
        ..ContractFlags::default()
    }
}

/// Resend cooldown 0: a resend right after login is allowed (what the JS suite needs).
fn app() -> Application {
    contract_app_mfa(flags(), ISSUER, "body", 0)
}

/// The package default cooldown (60 seconds) is enforced.
fn cooldown_app() -> Application {
    contract_app_mfa(flags(), ISSUER, "body", 60)
}

fn plain_app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "body")
}

async fn login_mfa(app: &Application, env: &ContractEnv) -> TestResponse {
    let (email, password) = env.mfa_user.as_ref().expect("mfa user is seeded");
    app.post("/auth/login")
        .json(json!({ "email": email, "password": password.expose() }))
        .await
}

async fn challenge(app: &Application, env: &ContractEnv) -> String {
    let res = login_mfa(app, env).await;
    res.assert_ok();
    res.json()["challenge_id"]
        .as_str()
        .expect("challenge_id")
        .to_owned()
}

async fn last_code(app: &Application) -> String {
    let res = app.get("/__contract/last-otp").await;
    res.assert_ok();
    res.json()["code"].as_str().expect("code").to_owned()
}

async fn second_factor(app: &Application, challenge: &str, code: &str) -> TestResponse {
    app.post("/auth/login/2fa")
        .json(json!({ "challenge_id": challenge, "code": code }))
        .await
}

fn wrong(not: &str) -> String {
    if not == "000000" { "000001" } else { "000000" }.to_owned()
}

#[laravel::test(app = app)]
async fn login_of_mfa_user_returns_challenge_id_and_no_tokens(app: Application) {
    let env = seed_contract_user(&app).await;
    assert_eq!(
        env.mfa_user.as_ref().map(|(e, _)| e.as_str()),
        Some(CONTRACT_MFA_EMAIL)
    );
    let res = login_mfa(&app, &env).await;
    res.assert_ok();
    let body = res.json();
    let id = body["challenge_id"].as_str().expect("challenge_id");
    assert_eq!(id.len(), 36);
    assert!(uuid::Uuid::parse_str(id).is_ok());
    let text = res.text();
    for forbidden in ["access_token", "refresh_token", "\"token\""] {
        assert!(!text.contains(forbidden), "{text}");
    }
    assert!(
        !text.contains(&last_code(&app).await),
        "the code never travels in the response"
    );
    // The base user is unaffected: no second factor, a token pair.
    let res = app
        .post("/auth/login")
        .json(json!({ "email": env.user_email, "password": env.user_password.expose() }))
        .await;
    res.assert_ok();
    assert!(res.json()["token"]["access_token"].is_string());
    // Wrong password: the same 401 as ever, and no challenge is created.
    let res = app
        .post("/auth/login")
        .json(json!({ "email": CONTRACT_MFA_EMAIL, "password": "wrong" }))
        .await;
    assert_eq!(res.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn second_factor_with_otp_returns_token_pair_and_replay_fails(app: Application) {
    let env = seed_contract_user(&app).await;
    let id = challenge(&app, &env).await;
    let code = last_code(&app).await;
    let res = second_factor(&app, &id, &code).await;
    res.assert_ok();
    let body = res.json();
    assert_eq!(body["user"]["email"], CONTRACT_MFA_EMAIL);
    let access = body["token"]["access_token"]
        .as_str()
        .expect("access token");
    assert!(body["token"]["refresh_token"].is_string());
    let me = app.get("/me").token(access).await;
    me.assert_ok();
    assert_eq!(me.json()["email"], CONTRACT_MFA_EMAIL);
    // Replay: the challenge and the code are spent.
    assert_eq!(second_factor(&app, &id, &code).await.status().as_u16(), 401);
    // `otp` is accepted as the code's field name (the PHP tutorial's spelling).
    let id = challenge(&app, &env).await;
    let code = last_code(&app).await;
    let res = app
        .post("/auth/login/2fa")
        .json(json!({ "challenge_id": id, "otp": code }))
        .await;
    res.assert_ok();
}

#[laravel::test(app = app)]
async fn second_factor_with_totp_and_recovery_code_work(app: Application) {
    let env = seed_contract_user(&app).await;
    // First login through the OTP to learn the user id, then enrol an authenticator.
    let id = challenge(&app, &env).await;
    let code = last_code(&app).await;
    let done: Value = second_factor(&app, &id, &code).await.json();
    let user = done["user"]["id"].as_str().expect("user id").to_owned();
    let services = app.resolve::<SpJwtServices>().await;
    let totp = services
        .mfa
        .as_ref()
        .and_then(|m| m.totp.clone())
        .expect("totp is on");
    let subject = TestSubject::new(&user);
    let enrolment = totp.enrol(&subject, CONTRACT_MFA_EMAIL).await.unwrap();
    let secret = enrolment.secret.expose().to_owned();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let step = now / PERIOD;
    let recovery = totp
        .confirm(&subject, &code_at_step(&secret, step, 6))
        .await
        .unwrap();

    // Authenticator code (a later step than the confirmation one, inside the window).
    let id = challenge(&app, &env).await;
    let totp_code = code_at_step(&secret, step + 1, 6);
    let res = second_factor(&app, &id, &totp_code).await;
    res.assert_ok();
    assert!(res.json()["token"]["access_token"].is_string());
    // The same step cannot be used twice, on a fresh challenge either.
    let id = challenge(&app, &env).await;
    assert_eq!(
        second_factor(&app, &id, &totp_code).await.status().as_u16(),
        401
    );
    // A recovery code, once.
    let res = second_factor(&app, &id, recovery[0].expose()).await;
    res.assert_ok();
    let id = challenge(&app, &env).await;
    assert_eq!(
        second_factor(&app, &id, recovery[0].expose())
            .await
            .status()
            .as_u16(),
        401
    );
}

#[laravel::test(app = app)]
async fn wrong_code_is_401_and_sixth_attempt_is_401_even_with_correct_code(app: Application) {
    let env = seed_contract_user(&app).await;
    let id = challenge(&app, &env).await;
    let code = last_code(&app).await;
    for _ in 0..5 {
        let res = second_factor(&app, &id, &wrong(&code)).await;
        assert_eq!(res.status().as_u16(), 401);
        assert!(!res.text().contains(&code));
    }
    assert_eq!(second_factor(&app, &id, &code).await.status().as_u16(), 401);
    // Hostile input is the same 401, never a 500.
    for body in [
        json!({}),
        json!({ "challenge_id": id }),
        json!({ "challenge_id": 5, "code": [1] }),
        json!({ "challenge_id": "not-a-uuid", "code": "123456" }),
        json!({ "challenge_id": uuid::Uuid::new_v4().to_string(), "code": "123456" }),
    ] {
        assert_eq!(
            app.post("/auth/login/2fa")
                .json(body)
                .await
                .status()
                .as_u16(),
            401
        );
    }
}

#[laravel::test(app = cooldown_app)]
async fn resend_inside_the_cooldown_is_429_with_retry_after(app: Application) {
    let env = seed_contract_user(&app).await;
    let id = challenge(&app, &env).await;
    let res = app
        .post("/auth/login/2fa/resend")
        .json(json!({ "challenge_id": id }))
        .await;
    assert_eq!(res.status().as_u16(), 429);
    let secs: u64 = res
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok())
        .expect("Retry-After");
    assert!((1..=60).contains(&secs), "{secs}");
    assert_eq!(res.json()["retry_after"], secs);
}

#[laravel::test(app = app)]
async fn resend_returns_202_shape_and_the_old_code_stops_working(app: Application) {
    let env = seed_contract_user(&app).await;
    let id = challenge(&app, &env).await;
    let first = last_code(&app).await;
    let res = app
        .post("/auth/login/2fa/resend")
        .json(json!({ "challenge_id": id }))
        .await;
    assert_eq!(res.status().as_u16(), 202);
    assert_eq!(res.json(), json!({ "message": "OTP sent." }));
    let second = last_code(&app).await;
    assert_ne!(first, second, "a fresh code is sent");
    assert_eq!(
        second_factor(&app, &id, &first).await.status().as_u16(),
        401
    );
    second_factor(&app, &id, &second).await.assert_ok();
    // Unknown, malformed and missing challenge ids are the same 401.
    for body in [
        json!({}),
        json!({ "challenge_id": "x" }),
        json!({ "challenge_id": uuid::Uuid::new_v4().to_string() }),
        json!({ "challenge_id": id }),
    ] {
        assert_eq!(
            app.post("/auth/login/2fa/resend")
                .json(body)
                .await
                .status()
                .as_u16(),
            401
        );
    }
}

#[laravel::test(app = plain_app)]
async fn mfa_routes_and_the_last_otp_route_exist_only_when_the_flag_is_on(app: Application) {
    for path in ["/__contract/last-otp"] {
        assert_eq!(app.get(path).await.status().as_u16(), 404, "{path}");
    }
    for path in ["/auth/login/2fa", "/auth/login/2fa/resend"] {
        assert_eq!(
            app.post(path).json(json!({})).await.status().as_u16(),
            404,
            "{path}"
        );
    }
    let env = seed_contract_user(&app).await;
    assert!(env.mfa_user.is_none());
    assert!(
        env.lines()
            .iter()
            .all(|l| !l.starts_with("SP_CONTRACT_MFA_"))
    );
    assert!(!format!("{env:?}").contains(env.user_password.expose()));
}

#[laravel::test(app = app)]
async fn env_lines_carry_the_mfa_credentials_only_with_the_flag_and_debug_redacts(
    app: Application,
) {
    let env = seed_contract_user(&app).await;
    let lines = env.lines();
    let (email, password) = env.mfa_user.clone().expect("mfa user");
    assert!(lines.contains(&format!("SP_CONTRACT_MFA_EMAIL={email}")));
    assert!(lines.contains(&format!("SP_CONTRACT_MFA_PASSWORD={}", password.expose())));
    let shown = format!("{env:?}");
    assert!(!shown.contains(password.expose()) && !shown.contains(env.user_password.expose()));
}
