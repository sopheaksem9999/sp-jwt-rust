//! SPAPI-43 Task 7: the first-factor OTP part of the contract harness (`CONTRACT_OTP=1`).

use laravel::testing::prelude::*;
use serde_json::json;
use sp_jwt_rust::testing::{
    CONTRACT_OTP_CODE, CONTRACT_OTP_DESTINATION, ContractFlags, contract_app_for,
    refuse_production, seed_contract_user,
};

const ISSUER: &str = "http://127.0.0.1:18000";

fn app() -> Application {
    contract_app_for(
        ContractFlags {
            first_factor_otp: true,
            ..ContractFlags::default()
        },
        ISSUER,
        "body",
    )
}

fn plain_app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "body")
}

fn request_body() -> serde_json::Value {
    json!({ "destination": CONTRACT_OTP_DESTINATION, "channel": "email", "purpose": "login" })
}

#[laravel::test(app = app)]
async fn request_then_verify_with_the_test_code_gives_tokens_usable_on_me(app: Application) {
    let res = app.post("/otp/request").json(request_body()).await;
    assert_eq!(res.status().as_u16(), 202);
    let otp_id = res.json()["otp_id"].as_str().unwrap().to_owned();
    let res = app
        .post("/otp/verify")
        .json(json!({ "otp_id": otp_id, "code": CONTRACT_OTP_CODE,
                       "destination": CONTRACT_OTP_DESTINATION, "channel": "email" }))
        .await;
    res.assert_ok();
    let access = res.json()["access_token"].as_str().unwrap().to_owned();
    assert!(res.json()["refresh_token"].as_str().is_some());
    let me = app
        .get("/me")
        .header("authorization", format!("Bearer {access}"))
        .await;
    me.assert_ok();
    assert_eq!(me.json()["email"], CONTRACT_OTP_DESTINATION);
}

#[laravel::test(app = app)]
async fn a_wrong_code_is_401_and_the_disabled_prefix_is_404(app: Application) {
    let otp_id = app.post("/otp/request").json(request_body()).await.json()["otp_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let res = app
        .post("/otp/verify")
        .json(json!({ "otp_id": otp_id, "code": "000000",
                       "destination": CONTRACT_OTP_DESTINATION, "channel": "email" }))
        .await;
    res.assert_unauthorized();
    for path in ["request", "resend", "verify"] {
        app.post(format!("/otp-disabled/{path}"))
            .json(request_body())
            .await
            .assert_not_found();
    }
}

#[laravel::test(app = plain_app)]
async fn without_the_flag_the_otp_routes_are_not_mounted(app: Application) {
    app.post("/otp/request")
        .json(request_body())
        .await
        .assert_not_found();
    assert!(seed_contract_user(&app).await.otp.is_none());
}

#[laravel::test(app = app)]
async fn print_env_carries_the_destination_and_code_only_when_enabled(app: Application) {
    let env = seed_contract_user(&app).await;
    let lines = env.lines();
    assert!(lines.contains(&format!(
        "SP_CONTRACT_OTP_DESTINATION={CONTRACT_OTP_DESTINATION}"
    )));
    assert!(lines.contains(&format!("SP_CONTRACT_OTP_CODE={CONTRACT_OTP_CODE}")));
    assert!(!format!("{env:?}").contains(CONTRACT_OTP_CODE));
}

#[test]
fn the_harness_refuses_a_production_environment() {
    assert!(refuse_production(Some("production")).is_err());
    assert!(refuse_production(Some("Prod")).is_err());
    assert!(refuse_production(Some("local")).is_ok());
}

#[test]
fn the_dart_smoke_analyzes_clean() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/contract/dart_smoke");
    let Ok(probe) = std::process::Command::new("dart").arg("--version").output() else {
        eprintln!("dart is not installed: skipped");
        return;
    };
    assert!(probe.status.success() || !probe.stderr.is_empty());
    let pub_get = std::process::Command::new("dart")
        .args(["pub", "get", "--offline"])
        .current_dir(dir)
        .output()
        .unwrap();
    if !pub_get.status.success() {
        eprintln!("dart packages are not available offline: skipped");
        return;
    }
    let out = std::process::Command::new("dart")
        .args(["analyze", "."])
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
}
