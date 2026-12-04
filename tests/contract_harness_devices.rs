//! SPAPI-46 Task 8: the contract harness with `CONTRACT_DEVICES=1`.

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::{ContractFlags, contract_app_for};

const ISSUER: &str = "http://127.0.0.1:18000";

fn app() -> Application {
    contract_app_for(
        ContractFlags {
            devices: true,
            sessions: cfg!(feature = "sessions"),
            ..ContractFlags::default()
        },
        ISSUER,
        "body",
    )
}

#[laravel::test(app = app)]
async fn harness_with_devices_registers_exchanges_refreshes_and_revokes_over_http(
    app: Application,
) {
    let res = app
        .post("/auth/devices")
        .json(json!({ "platform": "ios", "name": "Contract phone" }))
        .await;
    assert_eq!(res.status().as_u16(), 201);
    let made: Value = res.json();
    let credential = made["device_credential"].as_str().unwrap().to_owned();
    let device_id = made["device_id"].as_str().unwrap().to_owned();

    let res = app
        .post("/auth/devices/token")
        .json(json!({ "credential": credential }))
        .await;
    assert_eq!(res.status().as_u16(), 200);
    let exchanged: Value = res.json();
    assert_eq!(exchanged["device_id"], device_id);

    // the device's refresh token rotates through the shared refresh route
    let res = app
        .post("/auth/refresh")
        .json(json!({ "refresh_token": exchanged["refresh_token"] }))
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let refreshed: Value = res.json();
    assert!(refreshed["access_token"].is_string());

    // the old refresh token is spent
    let res = app
        .post("/auth/refresh")
        .json(json!({ "refresh_token": exchanged["refresh_token"] }))
        .await;
    assert_eq!(res.status().as_u16(), 401);

    // a malformed credential is the same 401 as an unknown one
    let res = app
        .post("/auth/devices/token")
        .json(json!({ "credential": "nope" }))
        .await;
    assert_eq!(res.status().as_u16(), 401);
}

#[laravel::test(app = app)]
async fn harness_without_the_flag_has_no_device_routes() {
    let app = contract_app_for(ContractFlags::default(), ISSUER, "body");
    let res = app
        .post("/auth/devices")
        .json(json!({ "platform": "ios" }))
        .await;
    assert_eq!(res.status().as_u16(), 404);
}
