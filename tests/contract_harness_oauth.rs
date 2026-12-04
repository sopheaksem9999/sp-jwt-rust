//! SPAPI-47b Task 12: the contract harness with `CONTRACT_OAUTH=1`.

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::{ContractFlags, contract_app_for, seed_contract_user};

const ISSUER: &str = "http://127.0.0.1:18000";

fn app() -> Application {
    contract_app_for(
        ContractFlags {
            oauth: true,
            ..ContractFlags::default()
        },
        ISSUER,
        "body",
    )
}

fn plain_app() -> Application {
    contract_app_for(ContractFlags::default(), ISSUER, "body")
}

fn value(lines: &[String], name: &str) -> Option<String> {
    lines
        .iter()
        .find_map(|l| l.strip_prefix(&format!("{name}=")))
        .map(str::to_owned)
}

fn basic(id: &str, secret: &str) -> String {
    use base64::Engine;
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
    )
}

#[laravel::test(app = app)]
async fn print_env_carries_a_working_confidential_client(app: Application) {
    let lines = seed_contract_user(&app).await.lines();
    let id = value(&lines, "SP_CONTRACT_OAUTH_CLIENT_ID").expect("client id");
    let secret = value(&lines, "SP_CONTRACT_OAUTH_CLIENT_SECRET").expect("client secret");
    assert!(uuid::Uuid::parse_str(&id).is_ok(), "ids are uuids");
    // the client authenticates against /oauth/introspect and an unknown token is inactive
    let res = app
        .post("/oauth/introspect")
        .header("authorization", basic(&id, &secret))
        .header("content-type", "application/json")
        .body(json!({ "token": "spoat_unknown.token" }).to_string())
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let body: Value = res.json();
    assert_eq!(body, json!({ "active": false }));
    // a wrong secret is invalid_client (401)
    let res = app
        .post("/oauth/introspect")
        .header("authorization", basic(&id, "wrong"))
        .header("content-type", "application/json")
        .body(json!({ "token": "x" }).to_string())
        .await;
    assert_eq!(res.status().as_u16(), 401);
    let body: Value = res.json();
    assert_eq!(body["error"], "invalid_client");
    // revoke of an unknown token is a quiet 200
    let res = app
        .post("/oauth/revoke")
        .header("authorization", basic(&id, &secret))
        .header("content-type", "application/json")
        .body(json!({ "token": "spoat_unknown.token" }).to_string())
        .await;
    assert_eq!(res.status().as_u16(), 200);
    // client_credentials works for the seeded client
    let res = app
        .post("/oauth/token")
        .header("authorization", basic(&id, &secret))
        .header("content-type", "application/json")
        .body(json!({ "grant_type": "client_credentials" }).to_string())
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
}

#[laravel::test(app = app)]
async fn the_device_and_exchange_grants_are_on_for_the_harness(app: Application) {
    let lines = seed_contract_user(&app).await.lines();
    let id = value(&lines, "SP_CONTRACT_OAUTH_CLIENT_ID").unwrap();
    let secret = value(&lines, "SP_CONTRACT_OAUTH_CLIENT_SECRET").unwrap();
    let res = app
        .post("/oauth/device_authorization")
        .header("authorization", basic(&id, &secret))
        .header("content-type", "application/json")
        .body("{}".to_owned())
        .await;
    assert_eq!(res.status().as_u16(), 200, "{}", res.text());
    let body: Value = res.json();
    assert!(body["device_code"].as_str().unwrap().starts_with("spdc_"));
    // exchange of an unknown subject is invalid_grant, not unsupported_grant_type
    let res = app
        .post("/oauth/token")
        .header("authorization", basic(&id, &secret))
        .header("content-type", "application/json")
        .body(
            json!({
                "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                "subject_token": "nope",
                "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            })
            .to_string(),
        )
        .await;
    let body: Value = res.json();
    assert_eq!(body["error"], "invalid_grant");
}

#[laravel::test(app = plain_app)]
async fn without_the_flag_there_is_no_oauth_route_and_no_oauth_env(app: Application) {
    let lines = seed_contract_user(&app).await.lines();
    assert!(value(&lines, "SP_CONTRACT_OAUTH_CLIENT_ID").is_none());
    assert!(value(&lines, "SP_CONTRACT_OAUTH_CLIENT_SECRET").is_none());
    let res = app
        .post("/oauth/introspect")
        .header("content-type", "application/json")
        .body("{}".to_owned())
        .await;
    assert_eq!(res.status().as_u16(), 404);
}

#[laravel::test(app = app)]
async fn env_debug_never_prints_the_client_secret(app: Application) {
    let env = seed_contract_user(&app).await;
    let secret = value(&env.lines(), "SP_CONTRACT_OAUTH_CLIENT_SECRET").unwrap();
    assert!(!format!("{env:?}").contains(&secret));
}
