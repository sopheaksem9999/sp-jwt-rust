//! SPAPI-48 Task 4: the device and API key helpers (features `devices` and `api-keys`).

mod api_key_common;
mod device_common;

use device_common::{NOW, device_rig};
use serde_json::{Map, Value};
use sp_jwt_rust::modules::api_keys::ApiKeyContext;
use sp_jwt_rust::testing::JwtTokenTestHelper;
use sp_jwt_rust::{AccessTokenAuthenticator, AppEnv, SpJwtError};

#[tokio::test]
async fn device_token_has_device_scope_and_authenticates_on_authenticate_device() {
    let rig = device_rig();
    let helper = JwtTokenTestHelper::new(
        rig.tokens.clone(),
        &rig.cfg,
        &AppEnv::new("testing", false),
        rig.clock.clone(),
    )
    .unwrap();
    let pair = helper
        .device_token(&rig.service, Some("Test phone"))
        .await
        .unwrap();
    // the real authenticator accepts it as a device principal with the device scopes
    let principal = rig
        .tokens
        .authenticate(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.subject_type, "device");
    assert_eq!(principal.scopes, rig.cfg.devices.default_scopes);
    assert!(principal.scopes.iter().any(|s| s == "device"));
    // and the device behind it is live, named, and registered through the real service
    let device = rig.service.device_for_principal(&principal).await.unwrap();
    assert_eq!(device.name.as_deref(), Some("Test phone"));
    assert!(!device.is_revoked());
    // the token carries the device's public id like a registration token does
    let row = rig
        .tokens
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        row.device_id.as_deref(),
        Some(device.public_id.to_string().as_str())
    );
    // no name is fine, and each call is a new device
    let second = helper.device_token(&rig.service, None).await.unwrap();
    let second_principal = rig
        .tokens
        .authenticate(second.access_token.expose())
        .await
        .unwrap();
    assert_ne!(second_principal.subject_id, principal.subject_id);
    // a revoked device's token stops authenticating
    rig.service.revoke(device.public_id).await.unwrap();
    assert!(
        rig.tokens
            .authenticate(pair.access_token.expose())
            .await
            .is_err()
    );
    let _ = NOW;
}

#[tokio::test]
async fn api_key_returns_the_plaintext_of_a_real_key() {
    let r = api_key_common::Rig::new();
    let service = r.service();
    let rig = device_rig();
    let helper = JwtTokenTestHelper::new(
        rig.tokens.clone(),
        &rig.cfg,
        &AppEnv::new("testing", false),
        rig.clock.clone(),
    )
    .unwrap();
    let ctx = ApiKeyContext::for_company(7, "ERP", vec!["invoices.write".into()], Map::new());
    let key = helper.api_key(&service, ctx).await.unwrap();
    let principal = service.validate_api_key(key.expose(), None).await.unwrap();
    assert_eq!(principal.scopes, ["invoices.write"]);
    assert_eq!(principal.owner_type, "company");
    assert_eq!(principal.owner_id, "7");
    assert_eq!(principal.claims["company_id"], Value::from(7));
    assert!(!format!("{key:?}").contains(key.expose()));
    // the service's own validation applies: a context it refuses is an error
    let mut bad = api_key_common::ctx("acme");
    bad.scopes = vec!["has space".into()];
    let err = helper.api_key(&service, bad).await.unwrap_err();
    assert!(matches!(err, SpJwtError::InvalidInput { .. }), "{err:?}");
}
