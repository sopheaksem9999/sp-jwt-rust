//! SPAPI-41 Task 1: token response shaping and the envelope modes.

use std::sync::Arc;

use serde_json::{Value, json};
use sp_jwt_rust::http::{
    EnvelopeRegistry, ResponseEnvelope, ResponseEnvelopeMode, failure_body, token_payload,
    wrap_success,
};
use sp_jwt_rust::{Secret, SpJwtError, TokenPair};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn pair(access_exp: i64) -> TokenPair {
    TokenPair {
        access_token: Secret::new("access.jwt.value"),
        refresh_token: Secret::new("refresh-id.refresh-secret"),
        access_expires_at: access_exp,
        refresh_expires_at: NOW + 86_400,
        access_id: Uuid::new_v4(),
        refresh_id: Uuid::new_v4(),
        session_id: Uuid::new_v4(),
    }
}

#[test]
fn raw_payload_has_access_token_type_bearer_expires_in_seconds() {
    let payload = token_payload(&pair(NOW + 900), NOW, true);
    assert_eq!(
        payload,
        json!({
            "access_token": "access.jwt.value",
            "refresh_token": "refresh-id.refresh-secret",
            "token_type": "Bearer",
            "expires_in": 900,
        })
    );
    // PHP key order: access_token, [refresh_token], token_type, expires_in.
    let keys: Vec<&str> = payload
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        ["access_token", "refresh_token", "token_type", "expires_in"]
    );
}

#[test]
fn refresh_token_present_only_when_body_allowed() {
    let with = token_payload(&pair(NOW + 900), NOW, true);
    let without = token_payload(&pair(NOW + 900), NOW, false);
    assert!(with.get("refresh_token").is_some());
    assert!(without.get("refresh_token").is_none());
    assert!(!without.to_string().contains("refresh-secret"));
}

#[test]
fn laravel_mode_wraps_in_data() {
    let payload = token_payload(&pair(NOW + 900), NOW, true);
    let wrapped = wrap_success(
        &ResponseEnvelopeMode::Laravel,
        &EnvelopeRegistry::default(),
        payload.clone(),
    )
    .unwrap();
    assert_eq!(wrapped, json!({ "data": payload }));
}

#[test]
fn sp_laravel_api_mode_success_envelope() {
    let payload = token_payload(&pair(NOW + 900), NOW, false);
    let wrapped = wrap_success(
        &ResponseEnvelopeMode::SpApi,
        &EnvelopeRegistry::default(),
        payload.clone(),
    )
    .unwrap();
    assert_eq!(
        wrapped,
        json!({ "success": true, "error_code": 0, "data": payload })
    );
    // Raw mode leaves the payload alone.
    assert_eq!(
        wrap_success(
            &ResponseEnvelopeMode::Raw,
            &EnvelopeRegistry::default(),
            payload.clone()
        )
        .unwrap(),
        payload
    );
}

#[test]
fn raw_failure_is_message_unauthenticated_and_sp_api_failure_has_10002() {
    assert_eq!(
        failure_body(&ResponseEnvelopeMode::Raw, 401, "Unauthenticated."),
        json!({ "message": "Unauthenticated." })
    );
    assert_eq!(
        failure_body(&ResponseEnvelopeMode::Laravel, 401, "Unauthenticated."),
        json!({ "message": "Unauthenticated." })
    );
    assert_eq!(
        failure_body(&ResponseEnvelopeMode::SpApi, 401, "Unauthenticated."),
        json!({ "success": false, "error_code": 10002, "message": "Unauthenticated.", "data": null })
    );
    // 10008 is PERMISSION_DENIED; 10010 (INTERNAL_SERVER_ERROR) is never a 4xx code.
    assert_eq!(
        failure_body(&ResponseEnvelopeMode::SpApi, 403, "Forbidden.")["error_code"],
        10008
    );
    assert_eq!(
        failure_body(&ResponseEnvelopeMode::SpApi, 413, "Payload too large.")["error_code"],
        10004
    );
    // A custom envelope does not change failures (PHP wraps successes only).
    assert_eq!(
        failure_body(
            &ResponseEnvelopeMode::Custom("acme".into()),
            401,
            "Unauthenticated."
        ),
        json!({ "message": "Unauthenticated." })
    );
}

struct Acme;
impl ResponseEnvelope for Acme {
    fn wrap(&self, payload: Value) -> Value {
        json!({ "acme": payload })
    }
    fn error(&self, status: u16, message: &str) -> Value {
        json!({ "acme_error": message, "status": status })
    }
}

#[test]
fn unknown_custom_envelope_name_errors() {
    let custom = ResponseEnvelopeMode::Custom("acme".into());
    let empty = EnvelopeRegistry::default();
    let err = wrap_success(&custom, &empty, json!({})).unwrap_err();
    assert!(matches!(err, SpJwtError::Config(_)));
    // The message names the config key, never the configured value.
    assert!(!err.to_string().contains("acme"));

    let mut registry = EnvelopeRegistry::default();
    registry.register("acme", Arc::new(Acme));
    assert!(registry.contains("acme"));
    assert_eq!(
        wrap_success(&custom, &registry, json!({"a": 1})).unwrap(),
        json!({ "acme": { "a": 1 } })
    );
    // A different name is still unknown.
    assert!(
        wrap_success(
            &ResponseEnvelopeMode::Custom("other".into()),
            &registry,
            json!({})
        )
        .is_err()
    );
}

#[test]
fn expires_in_never_negative() {
    // An access token already past its expiry.
    let payload = token_payload(&pair(NOW - 5), NOW, true);
    assert_eq!(payload["expires_in"], 0);
    let payload = token_payload(&pair(i64::MIN), i64::MAX, true);
    assert_eq!(payload["expires_in"], 0);
}
