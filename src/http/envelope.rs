//! Token response shaping: the success payload and the envelope modes.
//!
//! As in PHP (`ResponseEnvelope::wrap`), only **success** payloads are wrapped. A failure is a
//! plain `{"message": ...}` body, except in `sp-laravel-api` mode, where it carries the
//! `sp-laravel-api` failure shape (`success: false`, `error_code`, `data: null`).

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{Map, Value, json};

pub use crate::config::ResponseEnvelopeMode;
use crate::error::{SpJwtError, SpJwtResult};
use crate::token::TokenPair;

/// A host-supplied envelope (PHP resolves a class name from the container; here the host
/// registers an implementation by name with `SpJwtRustServiceProvider::with_response_envelope`).
pub trait ResponseEnvelope: Send + Sync {
    /// Wraps a success payload.
    fn wrap(&self, payload: Value) -> Value;
    /// Shapes an error body. The token routes do not call this (PHP wraps successes only); it
    /// is for modules whose failures are enveloped.
    fn error(&self, status: u16, message: &str) -> Value;
}

/// The host-registered envelopes by name.
#[derive(Clone, Default)]
pub struct EnvelopeRegistry(HashMap<String, Arc<dyn ResponseEnvelope>>);

impl EnvelopeRegistry {
    pub fn register(&mut self, name: impl Into<String>, envelope: Arc<dyn ResponseEnvelope>) {
        self.0.insert(name.into(), envelope);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn ResponseEnvelope>> {
        self.0.get(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }
}

impl std::fmt::Debug for EnvelopeRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&String> = self.0.keys().collect();
        names.sort();
        f.debug_tuple("EnvelopeRegistry").field(&names).finish()
    }
}

/// `{access_token, [refresh_token], token_type: "Bearer", expires_in}` in PHP's key order.
/// `refresh_token` is included only when the transport allows the body to carry it.
pub fn token_payload(pair: &TokenPair, now: i64, include_refresh_body: bool) -> Value {
    let mut payload = Map::new();
    payload.insert(
        "access_token".to_owned(),
        Value::String(pair.access_token.expose().to_owned()),
    );
    if include_refresh_body {
        payload.insert(
            "refresh_token".to_owned(),
            Value::String(pair.refresh_token.expose().to_owned()),
        );
    }
    payload.insert("token_type".to_owned(), Value::String("Bearer".to_owned()));
    payload.insert("expires_in".to_owned(), json!(pair.expires_in(now)));
    Value::Object(payload)
}

/// Wraps a success payload for `mode`. An unregistered custom envelope name is a `Config` error
/// (the message names the config key, never the configured value).
pub fn wrap_success(
    mode: &ResponseEnvelopeMode,
    custom: &EnvelopeRegistry,
    payload: Value,
) -> SpJwtResult<Value> {
    match mode {
        ResponseEnvelopeMode::Raw => Ok(payload),
        ResponseEnvelopeMode::Laravel => Ok(json!({ "data": payload })),
        ResponseEnvelopeMode::SpApi => {
            Ok(json!({ "success": true, "error_code": 0, "data": payload }))
        }
        ResponseEnvelopeMode::Custom(name) => custom
            .get(name)
            .map(|envelope| envelope.wrap(payload))
            .ok_or_else(|| {
                SpJwtError::Config(
                    "token_endpoints.response_envelope names an envelope that is not registered"
                        .to_owned(),
                )
            }),
    }
}

/// The `sp-laravel-api` `error_code` of an HTTP failure status (`10002` INVALID_ACCESS, `10008`
/// PERMISSION_DENIED, `10004` INVALID_REQUEST, `10000` GENERAL_ERROR). `10010` is
/// INTERNAL_SERVER_ERROR there and is never used for a client error.
fn error_code(status: u16) -> u32 {
    match status {
        401 => 10002,
        403 => 10008,
        400 | 413 | 422 => 10004,
        500..=599 => 10010,
        _ => 10000,
    }
}

/// A failure body: `{"message"}` (raw, `laravel` and custom modes, as PHP) or the
/// `sp-laravel-api` failure shape.
pub fn failure_body(mode: &ResponseEnvelopeMode, status: u16, message: &str) -> Value {
    match mode {
        ResponseEnvelopeMode::SpApi => json!({
            "success": false,
            "error_code": error_code(status),
            "message": message,
            "data": null,
        }),
        _ => json!({ "message": message }),
    }
}
