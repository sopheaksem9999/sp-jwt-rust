//! The device routes: `POST /{prefix}/devices` (register) and `POST /{prefix}/devices/token`
//! (credential exchange). Thin wrappers over [`DeviceService`] with Laravel-shaped validation.
//!
//! Failure mapping: bad input is a Laravel-shaped `422` (a body that is not a JSON object is
//! empty input, an oversized body is `413`); one shared per-IP bucket answers `429` with
//! `Retry-After`; a refused credential or attestation is `401 {"message"}` with a fixed text;
//! everything else is a fixed `500`. The envelope wraps successes only.

use std::sync::Arc;

use laravel::http::header::{CACHE_CONTROL, PRAGMA, RETRY_AFTER};
use laravel::http::middleware::LimitBody;
use laravel::http::{HeaderValue, IntoResponse, Json, Middleware, Next, Request, Response};
use laravel::routing::Router;
use serde_json::{Map, Value, json};

use super::cookie::RefreshCookie;
use super::envelope::{failure_body, token_payload, wrap_success};
use super::ip::client_ip;
use super::router::valid_route_prefix;
use super::token::{MAX_BODY_BYTES, is_json};
use crate::config::ResponseEnvelopeMode;
use crate::error::SpJwtError;
use crate::modules::devices::{
    DeviceError, DeviceRateLimit, DeviceRegistration, DeviceService, MAX_ATTESTATION_BYTES,
};
use crate::provider::SpJwtServices;
use crate::token::TokenPair;

#[derive(Clone)]
struct DeviceInput(Map<String, Value>);

struct ReadJson {
    mode: ResponseEnvelopeMode,
}

impl Middleware for ReadJson {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let input = match request.load_input().await {
            Ok(()) if is_json(&request) => {
                match request
                    .content()
                    .map(|c| serde_json::from_slice::<Value>(c.as_ref()))
                {
                    Some(Ok(Value::Object(map))) => map,
                    _ => Map::new(),
                }
            }
            Ok(()) => Map::new(),
            Err(error) if error.status().as_u16() == 413 => {
                return Ok(Handlers::json(
                    413,
                    &failure_body(&self.mode, 413, "Payload too large."),
                ));
            }
            Err(_) => Map::new(),
        };
        request.extensions_mut().insert(DeviceInput(input));
        Ok(next.run(request).await)
    }
}

/// A trimmed string field: `Ok(None)` when absent, null or blank.
fn string_field(
    input: &Map<String, Value>,
    name: &str,
    max: usize,
    errors: &mut Vec<(String, String)>,
) -> Option<String> {
    match input.get(name) {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => {
            let t = s.trim_matches([' ', '\t', '\n', '\r']);
            if t.is_empty() {
                None
            } else if t.chars().any(char::is_control) {
                errors.push((
                    name.to_owned(),
                    format!(
                        "The {} field contains invalid characters.",
                        name.replace('_', " ")
                    ),
                ));
                None
            } else if t.chars().count() > max {
                errors.push((
                    name.to_owned(),
                    format!(
                        "The {} field must not be greater than {max} characters.",
                        name.replace('_', " ")
                    ),
                ));
                None
            } else {
                Some(t.to_owned())
            }
        }
        Some(_) => {
            errors.push((
                name.to_owned(),
                format!("The {} field must be a string.", name.replace('_', " ")),
            ));
            None
        }
    }
}

fn attestation_field(
    input: &Map<String, Value>,
    errors: &mut Vec<(String, String)>,
) -> Option<Map<String, Value>> {
    match input.get("attestation") {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => {
            let size = serde_json::to_vec(map).map_or(usize::MAX, |v| v.len());
            if size > MAX_ATTESTATION_BYTES {
                errors.push((
                    "attestation".to_owned(),
                    "The attestation field is too large.".to_owned(),
                ));
                None
            } else {
                Some(map.clone())
            }
        }
        Some(_) => {
            errors.push((
                "attestation".to_owned(),
                "The attestation field must be an array.".to_owned(),
            ));
            None
        }
    }
}

fn invalid(errors: Vec<(String, String)>) -> Value {
    let mut message = errors[0].1.clone();
    match errors.len() - 1 {
        0 => {}
        1 => message.push_str(" (and 1 more error)"),
        n => message.push_str(&format!(" (and {n} more errors)")),
    }
    let mut map = Map::new();
    for (name, text) in errors {
        if let Some(list) = map.entry(name).or_insert_with(|| json!([])).as_array_mut() {
            list.push(Value::String(text));
        }
    }
    json!({ "message": message, "errors": map })
}

struct Handlers {
    services: Arc<SpJwtServices>,
    devices: Arc<DeviceService>,
    limit: Arc<DeviceRateLimit>,
    cookie: RefreshCookie,
    mode: ResponseEnvelopeMode,
}

impl Handlers {
    fn json(status: u16, body: &Value) -> Response {
        let mut response = Json(body).into_response().with_status(status);
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }

    fn failure(&self, status: u16, message: &str) -> Response {
        Self::json(status, &failure_body(&self.mode, status, message))
    }

    fn server_error(&self) -> Response {
        self.failure(500, "Server Error.")
    }

    fn error(&self, error: &DeviceError) -> Response {
        match error {
            DeviceError::Rejected(failure) => self.failure(401, failure.message()),
            DeviceError::Error(SpJwtError::InvalidInput { .. }) => {
                Self::json(422, &json!({ "message": "The given data was invalid." }))
            }
            DeviceError::Error(SpJwtError::RateLimited { retry_after_secs }) => {
                self.rate_limited(*retry_after_secs)
            }
            DeviceError::Error(_) => self.server_error(),
        }
    }

    fn rate_limited(&self, retry_after_secs: u64) -> Response {
        let mut response = self.failure(429, "Too Many Attempts.");
        if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
            response.headers_mut().insert(RETRY_AFTER, value);
        }
        response
    }

    /// `Some(response)` when the request must stop at the shared per-IP bucket.
    async fn throttled(&self, request: &Request) -> Option<Response> {
        match self.limit.check(client_ip(request)).await {
            Ok(()) => None,
            Err(SpJwtError::RateLimited { retry_after_secs }) => {
                Some(self.rate_limited(retry_after_secs))
            }
            Err(_) => Some(self.server_error()),
        }
    }

    fn input(request: &Request) -> Map<String, Value> {
        request
            .extension::<DeviceInput>()
            .map(|i| i.0.clone())
            .unwrap_or_default()
    }

    fn success(&self, status: u16, extra: Vec<(&str, String)>, pair: &TokenPair) -> Response {
        let now = self.services.clock.now_unix();
        let mut payload = Map::new();
        for (key, value) in extra {
            payload.insert(key.to_owned(), Value::String(value));
        }
        if let Value::Object(tokens) = token_payload(pair, now, self.cookie.uses_body()) {
            payload.extend(tokens);
        }
        let Ok(body) = wrap_success(&self.mode, &self.services.envelopes, Value::Object(payload))
        else {
            return self.server_error();
        };
        let mut response = Self::json(status, &body);
        if self
            .cookie
            .try_attach(response.headers_mut(), pair)
            .is_err()
        {
            return self.server_error();
        }
        response
    }

    async fn register(&self, request: Request) -> Response {
        if let Some(response) = self.throttled(&request).await {
            return response;
        }
        let input = Self::input(&request);
        let mut errors = Vec::new();
        let platform = string_field(&input, "platform", 30, &mut errors);
        match &platform {
            None if !errors.iter().any(|(n, _)| n == "platform") => {
                errors.push(("platform".into(), "The platform field is required.".into()));
            }
            Some(p) if !self.devices.config().platforms.contains(p) => {
                errors.push((
                    "platform".into(),
                    "The selected platform is invalid.".into(),
                ));
            }
            _ => {}
        }
        let name = string_field(&input, "name", 255, &mut errors);
        let client_version = string_field(&input, "client_version", 50, &mut errors);
        let attestation = attestation_field(&input, &mut errors);
        if !errors.is_empty() {
            return Self::json(422, &invalid(errors));
        }
        let mut reg = DeviceRegistration::new(platform.as_deref().unwrap_or_default());
        reg.name = name;
        reg.client_version = client_version;
        reg.attestation = attestation;
        match self.devices.register_checked(reg).await {
            Ok(result) => self.success(
                201,
                vec![
                    ("device_id", result.device.public_id.to_string()),
                    ("device_credential", result.credential.expose().to_owned()),
                ],
                &result.tokens,
            ),
            Err(error) => self.error(&error),
        }
    }

    async fn exchange(&self, request: Request) -> Response {
        if let Some(response) = self.throttled(&request).await {
            return response;
        }
        let input = Self::input(&request);
        let mut errors = Vec::new();
        // the credential is bounded by the service (128 bytes); read a little more so an
        // oversized value is refused as a credential failure, not echoed
        let credential = string_field(&input, "credential", MAX_BODY_BYTES, &mut errors);
        if credential.is_none() && !errors.iter().any(|(n, _)| n == "credential") {
            errors.push((
                "credential".into(),
                "The credential field is required.".into(),
            ));
        }
        let attestation = attestation_field(&input, &mut errors);
        let Some(credential) = credential.filter(|_| errors.is_empty()) else {
            return Self::json(422, &invalid(errors));
        };
        let proof = match self
            .devices
            .authenticate_checked(&credential, attestation)
            .await
        {
            Ok(proof) => proof,
            Err(error) => return self.error(&error),
        };
        match self.devices.issue_token_pair(&proof, None).await {
            Ok(pair) => self.success(200, vec![("device_id", proof.public_id.to_string())], &pair),
            Err(_) => self.server_error(),
        }
    }
}

/// Mounts the two routes under `devices.route_prefix`. An invalid prefix or refresh cookie
/// setting mounts nothing (boot refuses the same configuration).
pub fn register_device_routes(
    routes: &mut Router,
    services: Arc<SpJwtServices>,
    devices: Arc<DeviceService>,
    limit: Arc<DeviceRateLimit>,
) {
    let cfg = &services.config.devices;
    if !cfg.enabled || !valid_route_prefix(&cfg.route_prefix) {
        return;
    }
    let Ok(cookie) = RefreshCookie::new(&services.config.token_endpoints) else {
        return;
    };
    let cookie = cookie.with_clock(services.clock.clone());
    let prefix = cfg.route_prefix.trim_matches('/').to_owned();
    let base = if prefix.is_empty() {
        String::new()
    } else {
        format!("/{prefix}")
    };
    let mode = services.config.token_endpoints.response_envelope.clone();
    let handlers = Arc::new(Handlers {
        services,
        devices,
        limit,
        cookie,
        mode: mode.clone(),
    });

    macro_rules! mount {
        ($path:literal, $method:ident) => {{
            let handlers = handlers.clone();
            routes
                .post(&format!("{base}{}", $path), move |request: Request| {
                    let handlers = handlers.clone();
                    async move { handlers.$method(request).await }
                })
                .middleware(LimitBody::bytes(MAX_BODY_BYTES))
                .middleware(ReadJson { mode: mode.clone() });
        }};
    }
    mount!("/devices", register);
    mount!("/devices/token", exchange);
}
