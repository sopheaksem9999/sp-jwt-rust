//! The first-factor OTP routes (`/{prefix}/request`, `/resend`, `/resend-by-destination`,
//! `/verify`): thin wrappers over [`FirstFactorOtpBroker`] with Laravel-shaped validation.
//!
//! Failure mapping: body validation is a Laravel-shaped `422`; a broker `InvalidInput` is
//! `422 {"message"}`; `RateLimited` is `429` with `Retry-After`; a wrong, expired, locked or
//! used code is a bare `401`; a delivery failure is `502`; everything else a fixed `500`.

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
use crate::modules::first_factor::FirstFactorOtpBroker;
use crate::modules::otp::OtpDestination;
use crate::provider::SpJwtServices;

/// The parsed JSON object body (empty when the body is absent, invalid or not JSON).
#[derive(Clone)]
struct OtpInput(Map<String, Value>);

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
        request.extensions_mut().insert(OtpInput(input));
        Ok(next.run(request).await)
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Rule {
    Required,
    Sometimes,
}

struct Field {
    name: &'static str,
    rule: Rule,
    max: Option<usize>,
    one_of: Option<&'static [&'static str]>,
}

const fn field(name: &'static str, rule: Rule) -> Field {
    Field {
        name,
        rule,
        max: None,
        one_of: None,
    }
}

impl Field {
    const fn max(mut self, max: usize) -> Self {
        self.max = Some(max);
        self
    }
    const fn one_of(mut self, values: &'static [&'static str]) -> Self {
        self.one_of = Some(values);
        self
    }
}

const CHANNELS: &[&str] = &["email", "sms"];

fn label(name: &str) -> String {
    name.replace('_', " ")
}

/// Validates `input` against `fields` as Laravel does (trimmed strings, empty is null; the first
/// failing rule of each field). Returns the cleaned values, or the `422` body.
fn validate(input: &Map<String, Value>, fields: &[Field]) -> Result<Map<String, Value>, Value> {
    let mut clean = Map::new();
    let mut errors: Vec<(&'static str, String)> = Vec::new();
    for f in fields {
        let value = input.get(f.name).map(|v| match v {
            Value::String(s) => {
                let t = s.trim_matches([' ', '\t', '\n', '\r']);
                if t.is_empty() {
                    Value::Null
                } else {
                    Value::String(t.to_owned())
                }
            }
            other => other.clone(),
        });
        let label = label(f.name);
        match value {
            None | Some(Value::Null) if f.rule == Rule::Required => {
                errors.push((f.name, format!("The {label} field is required.")));
            }
            None => {}
            Some(Value::String(s)) => {
                if let Some(max) = f.max
                    && s.chars().count() > max
                {
                    errors.push((
                        f.name,
                        format!("The {label} field must not be greater than {max} characters."),
                    ));
                } else if let Some(allowed) = f.one_of
                    && !allowed.contains(&s.as_str())
                {
                    errors.push((f.name, format!("The selected {label} is invalid.")));
                } else {
                    clean.insert(f.name.to_owned(), Value::String(s));
                }
            }
            Some(_) => {
                errors.push((f.name, format!("The {label} field must be a string.")));
            }
        }
    }
    if errors.is_empty() {
        return Ok(clean);
    }
    let mut message = errors[0].1.clone();
    match errors.len() - 1 {
        0 => {}
        1 => message.push_str(" (and 1 more error)"),
        n => message.push_str(&format!(" (and {n} more errors)")),
    }
    let mut map = Map::new();
    for (name, text) in errors {
        if let Some(list) = map
            .entry(name.to_owned())
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            list.push(Value::String(text));
        }
    }
    Err(json!({ "message": message, "errors": map }))
}

fn text<'a>(clean: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    clean.get(key).and_then(Value::as_str)
}

fn destination(clean: &Map<String, Value>) -> OtpDestination {
    let raw = text(clean, "destination").unwrap_or_default();
    match text(clean, "channel") {
        Some("email") => OtpDestination::email(raw),
        channel => OtpDestination::phone(raw, channel.unwrap_or("sms")),
    }
}

/// The fixed `422` text of a broker-level `InvalidInput` (no input value is echoed).
fn invalid_message(field: &str) -> &'static str {
    match field {
        "purpose" => "Purpose is not allowed.",
        "requested_type" => "Requested type is not allowed.",
        "destination" => "Destination is not valid.",
        "challenge_destination" => "Destination does not match the challenge.",
        "challenge" => "No active challenge for destination and purpose.",
        _ => "The given data was invalid.",
    }
}

struct Handlers {
    services: Arc<SpJwtServices>,
    broker: Arc<FirstFactorOtpBroker>,
    cookie: RefreshCookie,
}

impl Handlers {
    fn mode(&self) -> &ResponseEnvelopeMode {
        &self.services.config.first_factor_otp.response_envelope
    }

    fn json(status: u16, body: &Value) -> Response {
        let mut response = Json(body).into_response().with_status(status);
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }

    fn failure(&self, status: u16, message: &str) -> Response {
        Self::json(status, &failure_body(self.mode(), status, message))
    }

    fn error(&self, error: &SpJwtError) -> Response {
        match error {
            SpJwtError::Unauthenticated => self.failure(401, "Unauthenticated."),
            SpJwtError::InvalidInput { field } => {
                Self::json(422, &json!({ "message": invalid_message(field) }))
            }
            SpJwtError::RateLimited { retry_after_secs } => {
                let mut response = self.failure(429, "Too Many Attempts.");
                if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                    response.headers_mut().insert(RETRY_AFTER, value);
                }
                response
            }
            SpJwtError::DeliveryFailed { reason } => self.failure(502, reason),
            _ => self.failure(500, "Server Error."),
        }
    }

    fn input(request: &Request) -> Map<String, Value> {
        request
            .extension::<OtpInput>()
            .map(|i| i.0.clone())
            .unwrap_or_default()
    }

    fn ip(request: &Request) -> Option<String> {
        client_ip(request).map(|ip| ip.to_string())
    }

    fn accepted(&self, sent: &crate::modules::otp::OtpSent) -> Response {
        let payload = json!({
            "otp_id": sent.otp_id.to_string(),
            "destination_masked": sent.destination_masked,
            "expires_in": sent.expires_in,
        });
        match wrap_success(self.mode(), &self.services.envelopes, payload) {
            Ok(body) => Self::json(202, &body),
            Err(_) => self.failure(500, "Server Error."),
        }
    }

    async fn request(&self, request: Request) -> Response {
        let clean = match validate(
            &Self::input(&request),
            &[
                field("destination", Rule::Required).max(255),
                field("channel", Rule::Required).one_of(CHANNELS),
                field("purpose", Rule::Required).max(50),
                field("requested_type", Rule::Sometimes).max(50),
            ],
        ) {
            Ok(clean) => clean,
            Err(body) => return Self::json(422, &body),
        };
        let ip = Self::ip(&request);
        match self
            .broker
            .request(
                destination(&clean),
                text(&clean, "purpose").unwrap_or_default(),
                text(&clean, "requested_type"),
                ip.as_deref(),
            )
            .await
        {
            Ok(sent) => self.accepted(&sent),
            Err(error) => self.error(&error),
        }
    }

    async fn resend(&self, request: Request) -> Response {
        let clean = match validate(
            &Self::input(&request),
            &[
                field("otp_id", Rule::Required),
                field("destination", Rule::Required).max(255),
                field("channel", Rule::Required).one_of(CHANNELS),
            ],
        ) {
            Ok(clean) => clean,
            Err(body) => return Self::json(422, &body),
        };
        let ip = Self::ip(&request);
        match self
            .broker
            .resend(
                text(&clean, "otp_id").unwrap_or_default(),
                destination(&clean),
                ip.as_deref(),
            )
            .await
        {
            Ok(sent) => self.accepted(&sent),
            Err(error) => self.error(&error),
        }
    }

    async fn resend_by_destination(&self, request: Request) -> Response {
        let clean = match validate(
            &Self::input(&request),
            &[
                field("destination", Rule::Required).max(255),
                field("channel", Rule::Required).one_of(CHANNELS),
                field("purpose", Rule::Required).max(50),
            ],
        ) {
            Ok(clean) => clean,
            Err(body) => return Self::json(422, &body),
        };
        let ip = Self::ip(&request);
        match self
            .broker
            .resend_by_destination(
                destination(&clean),
                text(&clean, "purpose").unwrap_or_default(),
                ip.as_deref(),
            )
            .await
        {
            Ok(sent) => self.accepted(&sent),
            Err(error) => self.error(&error),
        }
    }

    async fn verify(&self, request: Request) -> Response {
        let clean = match validate(
            &Self::input(&request),
            &[
                field("otp_id", Rule::Required),
                field("code", Rule::Required).max(10),
                field("destination", Rule::Sometimes).max(255),
                field("channel", Rule::Sometimes).one_of(CHANNELS),
            ],
        ) {
            Ok(clean) => clean,
            Err(body) => return Self::json(422, &body),
        };
        // PHP: the destination is used only when both `destination` and `channel` are sent.
        let dest = (clean.contains_key("destination") && clean.contains_key("channel"))
            .then(|| destination(&clean));
        let ip = Self::ip(&request);
        let verified = match self
            .broker
            .verify(
                text(&clean, "otp_id").unwrap_or_default(),
                text(&clean, "code").unwrap_or_default(),
                dest,
                ip.as_deref(),
            )
            .await
        {
            Ok(verified) => verified,
            Err(error) => return self.error(&error),
        };
        let now = self.services.clock.now_unix();
        let mut payload = token_payload(&verified.pair, now, self.cookie.uses_body());
        if *self.mode() != ResponseEnvelopeMode::Raw
            && let Value::Object(map) = &mut payload
        {
            map.insert(
                "user".to_owned(),
                self.broker.serialize_user(verified.subject.as_ref()),
            );
        }
        let body = match wrap_success(self.mode(), &self.services.envelopes, payload) {
            Ok(body) => body,
            Err(_) => return self.failure(500, "Server Error."),
        };
        let mut response = Self::json(200, &body);
        if self
            .cookie
            .try_attach(response.headers_mut(), &verified.pair)
            .is_err()
        {
            return self.failure(500, "Server Error.");
        }
        response
    }
}

/// Mounts the four routes under `first_factor_otp.route_prefix`. An invalid prefix or refresh
/// cookie setting mounts nothing (boot refuses the same configuration).
pub fn register_first_factor_routes(
    routes: &mut Router,
    services: Arc<SpJwtServices>,
    broker: Arc<FirstFactorOtpBroker>,
) {
    let cfg = &services.config.first_factor_otp;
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
    let mode = cfg.response_envelope.clone();
    let handlers = Arc::new(Handlers {
        services,
        broker,
        cookie,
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
    mount!("/request", request);
    mount!("/resend", resend);
    mount!("/resend-by-destination", resend_by_destination);
    mount!("/verify", verify);
}
