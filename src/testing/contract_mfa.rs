//! The MFA part of the contract harness (SPAPI-42 Task 7), compiled with the `mfa` feature.
//!
//! The seeded second user's login answers `{ "challenge_id": "<uuid>" }` (an OTP is created and
//! "sent" through an in-process capturing sender). Host-style routes finish the login:
//! `POST /auth/login/2fa` (`{challenge_id, code}`: an OTP, an authenticator code or a recovery
//! code, answered with the same token payload as `/auth/login`) and
//! `POST /auth/login/2fa/resend` (`{challenge_id}`). The captured code is readable only through
//! `GET /__contract/last-otp` on the loopback harness; this module never exists in a build
//! without the `testing` feature.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::Engine;
use laravel::container::Inject;
use laravel::http::header::RETRY_AFTER;
use laravel::http::{HeaderValue, Request, Response};
use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Value, json};
use uuid::Uuid;

use super::contract::{
    ContractDirectory, issue_login_response, json_response, server_error, unauthenticated,
};
use crate::config::ResponseEnvelopeMode;
use crate::config::SpJwtConfig;
use crate::contracts::TokenContext;
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::http::failure_body;
use crate::modules::mfa::MfaServices;
use crate::modules::otp::{OtpChannelSender, OtpDestination, OtpDispatch};
use crate::provider::SpJwtServices;
use crate::secret::Secret;
use crate::testing::TestSubject;
use crate::token::TokenService;

/// The in-process OTP "delivery": remembers the last code and the latest OTP of each challenge.
#[derive(Default)]
pub struct OtpCapture {
    last: Mutex<Option<(Uuid, Secret)>>,
    latest_of_challenge: Mutex<HashMap<Uuid, Uuid>>,
}

impl std::fmt::Debug for OtpCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OtpCapture([redacted])")
    }
}

impl OtpChannelSender for OtpCapture {
    fn send<'a>(&'a self, d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Ok(mut last) = self.last.lock() {
                *last = Some((d.otp_id, d.code.clone()));
            }
            if let (Some(challenge), Ok(mut map)) =
                (d.challenge_id, self.latest_of_challenge.lock())
            {
                map.insert(challenge, d.otp_id);
            }
            Ok(())
        })
    }
}

impl OtpCapture {
    fn latest_otp(&self, challenge: Uuid) -> Option<Uuid> {
        self.latest_of_challenge
            .lock()
            .ok()?
            .get(&challenge)
            .copied()
    }
}

/// Turns the MFA modules on for the harness: OTP and TOTP enabled, a random TOTP key (never
/// written anywhere), and the resend cooldown the run asked for.
pub(super) fn configure(cfg: &mut SpJwtConfig, resend_cooldown_secs: i64) {
    let mut key = [0u8; 32];
    OsRng.fill_bytes(&mut key);
    cfg.mfa.enabled = true;
    cfg.mfa.otp.enabled = true;
    cfg.mfa.otp.resend_cooldown_seconds = resend_cooldown_secs;
    cfg.mfa.totp.enabled = true;
    cfg.mfa.totp.issuer = "Contract Harness".to_owned();
    cfg.mfa.totp.encryption_key = Some(Secret::new(format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode(key)
    )));
}

fn services_of(services: &SpJwtServices) -> Option<Arc<MfaServices>> {
    services.mfa.clone()
}

fn error_response(error: &SpJwtError) -> Response {
    match error {
        SpJwtError::Unauthenticated => unauthenticated(),
        SpJwtError::RateLimited { retry_after_secs } => {
            let mut body = failure_body(&ResponseEnvelopeMode::Raw, 429, "Too many requests.");
            if let Some(map) = body.as_object_mut() {
                map.insert("retry_after".to_owned(), json!(retry_after_secs));
            }
            let mut response = json_response(429, &body);
            if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                response.headers_mut().insert(RETRY_AFTER, value);
            }
            response
        }
        _ => server_error(),
    }
}

/// The first step for a user with a second factor: a challenge with a fresh OTP, answered as
/// `{ "challenge_id": .. }` (what the client suites detect as `second_factor_required`).
pub(super) async fn start_challenge(
    services: &SpJwtServices,
    user_id: &str,
    email: &str,
) -> Response {
    let Some(mfa) = services_of(services) else {
        return server_error();
    };
    let Some(otp) = mfa.otp.clone() else {
        return server_error();
    };
    let Ok(context) = TokenContext::new() else {
        return server_error();
    };
    let challenge = match mfa
        .challenges
        .create(&TestSubject::new(user_id), context)
        .await
    {
        Ok(challenge) => challenge,
        Err(error) => return error_response(&error),
    };
    match otp
        .create_otp(&challenge.id.to_string(), OtpDestination::email(email))
        .await
    {
        Ok(_) => json_response(
            200,
            // `mfa_required` is what the Dart client looks for, `challenge_id` the JS client.
            &json!({
                "message": "OTP sent.",
                "mfa_required": true,
                "challenge_id": challenge.id.to_string(),
            }),
        ),
        Err(error) => error_response(&error),
    }
}

fn field(request: &Request, name: &str) -> Option<String> {
    let value = request
        .content()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes.as_ref()).ok())?;
    value.get(name).and_then(Value::as_str).map(str::to_owned)
}

/// `POST /auth/login/2fa`: `{challenge_id, code}` (`otp` is accepted as the code's name too).
pub(super) async fn login_2fa(
    services: Inject<SpJwtServices>,
    tokens: Inject<TokenService>,
    directory: Inject<ContractDirectory>,
    mut request: Request,
) -> Response {
    let services: Arc<SpJwtServices> = services.into();
    let tokens: Arc<TokenService> = tokens.into();
    let directory: Arc<ContractDirectory> = directory.into();
    let _ = request.load_input().await;
    let (Some(challenge_id), Some(code)) = (
        field(&request, "challenge_id"),
        field(&request, "code").or_else(|| field(&request, "otp")),
    ) else {
        return unauthenticated();
    };
    let Some(mfa) = services_of(&services) else {
        return server_error();
    };
    let record = match mfa.challenges.resolve(&challenge_id).await {
        Ok(record) => record,
        Err(error) => return error_response(&error),
    };
    // One code field serves three methods: an authenticator code or an OTP are digits, a
    // recovery code is not. A digit code is tried as the OTP first, then (when the user has an
    // authenticator) as the authenticator code.
    let outcome = verify(&mfa, &challenge_id, &record.methods, &code).await;
    match outcome {
        Ok(context) => {
            let email = directory.email_of(&record.user_id).unwrap_or_default();
            issue_login_response(&services, &tokens, &record.user_id, &email, context).await
        }
        Err(error) => error_response(&error),
    }
}

async fn verify(
    mfa: &MfaServices,
    challenge_id: &str,
    methods: &[String],
    code: &str,
) -> SpJwtResult<TokenContext> {
    let digits = code.trim().bytes().all(|b| b.is_ascii_digit());
    if digits {
        if let Some(otp) = &mfa.otp {
            match otp.verify_otp(challenge_id, code).await {
                Err(SpJwtError::Unauthenticated) => {}
                other => return other,
            }
        }
        if methods.iter().any(|m| m == "totp")
            && let Some(totp) = &mfa.totp
        {
            return totp.verify_totp(challenge_id, code).await;
        }
        return Err(SpJwtError::Unauthenticated);
    }
    match (&mfa.totp, methods.iter().any(|m| m == "totp")) {
        (Some(totp), true) => totp.verify_recovery_code(challenge_id, code).await,
        _ => Err(SpJwtError::Unauthenticated),
    }
}

/// `POST /auth/login/2fa/resend`: `{challenge_id}` -> `202 {"message":"OTP sent."}`; a resend
/// inside the cooldown is `429` with `Retry-After`.
pub(super) async fn resend(
    services: Inject<SpJwtServices>,
    capture: Inject<OtpCapture>,
    directory: Inject<ContractDirectory>,
    mut request: Request,
) -> Response {
    let services: Arc<SpJwtServices> = services.into();
    let capture: Arc<OtpCapture> = capture.into();
    let directory: Arc<ContractDirectory> = directory.into();
    let _ = request.load_input().await;
    let Some(challenge_id) = field(&request, "challenge_id") else {
        return unauthenticated();
    };
    let Some(mfa) = services_of(&services) else {
        return server_error();
    };
    let Some(otp) = mfa.otp.clone() else {
        return server_error();
    };
    let record = match mfa.challenges.resolve(&challenge_id).await {
        Ok(record) => record,
        Err(error) => return error_response(&error),
    };
    let email = directory.email_of(&record.user_id).unwrap_or_default();
    let dest = OtpDestination::email(&email);
    let result = match capture.latest_otp(record.id) {
        Some(otp_id) => {
            otp.resend_otp(&challenge_id, &otp_id.to_string(), dest)
                .await
        }
        None => otp.create_otp(&challenge_id, dest).await,
    };
    match result {
        Ok(_) => json_response(202, &json!({ "message": "OTP sent." })),
        Err(error) => error_response(&error),
    }
}

/// `GET /__contract/last-otp`: the last code the capturing sender saw (404 before any).
pub(super) async fn last_otp(capture: Inject<OtpCapture>) -> Response {
    let capture: Arc<OtpCapture> = capture.into();
    let last = capture.last.lock().ok().and_then(|l| l.clone());
    match last {
        Some((otp_id, code)) => json_response(
            200,
            &json!({ "otp_id": otp_id.to_string(), "code": code.expose() }),
        ),
        None => json_response(404, &json!({ "message": "No OTP yet." })),
    }
}
