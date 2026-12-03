//! The account and API key part of the contract harness (SPAPI-45 Task 8), compiled with the
//! `account` feature (the API key route needs `api-keys` as well).
//!
//! Host-style routes over the package's brokers, as a PHP host would write them:
//!
//! - `POST /auth/forgot-password` `{email}`: always `202 {"message":"ok"}`, whether the address is
//!   known or not (an unknown address does comparable hashing work). Throttle this route in a
//!   real host: the crate ships no route and no throttle.
//! - `POST /auth/reset-password` `{token, email, password, password_confirmation}`: verifies the
//!   token, requires it to belong to `email`, consumes it, sets a bcrypt password and revokes
//!   every session of the subject. Any token problem is the same `401`.
//! - `POST /auth/resend-email-verification` (bearer) and `POST /auth/verify-email` `{token}`.
//!
//! The in-process "delivery" keeps the last reset and verification token, readable only through
//! `GET /__contract/last-reset-token` / `last-verification-token` and only for a loopback peer.

use std::sync::{Arc, Mutex};

use laravel::container::Inject;
use laravel::http::{Request, Response};
use serde_json::{Value, json};

use super::TestSubject;
use super::contract::{ContractDirectory, json_response, server_error, unauthenticated};
use crate::contracts::JwtPrincipal;
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::modules::account::{
    EmailVerificationDispatch, EmailVerificationSender, PasswordResetDispatch, PasswordResetSender,
};
use crate::provider::SpJwtServices;
use crate::secret::Secret;
use crate::security::SecretHasher;
use crate::token::TokenService;

const MIN_PASSWORD: usize = 8;
/// bcrypt reads at most 72 bytes.
const MAX_PASSWORD: usize = 72;
const MAX_EMAIL: usize = 254;

/// The in-process delivery: remembers the last reset and verification token.
#[derive(Default)]
pub struct AccountCapture {
    reset: Mutex<Option<Secret>>,
    verification: Mutex<Option<Secret>>,
}

impl std::fmt::Debug for AccountCapture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountCapture([redacted])")
    }
}

impl PasswordResetSender for AccountCapture {
    fn send<'a>(&'a self, d: &'a PasswordResetDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Ok(mut last) = self.reset.lock() {
                *last = Some(d.token.clone());
            }
            Ok(())
        })
    }
}

impl EmailVerificationSender for AccountCapture {
    fn send<'a>(&'a self, d: &'a EmailVerificationDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Ok(mut last) = self.verification.lock() {
                *last = Some(d.token.clone());
            }
            Ok(())
        })
    }
}

fn invalid() -> Response {
    json_response(422, &json!({ "message": "The given data was invalid." }))
}

async fn body_of(request: &mut Request) -> Option<Value> {
    let _ = request.load_input().await;
    request
        .content()
        .and_then(|bytes| serde_json::from_slice::<Value>(bytes.as_ref()).ok())
}

fn text<'a>(body: &'a Option<Value>, name: &str) -> Option<&'a str> {
    body.as_ref()?.get(name)?.as_str()
}

fn email_ok(email: &str) -> bool {
    !email.is_empty() && email.len() <= MAX_EMAIL && email.contains('@')
}

fn accepted() -> Response {
    json_response(202, &json!({ "message": "ok" }))
}

/// `POST /auth/forgot-password`.
pub(super) async fn forgot_password(
    services: Inject<SpJwtServices>,
    directory: Inject<ContractDirectory>,
    hasher: Inject<SecretHasher>,
    mut request: Request,
) -> Response {
    let (services, directory, hasher): (
        Arc<SpJwtServices>,
        Arc<ContractDirectory>,
        Arc<SecretHasher>,
    ) = (services.into(), directory.into(), hasher.into());
    let body = body_of(&mut request).await;
    let Some(email) = text(&body, "email").filter(|e| email_ok(e)) else {
        return invalid();
    };
    let Some(broker) = services.password_reset.clone() else {
        return server_error();
    };
    match directory.id_of(&email.trim().to_ascii_lowercase()) {
        Some(id) => {
            // A failure (a full store, a failing sender) must not tell the caller the address
            // exists: the answer is the same.
            let _ = broker
                .create_reset_token(&TestSubject::new(&id), email, json!({}))
                .await;
        }
        None => {
            // Comparable work for an address nobody owns: the same hashing a real request does.
            let _ = hasher.hash(&email.trim().to_ascii_lowercase());
            let _ = hasher.hash(&super::contract::random_hex(32));
        }
    }
    accepted()
}

/// `POST /auth/reset-password`.
pub(super) async fn reset_password(
    services: Inject<SpJwtServices>,
    directory: Inject<ContractDirectory>,
    hasher: Inject<SecretHasher>,
    tokens: Inject<TokenService>,
    mut request: Request,
) -> Response {
    let (services, directory, hasher, tokens): (
        Arc<SpJwtServices>,
        Arc<ContractDirectory>,
        Arc<SecretHasher>,
        Arc<TokenService>,
    ) = (
        services.into(),
        directory.into(),
        hasher.into(),
        tokens.into(),
    );
    let body = body_of(&mut request).await;
    let (Some(token), Some(email), Some(password), Some(confirmation)) = (
        text(&body, "token"),
        text(&body, "email"),
        text(&body, "password"),
        text(&body, "password_confirmation"),
    ) else {
        return invalid();
    };
    if !email_ok(email)
        || password != confirmation
        || !(MIN_PASSWORD..=MAX_PASSWORD).contains(&password.len())
    {
        return invalid();
    }
    let Some(broker) = services.password_reset.clone() else {
        return server_error();
    };
    // Verify first (no consumption), require the token to belong to this address, then consume.
    let verified = match broker.verify_reset_token(token).await {
        Ok(verified) => verified,
        Err(SpJwtError::Unauthenticated) => return unauthenticated(),
        Err(_) => return server_error(),
    };
    if !verified.email_matches(&hasher, email) {
        return unauthenticated();
    }
    let consumed = match broker.consume_reset_token(token).await {
        Ok(consumed) => consumed,
        Err(SpJwtError::Unauthenticated) => return unauthenticated(),
        Err(_) => return server_error(),
    };
    let subject_id = consumed.subject.jwt_subject_id();
    let subject_type = consumed.subject.jwt_subject_type().to_owned();
    let Ok(hash) = laravel::hash::make(password).await else {
        return server_error();
    };
    directory.set_hashed_password(&subject_id, hash.as_str());
    // The reset is the proof the account was recovered: every session of the subject ends.
    if tokens
        .revoke_all_for_subject(&subject_type, &subject_id, None)
        .await
        .is_err()
    {
        return server_error();
    }
    json_response(200, &json!({ "message": "ok" }))
}

/// `POST /auth/resend-email-verification` (behind `AuthenticateJwt`).
pub(super) async fn resend_verification(
    services: Inject<SpJwtServices>,
    directory: Inject<ContractDirectory>,
    request: Request,
) -> Response {
    let (services, directory): (Arc<SpJwtServices>, Arc<ContractDirectory>) =
        (services.into(), directory.into());
    let Some(principal) = request.extension::<JwtPrincipal>() else {
        return unauthenticated();
    };
    let (Some(broker), Some(email)) = (
        services.email_verification.clone(),
        directory.email_of(&principal.subject_id),
    ) else {
        return server_error();
    };
    match broker
        .create_verification_token(&TestSubject::new(&principal.subject_id), &email, json!({}))
        .await
    {
        Ok(_) => accepted(),
        Err(_) => server_error(),
    }
}

/// `POST /auth/verify-email` `{token}`.
pub(super) async fn verify_email(
    services: Inject<SpJwtServices>,
    mut request: Request,
) -> Response {
    let services: Arc<SpJwtServices> = services.into();
    let body = body_of(&mut request).await;
    let Some(token) = text(&body, "token") else {
        return invalid();
    };
    let Some(broker) = services.email_verification.clone() else {
        return server_error();
    };
    match broker.verify_email_token(token).await {
        Ok(_) => json_response(200, &json!({ "message": "ok" })),
        Err(SpJwtError::Unauthenticated) => unauthenticated(),
        Err(_) => server_error(),
    }
}

fn last(request: &Request, slot: &Mutex<Option<Secret>>) -> Response {
    // Belt and braces: the harness binds loopback only, and a token is also withheld from any
    // peer that is not loopback.
    if !request.ip().is_loopback() {
        return json_response(404, &json!({ "message": "No token yet." }));
    }
    let token = slot.lock().ok().and_then(|l| l.clone());
    match token {
        Some(token) => json_response(200, &json!({ "token": token.expose() })),
        None => json_response(404, &json!({ "message": "No token yet." })),
    }
}

/// `GET /__contract/last-reset-token`.
pub(super) async fn last_reset_token(
    capture: Inject<AccountCapture>,
    request: Request,
) -> Response {
    let capture: Arc<AccountCapture> = capture.into();
    last(&request, &capture.reset)
}

/// `GET /__contract/last-verification-token`.
pub(super) async fn last_verification_token(
    capture: Inject<AccountCapture>,
    request: Request,
) -> Response {
    let capture: Arc<AccountCapture> = capture.into();
    last(&request, &capture.verification)
}
