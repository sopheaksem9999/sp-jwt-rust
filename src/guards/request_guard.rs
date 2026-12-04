use std::sync::Arc;

use laravel::auth::{Authenticatable, RequestGuard};
use laravel::hash::PasswordHash;
use laravel::http::header::AUTHORIZATION;
use laravel::http::{HeaderMap, Request};

use crate::contracts::JwtPrincipal;
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::provider::SpJwtServices;

/// Largest `Authorization` header value the guard will look at.
const MAX_AUTHORIZATION_BYTES: usize = 16 * 1024;

/// Validates an access token and returns its principal. Implemented by `TokenService`
/// (SPAPI-40); tests use a stub.
pub trait AccessTokenAuthenticator: Send + Sync {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, SpJwtResult<JwtPrincipal>>;
}

/// The one `Authorization` parser: a single header of at most 16 KiB, visible ASCII, scheme
/// `Bearer` in any letter case, one non-empty whitespace-free token. Anything else is `None`
/// (never a panic, never a partial token).
pub fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() || value.len() > MAX_AUTHORIZATION_BYTES {
        return None;
    }
    let text = value.to_str().ok()?;
    let (scheme, rest) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = rest.trim();
    (!token.is_empty() && !token.chars().any(char::is_whitespace)).then_some(token)
}

/// Authenticates a request's headers: parse the bearer token, then ask the bound
/// [`AccessTokenAuthenticator`]. With no authenticator bound it fails closed. The store is only
/// reached through the authenticator, after the header was accepted.
///
/// A principal whose subject type is in `SpJwtServices::reject_subject_types` (a device token
/// when the devices module is on) is `Unauthenticated`: a user-facing guard never accepts it.
pub fn jwt_request_guard<'a>(
    headers: &'a HeaderMap,
    services: &'a SpJwtServices,
) -> BoxFuture<'a, SpJwtResult<JwtPrincipal>> {
    Box::pin(async move {
        let principal = authenticate_bearer(headers, services).await?;
        if rejected_subject(services, &principal) {
            return Err(SpJwtError::Unauthenticated);
        }
        Ok(principal)
    })
}

/// Whether `principal`'s subject type is one user-facing guards refuse.
pub(crate) fn rejected_subject(services: &SpJwtServices, principal: &JwtPrincipal) -> bool {
    services
        .reject_subject_types
        .contains(&principal.subject_type)
}

/// The bearer token's principal of any subject type (no reject filter). Only the device
/// middleware, which wants exactly the types the filter refuses, calls this directly.
#[cfg_attr(not(feature = "devices"), allow(dead_code))]
pub(crate) fn authenticate_bearer<'a>(
    headers: &'a HeaderMap,
    services: &'a SpJwtServices,
) -> BoxFuture<'a, SpJwtResult<JwtPrincipal>> {
    Box::pin(async move {
        let token = bearer_token(headers).ok_or(SpJwtError::Unauthenticated)?;
        let authenticator = services
            .authenticator
            .as_ref()
            .ok_or(SpJwtError::Unauthenticated)?;
        authenticator.authenticate(token).await
    })
}

impl Authenticatable for JwtPrincipal {
    type Id = String;

    fn auth_id(&self) -> String {
        self.subject_id.clone()
    }

    fn auth_password(&self) -> Option<&PasswordHash> {
        None
    }

    fn remember_token(&self) -> Option<&str> {
        None
    }
}

/// The laravel-rust [`RequestGuard`] for JWT bearer tokens. The provider registers it as a
/// service; protect routes with `Authenticate::via::<JwtGuard>()` and read the caller with
/// `Authenticated<JwtPrincipal>`. The middleware is mandatory: without it the extractor fails
/// closed with a server error.
///
/// A guard can only return a user or none, so an authenticator's `Unauthenticated`,
/// `Forbidden`, `CsrfMismatch`, `RateLimited` and `InvalidInput` all become a guest (401);
/// `Config`/`Store`/`Crypto`/`DeliveryFailed` become a fixed 500. Throttle in middleware in
/// front of the guard if a 429 is needed.
pub struct JwtGuard {
    services: Arc<SpJwtServices>,
}

impl JwtGuard {
    pub(crate) fn new(services: Arc<SpJwtServices>) -> Self {
        Self { services }
    }
}

impl std::fmt::Debug for JwtGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JwtGuard")
    }
}

impl RequestGuard for JwtGuard {
    type User = JwtPrincipal;

    async fn user(&self, request: &Request) -> laravel::Result<Option<JwtPrincipal>> {
        match jwt_request_guard(request.headers(), &self.services).await {
            Ok(principal) => Ok(Some(principal)),
            // An invalid, expired or revoked token is a guest, not a server error.
            Err(
                SpJwtError::Unauthenticated
                | SpJwtError::Forbidden
                | SpJwtError::CsrfMismatch
                | SpJwtError::InvalidInput { .. }
                | SpJwtError::RateLimited { .. },
            ) => Ok(None),
            // Infrastructure failures are a fixed 500: no detail leaves the process.
            Err(_) => Err(laravel::abort_with(500, "Authentication is unavailable.")),
        }
    }
}
