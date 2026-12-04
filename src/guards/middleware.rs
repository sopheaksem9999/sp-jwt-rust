//! Route middleware over the JWT principal (PHP `Http\Middleware\{AuthenticateJwt,
//! RequireJwtScope, RequireAnyJwtScope}`).
//!
//! - [`AuthenticateJwt`]: `401` unless the bearer token authenticates; on success the bare
//!   [`JwtPrincipal`] is stored in the request extensions (`request.extension::<JwtPrincipal>()`).
//! - [`RequireJwtScope`]: `403` unless **all** scopes are granted. With no scopes it passes (a
//!   PHP `foreach` over nothing).
//! - [`RequireAnyJwtScope`]: `403` unless **any** scope is granted. With no scopes it is `403`.
//!
//! A scope middleware reuses the principal an earlier [`AuthenticateJwt`] stored and otherwise
//! authenticates the request itself (as PHP's lazy `$request->user()`), so it also works alone;
//! with no principal it answers `403`, exactly as PHP's `abort(403)`. Put [`AuthenticateJwt`] in
//! front to get `401` for anonymous callers. A scope matches exactly (`JwtPrincipal::can`: case
//! sensitive, no prefix or Unicode folding); a principal holding `*` is granted every scope.
//!
//! **Warning:** `RequireJwtScope::new([])` (an empty list) lets *every* request through, anonymous
//! ones included, exactly as PHP's `foreach` over nothing does; never build the list from data that
//! can be empty. Package services are fetched with the `#[doc(hidden)]` `laravel::http::__extract`,
//! which a `laravel-rust` patch release may change (tested against 0.1.5; a failure is a compile
//! error or a fixed `500`, never fail-open).
//!
//! Failure bodies follow `token_endpoints.response_envelope`: `{"message":"Unauthenticated."}` /
//! `{"message":"Forbidden."}`, or the `sp-laravel-api` failure shape (`10002` / `10008`).

use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Middleware, Next, Request, Response};
use serde_json::Value;

use super::request_guard::jwt_request_guard;
use crate::contracts::JwtPrincipal;
use crate::error::{SpJwtError, SpJwtResult};
use crate::http::failure_body;
use crate::provider::SpJwtServices;

/// The package services of the running application. A missing registration is a fixed `500`.
pub(super) async fn services_of(request: &mut Request) -> Result<Arc<SpJwtServices>, Response> {
    match laravel::http::__extract::<Inject<SpJwtServices>>(request).await {
        Ok(services) => Ok(services.into()),
        Err(_) => Err(plain(500, "Server Error.")),
    }
}

pub(crate) fn plain(status: u16, message: &str) -> Response {
    Json(failure_body(
        &crate::config::ResponseEnvelopeMode::Raw,
        status,
        message,
    ))
    .into_response()
    .with_status(status)
}

pub(crate) fn failure(services: &SpJwtServices, status: u16, message: &str) -> Response {
    let body: Value = failure_body(
        &services.config.token_endpoints.response_envelope,
        status,
        message,
    );
    Json(body).into_response().with_status(status)
}

/// The caller's principal: the one an earlier middleware stored, else the bearer token's.
/// `Ok(None)` for every "not authenticated" outcome; an infrastructure failure is `Err`.
async fn principal(
    request: &mut Request,
    services: &SpJwtServices,
) -> SpJwtResult<Option<JwtPrincipal>> {
    if let Some(principal) = request.extension::<JwtPrincipal>() {
        // an earlier middleware's principal is held to the same reject filter
        if super::request_guard::rejected_subject(services, principal) {
            return Ok(None);
        }
        return Ok(Some(principal.clone()));
    }
    match jwt_request_guard(request.headers(), services).await {
        Ok(principal) => {
            request.extensions_mut().insert(principal.clone());
            Ok(Some(principal))
        }
        Err(
            SpJwtError::Unauthenticated
            | SpJwtError::Forbidden
            | SpJwtError::CsrfMismatch
            | SpJwtError::InvalidInput { .. }
            | SpJwtError::RateLimited { .. },
        ) => Ok(None),
        Err(error) => Err(error),
    }
}

/// `401` unless the request carries a valid bearer token.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthenticateJwt;

impl Middleware for AuthenticateJwt {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let services = match services_of(&mut request).await {
            Ok(services) => services,
            Err(response) => return Ok(response),
        };
        match principal(&mut request, &services).await {
            Ok(Some(_)) => Ok(next.run(request).await),
            Ok(None) => Ok(failure(&services, 401, "Unauthenticated.")),
            Err(_) => Ok(failure(&services, 500, "Server Error.")),
        }
    }
}

fn scopes_of<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Vec<String> {
    scopes.into_iter().map(Into::into).collect()
}

/// `403` unless **all** of the scopes are granted.
#[derive(Debug, Clone, Default)]
pub struct RequireJwtScope {
    scopes: Vec<String>,
}

impl RequireJwtScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes_of(scopes),
        }
    }
}

impl Middleware for RequireJwtScope {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        // PHP loops over the scopes: with none there is nothing to check, not even a user.
        if self.scopes.is_empty() {
            return Ok(next.run(request).await);
        }
        let services = match services_of(&mut request).await {
            Ok(services) => services,
            Err(response) => return Ok(response),
        };
        match principal(&mut request, &services).await {
            Ok(Some(principal)) if self.scopes.iter().all(|s| principal.can(s)) => {
                Ok(next.run(request).await)
            }
            Ok(_) => Ok(failure(&services, 403, "Forbidden.")),
            Err(_) => Ok(failure(&services, 500, "Server Error.")),
        }
    }
}

/// `403` unless **any** of the scopes is granted (always `403` for an empty list).
#[derive(Debug, Clone, Default)]
pub struct RequireAnyJwtScope {
    scopes: Vec<String>,
}

impl RequireAnyJwtScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes_of(scopes),
        }
    }
}

impl Middleware for RequireAnyJwtScope {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let services = match services_of(&mut request).await {
            Ok(services) => services,
            Err(response) => return Ok(response),
        };
        if self.scopes.is_empty() {
            return Ok(failure(&services, 403, "Forbidden."));
        }
        match principal(&mut request, &services).await {
            Ok(Some(principal)) if self.scopes.iter().any(|s| principal.can(s)) => {
                Ok(next.run(request).await)
            }
            Ok(_) => Ok(failure(&services, 403, "Forbidden.")),
            Err(_) => Ok(failure(&services, 500, "Server Error.")),
        }
    }
}
