//! Route middleware over API keys (PHP `Http\Middleware\{AuthenticateApiKey, RequireApiKeyScope,
//! RequireAnyApiKeyScope}`).
//!
//! - [`AuthenticateApiKey`]: `401` unless the bearer token is a live API key for the request's
//!   client address; on success the [`ApiKeyPrincipal`] is stored in the request extensions
//!   (`request.extension::<ApiKeyPrincipal>()`). The address is [`client_ip`], which never trusts
//!   `X-Forwarded-For` except from a configured trusted proxy.
//! - [`RequireApiKeyScope`]: `403` unless **all** scopes are granted (no scopes: passes).
//! - [`RequireAnyApiKeyScope`]: `403` unless **any** scope is granted (no scopes: `403`).
//!
//! The scope middlewares only read the principal an earlier [`AuthenticateApiKey`] stored; they
//! never authenticate a request themselves, so with no principal they answer `403`. Put
//! [`AuthenticateApiKey`] in front to get `401` for anonymous callers. A scope matches exactly
//! (case sensitive, no prefix folding); a key holding `*` is granted every scope.
//!
//! **Warning:** `RequireApiKeyScope::new([])` lets every *authenticated* key through, as PHP's
//! `foreach` over nothing does; never build the list from data that can be empty.
//!
//! Failure bodies follow `token_endpoints.response_envelope`, like the JWT middlewares.

use laravel::http::{Middleware, Next, Request, Response};

use super::middleware::{failure, services_of};
use super::request_guard::bearer_token;
use crate::error::SpJwtError;
use crate::http::client_ip;
use crate::modules::api_keys::ApiKeyPrincipal;

/// `401` unless the request carries a valid API key.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthenticateApiKey;

impl Middleware for AuthenticateApiKey {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let services = match services_of(&mut request).await {
            Ok(services) => services,
            Err(response) => return Ok(response),
        };
        let Some(service) = services.api_keys.clone() else {
            // The module is off or unwired: a configuration error, never a pass.
            return Ok(failure(&services, 500, "Server Error."));
        };
        let Some(key) = bearer_token(request.headers()) else {
            return Ok(failure(&services, 401, "Unauthenticated."));
        };
        match service.validate_api_key(key, client_ip(&request)).await {
            Ok(principal) => {
                request.extensions_mut().insert(principal);
                Ok(next.run(request).await)
            }
            Err(
                SpJwtError::Unauthenticated
                | SpJwtError::Forbidden
                | SpJwtError::CsrfMismatch
                | SpJwtError::InvalidInput { .. }
                | SpJwtError::RateLimited { .. },
            ) => Ok(failure(&services, 401, "Unauthenticated.")),
            Err(_) => Ok(failure(&services, 500, "Server Error.")),
        }
    }
}

fn scopes_of<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Vec<String> {
    scopes.into_iter().map(Into::into).collect()
}

/// `403` unless **all** of the scopes are granted.
#[derive(Debug, Clone, Default)]
pub struct RequireApiKeyScope {
    scopes: Vec<String>,
}

impl RequireApiKeyScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes_of(scopes),
        }
    }
}

impl Middleware for RequireApiKeyScope {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let allowed = match request.extension::<ApiKeyPrincipal>() {
            Some(principal) => self.scopes.iter().all(|s| principal.can(s)),
            None => false,
        };
        if allowed {
            return Ok(next.run(request).await);
        }
        match services_of(&mut request).await {
            Ok(services) => Ok(failure(&services, 403, "Forbidden.")),
            Err(response) => Ok(response),
        }
    }
}

/// `403` unless **any** of the scopes is granted (always `403` for an empty list).
#[derive(Debug, Clone, Default)]
pub struct RequireAnyApiKeyScope {
    scopes: Vec<String>,
}

impl RequireAnyApiKeyScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes_of(scopes),
        }
    }
}

impl Middleware for RequireAnyApiKeyScope {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let allowed = match request.extension::<ApiKeyPrincipal>() {
            Some(principal) => self.scopes.iter().any(|s| principal.can(s)),
            None => false,
        };
        if allowed {
            return Ok(next.run(request).await);
        }
        match services_of(&mut request).await {
            Ok(services) => Ok(failure(&services, 403, "Forbidden.")),
            Err(response) => Ok(response),
        }
    }
}
