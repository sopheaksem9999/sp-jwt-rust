//! Route middleware over OAuth access tokens: [`AuthenticateOAuthToken`] validates the bearer
//! token and stores an [`OAuthPrincipal`] in the request extensions; the three `Require*`
//! middlewares check that principal.
//!
//! A first-party JWT is not an OAuth token (it fails the opaque-token parse) and an opaque
//! `spoat_` string is not a JWT (`JwtCodec::verify` rejects it), so neither guard accepts the
//! other's tokens. The `Require*` middlewares never authenticate by themselves: a request
//! without a principal is `403`, never a panic and never an implicit pass (put
//! [`AuthenticateOAuthToken`] in front to get `401` for anonymous callers). Scope matching is
//! exact; `*` is **not** a wildcard.

use std::sync::Arc;

use laravel::container::Inject;
use laravel::http::header::WWW_AUTHENTICATE;
use laravel::http::{HeaderValue, IntoResponse, Json, Middleware, Next, Request, Response};
use serde_json::json;
use uuid::Uuid;

use super::error::OAuthError;
use super::principal::OAuthPrincipal;
use super::service::OAuthServerService;
use crate::error::{SpJwtError, SpJwtResult};
use crate::guards::bearer_token;

fn plain(status: u16, message: &str) -> Response {
    Json(json!({ "message": message }))
        .into_response()
        .with_status(status)
}

fn unauthenticated() -> Response {
    let mut response = plain(401, "Unauthenticated.");
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

/// `401` unless the request carries a valid OAuth access token.
#[derive(Debug, Clone, Copy, Default)]
pub struct AuthenticateOAuthToken;

impl Middleware for AuthenticateOAuthToken {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let Ok(oauth) = laravel::http::__extract::<Inject<OAuthServerService>>(&mut request).await
        else {
            return Ok(plain(500, "Server Error."));
        };
        let oauth: Arc<OAuthServerService> = oauth.into();
        // A missing, repeated, oversized or non-Bearer header never reaches the service.
        let Some(token) = bearer_token(request.headers()).map(str::to_owned) else {
            return Ok(unauthenticated());
        };
        match oauth.validate_resource_token(&token).await {
            Ok(principal) => {
                request.extensions_mut().insert(principal);
                Ok(next.run(request).await)
            }
            Err(OAuthError::ServerError) => Ok(plain(500, "Server Error.")),
            Err(_) => Ok(unauthenticated()),
        }
    }
}

fn forbidden() -> Response {
    plain(403, "Forbidden.")
}

/// `403` unless the principal's client is one of the listed ids.
#[derive(Debug, Clone)]
pub struct RequireOAuthClient {
    ids: Vec<Uuid>,
}

impl RequireOAuthClient {
    /// An empty list is a construction error: PHP let every request through, which silently
    /// disables a check whose list came out empty.
    pub fn new(ids: impl IntoIterator<Item = Uuid>) -> SpJwtResult<Self> {
        let ids: Vec<Uuid> = ids.into_iter().collect();
        if ids.is_empty() {
            return Err(SpJwtError::InvalidInput { field: "ids" });
        }
        Ok(Self { ids })
    }
}

impl Middleware for RequireOAuthClient {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        match request.extension::<OAuthPrincipal>() {
            Some(p) if self.ids.contains(&p.client_id) => Ok(next.run(request).await),
            _ => Ok(forbidden()),
        }
    }
}

/// `403` unless **all** scopes are granted. With no scopes it passes (PHP).
#[derive(Debug, Clone, Default)]
pub struct RequireOAuthScope {
    scopes: Vec<String>,
}

impl RequireOAuthScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for RequireOAuthScope {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if self.scopes.is_empty() {
            return Ok(next.run(request).await);
        }
        match request.extension::<OAuthPrincipal>() {
            Some(p) if self.scopes.iter().all(|s| p.can(s)) => Ok(next.run(request).await),
            _ => Ok(forbidden()),
        }
    }
}

/// `403` unless **any** scope is granted (an empty list is always `403`).
#[derive(Debug, Clone, Default)]
pub struct RequireAnyOAuthScope {
    scopes: Vec<String>,
}

impl RequireAnyOAuthScope {
    pub fn new<S: Into<String>>(scopes: impl IntoIterator<Item = S>) -> Self {
        Self {
            scopes: scopes.into_iter().map(Into::into).collect(),
        }
    }
}

impl Middleware for RequireAnyOAuthScope {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        match request.extension::<OAuthPrincipal>() {
            Some(p) if self.scopes.iter().any(|s| p.can(s)) => Ok(next.run(request).await),
            _ => Ok(forbidden()),
        }
    }
}
