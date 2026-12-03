//! Mounting of the token routes.

use std::sync::Arc;

use laravel::http::Request;
use laravel::http::middleware::LimitBody;
use laravel::routing::Router;

use super::cookie::RefreshCookie;
use super::token::{MAX_BODY_BYTES, ReadBody, TokenEndpoints};
use crate::provider::SpJwtServices;
use crate::token::TokenService;

/// A route prefix is a plain path: letters, digits and `- _ . /` only, so it can never smuggle
/// a route parameter or a cookie attribute.
pub(crate) fn valid_route_prefix(prefix: &str) -> bool {
    prefix
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/'))
}

/// Mounts `POST /{route_prefix}/token/refresh` and `POST /{route_prefix}/token/revoke` when
/// `token_endpoints.enabled`. An invalid cookie or prefix setting mounts nothing (boot refuses
/// to start with the same configuration, see `console::validate`).
pub fn register_token_routes(
    routes: &mut Router,
    services: Arc<SpJwtServices>,
    tokens: Arc<TokenService>,
) {
    let cfg = &services.config.token_endpoints;
    if !cfg.enabled || !valid_route_prefix(&cfg.route_prefix) {
        return;
    }
    let Ok(cookie) = RefreshCookie::new(cfg) else {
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
    let endpoints = Arc::new(TokenEndpoints::new(services, tokens, cookie));

    let refresh = endpoints.clone();
    routes
        .post(&format!("{base}/token/refresh"), move |request: Request| {
            let endpoints = refresh.clone();
            async move { endpoints.refresh(request).await }
        })
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(ReadBody::new(mode.clone()));

    let revoke = endpoints;
    routes
        .post(&format!("{base}/token/revoke"), move |request: Request| {
            let endpoints = revoke.clone();
            async move { endpoints.revoke(request).await }
        })
        .middleware(LimitBody::bytes(MAX_BODY_BYTES))
        .middleware(ReadBody::new(mode));
}
