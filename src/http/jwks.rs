//! `GET <keys.jwks_route>`: the public JWKS. Public and unauthenticated (as in PHP).

use std::sync::Arc;

use laravel::http::{IntoResponse, Json, Response};
use laravel::routing::Router;

use crate::config::SpKeysConfig;
use crate::signing::{JwksFormatter, SigningKeyRepository};

/// Registers the JWKS route at `cfg.jwks_route` when `cfg.jwks_enabled` and the path starts
/// with `/`. The body lists active and previous keys only.
pub fn register_jwks_route(
    routes: &mut Router,
    repo: Arc<dyn SigningKeyRepository>,
    cfg: &SpKeysConfig,
) {
    if !cfg.jwks_enabled || !cfg.jwks_route.starts_with('/') {
        return;
    }
    let cache_control = format!("public, max-age={}", cfg.jwks_cache_seconds.max(0));
    routes.get(&cfg.jwks_route, move || {
        let repo = repo.clone();
        let cache_control = cache_control.clone();
        async move { respond(repo.as_ref(), &cache_control) }
    });
}

fn respond(repo: &dyn SigningKeyRepository, cache_control: &str) -> Response {
    match repo
        .public_keys(false)
        .and_then(|keys| JwksFormatter::format(&keys))
    {
        Ok(body) => Json(body)
            .into_response()
            .with_header("cache-control", cache_control),
        Err(_) => laravel::abort_with(500, "The key set is unavailable.").into_response(),
    }
}
