//! `oauth_server` checks. Messages name config keys only, never values.

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};
use crate::http::valid_route_prefix;
use crate::modules::oauth::valid_redirect_uri;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.oauth_server;
    if !cfg.enabled {
        return;
    }
    if cfg.route_prefix.trim_matches('/').is_empty()
        || !valid_route_prefix(&cfg.route_prefix)
        || cfg.route_prefix.split('/').any(|part| part == "..")
    {
        out.push(ConfigIssue::error(
            "oauth_server.route_prefix",
            "must not be empty or contain `..` and may only contain letters, digits and - _ . /",
        ));
    }
    if !(1..=1440).contains(&cfg.access_token_ttl_minutes) {
        out.push(ConfigIssue::error(
            "oauth_server.access_token_ttl_minutes",
            "must be between 1 and 1440 minutes",
        ));
    }
    if !(1..=365).contains(&cfg.refresh_token_ttl_days) {
        out.push(ConfigIssue::error(
            "oauth_server.refresh_token_ttl_days",
            "must be between 1 and 365 days",
        ));
    }
    if !(1..=60).contains(&cfg.auth_code_ttl_minutes) {
        out.push(ConfigIssue::error(
            "oauth_server.auth_code_ttl_minutes",
            "must be between 1 and 60 minutes",
        ));
    } else if cfg.auth_code_ttl_minutes > 10 {
        out.push(ConfigIssue::warning(
            "oauth_server.auth_code_ttl_minutes",
            "RFC 6749 recommends at most 10 minutes for an authorization code",
        ));
    }
    if !cfg.pkce_strict {
        out.push(ConfigIssue::warning(
            "oauth_server.pkce_strict",
            "is off: confidential clients may skip PKCE; turn it on once every client sends a challenge",
        ));
    }
    if !cfg.require_pkce_for_public_clients {
        if !cfg.pkce_strict && ctx.env.is_production() {
            out.push(ConfigIssue::error(
                "oauth_server.require_pkce_for_public_clients",
                "is off while pkce_strict is off: public clients could use an intercepted authorization code",
            ));
        } else {
            out.push(ConfigIssue::warning(
                "oauth_server.require_pkce_for_public_clients",
                "is off: public clients may skip PKCE",
            ));
        }
    }
    if cfg.legacy_responses {
        out.push(ConfigIssue::warning(
            "oauth_server.legacy_responses",
            "is on: error responses use the older, less specific shape",
        ));
    }
    if cfg.issuer.as_deref().is_none_or(|i| i.trim().is_empty()) {
        out.push(ConfigIssue::warning(
            "oauth_server.issuer",
            "is empty: set SP_JWT_OAUTH_ISSUER, SP_JWT_ISSUER or APP_URL",
        ));
    }
    if cfg.device.enabled {
        let device = &cfg.device;
        if !device
            .verification_uri
            .as_deref()
            .is_some_and(valid_redirect_uri)
        {
            out.push(ConfigIssue::error(
                "oauth_server.device.verification_uri",
                "must be a URL the server accepts as a redirect target: https (http only for localhost, 127.0.0.1 or [::1]), no credentials, fragment or backslash, at most 2048 bytes",
            ));
        }
        if !(1..=60).contains(&device.interval_seconds) {
            out.push(ConfigIssue::error(
                "oauth_server.device.interval_seconds",
                "must be between 1 and 60 seconds",
            ));
        }
        if !(1..=60).contains(&device.ttl_minutes) {
            out.push(ConfigIssue::error(
                "oauth_server.device.ttl_minutes",
                "must be between 1 and 60 minutes",
            ));
        }
        if !(1..=20).contains(&device.max_user_code_attempts) {
            out.push(ConfigIssue::error(
                "oauth_server.device.max_user_code_attempts",
                "must be between 1 and 20",
            ));
        }
    }
    if cfg.token_exchange.enabled {
        let depth = cfg.token_exchange.max_depth;
        if !(1..=5).contains(&depth) {
            out.push(ConfigIssue::error(
                "oauth_server.token_exchange.max_depth",
                "must be between 1 and 5",
            ));
        } else if depth > 2 {
            out.push(ConfigIssue::warning(
                "oauth_server.token_exchange.max_depth",
                "above 2 allows long delegation chains; keep it as low as the use case allows",
            ));
        }
    }
    if ctx.store_kind == StoreKind::Memory && !ctx.env.allows_memory_store() {
        out.push(ConfigIssue::error(
            "oauth_server.enabled",
            "the in-memory OAuth store loses every client and token on restart and is refused outside local and testing; use the database store or acknowledge with SP_JWT_ALLOW_MEMORY_STORE",
        ));
    }
}
