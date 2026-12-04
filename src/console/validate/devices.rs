//! `devices` checks. Messages name config keys only, never values.

use super::ValidationContext;
use crate::config::ConfigIssue;
use crate::http::valid_route_prefix;

const MAX_PLATFORM_BYTES: usize = 30;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.devices;
    if !cfg.enabled {
        return;
    }
    if !valid_route_prefix(&cfg.route_prefix) {
        out.push(ConfigIssue::error(
            "devices.route_prefix",
            "may only contain letters, digits and - _ . /",
        ));
    }
    if !(1..=10_000).contains(&cfg.rate_limit_per_minute) {
        out.push(ConfigIssue::error(
            "devices.rate_limit.per_minute",
            "must be between 1 and 10000",
        ));
    }
    if cfg.platforms.is_empty()
        || cfg
            .platforms
            .iter()
            .any(|p| p.trim().is_empty() || p.len() > MAX_PLATFORM_BYTES || p.trim() != p)
    {
        out.push(ConfigIssue::error(
            "devices.platforms",
            "needs at least one platform, each non-blank, without surrounding whitespace and at most 30 bytes",
        ));
    }
    if cfg.default_scopes.iter().any(|s| s == "*") {
        out.push(ConfigIssue::error(
            "devices.default_scopes",
            "must not contain the wildcard scope; a device token would pass every scope check",
        ));
    }
    if cfg.attestation_required && !ctx.bound.contains("attestation_verifier") {
        out.push(ConfigIssue::error(
            "devices.attestation.required",
            "no attestation verifier is bound, so every registration would be refused; supply one with with_attestation_verifier",
        ));
    }
    if !ctx.bound.contains("session_store") {
        out.push(ConfigIssue::error(
            "devices.enabled",
            "no session store is bound to revoke a device's sessions; the default store only exists with the in-memory or database token store, otherwise supply one with with_session_store",
        ));
    }
    if !ctx.cfg.token_endpoints.enabled {
        out.push(ConfigIssue::warning(
            "token_endpoints.enabled",
            "is off: devices can register but cannot refresh their tokens over HTTP",
        ));
    }
    if ctx.env.is_production() && !ctx.bound.contains("rate_limit_store") {
        out.push(ConfigIssue::warning(
            "devices.rate_limit.per_minute",
            "the in-memory rate limiter is per process, loses its counters on restart and can be evicted by many source addresses: supply a shared store with with_rate_limit_store when several instances run",
        ));
    }
}
