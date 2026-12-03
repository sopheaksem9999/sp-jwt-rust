//! `first_factor_otp` checks. Messages name config keys only, never values (the test code in
//! particular is never echoed).

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};
use crate::http::valid_route_prefix;
use crate::modules::first_factor::DefaultFirstFactorUserResolver;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.first_factor_otp;
    if !cfg.enabled {
        return;
    }
    let production = ctx.env.is_production();
    let test_mode_active = cfg.test_mode;
    if test_mode_active {
        if !ctx.env.allows_test_mode() {
            out.push(ConfigIssue::error(
                "first_factor_otp.test_mode",
                "test mode accepts fixed codes and runs only with APP_ENV local, testing, dev or development",
            ));
        } else {
            out.push(ConfigIssue::warning(
                "first_factor_otp.test_mode",
                "test mode is on: fixed test codes are accepted and nothing is delivered",
            ));
        }
        if let Some(secret) = cfg.test_code.as_ref() {
            let code = secret.expose();
            if code.is_empty() || code.len() > 10 || !code.bytes().all(|b| b.is_ascii_digit()) {
                out.push(ConfigIssue::error(
                    "first_factor_otp.test_code",
                    "must be 1 to 10 digits",
                ));
            }
        }
    }
    if !valid_route_prefix(&cfg.route_prefix) {
        out.push(ConfigIssue::error(
            "first_factor_otp.route_prefix",
            "may only contain letters, digits, '-', '_', '.' and '/'",
        ));
    }
    if !(4..=10).contains(&cfg.digits) {
        out.push(ConfigIssue::error(
            "first_factor_otp.digits",
            "must be between 4 and 10",
        ));
    }
    if cfg.ttl_minutes <= 0 {
        out.push(ConfigIssue::error(
            "first_factor_otp.ttl_minutes",
            "must be a positive number of minutes",
        ));
    }
    if !(1..=i64::from(u8::MAX)).contains(&cfg.max_attempts) {
        out.push(ConfigIssue::error(
            "first_factor_otp.max_attempts",
            "must be between 1 and 255",
        ));
    }
    if cfg.resend_cooldown_seconds < 0 {
        out.push(ConfigIssue::error(
            "first_factor_otp.resend_cooldown_seconds",
            "must not be negative",
        ));
    }
    let limits = &cfg.limits;
    if limits.request_per_destination < 1
        || limits.request_per_ip < 1
        || limits.verify_per_ip < 1
        || limits.decay_minutes < 1
    {
        out.push(ConfigIssue::error(
            "first_factor_otp.limits",
            "every limit and the decay window must be at least 1",
        ));
    }
    if cfg.default_scopes.len() > 64 || cfg.default_scopes.iter().any(|s| s.len() > 256) {
        out.push(ConfigIssue::error(
            "first_factor_otp.default_scopes",
            "at most 64 scopes of at most 256 bytes each",
        ));
    }
    if ctx.store_kind == StoreKind::Memory && !ctx.env.allows_memory_store() {
        out.push(ConfigIssue::error(
            "first_factor_otp.store",
            "codes would live in memory: the in-memory store is only allowed in local/testing or with the memory-store acknowledgment",
        ));
    }
    if !test_mode_active && !ctx.bound.contains("otp_sender") {
        out.push(ConfigIssue::error(
            "first_factor_otp.sender",
            "no OTP sender is registered; supply one with with_otp_sender or with_otp_delivery_sender (a host that delivers out of band registers a no-op sender)",
        ));
    }
    if !ctx.bound.contains("first_factor_resolver") {
        if cfg.user_model.is_none() {
            out.push(ConfigIssue::error(
                "first_factor_otp.user_model",
                "no user resolver is registered and no user table is set: supply with_first_factor_user_resolver or set user_model",
            ));
        } else if DefaultFirstFactorUserResolver::new(cfg, None).is_err() {
            out.push(ConfigIssue::error(
                "first_factor_otp.user_model",
                "user_model, destination_columns and requested_type_column must be plain SQL identifiers",
            ));
        }
    }
    if production && !ctx.bound.contains("rate_limit_store") {
        out.push(ConfigIssue::warning(
            "first_factor_otp.limits",
            "the in-memory rate limiter is per process and loses its counters on restart: supply a shared store with with_rate_limit_store when several instances run",
        ));
    }
}
