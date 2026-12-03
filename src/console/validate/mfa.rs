//! `mfa` checks: run for the parts of the module that are switched on. Messages name config keys
//! only, never values (the TOTP encryption key in particular is never echoed).

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};
use crate::modules::mfa::TotpSecretCipher;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let mfa = &ctx.cfg.mfa;
    let (otp, totp) = (&mfa.otp, &mfa.totp);
    if !(mfa.enabled || otp.enabled || totp.enabled) {
        return;
    }
    if mfa.challenge_ttl_minutes <= 0 {
        out.push(ConfigIssue::error(
            "mfa.challenge_ttl_minutes",
            "must be a positive number of minutes",
        ));
    }
    if ctx.store_kind == StoreKind::Memory && !ctx.env.allows_memory_store() {
        out.push(ConfigIssue::error(
            "mfa.store",
            "challenges, codes and factors would live in memory: the in-memory store is only allowed in local/testing or with the memory-store acknowledgment",
        ));
    }
    if otp.enabled {
        if otp.ttl_minutes <= 0 {
            out.push(ConfigIssue::error(
                "mfa.otp.ttl_minutes",
                "must be a positive number of minutes",
            ));
        }
        if !(4..=10).contains(&otp.digits) {
            out.push(ConfigIssue::error(
                "mfa.otp.digits",
                "must be between 4 and 10",
            ));
        }
        if !(1..=i64::from(u16::MAX)).contains(&otp.max_attempts) {
            out.push(ConfigIssue::error(
                "mfa.otp.max_attempts",
                "must be at least 1",
            ));
        }
        if otp.resend_cooldown_seconds < 0 {
            out.push(ConfigIssue::error(
                "mfa.otp.resend_cooldown_seconds",
                "must not be negative",
            ));
        }
        if !ctx.bound.contains("otp_sender") {
            out.push(ConfigIssue::error(
                "mfa.otp.sender",
                "no OTP sender is registered; supply one with with_otp_sender or with_otp_delivery_sender (a host that delivers out of band registers a no-op sender)",
            ));
        }
    }
    if totp.enabled {
        if TotpSecretCipher::from_config(totp).is_err() {
            out.push(ConfigIssue::error(
                "mfa.totp.encryption_key",
                "must be set to a 32-byte key (use a base64: prefixed value); APP_KEY is never used",
            ));
        }
        if !(6..=8).contains(&totp.digits) {
            out.push(ConfigIssue::error(
                "mfa.totp.digits",
                "must be between 6 and 8",
            ));
        }
        if totp.period < 1 {
            out.push(ConfigIssue::error("mfa.totp.period", "must be positive"));
        }
        if !(0..=10).contains(&totp.window) {
            out.push(ConfigIssue::error(
                "mfa.totp.window",
                "must be between 0 and 10",
            ));
        }
        if !(1..=i64::from(u16::MAX)).contains(&totp.max_attempts) {
            out.push(ConfigIssue::error(
                "mfa.totp.max_attempts",
                "must be at least 1",
            ));
        }
        if totp.lockout_minutes < 1 {
            out.push(ConfigIssue::error(
                "mfa.totp.lockout_minutes",
                "must be at least 1",
            ));
        }
        if !(1..=100).contains(&totp.recovery_codes) {
            out.push(ConfigIssue::error(
                "mfa.totp.recovery_codes",
                "must be between 1 and 100",
            ));
        }
    }
}
