//! `email_verification` and `password_reset` checks. Messages name config keys only.

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let email = &ctx.cfg.email_verification;
    let reset = &ctx.cfg.password_reset;
    if email.enabled && email.ttl_minutes <= 0 {
        out.push(ConfigIssue::error(
            "email_verification.ttl_minutes",
            "must be a positive number of minutes",
        ));
    }
    if reset.enabled {
        if reset.ttl_minutes <= 0 {
            out.push(ConfigIssue::error(
                "password_reset.ttl_minutes",
                "must be a positive number of minutes",
            ));
        }
        if !(1..=255).contains(&reset.max_attempts) {
            out.push(ConfigIssue::error(
                "password_reset.max_attempts",
                "must be between 1 and 255",
            ));
        }
    }
    let memory_refused = ctx.store_kind == StoreKind::Memory && !ctx.env.allows_memory_store();
    for (enabled, key) in [
        (email.enabled, "email_verification.store"),
        (reset.enabled, "password_reset.store"),
    ] {
        if !enabled {
            continue;
        }
        if memory_refused {
            out.push(ConfigIssue::error(
                key,
                "tokens would live in memory: the in-memory store is only allowed in local/testing or with the memory-store acknowledgment",
            ));
        }
        if !ctx.bound.contains("account_token_store") {
            out.push(ConfigIssue::error(
                key,
                "no account token store is available: use SP_JWT_STORE or supply with_account_token_store",
            ));
        }
    }
}
