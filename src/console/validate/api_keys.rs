//! `api_keys` checks. Messages name config keys only; no configured value is echoed.

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};

fn slug(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 30
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.api_keys;
    if !cfg.enabled {
        return;
    }
    if !slug(&cfg.prefix) {
        out.push(ConfigIssue::error(
            "api_keys.prefix",
            "must be 1 to 30 characters of a-z and 0-9 (no '_' or '.', which delimit the key)",
        ));
    }
    if !slug(&cfg.environment) {
        out.push(ConfigIssue::error(
            "api_keys.environment",
            "must be 1 to 30 characters of a-z and 0-9 (no '_' or '.', which delimit the key)",
        ));
    }
    if !(8..=64).contains(&cfg.public_id_length) {
        out.push(ConfigIssue::error(
            "api_keys.public_id_length",
            "must be between 8 and 64",
        ));
    }
    if !(16..=64).contains(&cfg.secret_bytes) {
        out.push(ConfigIssue::error(
            "api_keys.secret_bytes",
            "must be between 16 and 64",
        ));
    }
    if cfg.max_ttl_days < 0 {
        out.push(ConfigIssue::error(
            "api_keys.max_ttl_days",
            "must not be negative (0 means no cap)",
        ));
    }
    match cfg.default_ttl_days {
        Some(days) if days <= 0 => out.push(ConfigIssue::error(
            "api_keys.default_ttl_days",
            "must be a positive number of days",
        )),
        None if !cfg.allow_never_expires && cfg.max_ttl_days == 0 => {
            out.push(ConfigIssue::error(
                "api_keys.allow_never_expires",
                "keys may not be immortal, yet neither default_ttl_days nor max_ttl_days gives them a lifetime",
            ));
        }
        _ => {}
    }
    if ctx.store_kind == StoreKind::Memory && !ctx.env.allows_memory_store() {
        out.push(ConfigIssue::error(
            "api_keys.store",
            "keys would live in memory: the in-memory store is only allowed in local/testing or with the memory-store acknowledgment",
        ));
    }
    if !ctx.bound.contains("api_key_store") {
        out.push(ConfigIssue::error(
            "api_keys.store",
            "no API key store is available: use SP_JWT_STORE or supply with_api_key_store",
        ));
    }
}
