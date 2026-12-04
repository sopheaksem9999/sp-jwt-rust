use super::ValidationContext;
use crate::config::{ConfigIssue, RefreshTransport, StoreKind};

/// Algorithms the signing module supports (pinned globally; the token header is never trusted).
const ALGORITHMS: [&str; 6] = ["RS256", "RS384", "RS512", "ES256", "ES384", "EdDSA"];

/// Shortest accepted refresh-token HMAC key, in bytes.
const MIN_HASH_KEY_BYTES: usize = 32;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = ctx.cfg;
    out.extend(cfg.issues());

    if cfg
        .keys
        .active_kid
        .as_deref()
        .is_none_or(|k| k.trim().is_empty())
    {
        out.push(ConfigIssue::error("keys.active_kid", "must be set"));
    }

    if !ALGORITHMS.contains(&cfg.algorithm.as_str()) {
        out.push(ConfigIssue::error(
            "algorithm",
            "must be one of RS256, RS384, RS512, ES256, ES384, EdDSA",
        ));
    }

    match cfg.hash_keys.items.get(&cfg.hash_keys.active_id) {
        None => out.push(ConfigIssue::error(
            "hash_keys.active_id",
            "does not name a configured hash key",
        )),
        Some(item) => {
            let long_enough = item
                .key
                .as_ref()
                .is_some_and(|k| k.len() >= MIN_HASH_KEY_BYTES);
            if !long_enough {
                out.push(ConfigIssue::error(
                    "hash_keys.items.<active_id>.key",
                    "must be set and at least 32 bytes",
                ));
            }
        }
    }

    if !ctx.bound.contains("subject_resolver") {
        out.push(ConfigIssue::error(
            "subject_resolver",
            "no subject resolver is registered; supply one with with_subject_resolver (refresh needs it to find the account)",
        ));
    }

    match ctx.store_kind {
        StoreKind::Memory => {
            if !ctx.env.allows_memory_store() {
                out.push(ConfigIssue::error(
                    "store",
                    "the in-memory store is only allowed in local/testing or with the memory-store acknowledgment",
                ));
            } else if !matches!(ctx.env.name(), "local" | "testing") {
                out.push(ConfigIssue::warning(
                    "store",
                    "the in-memory store loses tokens on restart and is not shared between processes",
                ));
            }
        }
        StoreKind::Database => {
            if !ctx.bound.contains("token_store") {
                out.push(ConfigIssue::error(
                    "store",
                    "no database token store is registered; supply one with with_token_store",
                ));
            }
        }
    }

    let cookie = &cfg.token_endpoints.refresh_cookie;
    let key = "token_endpoints.refresh_cookie.secure";
    if !cookie.secure && cookie.same_site_strict() == Some("None") {
        out.push(ConfigIssue::error(
            key,
            "same_site=none requires a Secure cookie (browsers drop it otherwise)",
        ));
    } else if !cookie.secure
        && !ctx.env.allows_test_mode()
        && cfg.token_endpoints.refresh_transport != RefreshTransport::Body
    {
        // An allow-list: only local, testing, dev and development may send the refresh cookie
        // over plain HTTP. With body transport the cookie is never sent, so the setting is inert.
        out.push(ConfigIssue::error(
            key,
            "the refresh cookie must be Secure outside local and test environments",
        ));
    }

    if cfg.issuer.as_deref().is_none_or(|i| i.trim().is_empty()) {
        out.push(ConfigIssue::warning(
            "issuer",
            "is not set (SP_JWT_ISSUER or APP_URL); tokens will carry no issuer",
        ));
    }
}
