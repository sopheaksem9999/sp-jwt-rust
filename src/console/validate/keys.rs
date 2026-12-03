//! Signing-key checks: the key files load, the active key can sign, key types match the
//! algorithm, the JWKS route is sane. Messages are static and name config keys only.

use std::str::FromStr;

use super::ValidationContext;
use crate::config::ConfigIssue;
use crate::signing::{SpAlgorithm, key_issues};

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = ctx.cfg;
    let keys = &cfg.keys;

    // `core` already reports an unset active kid and an unsupported algorithm; the key files
    // can only be judged once both are usable.
    let kid_set = keys
        .active_kid
        .as_deref()
        .is_some_and(|k| !k.trim().is_empty());
    if kid_set
        && SpAlgorithm::from_str(&cfg.algorithm).is_ok()
        && let Some(issue) = key_issues(cfg)
    {
        out.push(issue);
    }

    if !keys.jwks_route.starts_with('/') {
        out.push(ConfigIssue::error("keys.jwks_route", "must start with /"));
    }
    if keys.jwks_cache_seconds < 0 {
        out.push(ConfigIssue::error(
            "keys.jwks_cache_seconds",
            "must not be negative",
        ));
    }
    if keys
        .previous_kids
        .iter()
        .any(|kid| !keys.items.contains_key(kid))
    {
        out.push(ConfigIssue::warning(
            "keys.previous_kids",
            "names a key id that has no configured key; its tokens cannot be verified",
        ));
    }
}
