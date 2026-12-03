//! Refresh-token hash key checks beyond `core` (which owns "the active key exists and is long
//! enough"): every configured key must be usable and the active key must not be compromised.
//! Messages are static and name config keys only, never an id or a value.

use super::ValidationContext;
use crate::config::ConfigIssue;
use crate::security::{HashKeyState, MIN_HASH_KEY_BYTES};

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.hash_keys;
    for (id, item) in &cfg.items {
        let state = HashKeyState::parse(&item.state);
        if state.is_none() {
            out.push(ConfigIssue::error(
                "hash_keys.items.<id>.state",
                "must be active, legacy or compromised",
            ));
        }
        if id == &cfg.active_id {
            if state == Some(HashKeyState::Compromised) {
                out.push(ConfigIssue::error(
                    "hash_keys.active_id",
                    "names a compromised key",
                ));
            }
        } else if !item
            .key
            .as_ref()
            .is_some_and(|k| k.len() >= MIN_HASH_KEY_BYTES)
        {
            out.push(ConfigIssue::error(
                "hash_keys.items.<id>.key",
                "must be set and at least 32 bytes",
            ));
        }
    }
}
