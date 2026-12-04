//! `external_identities` checks. Messages name config keys only, never values (provider names
//! included: a malformed one is reported as a malformed list).

use super::ValidationContext;
use crate::config::{ConfigIssue, StoreKind};

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.external_identities;
    if !cfg.enabled {
        return;
    }
    #[cfg(not(feature = "external-identities"))]
    {
        out.push(ConfigIssue::error(
            "external_identities.enabled",
            "needs the external-identities Cargo feature, which this build does not include",
        ));
    }
    #[cfg(feature = "external-identities")]
    {
        use crate::modules::external::valid_provider;
        if cfg.providers.iter().any(|p| !valid_provider(p)) {
            out.push(ConfigIssue::error(
                "external_identities.providers",
                "every provider name must be 1 to 80 characters of a-z, 0-9, _, . or -",
            ));
        }
        let key = "external_identities.encrypt_provider_tokens";
        if cfg.store_provider_tokens {
            if cfg.encrypt_provider_tokens {
                if !ctx.bound.contains("provider_token_cipher") {
                    out.push(ConfigIssue::error(
                        key,
                        "provider tokens are stored encrypted but no cipher is available; set APP_KEY or supply one with with_provider_token_cipher",
                    ));
                }
            } else if ctx.env.allows_test_mode() {
                out.push(ConfigIssue::warning(
                    key,
                    "provider tokens are stored unencrypted (acceptable only in local and test environments)",
                ));
            } else {
                out.push(ConfigIssue::error(
                    key,
                    "provider tokens would be stored unencrypted outside local and test environments",
                ));
            }
        }
        if ctx.store_kind == StoreKind::Memory
            && !ctx.bound.contains("external_identity_store")
            && !ctx.env.allows_memory_store()
        {
            out.push(ConfigIssue::error(
                "external_identities.store",
                "the in-memory store loses every link on restart; use the database store or supply one with with_external_identity_store",
            ));
        }
    }
    #[cfg(not(feature = "external-identities"))]
    let _ = (ctx, StoreKind::Memory);
}
