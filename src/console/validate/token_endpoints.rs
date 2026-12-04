//! `token_endpoints` checks: the refresh cookie, CSRF and envelope settings are validated when
//! the endpoints are enabled (a bad cookie name, path or domain would otherwise put attacker- or
//! typo-controlled text in a `Set-Cookie` header). Messages name config keys only, never values.

use super::ValidationContext;
use crate::config::{ConfigIssue, RefreshTransport, ResponseEnvelopeMode};
use crate::http::{RefreshCookie, valid_route_prefix};

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let cfg = &ctx.cfg.token_endpoints;
    if !cfg.enabled {
        return;
    }
    if !valid_route_prefix(&cfg.route_prefix) {
        out.push(ConfigIssue::error(
            "token_endpoints.route_prefix",
            "may only contain letters, digits and - _ . /",
        ));
    } else if let Err(key) = RefreshCookie::validate(cfg) {
        out.push(ConfigIssue::error(
            key,
            "is not a valid cookie or header setting",
        ));
    }
    if let ResponseEnvelopeMode::Custom(name) = &cfg.response_envelope
        && !ctx.bound.contains(&format!("response_envelope:{name}"))
    {
        out.push(ConfigIssue::error(
            "token_endpoints.response_envelope",
            "names an envelope that no with_response_envelope call registered",
        ));
    }
    if cfg.refresh_transport != RefreshTransport::Body && !cfg.csrf.enabled {
        let message = "is off while the refresh token can travel in a cookie (cross-site requests are not blocked)";
        out.push(if ctx.env.allows_test_mode() {
            ConfigIssue::warning("token_endpoints.csrf.enabled", message)
        } else {
            ConfigIssue::error("token_endpoints.csrf.enabled", message)
        });
    }
}
