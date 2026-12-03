//! `sessions` checks. Messages name config keys only, never values (a middleware name is host
//! input and is not echoed).

use super::ValidationContext;
use crate::config::ConfigIssue;
use crate::http::valid_route_prefix;

pub(super) fn check(ctx: &ValidationContext, out: &mut Vec<ConfigIssue>) {
    let routes = &ctx.cfg.session_routes;
    let has_store = ctx.bound.contains("session_store");
    if routes.enabled {
        if !valid_route_prefix(&routes.route_prefix) {
            out.push(ConfigIssue::error(
                "session_routes.route_prefix",
                "may only contain letters, digits and - _ . /",
            ));
        }
        if routes
            .middleware
            .iter()
            .any(|name| !ctx.bound.contains(&format!("middleware:{name}")))
        {
            out.push(ConfigIssue::error(
                "session_routes.middleware",
                "a configured middleware name is not registered; supply it with with_named_middleware",
            ));
        }
        if !has_store {
            out.push(ConfigIssue::error(
                "session_routes.enabled",
                "no session store is bound; the default store only exists with the in-memory or database token store, otherwise supply one with with_session_store",
            ));
        }
    }
    if ctx.cfg.new_device_event && !has_store {
        out.push(ConfigIssue::error(
            "new_device_event",
            "no session store is bound to tell a known device from a new one; supply one with with_session_store",
        ));
    }
}
