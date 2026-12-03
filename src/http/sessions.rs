//! The session routes under `session_routes.route_prefix` (default `auth/sessions`):
//! `GET /`, `DELETE /`, `DELETE /devices/{deviceId}` and `DELETE /{sessionId}`.
//!
//! Every route sits behind [`AuthenticateJwt`] (then the host's named middleware), so a request
//! without a principal is a `401` before any session query. The subject always comes from the
//! principal, never from the path, query or body. A session or device that is malformed, unknown
//! or someone else's is the same fixed `404`.

use std::collections::BTreeMap;
use std::sync::Arc;

use laravel::http::header::{CACHE_CONTROL, PRAGMA};
use laravel::http::{HeaderValue, IntoResponse, Json, Request, Response};
use laravel::routing::Router;
use laravel::time::Timestamp;
use laravel::time::tz::TimeZone;
use serde_json::{Value, json};

use super::NamedMiddleware;
use super::envelope::{failure_body, wrap_success};
use super::named::Registered;
use super::router::valid_route_prefix;
use crate::config::ResponseEnvelopeMode;
use crate::contracts::JwtPrincipal;
use crate::guards::AuthenticateJwt;
use crate::modules::sessions::{SessionService, SessionView};
use crate::provider::SpJwtServices;

/// `YYYY-MM-DDTHH:MM:SS+00:00` (UTC, the form PHP's `toIso8601String()` writes for a UTC app).
pub fn iso8601(ts: i64) -> String {
    let at = Timestamp::from_second(ts)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(TimeZone::UTC)
        .datetime();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}+00:00",
        at.year(),
        at.month(),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

fn view_json(view: &SessionView) -> Value {
    json!({
        "id": view.id.to_string(),
        "current": view.current,
        "device_id": view.device_id,
        "device_name": view.device_name,
        "ip_address": view.ip_address,
        "user_agent": view.user_agent,
        "last_used_at": view.last_used_at.map(iso8601),
        "created_at": iso8601(view.created_at),
    })
}

struct Handlers {
    services: Arc<SpJwtServices>,
    svc: Arc<SessionService>,
}

impl Handlers {
    fn mode(&self) -> &ResponseEnvelopeMode {
        &self.services.config.token_endpoints.response_envelope
    }

    fn json(status: u16, body: &Value) -> Response {
        let mut response = Json(body).into_response().with_status(status);
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }

    fn failure(&self, status: u16, message: &str) -> Response {
        Self::json(status, &failure_body(self.mode(), status, message))
    }

    fn not_found(&self) -> Response {
        self.failure(404, "Not found.")
    }

    fn server_error(&self) -> Response {
        self.failure(500, "Server Error.")
    }

    fn ok(&self, payload: Value) -> Response {
        match wrap_success(self.mode(), &self.services.envelopes, payload) {
            Ok(body) => Self::json(200, &body),
            Err(_) => self.server_error(),
        }
    }

    /// The caller. `AuthenticateJwt` always runs first; a request that somehow reaches a handler
    /// without a principal is a `401` and never a lookup.
    fn principal(&self, request: &Request) -> Result<JwtPrincipal, Response> {
        request
            .extension::<JwtPrincipal>()
            .cloned()
            .ok_or_else(|| self.failure(401, "Unauthenticated."))
    }

    fn param(request: &Request, name: &str) -> Option<String> {
        request
            .current_route()
            .and_then(|route| route.param(name).map(str::to_owned))
    }

    async fn list(&self, request: Request) -> Response {
        let p = match self.principal(&request) {
            Ok(p) => p,
            Err(response) => return response,
        };
        match self.svc.list(&p).await {
            Ok(views) => {
                let sessions: Vec<Value> = views.iter().map(view_json).collect();
                self.ok(json!({ "sessions": sessions }))
            }
            Err(_) => self.server_error(),
        }
    }

    async fn revoke_others(&self, request: Request) -> Response {
        let p = match self.principal(&request) {
            Ok(p) => p,
            Err(response) => return response,
        };
        match self.svc.revoke_others(&p).await {
            Ok(()) => self.ok(json!({ "revoked": true })),
            Err(_) => self.server_error(),
        }
    }

    async fn revoke_session(&self, request: Request) -> Response {
        let p = match self.principal(&request) {
            Ok(p) => p,
            Err(response) => return response,
        };
        let Some(id) = Self::param(&request, "sessionId") else {
            return self.not_found();
        };
        match self.svc.revoke_session(&p, &id).await {
            Ok(true) => self.ok(json!({ "revoked": true })),
            Ok(false) => self.not_found(),
            Err(_) => self.server_error(),
        }
    }

    async fn revoke_device(&self, request: Request) -> Response {
        let p = match self.principal(&request) {
            Ok(p) => p,
            Err(response) => return response,
        };
        let Some(id) = Self::param(&request, "deviceId") else {
            return self.not_found();
        };
        match self.svc.revoke_device(&p, &id).await {
            Ok(true) => self.ok(json!({ "revoked": true })),
            Ok(false) => self.not_found(),
            Err(_) => self.server_error(),
        }
    }
}

/// Mounts the four routes when `session_routes.enabled`. An invalid prefix or a middleware name
/// that is not registered mounts nothing (boot refuses the same configuration).
pub fn register_session_routes(
    routes: &mut Router,
    services: Arc<SpJwtServices>,
    svc: Arc<SessionService>,
    named: &BTreeMap<String, Arc<dyn NamedMiddleware>>,
) {
    let cfg = &services.config.session_routes;
    if !cfg.enabled || !valid_route_prefix(&cfg.route_prefix) {
        return;
    }
    let mut extra = Vec::new();
    for name in &cfg.middleware {
        match named.get(name) {
            Some(middleware) => extra.push(Registered(middleware.clone())),
            None => return,
        }
    }
    let prefix = cfg.route_prefix.trim_matches('/').to_owned();
    let base = if prefix.is_empty() {
        String::new()
    } else {
        format!("/{prefix}")
    };
    let root = if base.is_empty() {
        "/".to_owned()
    } else {
        base.clone()
    };
    let handlers = Arc::new(Handlers { services, svc });

    // Auth first, always; the host's middleware after it.
    let mut group = routes.middleware(AuthenticateJwt);
    for middleware in extra {
        group = group.middleware(middleware);
    }
    group.group(|route| {
        macro_rules! mount {
            ($verb:ident, $path:expr, $method:ident) => {{
                let handlers = handlers.clone();
                route.$verb(&$path, move |request: Request| {
                    let handlers = handlers.clone();
                    async move { handlers.$method(request).await }
                });
            }};
        }
        mount!(get, root, list);
        mount!(delete, root, revoke_others);
        mount!(
            delete,
            format!("{base}/devices/{{deviceId}}"),
            revoke_device
        );
        mount!(delete, format!("{base}/{{sessionId}}"), revoke_session);
    });
}
