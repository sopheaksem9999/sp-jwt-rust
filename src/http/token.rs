//! The token endpoint handlers: thin wrappers over [`TokenService`].
//!
//! Refresh source precedence (PHP parity, `routes/token.php`):
//!
//! | transport | token read from | CSRF |
//! | --- | --- | --- |
//! | `body` | the JSON body only; cookies are ignored | never |
//! | `cookie` | the cookie only; a body token is ignored (never echoed) | when the token came from the cookie |
//! | `both` | a non-empty body token wins; otherwise the cookie | only when the token came from the cookie |
//!
//! Failures are always `401 {"message":"Unauthenticated."}` (an `sp-laravel-api` envelope in that
//! mode); a failed cookie-borne refresh also expires both cookies. A CSRF failure is `403`, not
//! `401`, because clients treat `401` as "the session ended".

use std::sync::Arc;

use laravel::http::header::{CACHE_CONTROL, PRAGMA};
use laravel::http::{HeaderValue, IntoResponse, Json, Middleware, Next, Request, Response};
use serde_json::{Value, json};

use super::cookie::{RefreshCookie, cookie_lines, single_header};
use super::envelope::{failure_body, token_payload, wrap_success};
use crate::config::ResponseEnvelopeMode;
use crate::error::SpJwtError;
use crate::guards::jwt_request_guard;
use crate::provider::SpJwtServices;
use crate::token::TokenService;

/// Token requests are tiny JSON objects; anything larger is refused before parsing.
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;

/// What the JSON body says about `refresh_token`. The [`ReadBody`] route middleware stores it
/// in the request extensions.
#[derive(Clone)]
pub(crate) enum BodyToken {
    /// No usable body field (missing, `null`, empty or whitespace only, or a body that is not
    /// a JSON object).
    Missing,
    /// Present but not a string.
    NotString,
    Present(String),
}

pub(crate) struct TokenEndpoints {
    services: Arc<SpJwtServices>,
    tokens: Arc<TokenService>,
    cookie: RefreshCookie,
}

fn read_body_token(content: Option<&[u8]>) -> BodyToken {
    let Some(Ok(Value::Object(map))) = content.map(serde_json::from_slice::<Value>) else {
        return BodyToken::Missing;
    };
    match map.get("refresh_token") {
        None | Some(Value::Null) => BodyToken::Missing,
        Some(Value::String(s)) => {
            // Laravel's TrimStrings + ConvertEmptyStringsToNull: whitespace-only is "missing".
            let trimmed = s.trim_matches([' ', '\t', '\n', '\r']);
            if trimmed.is_empty() {
                BodyToken::Missing
            } else {
                BodyToken::Present(trimmed.to_owned())
            }
        }
        Some(_) => BodyToken::NotString,
    }
}

impl TokenEndpoints {
    pub(crate) fn new(
        services: Arc<SpJwtServices>,
        tokens: Arc<TokenService>,
        cookie: RefreshCookie,
    ) -> Self {
        Self {
            services,
            tokens,
            cookie,
        }
    }

    fn mode(&self) -> &ResponseEnvelopeMode {
        &self.services.config.token_endpoints.response_envelope
    }

    /// A JSON response that must never be cached (it carries or follows a credential).
    fn json(status: u16, body: &Value) -> Response {
        let mut response = Json(body).into_response().with_status(status);
        let headers = response.headers_mut();
        headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
        response
    }

    /// The `500` of a host route whose package services are not available.
    pub(crate) fn fixed_server_error() -> Response {
        Self::json(
            500,
            &failure_body(&ResponseEnvelopeMode::Raw, 500, "Server Error."),
        )
    }

    fn failure(&self, status: u16, message: &str) -> Response {
        Self::json(status, &failure_body(self.mode(), status, message))
    }

    /// Laravel-validation shaped `422` (PHP `$request->validate`), independent of the envelope.
    fn validation_failed(message: &str) -> Response {
        Self::json(
            422,
            &json!({ "message": message, "errors": { "refresh_token": [message] } }),
        )
    }

    /// A fixed `500`: no store, key or configuration detail leaves the process.
    fn server_error(&self) -> Response {
        self.failure(500, "Server Error.")
    }

    fn error_response(&self, error: &SpJwtError) -> Response {
        match error {
            SpJwtError::Unauthenticated => self.failure(401, "Unauthenticated."),
            SpJwtError::Forbidden => self.failure(403, "Forbidden."),
            SpJwtError::CsrfMismatch => self.failure(403, "CSRF token mismatch."),
            SpJwtError::InvalidInput { .. } => self.failure(422, "The given data was invalid."),
            SpJwtError::RateLimited { .. } => self.failure(429, "Too Many Attempts."),
            _ => self.server_error(),
        }
    }

    fn csrf_ok(&self, request: &Request) -> bool {
        let lines = cookie_lines(request.headers());
        let header = single_header(request.headers(), self.cookie.csrf_header_name());
        self.cookie.csrf_valid(&lines, header)
    }

    /// `POST /{prefix}/token/refresh`.
    pub(crate) async fn refresh(&self, request: Request) -> Response {
        let body = request
            .extension::<BodyToken>()
            .cloned()
            .unwrap_or(BodyToken::Missing);

        let (token, from_cookie) = if self.cookie.uses_cookie() {
            match body {
                BodyToken::Present(token) if self.cookie.uses_body() => (token, false),
                _ => {
                    let lines = cookie_lines(request.headers());
                    match self.cookie.from_headers(&lines) {
                        Some(token) => (token, true),
                        None => return self.failure(401, "Unauthenticated."),
                    }
                }
            }
        } else {
            match body {
                BodyToken::Present(token) => (token, false),
                BodyToken::Missing => {
                    return Self::validation_failed("The refresh token field is required.");
                }
                BodyToken::NotString => {
                    return Self::validation_failed("The refresh token field must be a string.");
                }
            }
        };

        // 403, not 401: clients treat 401 as "session ended".
        if from_cookie && !self.csrf_ok(&request) {
            return self.failure(403, "CSRF token mismatch.");
        }

        match self.tokens.rotate_refresh_token(&token, None).await {
            Ok(pair) => {
                let now = self.services.clock.now_unix();
                let payload = token_payload(&pair, now, self.cookie.uses_body());
                let body = match wrap_success(self.mode(), &self.services.envelopes, payload) {
                    Ok(body) => body,
                    Err(_) => return self.server_error(),
                };
                let mut response = Self::json(200, &body);
                if self
                    .cookie
                    .try_attach(response.headers_mut(), &pair)
                    .is_err()
                {
                    // The new pair already exists but cannot be delivered: refuse rather than
                    // answer success without the cookie the client depends on.
                    return self.server_error();
                }
                response
            }
            Err(SpJwtError::Unauthenticated) => {
                let mut response = self.failure(401, "Unauthenticated.");
                if from_cookie {
                    self.cookie.forget(response.headers_mut());
                }
                response
            }
            Err(error) => self.error_response(&error),
        }
    }

    /// `POST /{prefix}/token/revoke`. Authenticated by the access token (bearer) or, failing
    /// that, by the refresh token from the body or cookie, so logout still works after the
    /// access token expired. The refresh cookies are expired whenever the transport uses
    /// cookies and the request carried one, even if the token was already revoked.
    pub(crate) async fn revoke(&self, request: Request) -> Response {
        let body = request
            .extension::<BodyToken>()
            .cloned()
            .unwrap_or(BodyToken::Missing);
        let revoked = match jwt_request_guard(request.headers(), &self.services).await {
            // A valid bearer token: revoke its own session.
            Ok(principal) => match self.tokens.revoke_session(principal.session_id).await {
                Ok(()) => true,
                Err(error) => return self.error_response(&error),
            },
            // An invalid, expired or revoked bearer is "no principal" (PHP: no user).
            Err(
                SpJwtError::Unauthenticated
                | SpJwtError::Forbidden
                | SpJwtError::CsrfMismatch
                | SpJwtError::InvalidInput { .. }
                | SpJwtError::RateLimited { .. },
            ) => {
                let lines = cookie_lines(request.headers());
                let (candidate, used_cookie) = match body {
                    BodyToken::Present(token) if self.cookie.uses_body() => (Some(token), false),
                    _ if self.cookie.uses_cookie() => {
                        let token = self.cookie.from_headers(&lines);
                        let used = token.is_some();
                        (token, used)
                    }
                    _ => (None, false),
                };
                let Some(candidate) = candidate else {
                    return self.failure(401, "Unauthenticated.");
                };
                if used_cookie && !self.csrf_ok(&request) {
                    return self.failure(403, "CSRF token mismatch.");
                }
                match self
                    .tokens
                    .revoke_session_by_refresh_token(&candidate)
                    .await
                {
                    Ok(revoked) => revoked,
                    Err(error) => return self.error_response(&error),
                }
            }
            Err(_) => return self.server_error(),
        };

        let mut response = if revoked {
            // PHP: `new stdClass()` in raw mode, an empty array inside an envelope.
            let payload = if *self.mode() == ResponseEnvelopeMode::Raw {
                json!({})
            } else {
                json!([])
            };
            match wrap_success(self.mode(), &self.services.envelopes, payload) {
                Ok(body) => Self::json(200, &body),
                Err(_) => return self.server_error(),
            }
        } else {
            self.failure(401, "Unauthenticated.")
        };
        // Clear even when the token was already revoked, so the browser drops it.
        let lines = cookie_lines(request.headers());
        if self.cookie.uses_cookie() && self.cookie.carries_refresh_cookie(&lines) {
            self.cookie.forget(response.headers_mut());
        }
        response
    }
}

pub(crate) fn is_json(request: &Request) -> bool {
    let kind = request
        .header("content-type")
        .and_then(|v| v.split(';').next())
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    kind == "application/json" || kind.ends_with("+json")
}

/// Route middleware: reads the (size-limited) JSON body into a [`BodyToken`] extension before
/// the handler runs. laravel-rust's own `Request` extractor would answer `400` for a body that
/// is not valid JSON; Laravel treats that as empty input (so `422`), and PHP parity wins. A body
/// that is too large is `413`.
pub(crate) struct ReadBody {
    mode: ResponseEnvelopeMode,
}

impl ReadBody {
    pub(crate) fn new(mode: ResponseEnvelopeMode) -> Self {
        Self { mode }
    }
}

impl Middleware for ReadBody {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let token = match request.load_input().await {
            // Only a JSON content type is read (as Laravel reads input): a JSON body sent as
            // `text/plain` is ignored.
            Ok(()) if is_json(&request) => read_body_token(request.content().map(AsRef::as_ref)),
            Ok(()) => BodyToken::Missing,
            Err(error) if error.status().as_u16() == 413 => {
                return Ok(TokenEndpoints::json(
                    413,
                    &failure_body(&self.mode, 413, "Payload too large."),
                ));
            }
            // Unreadable or invalid: no body, as Laravel reads it. Never a 500.
            Err(_) => BodyToken::Missing,
        };
        request.extensions_mut().insert(token);
        Ok(next.run(request).await)
    }
}
