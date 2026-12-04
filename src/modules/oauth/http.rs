//! The OAuth routes: `POST /{prefix}/token`, `/revoke` and `/introspect` (and
//! `/device_authorization`). Thin wrappers over [`OAuthServerService`].
//!
//! Bodies are bounded (`413` over 16 KiB) before they are read; the query string is never a
//! parameter source. Every response that carries or follows a credential is `no-store`.

use std::sync::Arc;

use laravel::http::middleware::LimitBody;
use laravel::http::{IntoResponse, Json, Middleware, Next, Request, Response};
use laravel::routing::Router;
use serde_json::json;

use super::client_auth::client_credentials;
use super::error::OAuthError;
use super::http_parse::{MAX_BODY_BYTES, OAuthRequest};
use super::legacy::{error_response, token_response_headers};
use super::service::OAuthServerService;
use crate::config::SpOauthServerConfig;
use crate::http::valid_route_prefix;

/// The parsed body, or why it could not be parsed; stored in the request extensions.
#[derive(Clone)]
struct OAuthInput(Result<OAuthRequest, OAuthError>);

struct ReadOAuthBody;

impl Middleware for ReadOAuthBody {
    async fn handle(&self, mut request: Request, next: Next) -> laravel::Result<Response> {
        let parsed = match request.load_input().await {
            Ok(()) => {
                let content_type = request
                    .headers()
                    .get(laravel::http::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned);
                let body = request.content().map(|b| b.to_vec()).unwrap_or_default();
                OAuthRequest::parse(content_type.as_deref(), &body)
            }
            // `LimitBody` answers 413 itself; anything else the framework could not read is a
            // malformed request.
            Err(error) if error.status().as_u16() == 413 => {
                return Ok(Json(json!({ "message": "Payload too large." }))
                    .into_response()
                    .with_status(413));
            }
            Err(_) => Err(OAuthError::InvalidRequest),
        };
        request.extensions_mut().insert(OAuthInput(parsed));
        Ok(next.run(request).await)
    }
}

struct Handlers {
    oauth: Arc<OAuthServerService>,
}

impl Handlers {
    fn legacy(&self) -> bool {
        self.oauth.legacy_responses()
    }

    fn fail(&self, error: OAuthError) -> Response {
        error_response(error, self.legacy())
    }

    fn ok(&self, body: &serde_json::Value) -> Response {
        let mut response = Json(body).into_response().with_status(200);
        response.headers_mut().extend(token_response_headers());
        response
    }

    /// The parsed body and the caller's credentials, or the failure response.
    fn input(
        &self,
        request: &Request,
    ) -> Result<(OAuthRequest, super::ClientCredentials), Response> {
        let req = match request.extension::<OAuthInput>() {
            Some(OAuthInput(Ok(req))) => req.clone(),
            Some(OAuthInput(Err(error))) => return Err(self.fail(*error)),
            None => return Err(self.fail(OAuthError::ServerError)),
        };
        let query = request.uri().query().unwrap_or_default();
        match client_credentials(request.headers(), &req, query) {
            Ok(creds) => Ok((req, creds)),
            Err(error) => Err(self.fail(error)),
        }
    }

    async fn token(&self, request: Request) -> Response {
        let (req, creds) = match self.input(&request) {
            Ok(pair) => pair,
            Err(response) => {
                // A parse failure before the grant is known is `invalid_request`; credentials
                // are only looked at once the grant is.
                return response;
            }
        };
        match self.oauth.issue_token(&req, &creds).await {
            Ok(response) => self.ok(&response.to_json()),
            Err(error) => self.fail(error),
        }
    }

    /// RFC 8628 3.1. Public clients send only `client_id`; the answer is never cached.
    async fn device_authorization(&self, request: Request) -> Response {
        let (req, creds) = match self.input(&request) {
            Ok(pair) => pair,
            Err(response) => return response,
        };
        match self.oauth.request_device_authorization(&req, &creds).await {
            Ok(auth) => self.ok(&json!({
                "device_code": auth.device_code.expose(),
                "user_code": auth.user_code,
                "verification_uri": auth.verification_uri,
                "verification_uri_complete": auth.verification_uri_complete,
                "expires_in": auth.expires_in,
                "interval": auth.interval,
            })),
            Err(error) => self.fail(error),
        }
    }

    async fn revoke(&self, request: Request) -> Response {
        let (req, creds) = match self.input(&request) {
            Ok(pair) => pair,
            Err(response) => return response,
        };
        let client = match self.oauth.authenticate_client(&creds).await {
            Ok(client) => client,
            Err(error) => return self.fail(error),
        };
        // RFC 7009 2.2: an unusable token is not an error (a missing one is an empty one).
        let token = req.get("token").unwrap_or_default();
        match self
            .oauth
            .revoke_token(token, req.get("token_type_hint"), &client)
            .await
        {
            Ok(()) => self.ok(&json!({})),
            Err(_) => self.fail(OAuthError::ServerError),
        }
    }

    async fn introspect(&self, request: Request) -> Response {
        let (req, creds) = match self.input(&request) {
            Ok(pair) => pair,
            Err(response) => return response,
        };
        let client = match self.oauth.authenticate_client(&creds).await {
            Ok(client) => client,
            Err(error) => return self.fail(error),
        };
        match self
            .oauth
            .introspect(req.get("token").unwrap_or_default(), &client)
            .await
        {
            Ok(result) if self.legacy() => self.ok(&result.to_legacy_json()),
            Ok(result) => self.ok(&result.to_rfc_json()),
            Err(_) => self.fail(OAuthError::ServerError),
        }
    }
}

/// Mounts the OAuth routes under `oauth_server.route_prefix` when the module is enabled. An
/// invalid prefix mounts nothing.
pub fn register_oauth_routes(
    routes: &mut Router,
    oauth: Arc<OAuthServerService>,
    cfg: &SpOauthServerConfig,
) {
    if !cfg.enabled || !valid_route_prefix(&cfg.route_prefix) {
        return;
    }
    let prefix = cfg.route_prefix.trim_matches('/').to_owned();
    let base = if prefix.is_empty() {
        String::new()
    } else {
        format!("/{prefix}")
    };
    let handlers = Arc::new(Handlers { oauth });

    macro_rules! mount {
        ($path:literal, $method:ident) => {{
            let handlers = handlers.clone();
            routes
                .post(&format!("{base}{}", $path), move |request: Request| {
                    let handlers = handlers.clone();
                    async move { handlers.$method(request).await }
                })
                .middleware(LimitBody::bytes(MAX_BODY_BYTES))
                .middleware(ReadOAuthBody);
        }};
    }
    mount!("/token", token);
    mount!("/device_authorization", device_authorization);
    mount!("/revoke", revoke);
    mount!("/introspect", introspect);
}
