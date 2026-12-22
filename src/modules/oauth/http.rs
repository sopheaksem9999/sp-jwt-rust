//! The OAuth routes: `POST /{prefix}/token`, `/revoke` and `/introspect` (and
//! `/device_authorization`). Thin wrappers over [`OAuthServerService`].
//!
//! Bodies are bounded (`413` over 16 KiB) before they are read; the query string is never a
//! parameter source. Every response that carries or follows a credential is `no-store`.

use std::sync::Arc;

use laravel::http::middleware::LimitBody;
use laravel::http::{IntoResponse, Json, Middleware, Next, Request, Response};
use laravel::routing::Router;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use url::Url;

use super::client_auth::client_credentials;
use super::clients::{
    GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN, MAX_REDIRECT_URIS, OAuthClientData,
    valid_redirect_uri,
};
use super::error::OAuthError;
use super::http_parse::{MAX_BODY_BYTES, OAuthRequest};
use super::legacy::{error_response, token_response_headers};
use super::scopes::OAuthScopeRepository;
use super::service::OAuthServerService;
use crate::config::SpOauthServerConfig;
use crate::error::SpJwtError;
use crate::http::{client_ip, valid_route_prefix};
use crate::security::LimitSpec;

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

#[derive(Debug, Deserialize)]
struct DcrRequest {
    #[serde(default)]
    redirect_uris: Vec<String>,
    client_name: Option<String>,
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    scope: Option<String>,
}

fn dcr_error(status: u16, code: &str, description: &str) -> Response {
    let mut response = Json(json!({
        "error": code,
        "error_description": description,
    }))
    .into_response()
    .with_status(status);
    response.headers_mut().extend(token_response_headers());
    response
}

fn build_metadata(cfg: &SpOauthServerConfig, base: &str) -> Value {
    let issuer = cfg
        .issuer
        .as_deref()
        .map(|s| s.trim_end_matches('/'))
        .unwrap_or("");
    let authorization_endpoint = cfg
        .authorization_endpoint
        .as_deref()
        .map(str::to_owned)
        .unwrap_or_else(|| format!("{issuer}{base}/authorize"));
    let mut body = Map::new();
    body.insert("issuer".into(), json!(issuer));
    body.insert(
        "authorization_endpoint".into(),
        json!(authorization_endpoint),
    );
    body.insert(
        "token_endpoint".into(),
        json!(format!("{issuer}{base}/token")),
    );
    if cfg.dcr_enabled {
        body.insert(
            "registration_endpoint".into(),
            json!(format!("{issuer}{base}/register")),
        );
    }
    body.insert(
        "revocation_endpoint".into(),
        json!(format!("{issuer}{base}/revoke")),
    );
    body.insert("response_types_supported".into(), json!(["code"]));
    body.insert(
        "grant_types_supported".into(),
        json!([GRANT_AUTHORIZATION_CODE, GRANT_REFRESH_TOKEN]),
    );
    body.insert("code_challenge_methods_supported".into(), json!(["S256"]));
    // Clients pick a registration method from this list, and DCR registers public clients only.
    // Confidential clients created by the host still authenticate with their secret.
    let auth_methods: &[&str] = if cfg.dcr_enabled {
        &["none"]
    } else {
        &["none", "client_secret_post", "client_secret_basic"]
    };
    body.insert(
        "token_endpoint_auth_methods_supported".into(),
        json!(auth_methods),
    );
    body.insert("scopes_supported".into(), json!(cfg.scopes));
    Value::Object(body)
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

    async fn register(&self, mut request: Request) -> Response {
        let cfg = self.oauth.config();
        let ip = client_ip(&request)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "unknown".to_owned());
        let spec = LimitSpec {
            key: format!("sp-oauth-dcr:{ip}"),
            max: cfg.dcr_rate_limit_max.max(1),
            decay_secs: cfg.dcr_rate_limit_window_seconds.max(1),
        };
        match self
            .oauth
            .rate_limits
            .hit(&spec, self.oauth.clock.now_unix())
            .await
        {
            Ok(Ok(())) => {}
            Ok(Err(retry_after)) => {
                return dcr_error(
                    429,
                    "invalid_request",
                    "Too many client registration requests.",
                )
                .with_header("retry-after", retry_after.to_string());
            }
            Err(_) => return self.fail(OAuthError::ServerError),
        }

        match request.load_input().await {
            Ok(()) => {}
            Err(error) if error.status().as_u16() == 413 => {
                return Json(json!({ "message": "Payload too large." }))
                    .into_response()
                    .with_status(413);
            }
            Err(_) => {
                return dcr_error(
                    400,
                    "invalid_client_metadata",
                    "Invalid client registration payload.",
                );
            }
        }
        let body = request.content().map(|b| b.to_vec()).unwrap_or_default();
        let payload: DcrRequest = match serde_json::from_slice(&body) {
            Ok(p) => p,
            Err(_) => {
                return dcr_error(
                    400,
                    "invalid_client_metadata",
                    "Invalid client registration JSON.",
                );
            }
        };

        if payload.redirect_uris.is_empty() || payload.redirect_uris.len() > MAX_REDIRECT_URIS {
            return dcr_error(
                400,
                "invalid_redirect_uri",
                "One or more redirect URIs are invalid.",
            );
        }
        for uri in &payload.redirect_uris {
            if uri.contains('*') || !valid_redirect_uri(uri) {
                return dcr_error(
                    400,
                    "invalid_redirect_uri",
                    "One or more redirect URIs are invalid.",
                );
            }
            if !cfg.dcr_allowed_redirect_hosts.is_empty() {
                let host_allowed = Url::parse(uri).ok().and_then(|u| {
                    u.host_str().map(|h| {
                        cfg.dcr_allowed_redirect_hosts
                            .iter()
                            .any(|allowed| allowed.eq_ignore_ascii_case(h))
                    })
                });
                if host_allowed != Some(true) {
                    return dcr_error(
                        400,
                        "invalid_redirect_uri",
                        "Redirect URI host is not allowed.",
                    );
                }
            }
        }

        if payload
            .token_endpoint_auth_method
            .as_deref()
            .is_some_and(|m| m != "none")
        {
            return dcr_error(
                400,
                "invalid_client_metadata",
                "Only public PKCE clients (token_endpoint_auth_method=none) are supported.",
            );
        }

        let allowed_grants = match payload.grant_types {
            Some(grants) => {
                if grants.is_empty() {
                    return dcr_error(
                        400,
                        "invalid_client_metadata",
                        "grant_types must not be empty.",
                    );
                }
                let mut deduped = Vec::new();
                for g in grants {
                    if g != GRANT_AUTHORIZATION_CODE && g != GRANT_REFRESH_TOKEN {
                        return dcr_error(
                            400,
                            "invalid_client_metadata",
                            "Unsupported grant_type in client registration.",
                        );
                    }
                    if !deduped.contains(&g) {
                        deduped.push(g);
                    }
                }
                deduped
            }
            None => vec![
                GRANT_AUTHORIZATION_CODE.to_owned(),
                GRANT_REFRESH_TOKEN.to_owned(),
            ],
        };

        if let Some(response_types) = payload.response_types
            && (response_types.is_empty() || response_types.iter().any(|r| r != "code"))
        {
            return dcr_error(
                400,
                "invalid_client_metadata",
                "Only response_type=code is supported.",
            );
        }

        let allowed_pool = if !cfg.dcr_allowed_scopes.is_empty() {
            &cfg.dcr_allowed_scopes
        } else {
            &cfg.scopes
        };
        let allowed_scopes = match payload.scope.as_deref() {
            Some(raw) => {
                let parsed = match OAuthScopeRepository::parse(Some(raw)) {
                    Ok(s) => s,
                    Err(_) => {
                        return dcr_error(
                            400,
                            "invalid_client_metadata",
                            "Invalid scope in client registration.",
                        );
                    }
                };
                if allowed_pool.is_empty() {
                    parsed
                } else {
                    parsed
                        .into_iter()
                        .filter(|s| allowed_pool.iter().any(|a| a == s))
                        .collect()
                }
            }
            None => allowed_pool.clone(),
        };

        let name = payload
            .client_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("Dynamic Client")
            .to_owned();

        let created = match self
            .oauth
            .clients()
            .create_client(OAuthClientData {
                name,
                redirect_uris: payload.redirect_uris,
                allowed_grants,
                allowed_scopes,
                confidential: false,
                first_party: false,
                ..Default::default()
            })
            .await
        {
            Ok(c) => c,
            Err(SpJwtError::InvalidInput { .. }) => {
                return dcr_error(
                    400,
                    "invalid_client_metadata",
                    "Invalid client registration metadata.",
                );
            }
            Err(_) => return self.fail(OAuthError::ServerError),
        };

        let client = &created.client;
        let mut response = Json(json!({
            "client_id": client.id.to_string(),
            "client_id_issued_at": client.created_at,
            "client_name": client.name,
            "redirect_uris": client.redirect_uris,
            "grant_types": client.allowed_grants,
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
            "scope": client.allowed_scopes.join(" "),
        }))
        .into_response()
        .with_status(201);
        response.headers_mut().extend(token_response_headers());
        response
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

    if cfg.dcr_enabled {
        let handlers = handlers.clone();
        routes
            .post(&format!("{base}/register"), move |request: Request| {
                let handlers = handlers.clone();
                async move { handlers.register(request).await }
            })
            .middleware(LimitBody::bytes(MAX_BODY_BYTES));
    }

    let metadata = build_metadata(cfg, &base);
    for well_known in [
        "/.well-known/oauth-authorization-server",
        "/.well-known/openid-configuration",
    ] {
        let metadata = metadata.clone();
        routes.get(well_known, move || {
            let metadata = metadata.clone();
            async move {
                Json(metadata)
                    .into_response()
                    .with_header("cache-control", "public, max-age=300")
            }
        });
    }
}
