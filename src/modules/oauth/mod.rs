//! The optional OAuth 2.0 authorization server (`oauth-server`): typed RFC 6749 errors, request
//! parsing, client authentication, storage traits, opaque tokens and the grant handlers.

mod client_auth;
mod clients;
mod consents;
mod error;
mod http;
mod http_parse;
mod legacy;
mod middleware;
mod principal;
mod records;
mod scopes;
mod service;
mod store;
mod tokens;
mod util;

pub use client_auth::{ClientCredentials, MAX_CLIENT_ID_BYTES, client_credentials};
pub use clients::{
    GRANT_AUTHORIZATION_CODE, GRANT_CLIENT_CREDENTIALS, GRANT_DEVICE_CODE, GRANT_REFRESH_TOKEN,
    GRANT_TOKEN_EXCHANGE, MAX_REDIRECT_URI_BYTES, MAX_REDIRECT_URIS, OAuthClientData,
    OAuthClientRepository, OAuthClientSecret,
};
pub(crate) use clients::{valid_redirect_uri, valid_resource_uri};
pub use consents::OAuthConsentRepository;
pub use error::OAuthError;
pub use http::register_oauth_routes;
pub use http_parse::{MAX_BODY_BYTES, OAuthRequest};
pub use legacy::{error_response, token_response_headers};
pub use middleware::{
    AuthenticateOAuthToken, RequireAnyOAuthScope, RequireOAuthClient, RequireOAuthScope,
};
pub use principal::{OAuthIntrospection, OAuthPrincipal, OAuthTokenResponse};
pub use records::{
    DeviceCodePatch, DeviceStatus, OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord,
    OAuthConsentRecord, OAuthDeviceCodeRecord, OAuthRefreshRecord, PruneCounts,
};
pub use scopes::{MAX_SCOPE_BYTES, MAX_SCOPES, OAuthScopeRepository};
pub use service::{
    ACCESS_TOKEN_TYPE, AuthorizeError, AuthorizeParams, OAuthAuthorizationCode,
    OAuthAuthorizationRequest, OAuthConsentContext, OAuthDeviceAuthorization,
    OAuthDeviceCodeRequest, OAuthServerService, TOKEN_EXCHANGE_GRANT,
};
pub use store::{
    MemoryOAuthStore, OAuthClientStore, OAuthGrantStore, OAuthSql, OAuthStores, OAuthTokenStore,
    SqlOAuthStore,
};
