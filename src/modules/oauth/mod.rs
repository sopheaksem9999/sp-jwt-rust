//! The optional OAuth 2.0 authorization server (`oauth-server`): typed RFC 6749 errors, request
//! parsing, client authentication, storage traits, opaque tokens and the grant handlers.

mod client_auth;
mod error;
mod http_parse;
mod legacy;
mod records;
mod store;

pub use client_auth::{ClientCredentials, MAX_CLIENT_ID_BYTES, client_credentials};
pub use error::OAuthError;
pub use http_parse::{MAX_BODY_BYTES, OAuthRequest};
pub use legacy::{error_response, token_response_headers};
pub use records::{
    OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord, OAuthConsentRecord, OAuthRefreshRecord,
    PruneCounts,
};
pub use store::{
    MemoryOAuthStore, OAuthClientStore, OAuthGrantStore, OAuthSql, OAuthTokenStore, SqlOAuthStore,
};
