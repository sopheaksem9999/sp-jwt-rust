//! [`OAuthError`]: a closed enum, one fixed description per variant. No request value, secret,
//! id or other client's data ever reaches `error_description` (PHP interpolated some).

use serde_json::{Value, json};

/// An RFC 6749 / 8628 error response. `invalid_client` is `401`, every other code `400`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OAuthError {
    InvalidRequest,
    InvalidClient,
    InvalidGrant,
    InvalidScope,
    UnsupportedGrantType,
    AccessDenied,
    AuthorizationPending,
    SlowDown,
    ExpiredToken,
    ServerError,
    /// RFC 6749 4.1.2.1, only on the authorization request.
    UnsupportedResponseType,
    /// RFC 8707: invalid or unallowed `resource` indicator.
    InvalidTarget,
}

impl OAuthError {
    /// The `error` member.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "invalid_request",
            Self::InvalidClient => "invalid_client",
            Self::InvalidGrant => "invalid_grant",
            Self::InvalidScope => "invalid_scope",
            Self::UnsupportedGrantType => "unsupported_grant_type",
            Self::AccessDenied => "access_denied",
            Self::AuthorizationPending => "authorization_pending",
            Self::SlowDown => "slow_down",
            Self::ExpiredToken => "expired_token",
            Self::ServerError => "server_error",
            Self::UnsupportedResponseType => "unsupported_response_type",
            Self::InvalidTarget => "invalid_target",
        }
    }

    /// `401` for `invalid_client`, `500` for `server_error` (a store failure is not the
    /// client's fault, so it must not read as a client error), `400` otherwise.
    pub fn status(&self) -> u16 {
        match self {
            Self::InvalidClient => 401,
            Self::ServerError => 500,
            _ => 400,
        }
    }

    /// The fixed `error_description`. `invalid_grant` has one text for every grant: PHP varied it
    /// per failed check, which says which check failed.
    pub fn description(&self) -> &'static str {
        match self {
            Self::InvalidRequest => "The request is invalid.",
            Self::InvalidClient => "OAuth client is invalid.",
            Self::InvalidGrant => "The grant is invalid or has expired.",
            Self::InvalidScope => "OAuth scope is not allowed for this client.",
            Self::UnsupportedGrantType => "OAuth grant type is unsupported.",
            Self::AccessDenied => "The user denied the request.",
            Self::AuthorizationPending => "The user has not approved the request yet.",
            Self::SlowDown => "Polling too fast; wait longer between requests.",
            Self::ExpiredToken => "The device code has expired.",
            Self::ServerError => "The server could not process the request.",
            Self::UnsupportedResponseType => "The response type is not supported.",
            Self::InvalidTarget => "The requested resource is invalid or not allowed.",
        }
    }

    /// The JSON body: RFC 6749, or with `legacy` (`oauth_server.legacy_responses`) the old
    /// `{ "message" }` shape with the same status.
    pub fn body(&self, legacy: bool) -> Value {
        if legacy {
            json!({ "message": self.description() })
        } else {
            json!({ "error": self.code(), "error_description": self.description() })
        }
    }
}
