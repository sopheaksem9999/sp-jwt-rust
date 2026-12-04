//! Request authentication: the `Authorization` parser, the authenticator seam and the laravel-rust
//! request guard.

#[cfg(feature = "api-keys")]
mod api_key;
mod middleware;
mod request_guard;

#[cfg(feature = "api-keys")]
pub use api_key::{AuthenticateApiKey, RequireAnyApiKeyScope, RequireApiKeyScope};
pub use middleware::{AuthenticateJwt, RequireAnyJwtScope, RequireJwtScope};
#[cfg(feature = "devices")]
pub(crate) use middleware::{failure as failure_response, plain as failure_response_plain};
pub use request_guard::{AccessTokenAuthenticator, JwtGuard, bearer_token, jwt_request_guard};
#[cfg(feature = "devices")]
pub(crate) use request_guard::{authenticate_bearer, rejected_subject};
