//! Request authentication: the `Authorization` parser, the authenticator seam and the laravel-rust
//! request guard.

mod middleware;
mod request_guard;

pub use middleware::{AuthenticateJwt, RequireAnyJwtScope, RequireJwtScope};
pub use request_guard::{AccessTokenAuthenticator, JwtGuard, bearer_token, jwt_request_guard};
