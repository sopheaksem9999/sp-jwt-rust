//! HTTP routes of the package.

mod cookie;
mod envelope;
#[cfg(feature = "first-factor-otp")]
mod first_factor;
mod ip;
mod router;
mod token;

#[cfg(feature = "jwks")]
mod jwks;

pub use cookie::{RefreshCookie, cookie_lines, http_date, single_header};
pub use envelope::{
    EnvelopeRegistry, ResponseEnvelope, ResponseEnvelopeMode, failure_body, token_payload,
    wrap_success,
};
#[cfg(feature = "first-factor-otp")]
pub use first_factor::register_first_factor_routes;
pub use ip::client_ip;
#[cfg(feature = "jwks")]
pub use jwks::register_jwks_route;
pub(crate) use router::valid_route_prefix;
pub use router::{register_host_token_routes, register_token_routes};
