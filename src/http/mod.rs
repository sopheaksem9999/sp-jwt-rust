//! HTTP routes of the package.

#[cfg(feature = "jwks")]
mod jwks;

#[cfg(feature = "jwks")]
pub use jwks::register_jwks_route;
