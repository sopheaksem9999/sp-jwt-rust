//! Optional modules, each behind its Cargo feature.

#[cfg(feature = "account")]
pub mod account;
#[cfg(feature = "api-keys")]
pub mod api_keys;
#[cfg(feature = "devices")]
pub mod devices;
#[cfg(feature = "external-identities")]
pub mod external;
#[cfg(feature = "first-factor-otp")]
pub mod first_factor;
#[cfg(feature = "mfa")]
pub mod mfa;
#[cfg(feature = "oauth-server")]
pub mod oauth;
#[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
pub mod otp;
#[cfg(feature = "sessions")]
pub mod sessions;
