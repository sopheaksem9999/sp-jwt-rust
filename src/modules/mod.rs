//! Optional modules, each behind its Cargo feature.

#[cfg(feature = "mfa")]
pub mod mfa;
#[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
pub mod otp;
