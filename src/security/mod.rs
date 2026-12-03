//! Refresh-token secret hashing: HMAC keys ([`HashKeyRepository`]) and the constant-time
//! [`SecretHasher`]; plus the crate-wide rate-limit store.

#[cfg(any(feature = "totp", feature = "external-identities"))]
mod cipher;
mod hash_key;
mod hasher;
#[cfg(any(
    feature = "first-factor-otp",
    feature = "devices",
    feature = "oauth-server"
))]
mod rate_limit;

#[cfg(any(feature = "totp", feature = "external-identities"))]
pub use cipher::LaravelPayloadCipher;
pub use hash_key::{HashKey, HashKeyRepository, HashKeyState, MIN_HASH_KEY_BYTES};
pub use hasher::{HashedSecret, SecretHasher};
#[cfg(any(
    feature = "first-factor-otp",
    feature = "devices",
    feature = "oauth-server"
))]
pub use rate_limit::{LimitSpec, MemoryRateLimitStore, RateLimitStore, RateReservation};

pub(crate) use hasher::to_hex;
