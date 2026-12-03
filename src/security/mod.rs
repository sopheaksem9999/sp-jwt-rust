//! Refresh-token secret hashing: HMAC keys ([`HashKeyRepository`]) and the constant-time
//! [`SecretHasher`].

#[cfg(any(feature = "totp", feature = "external-identities"))]
mod cipher;
mod hash_key;
mod hasher;

#[cfg(any(feature = "totp", feature = "external-identities"))]
pub use cipher::LaravelPayloadCipher;
pub use hash_key::{HashKey, HashKeyRepository, HashKeyState, MIN_HASH_KEY_BYTES};
pub use hasher::{HashedSecret, SecretHasher};

pub(crate) use hasher::to_hex;
