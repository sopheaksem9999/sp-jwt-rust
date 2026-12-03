//! Signing keys: the algorithm allow-list, key states, the repository that resolves keys by
//! `kid`, and (feature `jwks`) the JWKS formatter. Private key material never leaves this
//! module except through `token::JwtCodec::sign`.

mod algorithm;
#[cfg(feature = "jwks")]
mod jwks;
mod key;
mod repository;

pub use algorithm::{KeyFamily, SpAlgorithm};
#[cfg(feature = "jwks")]
pub use jwks::JwksFormatter;
pub(crate) use key::valid_kid;
pub use key::{GeneratedKeyPair, MIN_RSA_BITS, generate_pair};
pub use key::{KeyState, SigningKey};
pub use repository::{ConfigSigningKeyRepository, SigningKeyRepository, key_issues};
