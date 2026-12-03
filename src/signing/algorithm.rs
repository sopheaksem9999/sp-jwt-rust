//! [`SpAlgorithm`]: the six accepted JWS algorithms. `HS*`, `none` and everything else is
//! unrepresentable, so it cannot be configured or accepted from a token.

use std::fmt;
use std::str::FromStr;

use jsonwebtoken::Algorithm;

use crate::error::SpJwtError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SpAlgorithm {
    #[default]
    Rs256,
    Rs384,
    Rs512,
    Es256,
    Es384,
    EdDsa,
}

/// The kind of key an algorithm needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyFamily {
    Rsa,
    P256,
    P384,
    Ed25519,
}

impl SpAlgorithm {
    pub const ALL: [SpAlgorithm; 6] = [
        Self::Rs256,
        Self::Rs384,
        Self::Rs512,
        Self::Es256,
        Self::Es384,
        Self::EdDsa,
    ];

    /// The JWS `alg` name (`"RS256"`, ..., `"EdDSA"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Rs256 => "RS256",
            Self::Rs384 => "RS384",
            Self::Rs512 => "RS512",
            Self::Es256 => "ES256",
            Self::Es384 => "ES384",
            Self::EdDsa => "EdDSA",
        }
    }

    pub(crate) fn jwt(self) -> Algorithm {
        match self {
            Self::Rs256 => Algorithm::RS256,
            Self::Rs384 => Algorithm::RS384,
            Self::Rs512 => Algorithm::RS512,
            Self::Es256 => Algorithm::ES256,
            Self::Es384 => Algorithm::ES384,
            Self::EdDsa => Algorithm::EdDSA,
        }
    }

    pub fn family(self) -> KeyFamily {
        match self {
            Self::Rs256 | Self::Rs384 | Self::Rs512 => KeyFamily::Rsa,
            Self::Es256 => KeyFamily::P256,
            Self::Es384 => KeyFamily::P384,
            Self::EdDsa => KeyFamily::Ed25519,
        }
    }
}

impl fmt::Display for SpAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SpAlgorithm {
    type Err = SpJwtError;

    /// Exact (case-sensitive) names only; the error names the config key, never the value.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|a| a.as_str() == value)
            .ok_or_else(|| {
                SpJwtError::Config(
                    "algorithm must be one of RS256, RS384, RS512, ES256, ES384, EdDSA".into(),
                )
            })
    }
}
