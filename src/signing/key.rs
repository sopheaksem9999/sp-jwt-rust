//! [`SigningKey`] and PEM parsing. Keys are normalized on load (private -> PKCS#8, public ->
//! SPKI), checked against the algorithm family, and never printed.

use std::fmt;

use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::LineEnding;
use rsa::traits::PublicKeyParts;

use super::algorithm::{KeyFamily, SpAlgorithm};
use crate::config::ConfigIssue;
use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;

/// RSA keys shorter than this many bits are refused.
pub const MIN_RSA_BITS: usize = 2048;

const MAX_KID_LEN: usize = 100;

/// A `kid` is 1..=100 chars of `[A-Za-z0-9._:-]`.
pub(crate) fn valid_kid(kid: &str) -> bool {
    !kid.is_empty()
        && kid.len() <= MAX_KID_LEN
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyState {
    Active,
    Previous,
    Compromised,
}

impl KeyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Previous => "previous",
            Self::Compromised => "compromised",
        }
    }

    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "active" => Some(Self::Active),
            "previous" => Some(Self::Previous),
            "compromised" => Some(Self::Compromised),
            _ => None,
        }
    }
}

#[derive(Clone)]
pub struct SigningKey {
    pub kid: String,
    pub algorithm: SpAlgorithm,
    pub state: KeyState,
    private_pem: Option<Secret>,
    /// SPKI PEM.
    pub public_pem: String,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("algorithm", &self.algorithm)
            .field("state", &self.state)
            .field("has_private_key", &self.private_pem.is_some())
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    pub fn can_sign(&self) -> bool {
        self.state == KeyState::Active && self.private_pem.is_some()
    }

    pub fn can_verify(&self) -> bool {
        matches!(self.state, KeyState::Active | KeyState::Previous)
    }

    /// PKCS#8 PEM, for `JwtCodec::sign` only.
    pub(crate) fn private_pem(&self) -> Option<&Secret> {
        self.private_pem.as_ref()
    }

    /// A copy that carries no private material (what verification and JWKS see).
    pub(crate) fn without_private(&self) -> Self {
        Self {
            private_pem: None,
            ..self.clone()
        }
    }

    /// Parses and cross-checks the PEMs. At least one must be given; with only a private key
    /// the public key is derived. The key type must match `algorithm`; a configured public key
    /// must belong to the private key. Errors are static and name no key text.
    pub fn from_pems(
        kid: &str,
        algorithm: SpAlgorithm,
        state: KeyState,
        private_pem: Option<&str>,
        public_pem: Option<&str>,
    ) -> SpJwtResult<Self> {
        build(kid, algorithm, state, private_pem, public_pem)
            .map_err(|i| SpJwtError::Config(format!("{}: {}", i.key, i.message)))
    }
}

pub(crate) struct ParsedPublic {
    pub family: KeyFamily,
    pub pem: String,
    pub der: Vec<u8>,
    pub rsa_bits: Option<usize>,
}

fn encode_public<K: EncodePublicKey>(
    family: KeyFamily,
    key: &K,
    rsa_bits: Option<usize>,
) -> Option<ParsedPublic> {
    Some(ParsedPublic {
        family,
        pem: key.to_public_key_pem(LineEnding::LF).ok()?,
        der: key.to_public_key_der().ok()?.as_bytes().to_vec(),
        rsa_bits,
    })
}

fn rsa_public(key: &rsa::RsaPublicKey) -> Option<ParsedPublic> {
    encode_public(KeyFamily::Rsa, key, Some(key.size() * 8))
}

pub(crate) fn parse_public(pem: &str) -> Option<ParsedPublic> {
    if let Ok(k) = rsa::RsaPublicKey::from_public_key_pem(pem) {
        return rsa_public(&k);
    }
    if let Ok(k) = rsa::RsaPublicKey::from_pkcs1_pem(pem) {
        return rsa_public(&k);
    }
    if let Ok(k) = p256::PublicKey::from_public_key_pem(pem) {
        return encode_public(KeyFamily::P256, &k, None);
    }
    if let Ok(k) = p384::PublicKey::from_public_key_pem(pem) {
        return encode_public(KeyFamily::P384, &k, None);
    }
    if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_pem(pem) {
        return encode_public(KeyFamily::Ed25519, &k, None);
    }
    None
}

pub(crate) struct ParsedPrivate {
    pub pkcs8_pem: Secret,
    pub public: ParsedPublic,
}

fn secret_of<K: EncodePrivateKey>(key: &K) -> Option<Secret> {
    key.to_pkcs8_pem(LineEnding::LF)
        .ok()
        .map(|p| Secret::new(p.as_str()))
}

pub(crate) fn parse_private(pem: &str) -> Option<ParsedPrivate> {
    let rsa_key = rsa::RsaPrivateKey::from_pkcs8_pem(pem)
        .or_else(|_| rsa::RsaPrivateKey::from_pkcs1_pem(pem));
    if let Ok(k) = rsa_key {
        return Some(ParsedPrivate {
            pkcs8_pem: secret_of(&k)?,
            public: rsa_public(&rsa::RsaPublicKey::from(&k))?,
        });
    }
    let p256_key =
        p256::SecretKey::from_pkcs8_pem(pem).or_else(|_| p256::SecretKey::from_sec1_pem(pem));
    if let Ok(k) = p256_key {
        return Some(ParsedPrivate {
            pkcs8_pem: secret_of(&k)?,
            public: encode_public(KeyFamily::P256, &k.public_key(), None)?,
        });
    }
    let p384_key =
        p384::SecretKey::from_pkcs8_pem(pem).or_else(|_| p384::SecretKey::from_sec1_pem(pem));
    if let Ok(k) = p384_key {
        return Some(ParsedPrivate {
            pkcs8_pem: secret_of(&k)?,
            public: encode_public(KeyFamily::P384, &k.public_key(), None)?,
        });
    }
    if let Ok(k) = ed25519_dalek::SigningKey::from_pkcs8_pem(pem) {
        return Some(ParsedPrivate {
            pkcs8_pem: secret_of(&k)?,
            public: encode_public(KeyFamily::Ed25519, &k.verifying_key(), None)?,
        });
    }
    None
}

const KEYS_ITEMS: &str = "keys.items";

pub(crate) fn build(
    kid: &str,
    algorithm: SpAlgorithm,
    state: KeyState,
    private_pem: Option<&str>,
    public_pem: Option<&str>,
) -> Result<SigningKey, ConfigIssue> {
    let private = match private_pem {
        Some(p) => Some(parse_private(p).ok_or(ConfigIssue::error(
            KEYS_ITEMS,
            "a private key is not a valid RSA, P-256, P-384 or Ed25519 PEM",
        ))?),
        None => None,
    };
    let public = match public_pem {
        Some(p) => Some(parse_public(p).ok_or(ConfigIssue::error(
            KEYS_ITEMS,
            "a public key is not a valid RSA, P-256, P-384 or Ed25519 PEM",
        ))?),
        None => None,
    };
    let public = match (&private, public) {
        (Some(pr), Some(pu)) => {
            if pr.public.der != pu.der {
                return Err(ConfigIssue::error(
                    KEYS_ITEMS,
                    "a public key does not belong to its private key",
                ));
            }
            pu
        }
        (Some(pr), None) => ParsedPublic {
            family: pr.public.family,
            pem: pr.public.pem.clone(),
            der: pr.public.der.clone(),
            rsa_bits: pr.public.rsa_bits,
        },
        (None, Some(pu)) => pu,
        (None, None) => {
            return Err(ConfigIssue::error(
                KEYS_ITEMS,
                "a key has neither a private nor a public key",
            ));
        }
    };
    if public.family != algorithm.family() {
        return Err(ConfigIssue::error(
            KEYS_ITEMS,
            "a key's type does not match the configured algorithm",
        ));
    }
    if public.rsa_bits.is_some_and(|b| b < MIN_RSA_BITS) {
        return Err(ConfigIssue::error(
            KEYS_ITEMS,
            "RSA keys must be at least 2048 bits",
        ));
    }
    Ok(SigningKey {
        kid: kid.to_owned(),
        algorithm,
        state,
        private_pem: private.map(|p| p.pkcs8_pem),
        public_pem: public.pem,
    })
}

/// A freshly generated pair: PKCS#8 private PEM (secret) and SPKI public PEM.
pub struct GeneratedKeyPair {
    pub private_pem: Secret,
    pub public_pem: String,
}

/// Generates a key pair for `algorithm` with the OS random source (RSA 2048, P-256, P-384,
/// Ed25519). Generation failures carry no key text.
pub fn generate_pair(algorithm: SpAlgorithm) -> SpJwtResult<GeneratedKeyPair> {
    use rand::rngs::OsRng;
    let failed = || SpJwtError::Crypto("key generation failed".into());
    let pair = |private: Option<Secret>, public: Option<String>| {
        Some(GeneratedKeyPair {
            private_pem: private?,
            public_pem: public?,
        })
    };
    let generated = match algorithm.family() {
        KeyFamily::Rsa => {
            let k = rsa::RsaPrivateKey::new(&mut OsRng, MIN_RSA_BITS).map_err(|_| failed())?;
            pair(
                secret_of(&k),
                rsa::RsaPublicKey::from(&k)
                    .to_public_key_pem(LineEnding::LF)
                    .ok(),
            )
        }
        KeyFamily::P256 => {
            let k = p256::SecretKey::random(&mut OsRng);
            pair(
                secret_of(&k),
                k.public_key().to_public_key_pem(LineEnding::LF).ok(),
            )
        }
        KeyFamily::P384 => {
            let k = p384::SecretKey::random(&mut OsRng);
            pair(
                secret_of(&k),
                k.public_key().to_public_key_pem(LineEnding::LF).ok(),
            )
        }
        KeyFamily::Ed25519 => {
            let k = ed25519_dalek::SigningKey::generate(&mut OsRng);
            pair(
                secret_of(&k),
                k.verifying_key().to_public_key_pem(LineEnding::LF).ok(),
            )
        }
    };
    generated.ok_or_else(failed)
}
