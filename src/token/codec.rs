//! [`JwtCodec`]: signs access tokens with the active key. Stateless: the database revocation
//! check belongs to the token service.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation};
use serde_json::Value;

use super::claims::{AccessClaims, NewAccessClaims};
use crate::clock::Clock;
use crate::config::SpJwtConfig;
use crate::contracts::RESERVED_CLAIMS;
use crate::error::{SpJwtError, SpJwtResult};
use crate::signing::{KeyFamily, SigningKeyRepository, valid_kid};

/// Why a token was rejected. Callers of [`JwtCodec::verify`] only ever see `Unauthenticated`;
/// the cause is visible through `verify_detailed` (tests / `testing` feature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyFailure {
    /// Over 8 KiB.
    TooLarge,
    /// Not three non-empty base64url segments, header/payload not a JSON object, or claims of
    /// the wrong type or missing.
    Malformed,
    /// Missing, non-string or malformed `kid`.
    BadKid,
    /// `kid` unknown, removed, compromised or not verify-capable.
    UnknownKey,
    /// Header `alg` differs from the key's configured algorithm (includes `none`, `HS*`).
    AlgMismatch,
    BadSignature,
    Expired,
    NotYetValid,
    IssuedInFuture,
    Issuer,
    Audience,
}

/// Upper bound of the clock skew actually applied (`validate` also flags values above it).
const MAX_SKEW_SECS: i64 = 300;

/// Tokens longer than this are refused before any parsing.
const MAX_TOKEN_BYTES: usize = 8 * 1024;

pub struct JwtCodec {
    repo: Arc<dyn SigningKeyRepository>,
    issuer: String,
    audience: Option<String>,
    access_ttl_secs: i64,
    skew: i64,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for JwtCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtCodec")
            .field("issuer", &self.issuer)
            .finish_non_exhaustive()
    }
}

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

impl JwtCodec {
    pub fn new(
        repo: Arc<dyn SigningKeyRepository>,
        cfg: &SpJwtConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            repo,
            issuer: cfg.issuer.clone().unwrap_or_default(),
            audience: cfg.audience.clone().filter(|a| !a.is_empty()),
            access_ttl_secs: cfg.access_ttl_minutes.saturating_mul(60),
            skew: cfg.clock_skew_seconds.clamp(0, MAX_SKEW_SECS),
            clock,
        }
    }

    /// Complete claims for a new token: `iat = nbf = now`, `exp = now + access_ttl_minutes * 60`.
    pub fn claims_for(&self, new: NewAccessClaims) -> SpJwtResult<AccessClaims> {
        if new
            .custom
            .keys()
            .any(|k| RESERVED_CLAIMS.contains(&k.as_str()))
        {
            return Err(invalid("claims"));
        }
        let now = self.clock.now_unix();
        Ok(AccessClaims {
            iss: self.issuer.clone(),
            aud: new
                .audience
                .filter(|a| !a.is_empty())
                .or_else(|| self.audience.clone()),
            sub: new.sub,
            iat: now,
            nbf: now,
            exp: now.saturating_add(self.access_ttl_secs),
            jti: new.jti,
            sid: new.sid,
            scopes: new.scopes,
            subject: new.subject,
            custom: new.custom,
        })
    }

    /// Signs with the active key; returns `(jwt, kid)`. Refuses reserved custom claim names and
    /// `exp <= iat`.
    pub fn sign(&self, claims: &AccessClaims) -> SpJwtResult<(String, String)> {
        if claims
            .custom
            .keys()
            .any(|k| RESERVED_CLAIMS.contains(&k.as_str()))
        {
            return Err(invalid("claims"));
        }
        if claims.exp <= claims.iat {
            return Err(invalid("exp"));
        }
        let key = self.repo.active()?;
        let pem = key
            .private_pem()
            .ok_or_else(|| SpJwtError::Config("keys.active_kid: no private key".into()))?;
        let crypto = |_| SpJwtError::Crypto("the signing key could not be used".into());
        let encoding_key = match key.algorithm.family() {
            KeyFamily::Rsa => EncodingKey::from_rsa_pem(pem.expose().as_bytes()),
            KeyFamily::P256 | KeyFamily::P384 => EncodingKey::from_ec_pem(pem.expose().as_bytes()),
            KeyFamily::Ed25519 => EncodingKey::from_ed_pem(pem.expose().as_bytes()),
        }
        .map_err(crypto)?;
        let mut header = Header::new(key.algorithm.jwt());
        header.typ = Some("JWT".to_owned());
        header.kid = Some(key.kid.clone());
        let jwt = jsonwebtoken::encode(&header, claims, &encoding_key).map_err(crypto)?;
        Ok((jwt, key.kid))
    }

    /// Verifies a token and returns its claims. Every failure is `Unauthenticated`.
    ///
    /// The header `alg` is only compared with the algorithm configured for the key; it never
    /// selects a verification path. Time checks use the injected clock, with `skew` on `exp`,
    /// `nbf` and `iat`.
    pub fn verify(&self, jwt: &str) -> SpJwtResult<AccessClaims> {
        self.verify_inner(jwt)
            .map_err(|_| SpJwtError::Unauthenticated)
    }

    /// Like [`JwtCodec::verify`] but names the cause (never sent to clients).
    #[cfg(any(test, feature = "testing"))]
    pub fn verify_detailed(&self, jwt: &str) -> Result<AccessClaims, VerifyFailure> {
        self.verify_inner(jwt)
    }

    fn verify_inner(&self, jwt: &str) -> Result<AccessClaims, VerifyFailure> {
        use VerifyFailure as F;
        if jwt.len() > MAX_TOKEN_BYTES {
            return Err(F::TooLarge);
        }
        let segments: Vec<&str> = jwt.split('.').collect();
        if segments.len() != 3 || segments.iter().any(|s| s.is_empty()) {
            return Err(F::Malformed);
        }
        let object = |segment: &str| -> Result<Value, F> {
            let raw = URL_SAFE_NO_PAD.decode(segment).map_err(|_| F::Malformed)?;
            let value: Value = serde_json::from_slice(&raw).map_err(|_| F::Malformed)?;
            value.is_object().then_some(value).ok_or(F::Malformed)
        };
        let header = object(segments[0])?;
        let payload = object(segments[1])?;

        let kid = header
            .get("kid")
            .and_then(Value::as_str)
            .filter(|k| valid_kid(k))
            .ok_or(F::BadKid)?;
        let key = self.repo.for_verification(kid).map_err(|_| F::UnknownKey)?;
        if header.get("alg").and_then(Value::as_str) != Some(key.algorithm.as_str()) {
            return Err(F::AlgMismatch);
        }

        let decoding_key = match key.algorithm.family() {
            KeyFamily::Rsa => DecodingKey::from_rsa_pem(key.public_pem.as_bytes()),
            KeyFamily::P256 | KeyFamily::P384 => {
                DecodingKey::from_ec_pem(key.public_pem.as_bytes())
            }
            KeyFamily::Ed25519 => DecodingKey::from_ed_pem(key.public_pem.as_bytes()),
        }
        .map_err(|_| F::UnknownKey)?;
        // Signature only, with exactly one algorithm: claims are checked below against the
        // injected clock.
        let mut validation = Validation::new(key.algorithm.jwt());
        validation.validate_exp = false;
        validation.validate_nbf = false;
        validation.validate_aud = false;
        validation.required_spec_claims.clear();
        jsonwebtoken::decode::<Value>(jwt, &decoding_key, &validation)
            .map_err(|_| F::BadSignature)?;

        let claims: AccessClaims = serde_json::from_value(payload).map_err(|_| F::Malformed)?;
        let now = self.clock.now_unix();
        if now.saturating_sub(self.skew) >= claims.exp {
            return Err(F::Expired);
        }
        if claims.nbf > now.saturating_add(self.skew) {
            return Err(F::NotYetValid);
        }
        if claims.iat > now.saturating_add(self.skew) {
            return Err(F::IssuedInFuture);
        }
        if claims.iss != self.issuer {
            return Err(F::Issuer);
        }
        if let Some(expected) = &self.audience
            && claims.aud.as_ref() != Some(expected)
        {
            return Err(F::Audience);
        }
        Ok(claims)
    }
}
