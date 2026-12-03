//! [`JwtCodec`]: signs access tokens with the active key. Stateless: the database revocation
//! check belongs to the token service.

use std::sync::Arc;

use jsonwebtoken::{EncodingKey, Header};

use super::claims::{AccessClaims, NewAccessClaims};
use crate::clock::Clock;
use crate::config::SpJwtConfig;
use crate::contracts::RESERVED_CLAIMS;
use crate::error::{SpJwtError, SpJwtResult};
use crate::signing::{KeyFamily, SigningKeyRepository};

/// Why a token was rejected (tests only; callers only ever see `Unauthenticated`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyFailure {
    Malformed,
}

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
            skew: cfg.clock_skew_seconds.max(0),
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
}
