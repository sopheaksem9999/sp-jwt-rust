//! `JwksFormatter`: public keys as RFC 7517 JWKs (`{"keys":[..]}`), unpadded base64url.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::pkcs8::DecodePublicKey;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use rsa::traits::PublicKeyParts;
use serde_json::{Value, json};

use super::algorithm::KeyFamily;
use super::key::{SigningKey, parse_public};
use crate::error::{SpJwtError, SpJwtResult};

pub struct JwksFormatter;

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn invalid() -> SpJwtError {
    SpJwtError::Crypto("a JWKS key is not a valid public key".into())
}

impl JwksFormatter {
    /// `{"keys":[..]}`. Only the public parameters are ever read.
    pub fn format(keys: &[SigningKey]) -> SpJwtResult<Value> {
        let keys = keys
            .iter()
            .map(Self::jwk)
            .collect::<SpJwtResult<Vec<_>>>()?;
        Ok(json!({ "keys": keys }))
    }

    fn jwk(key: &SigningKey) -> SpJwtResult<Value> {
        let parsed = parse_public(&key.public_pem).ok_or_else(invalid)?;
        if parsed.family != key.algorithm.family() {
            return Err(invalid());
        }
        let common = |kty: &str| json!({"kty": kty, "use": "sig", "kid": key.kid, "alg": key.algorithm.as_str()});
        let mut jwk = match parsed.family {
            KeyFamily::Rsa => {
                let k = <rsa::RsaPublicKey as DecodePublicKey>::from_public_key_pem(&parsed.pem)
                    .map_err(|_| invalid())?;
                let mut v = common("RSA");
                v["n"] = b64(&k.n().to_bytes_be()).into();
                v["e"] = b64(&k.e().to_bytes_be()).into();
                v
            }
            KeyFamily::P256 => {
                let k = <p256::PublicKey as DecodePublicKey>::from_public_key_pem(&parsed.pem)
                    .map_err(|_| invalid())?;
                let p = k.to_encoded_point(false);
                let (x, y) = (p.x().ok_or_else(invalid)?, p.y().ok_or_else(invalid)?);
                let mut v = common("EC");
                v["crv"] = "P-256".into();
                v["x"] = b64(x).into();
                v["y"] = b64(y).into();
                v
            }
            KeyFamily::P384 => {
                let k = <p384::PublicKey as DecodePublicKey>::from_public_key_pem(&parsed.pem)
                    .map_err(|_| invalid())?;
                let p = k.to_encoded_point(false);
                let (x, y) = (p.x().ok_or_else(invalid)?, p.y().ok_or_else(invalid)?);
                let mut v = common("EC");
                v["crv"] = "P-384".into();
                v["x"] = b64(x).into();
                v["y"] = b64(y).into();
                v
            }
            KeyFamily::Ed25519 => {
                let k = ed25519_dalek::VerifyingKey::from_public_key_pem(&parsed.pem)
                    .map_err(|_| invalid())?;
                let mut v = common("OKP");
                v["crv"] = "Ed25519".into();
                v["x"] = b64(k.as_bytes()).into();
                v
            }
        };
        // Member order is irrelevant to JSON consumers; keep `kty` first for readability.
        if let Some(map) = jwk.as_object_mut() {
            map.retain(|_, v| !v.is_null());
        }
        Ok(jwk)
    }
}
