//! [`AccessClaims`]: the exact claim set of an access JWT (PHP `JwtTokenService` payload).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use uuid::Uuid;

/// The `subject` claim: `{ "type", "id" }` (PHP `TokenSubject::toArray`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenSubject {
    #[serde(rename = "type")]
    pub subject_type: String,
    pub id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aud: Option<String>,
    pub sub: String,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub jti: Uuid,
    pub sid: Uuid,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<TokenSubject>,
    /// Custom claims, flattened into the payload; reserved names are refused at issue time.
    #[serde(flatten)]
    pub custom: Map<String, Value>,
}

/// What a caller supplies to [`JwtCodec::claims_for`](super::JwtCodec::claims_for); the codec
/// fills `iss`, `aud` (configured unless overridden), `iat`, `nbf` and `exp`.
#[derive(Debug, Clone, PartialEq)]
pub struct NewAccessClaims {
    pub sub: String,
    pub jti: Uuid,
    pub sid: Uuid,
    pub scopes: Vec<String>,
    pub subject: Option<TokenSubject>,
    pub audience: Option<String>,
    pub custom: Map<String, Value>,
}
