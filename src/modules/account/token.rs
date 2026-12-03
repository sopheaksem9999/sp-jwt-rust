//! The wire format of verification and reset tokens (`<uuid>.<64 lowercase hex>`) and the email
//! helpers the brokers share.

use rand::RngCore;
use rand::rngs::OsRng;
use uuid::Uuid;

use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;
use crate::security::to_hex;

/// Longest token the parsers look at.
pub const MAX_TOKEN_BYTES: usize = 256;
/// Hex characters of the secret half (32 random bytes).
pub const SECRET_HEX_CHARS: usize = 64;
/// Longest normalized email (RFC 5321 path limit).
pub const MAX_EMAIL_BYTES: usize = 254;

/// A parsed presented token. The secret never appears in `Debug`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedToken {
    pub id: Uuid,
    pub secret: Secret,
}

/// A strict hyphenated UUID (36 bytes): no braces, no `urn:`, no simple form.
pub(crate) fn parse_uuid(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    Uuid::parse_str(text).ok()
}

impl ParsedToken {
    /// `<uuid>.<64 lowercase hex>`, at most 256 bytes. Everything else is
    /// [`SpJwtError::Unauthenticated`] (the one failure shape of the brokers).
    pub fn parse(token: &str) -> SpJwtResult<Self> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(SpJwtError::Unauthenticated);
        }
        let Some((id, secret)) = token.split_once('.') else {
            return Err(SpJwtError::Unauthenticated);
        };
        let valid_secret = secret.len() == SECRET_HEX_CHARS
            && secret
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        match parse_uuid(id) {
            Some(id) if valid_secret => Ok(Self {
                id,
                secret: Secret::new(secret),
            }),
            _ => Err(SpJwtError::Unauthenticated),
        }
    }
}

/// A fresh token: a random id and 32 random bytes of secret (hex). Returns `(id, secret)`.
pub(crate) fn generate() -> (Uuid, Secret) {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    (Uuid::new_v4(), Secret::new(to_hex(&bytes)))
}

/// Trim and ASCII-lowercase (PHP `strtolower(trim($email))`), the form hashed and sent to.
pub(crate) fn normalize_email(email: &str) -> String {
    email.trim().to_ascii_lowercase()
}

/// A normalized email for hashing and delivery: 1..=254 bytes, one `@` at least, no control
/// character. `InvalidInput { field: "email" }` otherwise.
pub(crate) fn checked_email(email: &str) -> SpJwtResult<String> {
    let normalized = normalize_email(email);
    if normalized.is_empty()
        || normalized.len() > MAX_EMAIL_BYTES
        || !normalized.contains('@')
        || normalized.chars().any(char::is_control)
    {
        return Err(SpJwtError::InvalidInput { field: "email" });
    }
    Ok(normalized)
}

/// `a***@domain` (PHP `maskEmail`): the first character of the local part (`*` when empty) and
/// everything after the first `@`.
pub fn mask_email(email: &str) -> String {
    let normalized = normalize_email(email);
    let (name, domain) = normalized.split_once('@').unwrap_or((&normalized, ""));
    let first = name.chars().next().unwrap_or('*');
    format!("{first}***@{domain}")
}
