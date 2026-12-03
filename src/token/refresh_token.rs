use uuid::Uuid;

use crate::error::{SpJwtError, SpJwtResult};

/// Parser of the wire refresh token `"<uuid>.<64 lowercase hex>"`.
#[derive(Debug, Clone, Copy)]
pub struct RefreshTokenString;

/// Longest string the parser looks at; anything longer is refused before any other work.
const MAX_LEN: usize = 256;
const UUID_LEN: usize = 36;
const SECRET_LEN: usize = 64;

impl RefreshTokenString {
    /// Returns the row id and the secret. Every malformed input is `Unauthenticated`
    /// (indistinguishable from a wrong token); it never touches the store.
    pub fn parse(token: &str) -> SpJwtResult<(Uuid, &str)> {
        if token.len() > MAX_LEN || token.len() != UUID_LEN + 1 + SECRET_LEN {
            return Err(SpJwtError::Unauthenticated);
        }
        let bytes = token.as_bytes();
        if bytes[UUID_LEN] != b'.' {
            return Err(SpJwtError::Unauthenticated);
        }
        let (id, secret) = (&token[..UUID_LEN], &token[UUID_LEN + 1..]);
        if !secret
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SpJwtError::Unauthenticated);
        }
        // `len` is bytes: a 36-byte id with multi-byte characters fails the parse.
        let id = Uuid::parse_str(id).map_err(|_| SpJwtError::Unauthenticated)?;
        Ok((id, secret))
    }
}
