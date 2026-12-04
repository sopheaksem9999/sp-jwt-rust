use std::fmt;

use serde_json::{Map, Value};

use crate::error::{SpJwtError, SpJwtResult};

pub const MAX_PROVIDER_CHARS: usize = 80;
pub const MAX_SUBJECT_CHARS: usize = 191;
pub const MAX_EMAIL_CHARS: usize = 254;
pub const MAX_NAME_CHARS: usize = 255;
pub const MAX_AVATAR_CHARS: usize = 2048;
/// Serialized size limit of `raw_profile` and of `provider_tokens`, each.
pub const MAX_BLOB_BYTES: usize = 16 * 1024;
const MAX_JSON_DEPTH: usize = 32;

/// A provider name: 1..=80 of `[a-z0-9_.-]`.
pub fn valid_provider(provider: &str) -> bool {
    !provider.is_empty()
        && provider.len() <= MAX_PROVIDER_CHARS
        && provider
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

pub(crate) fn plain_text(value: &str, max_chars: usize) -> bool {
    value.chars().count() <= max_chars && !value.chars().any(char::is_control)
}

/// The provider's user id: 1..=191 characters, no control characters and no leading or trailing
/// whitespace (MySQL's `PAD SPACE` collations would fold `abc ` into `abc` in the unique key,
/// and no provider issues such an id).
pub fn valid_provider_user_id(id: &str) -> bool {
    !id.is_empty() && plain_text(id, MAX_SUBJECT_CHARS) && id.trim() == id
}

fn spend(budget: &mut usize, n: usize) -> bool {
    match budget.checked_sub(n) {
        Some(rest) => {
            *budget = rest;
            true
        }
        None => false,
    }
}

/// A lower bound of the serialized size; `false` when the value is too deep, holds a NUL
/// (PostgreSQL cannot store one) or already exceeds `budget` bytes.
fn json_fits(value: &Value, depth: usize, budget: &mut usize) -> bool {
    if depth > MAX_JSON_DEPTH {
        return false;
    }
    match value {
        Value::String(s) => !s.contains('\0') && spend(budget, s.len() + 2),
        Value::Array(items) => {
            spend(budget, 2) && items.iter().all(|v| json_fits(v, depth + 1, budget))
        }
        Value::Object(map) => {
            spend(budget, 2)
                && map.iter().all(|(k, v)| {
                    !k.contains('\0')
                        && spend(budget, k.len() + 3)
                        && json_fits(v, depth + 1, budget)
                })
        }
        _ => spend(budget, 1),
    }
}

/// Whether `value` serializes to at most `limit` bytes, is not deeper than 32 levels and holds
/// no NUL character.
pub(crate) fn json_value_fits(value: &Value, limit: usize) -> bool {
    let mut budget = limit;
    json_fits(value, 0, &mut budget)
        && serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= limit)
}

pub(crate) fn blob_fits(map: &Map<String, Value>) -> bool {
    json_value_fits(&Value::Object(map.clone()), MAX_BLOB_BYTES)
}

/// The storage form of the tokens: an `{"enc": ...}` envelope of at most 64 KiB of ciphertext
/// or a plain object of at most [`MAX_BLOB_BYTES`].
pub(crate) const MAX_STORED_TOKENS_BYTES: usize = 64 * 1024 + 64;

/// What a provider asserted about a user (PHP `DTO\ExternalIdentity`). `Debug` hides the profile
/// and the provider tokens.
#[derive(Clone, PartialEq)]
pub struct ExternalIdentity {
    pub provider: String,
    pub provider_user_id: String,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar: Option<String>,
    pub raw_profile: Map<String, Value>,
    pub provider_tokens: Map<String, Value>,
}

impl fmt::Debug for ExternalIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIdentity")
            .field("provider", &self.provider)
            .field("provider_user_id", &self.provider_user_id)
            .field("email_verified", &self.email_verified)
            .field("raw_profile", &"[redacted]")
            .field("provider_tokens", &"[redacted]")
            .finish_non_exhaustive()
    }
}

impl ExternalIdentity {
    /// Enforces the storage bounds. The error names the field only.
    pub fn validate(&self) -> SpJwtResult<()> {
        let bad = |field: &'static str| Err(SpJwtError::InvalidInput { field });
        if !valid_provider(&self.provider) {
            return bad("provider");
        }
        if !valid_provider_user_id(&self.provider_user_id) {
            return bad("provider_user_id");
        }
        let optional = |value: &Option<String>, max: usize| {
            value.as_deref().is_none_or(|v| plain_text(v, max))
        };
        if !optional(&self.email, MAX_EMAIL_CHARS) {
            return bad("email");
        }
        if !optional(&self.name, MAX_NAME_CHARS) {
            return bad("name");
        }
        if !optional(&self.avatar, MAX_AVATAR_CHARS) {
            return bad("avatar");
        }
        if !blob_fits(&self.raw_profile) {
            return bad("raw_profile");
        }
        if !blob_fits(&self.provider_tokens) {
            return bad("provider_tokens");
        }
        Ok(())
    }
}
