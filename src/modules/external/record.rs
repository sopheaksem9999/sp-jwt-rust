use std::fmt;

use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::cipher::{ProviderTokenCipher, decrypt_error};
use crate::error::SpJwtResult;

/// A row of `sp_jwt_external_identities`. The provider tokens are private and not serialized
/// (PHP `$hidden`); `Debug` hides the profile and the tokens. Read the tokens with
/// [`provider_tokens`](Self::provider_tokens), which is the only place they are decrypted.
#[derive(Clone, PartialEq, Serialize)]
pub struct ExternalIdentityRecord {
    pub id: Uuid,
    pub provider: String,
    pub provider_user_id: String,
    pub user_type: Option<String>,
    pub user_id: Option<String>,
    pub email: Option<String>,
    pub email_verified: bool,
    pub name: Option<String>,
    pub avatar: Option<String>,
    pub raw_profile: Map<String, Value>,
    #[serde(skip)]
    provider_tokens: Option<Value>,
    pub last_resolved_at: Option<i64>,
    pub created_at: i64,
}

impl fmt::Debug for ExternalIdentityRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExternalIdentityRecord")
            .field("id", &self.id)
            .field("provider", &self.provider)
            .field("provider_user_id", &self.provider_user_id)
            .field("user_type", &self.user_type)
            .field("user_id", &self.user_id)
            .field("email_verified", &self.email_verified)
            .field("raw_profile", &"[redacted]")
            .field("provider_tokens", &"[redacted]")
            .field("last_resolved_at", &self.last_resolved_at)
            .field("created_at", &self.created_at)
            .finish_non_exhaustive()
    }
}

impl ExternalIdentityRecord {
    /// An unlinked row with a fresh id and no profile (`created_at` = `now`).
    pub fn new(provider: &str, provider_user_id: &str, now: i64) -> Self {
        Self {
            id: Uuid::new_v4(),
            provider: provider.to_owned(),
            provider_user_id: provider_user_id.to_owned(),
            user_type: None,
            user_id: None,
            email: None,
            email_verified: false,
            name: None,
            avatar: None,
            raw_profile: Map::new(),
            provider_tokens: None,
            last_resolved_at: None,
            created_at: now,
        }
    }

    /// The tokens in their storage form: `{"enc": "<ciphertext>"}`, or the plaintext object of a
    /// row written before encryption existed. For stores; hosts use
    /// [`provider_tokens`](Self::provider_tokens).
    pub fn stored_provider_tokens(&self) -> Option<&Value> {
        self.provider_tokens.as_ref()
    }

    /// For stores reading a row (and tests): sets the storage form.
    pub fn set_stored_provider_tokens(&mut self, stored: Option<Value>) {
        self.provider_tokens = stored;
    }

    /// The decrypted provider tokens. A `{"enc": ...}` envelope is decrypted with `cipher`; a
    /// plain object (a row from before encryption) is returned as is. Anything else, a failed
    /// decryption or a plaintext that is not a JSON object is a fixed `Crypto` error.
    pub fn provider_tokens(
        &self,
        cipher: &dyn ProviderTokenCipher,
    ) -> SpJwtResult<Option<Map<String, Value>>> {
        let Some(stored) = &self.provider_tokens else {
            return Ok(None);
        };
        let Value::Object(object) = stored else {
            return Err(decrypt_error());
        };
        if !object.contains_key("enc") {
            return Ok(Some(object.clone()));
        }
        let ciphertext = match (object.len(), object.get("enc")) {
            (1, Some(Value::String(text))) => text,
            _ => return Err(decrypt_error()),
        };
        let plaintext = cipher.decrypt(ciphertext).map_err(|_| decrypt_error())?;
        match serde_json::from_str::<Value>(&plaintext) {
            Ok(Value::Object(tokens)) => Ok(Some(tokens)),
            _ => Err(decrypt_error()),
        }
    }
}
