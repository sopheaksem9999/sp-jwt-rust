use std::collections::BTreeMap;
use std::sync::Arc;

use serde_json::{Value, json};

use super::identity::{valid_provider, valid_provider_user_id};
use super::record::valid_link_part;
use super::{
    ExternalIdentity, ExternalIdentityProvider, ExternalIdentityRecord, ExternalIdentityStore,
    LinkMode, ProviderTokenCipher, UpsertOutcome,
};
use crate::clock::Clock;
use crate::config::SpExternalIdentitiesConfig;
use crate::contracts::JwtSubject;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};

const MAX_CALLBACK_PARAMS: usize = 64;
const MAX_CALLBACK_KEY_BYTES: usize = 128;
const MAX_CALLBACK_VALUE_BYTES: usize = 8 * 1024;
const MAX_SUBJECT_TYPE_CHARS: usize = 255;
const MAX_SUBJECT_ID_CHARS: usize = 64;

/// Stores, finds and unlinks external identities and owns the link-takeover rule: an identity
/// already linked to one subject is never re-pointed at another by `store`; moving a link needs
/// an explicit `unlink` first.
pub struct ExternalIdentityService {
    store: Arc<dyn ExternalIdentityStore>,
    cipher: Option<Arc<dyn ProviderTokenCipher>>,
    events: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
    enabled: bool,
    store_provider_tokens: bool,
    encrypt_provider_tokens: bool,
    providers: Vec<String>,
}

impl std::fmt::Debug for ExternalIdentityService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalIdentityService")
            .field("enabled", &self.enabled)
            .field("store_provider_tokens", &self.store_provider_tokens)
            .field("encrypt_provider_tokens", &self.encrypt_provider_tokens)
            .field("cipher", &self.cipher.is_some())
            .field("providers", &self.providers.len())
            .finish_non_exhaustive()
    }
}

impl ExternalIdentityService {
    pub fn new(
        cfg: &SpExternalIdentitiesConfig,
        store: Arc<dyn ExternalIdentityStore>,
        cipher: Option<Arc<dyn ProviderTokenCipher>>,
        events: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            cipher,
            events,
            clock,
            enabled: cfg.enabled,
            store_provider_tokens: cfg.store_provider_tokens,
            encrypt_provider_tokens: cfg.encrypt_provider_tokens,
            providers: cfg.providers.clone(),
        }
    }

    /// `store`, `complete` and `unlink` fail closed while the module is disabled (`find` is
    /// read-only and stays available).
    fn ensure_enabled(&self) -> SpJwtResult<()> {
        if self.enabled {
            Ok(())
        } else {
            Err(SpJwtError::Config(
                "external identities are disabled (SP_JWT_EXTERNAL_IDENTITIES_ENABLED)".into(),
            ))
        }
    }

    fn check_provider(&self, provider: &str) -> SpJwtResult<()> {
        let allowed = self.providers.is_empty() || self.providers.iter().any(|p| p == provider);
        if valid_provider(provider) && allowed {
            Ok(())
        } else {
            Err(SpJwtError::InvalidInput { field: "provider" })
        }
    }

    fn check_lookup(provider: &str, provider_user_id: &str) -> SpJwtResult<()> {
        if !valid_provider(provider) {
            return Err(SpJwtError::InvalidInput { field: "provider" });
        }
        if !valid_provider_user_id(provider_user_id) {
            return Err(SpJwtError::InvalidInput {
                field: "provider_user_id",
            });
        }
        Ok(())
    }

    /// The tokens in storage form. With encryption on, a missing or failing cipher is a fixed
    /// `Crypto` error: there is no plaintext fallback.
    fn seal_tokens(&self, identity: &ExternalIdentity) -> SpJwtResult<Option<Value>> {
        if !self.store_provider_tokens {
            return Ok(None);
        }
        let cipher = if self.encrypt_provider_tokens {
            Some(self.cipher.as_ref().ok_or_else(|| {
                SpJwtError::Crypto("provider token encryption is on but no cipher is set".into())
            })?)
        } else {
            None
        };
        if identity.provider_tokens.is_empty() {
            return Ok(None);
        }
        let Some(cipher) = cipher else {
            // A plain map with an `enc` key would be read back as an envelope: refuse it.
            if identity.provider_tokens.contains_key("enc") {
                return Err(SpJwtError::InvalidInput {
                    field: "provider_tokens",
                });
            }
            return Ok(Some(Value::Object(identity.provider_tokens.clone())));
        };
        let json = serde_json::to_string(&identity.provider_tokens)
            .map_err(|_| super::cipher::encrypt_error())?;
        let enc = cipher
            .encrypt(&json)
            .map_err(|_| super::cipher::encrypt_error())?;
        if enc.is_empty() || enc == json {
            return Err(super::cipher::encrypt_error());
        }
        Ok(Some(json!({ "enc": enc })))
    }

    /// Creates or updates the identity. `link_to` links it to a subject; `None` keeps an
    /// existing link. Linking an identity that belongs to another subject is `Forbidden` and
    /// changes nothing. Store and cipher failures are errors (nothing is written).
    pub async fn store(
        &self,
        identity: ExternalIdentity,
        link_to: Option<&dyn JwtSubject>,
    ) -> SpJwtResult<ExternalIdentityRecord> {
        self.ensure_enabled()?;
        identity.validate()?;
        self.check_provider(&identity.provider)?;
        let link = match link_to {
            None => LinkMode::Keep,
            Some(subject) => {
                let (user_type, user_id) = (subject.jwt_subject_type(), subject.jwt_subject_id());
                if !valid_link_part(user_type, MAX_SUBJECT_TYPE_CHARS)
                    || !valid_link_part(&user_id, MAX_SUBJECT_ID_CHARS)
                {
                    return Err(SpJwtError::InvalidInput { field: "subject" });
                }
                LinkMode::LinkTo(user_type.to_owned(), user_id)
            }
        };
        let sealed = self.seal_tokens(&identity)?;
        let now = self.clock.now_unix();
        let mut row =
            ExternalIdentityRecord::new(&identity.provider, &identity.provider_user_id, now);
        row.email = identity.email;
        row.email_verified = identity.email_verified;
        row.name = identity.name;
        row.avatar = identity.avatar;
        row.raw_profile = identity.raw_profile;
        row.set_stored_provider_tokens(sealed);
        row.last_resolved_at = Some(now);
        let record = match self.store.upsert(row, link).await? {
            UpsertOutcome::Created(record) | UpsertOutcome::Updated(record) => record,
            UpsertOutcome::ForbiddenAlreadyLinked => return Err(SpJwtError::Forbidden),
        };
        self.events.dispatch(SpJwtEvent::ExternalIdentityResolved {
            provider: record.provider.clone(),
            provider_user_id: record.provider_user_id.clone(),
            record_id: record.id,
            linked: record.user_id.is_some(),
        });
        Ok(record)
    }

    pub async fn find(
        &self,
        provider: &str,
        provider_user_id: &str,
    ) -> SpJwtResult<Option<ExternalIdentityRecord>> {
        Self::check_lookup(provider, provider_user_id)?;
        self.store.find(provider, provider_user_id).await
    }

    /// Removes the link to the subject (the identity row stays). Unknown identities are not an
    /// error (PHP).
    pub async fn unlink(&self, provider: &str, provider_user_id: &str) -> SpJwtResult<()> {
        self.ensure_enabled()?;
        Self::check_lookup(provider, provider_user_id)?;
        self.store
            .unlink(provider, provider_user_id)
            .await
            .map(|_| ())
    }

    /// The adapter's callback, then [`store`](Self::store). An adapter error stores nothing; an
    /// identity of another provider than the one asked for is refused.
    pub async fn complete(
        &self,
        adapter: &dyn ExternalIdentityProvider,
        provider: &str,
        params: BTreeMap<String, String>,
        link_to: Option<&dyn JwtSubject>,
    ) -> SpJwtResult<ExternalIdentityRecord> {
        self.ensure_enabled()?;
        self.check_provider(provider)?;
        let params_ok = params.len() <= MAX_CALLBACK_PARAMS
            && params.iter().all(|(k, v)| {
                k.len() <= MAX_CALLBACK_KEY_BYTES && v.len() <= MAX_CALLBACK_VALUE_BYTES
            });
        if !params_ok {
            return Err(SpJwtError::InvalidInput { field: "params" });
        }
        let identity = adapter.callback(provider, params).await?;
        if identity.provider != provider {
            return Err(SpJwtError::InvalidInput { field: "provider" });
        }
        self.store(identity, link_to).await
    }
}
