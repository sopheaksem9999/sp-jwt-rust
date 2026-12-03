use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use serde_json::{Map, Value};
use uuid::Uuid;

use super::key::{ParsedKey, is_slug, key_preview, random_public_id, random_secret};
use super::policy::{ip_allowed, resolve_expiry, validate_allowed_ips};
use super::{ApiKeyInsertOutcome, ApiKeyPrincipal, ApiKeyRecord, ApiKeyRotateOutcome, ApiKeyStore};
use crate::clock::Clock;
use crate::config::SpApiKeysConfig;
use crate::contracts::validate_scopes;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::SecretHasher;
use crate::token::LastUsedThrottle;

const MAX_OWNER_TYPE_BYTES: usize = 255;
const MAX_OWNER_ID_BYTES: usize = 64;
const MAX_NAME_BYTES: usize = 255;
const MAX_CLAIMS_BYTES: usize = 8 * 1024;
/// Inserts tried when a freshly drawn public id is already taken.
const INSERT_ATTEMPTS: usize = 3;

/// What a new key is for (PHP `ApiKeyContext`).
#[derive(Debug, Clone, PartialEq)]
pub struct ApiKeyContext {
    pub owner_type: String,
    pub owner_id: String,
    pub name: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    /// Unix seconds; `None` takes the configured default (see [`resolve_expiry`]).
    pub expires_at: Option<i64>,
    /// `None` allows any address; `Some([])` allows none.
    pub allowed_ips: Option<Vec<String>>,
    pub created_by_type: Option<String>,
    pub created_by_id: Option<String>,
}

impl ApiKeyContext {
    /// Owner `company:<id>` and a `company_id` claim (PHP `forCompany`).
    pub fn for_company(
        company_id: impl Into<Value>,
        name: &str,
        scopes: Vec<String>,
        mut claims: Map<String, Value>,
    ) -> Self {
        let company_id = company_id.into();
        let owner_id = match &company_id {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        claims.insert("company_id".to_owned(), company_id);
        Self {
            owner_type: "company".to_owned(),
            owner_id,
            name: name.to_owned(),
            scopes,
            claims,
            expires_at: None,
            allowed_ips: None,
            created_by_type: None,
            created_by_id: None,
        }
    }
}

/// A new key: the plaintext exists only here, once.
pub struct ApiKeyPlaintextResult {
    pub plaintext_key: Secret,
    pub api_key: ApiKeyRecord,
}

impl fmt::Debug for ApiKeyPlaintextResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyPlaintextResult")
            .field("plaintext_key", &"[redacted]")
            .field("api_key", &self.api_key)
            .finish()
    }
}

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

/// Creates, validates, rotates and revokes scoped API keys (PHP `ApiKeyService`).
///
/// Keys are `<prefix>_<environment>_<public_id>.<secret>`; only the HMAC of the secret is
/// stored. Validation looks the row up by the indexed public id, then compares the secret in
/// constant time **before** it looks at revocation, expiry or the IP list, so a holder of a
/// public id cannot probe a key's status. Every failure is the same `Unauthenticated` and costs
/// one HMAC (a dummy one for a malformed or unknown key).
pub struct ApiKeyService {
    store: Arc<dyn ApiKeyStore>,
    hasher: Arc<SecretHasher>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpApiKeysConfig,
    last_used_interval_minutes: i64,
}

impl fmt::Debug for ApiKeyService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKeyService").finish_non_exhaustive()
    }
}

impl ApiKeyService {
    /// `last_used_interval_minutes` is the top-level `last_used_interval_minutes` setting (0
    /// writes `last_used_at` on every use).
    pub fn new(
        store: Arc<dyn ApiKeyStore>,
        hasher: Arc<SecretHasher>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpApiKeysConfig,
        last_used_interval_minutes: i64,
    ) -> Self {
        Self {
            store,
            hasher,
            clock,
            events,
            cfg,
            last_used_interval_minutes,
        }
    }

    fn fail(&self) -> SpJwtError {
        self.hasher.dummy_verify();
        SpJwtError::Unauthenticated
    }

    /// The configured prefix and environment, checked: `[a-z0-9]+` each (an `_` or `.` would
    /// make the key unparsable), and the public id and secret sizes within bounds. A bad value
    /// is a configuration error, so a misconfigured host never hands out keys it cannot
    /// validate.
    fn key_shape(&self) -> SpJwtResult<(usize, usize)> {
        let id_len = usize::try_from(self.cfg.public_id_length).unwrap_or(0);
        let secret_bytes = usize::try_from(self.cfg.secret_bytes).unwrap_or(0);
        if !is_slug(&self.cfg.prefix)
            || !is_slug(&self.cfg.environment)
            || self.cfg.prefix.len() > 30
            || self.cfg.environment.len() > 30
            || !(8..=64).contains(&id_len)
            || !(16..=64).contains(&secret_bytes)
        {
            return Err(SpJwtError::Config(
                "api_keys.prefix, environment, public_id_length or secret_bytes is invalid".into(),
            ));
        }
        Ok((id_len, secret_bytes))
    }

    fn check_context(ctx: &ApiKeyContext) -> SpJwtResult<()> {
        let bounded = |text: &str, max: usize| !text.is_empty() && text.len() <= max;
        if !bounded(&ctx.owner_type, MAX_OWNER_TYPE_BYTES)
            || !bounded(&ctx.owner_id, MAX_OWNER_ID_BYTES)
        {
            return Err(invalid("owner"));
        }
        let creator_ok =
            |text: &Option<String>, max: usize| text.as_deref().is_none_or(|t| bounded(t, max));
        if !creator_ok(&ctx.created_by_type, MAX_OWNER_TYPE_BYTES)
            || !creator_ok(&ctx.created_by_id, MAX_OWNER_ID_BYTES)
        {
            return Err(invalid("created_by"));
        }
        if ctx.name.len() > MAX_NAME_BYTES {
            return Err(invalid("name"));
        }
        validate_scopes(&ctx.scopes)?;
        match serde_json::to_vec(&ctx.claims) {
            Ok(bytes) if bytes.len() <= MAX_CLAIMS_BYTES => {}
            _ => return Err(invalid("claims")),
        }
        if let Some(ips) = &ctx.allowed_ips {
            validate_allowed_ips(ips)?;
        }
        Ok(())
    }

    /// Builds the row for a new key: draws a public id and hashes `secret`.
    fn new_row(
        &self,
        ctx: &ApiKeyContext,
        expires_at: Option<i64>,
        id_len: usize,
        secret: &Secret,
        now: i64,
    ) -> (ApiKeyRecord, String) {
        let public_id = random_public_id(id_len);
        let plaintext = format!(
            "{}_{}_{public_id}.{}",
            self.cfg.prefix,
            self.cfg.environment,
            secret.expose()
        );
        let hashed = self.hasher.hash(secret.expose());
        let row = ApiKeyRecord {
            id: Uuid::new_v4(),
            owner_type: ctx.owner_type.clone(),
            owner_id: ctx.owner_id.clone(),
            created_by_type: ctx.created_by_type.clone(),
            created_by_id: ctx.created_by_id.clone(),
            name: ctx.name.clone(),
            prefix: self.cfg.prefix.clone(),
            environment: self.cfg.environment.clone(),
            public_id,
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            key_preview: key_preview(&plaintext),
            scopes: ctx.scopes.clone(),
            claims: ctx.claims.clone(),
            allowed_ips: ctx.allowed_ips.clone(),
            last_used_at: None,
            revoked_at: None,
            expires_at,
            created_at: now,
        };
        (row, plaintext)
    }

    /// Creates a key. The plaintext is in the result and nowhere else.
    pub async fn create_api_key(&self, ctx: ApiKeyContext) -> SpJwtResult<ApiKeyPlaintextResult> {
        let (id_len, secret_bytes) = self.key_shape()?;
        Self::check_context(&ctx)?;
        let now = self.clock.now_unix();
        let expires_at = resolve_expiry(&self.cfg, ctx.expires_at, now)?;
        let secret = random_secret(secret_bytes);
        for _ in 0..INSERT_ATTEMPTS {
            let (row, plaintext) = self.new_row(&ctx, expires_at, id_len, &secret, now);
            match self.store.insert(row.clone()).await? {
                ApiKeyInsertOutcome::Inserted => {
                    self.events.dispatch(SpJwtEvent::ApiKeyCreated {
                        api_key_id: row.id,
                        owner_type: row.owner_type.clone(),
                        owner_id: row.owner_id.clone(),
                    });
                    return Ok(ApiKeyPlaintextResult {
                        plaintext_key: Secret::new(plaintext),
                        api_key: row,
                    });
                }
                ApiKeyInsertOutcome::DuplicatePublicId => {}
            }
        }
        Err(SpJwtError::Store(
            "could not allocate a unique api key public id".into(),
        ))
    }

    /// Validates a presented key for a request from `ip`. Every failure is `Unauthenticated`.
    pub async fn validate_api_key(
        &self,
        plaintext: &str,
        ip: Option<IpAddr>,
    ) -> SpJwtResult<ApiKeyPrincipal> {
        let Ok(parsed) = ParsedKey::parse(plaintext) else {
            return Err(self.fail());
        };
        let Some(row) = self.store.find_by_public_id(&parsed.public_id).await? else {
            return Err(self.fail());
        };
        // The secret first, in constant time: until it matches, nothing about the key (revoked,
        // expired, wrong environment, address list) is observable.
        if !self.hasher.verify(
            parsed.secret.expose(),
            &row.secret_hash,
            row.hash_key_id.as_deref(),
        ) {
            return Err(SpJwtError::Unauthenticated);
        }
        let now = self.clock.now_unix();
        if parsed.prefix != row.prefix
            || parsed.environment != row.environment
            || !row.live_at(now)
            || !ip_allowed(row.allowed_ips.as_deref(), ip)
        {
            return Err(SpJwtError::Unauthenticated);
        }
        if LastUsedThrottle::due(row.last_used_at, self.last_used_interval_minutes, now) {
            // A failed bookkeeping write never fails an authenticated request.
            let _ = self.store.touch_last_used(row.id, now).await;
        }
        self.events
            .dispatch(SpJwtEvent::ApiKeyUsed { api_key_id: row.id });
        Ok(ApiKeyPrincipal {
            api_key_id: row.id,
            owner_type: row.owner_type,
            owner_id: row.owner_id,
            scopes: row.scopes,
            claims: row.claims,
            expires_at: row.expires_at,
        })
    }

    /// Replaces a key with a new one that has the same owner, name, scopes, claims, allowed
    /// addresses and creator, and the **same expiry** (re-checked against the configured cap).
    /// There is no input to widen any of them. The old key is revoked and the new row inserted
    /// in one step, so concurrent rotations of one key create exactly one successor. An unknown,
    /// revoked or expired key is `InvalidInput { field: "api_key" }`.
    pub async fn rotate_api_key(&self, id: Uuid) -> SpJwtResult<ApiKeyPlaintextResult> {
        self.rotate(id, None).await
    }

    /// Like [`rotate_api_key`](Self::rotate_api_key), for a key of `owner_type`/`owner_id` only:
    /// the owner is part of the store statement, so a tenant-facing admin route cannot rotate
    /// another owner's key by guessing an id (a foreign key is the same `InvalidInput` as an
    /// unknown one).
    pub async fn rotate_api_key_owned(
        &self,
        owner_type: &str,
        owner_id: &str,
        id: Uuid,
    ) -> SpJwtResult<ApiKeyPlaintextResult> {
        self.rotate(id, Some((owner_type, owner_id))).await
    }

    async fn rotate(
        &self,
        id: Uuid,
        owner: Option<(&str, &str)>,
    ) -> SpJwtResult<ApiKeyPlaintextResult> {
        let (id_len, secret_bytes) = self.key_shape()?;
        let bad_key = || invalid("api_key");
        let old = self.store.find(id).await?.ok_or_else(bad_key)?;
        if let Some((owner_type, owner_id)) = owner
            && (old.owner_type != owner_type || old.owner_id != owner_id)
        {
            return Err(bad_key());
        }
        let now = self.clock.now_unix();
        if !old.live_at(now) {
            return Err(bad_key());
        }
        let expires_at = resolve_expiry(&self.cfg, old.expires_at, now)?;
        let ctx = ApiKeyContext {
            owner_type: old.owner_type,
            owner_id: old.owner_id,
            name: old.name,
            scopes: old.scopes,
            claims: old.claims,
            expires_at,
            allowed_ips: old.allowed_ips,
            created_by_type: old.created_by_type,
            created_by_id: old.created_by_id,
        };
        let secret = random_secret(secret_bytes);
        for _ in 0..INSERT_ATTEMPTS {
            let (row, plaintext) = self.new_row(&ctx, expires_at, id_len, &secret, now);
            match self.store.rotate(id, owner, now, row.clone()).await? {
                ApiKeyRotateOutcome::Rotated => {
                    self.events
                        .dispatch(SpJwtEvent::ApiKeyRevoked { api_key_id: id });
                    self.events.dispatch(SpJwtEvent::ApiKeyCreated {
                        api_key_id: row.id,
                        owner_type: row.owner_type.clone(),
                        owner_id: row.owner_id.clone(),
                    });
                    self.events.dispatch(SpJwtEvent::ApiKeyRotated {
                        old_api_key_id: id,
                        api_key_id: row.id,
                    });
                    return Ok(ApiKeyPlaintextResult {
                        plaintext_key: Secret::new(plaintext),
                        api_key: row,
                    });
                }
                ApiKeyRotateOutcome::Unavailable => return Err(bad_key()),
                ApiKeyRotateOutcome::DuplicatePublicId => {}
            }
        }
        Err(SpJwtError::Store(
            "could not allocate a unique api key public id".into(),
        ))
    }

    /// Revokes a key. Idempotent: an unknown or already revoked key is `Ok`, keeps its first
    /// revocation time and emits no event.
    pub async fn revoke_api_key(&self, id: Uuid) -> SpJwtResult<()> {
        if self.store.revoke(id, None, self.clock.now_unix()).await? {
            self.events
                .dispatch(SpJwtEvent::ApiKeyRevoked { api_key_id: id });
        }
        Ok(())
    }

    /// Revokes a key of `owner_type`/`owner_id` only. `false` when the key is unknown, belongs
    /// to someone else or is already revoked (the host answers 404 for all three).
    pub async fn revoke_api_key_owned(
        &self,
        owner_type: &str,
        owner_id: &str,
        id: Uuid,
    ) -> SpJwtResult<bool> {
        let revoked = self
            .store
            .revoke(id, Some((owner_type, owner_id)), self.clock.now_unix())
            .await?;
        if revoked {
            self.events
                .dispatch(SpJwtEvent::ApiKeyRevoked { api_key_id: id });
        }
        Ok(revoked)
    }

    /// Revokes every live key of an owner and returns how many changed (no per-key events,
    /// as in PHP).
    pub async fn revoke_api_keys_for_owner(
        &self,
        owner_type: &str,
        owner_id: &str,
    ) -> SpJwtResult<u64> {
        self.store
            .revoke_for_owner(owner_type, owner_id, self.clock.now_unix())
            .await
    }
}
