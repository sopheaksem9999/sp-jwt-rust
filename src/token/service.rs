//! [`TokenService`]: issues, validates, rotates and revokes token pairs over a
//! [`TokenStore`] (PHP `Services/JwtTokenService`).

use std::sync::Arc;

use rand::RngCore;
use rand::rngs::OsRng;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::claims::{NewAccessClaims, TokenSubject};
use super::codec::JwtCodec;
use super::pair::TokenPair;
use super::throttle::LastUsedThrottle;
use crate::clock::Clock;
use crate::config::{ReuseDetection, SpJwtConfig};
use crate::contracts::{
    JwtPrincipal, JwtSubject, SubjectResolver, TokenContext, TokenContextValidator, validate_scopes,
};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::guards::AccessTokenAuthenticator;
use crate::secret::Secret;
use crate::security::{SecretHasher, to_hex};
use crate::store::{AccessTokenRecord, IssuedRows, RefreshTokenRecord, TokenStore};

/// Seam for the "new device" decision (implemented by the sessions module). With none wired
/// nothing is evaluated and no `NewDeviceLogin` is emitted.
pub trait DeviceHistory: Send + Sync {
    fn is_unknown_device<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct Settings {
    pub refresh_ttl_secs: i64,
    pub last_used_interval_minutes: i64,
    pub reuse: ReuseDetection,
    pub skew: i64,
    pub new_device_event: bool,
}

impl Settings {
    fn from_config(cfg: &SpJwtConfig) -> Self {
        Self {
            refresh_ttl_secs: cfg.refresh_ttl_days.saturating_mul(86_400),
            last_used_interval_minutes: cfg.last_used_interval_minutes,
            reuse: cfg.reuse_detection,
            skew: cfg.clock_skew_seconds.clamp(0, 300),
            new_device_event: cfg.new_device_event,
        }
    }
}

pub struct TokenService {
    pub(crate) codec: Arc<JwtCodec>,
    pub(crate) store: Arc<dyn TokenStore>,
    pub(crate) hasher: Arc<SecretHasher>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) events: Arc<dyn EventSink>,
    pub(crate) validators: Vec<Arc<dyn TokenContextValidator>>,
    pub(crate) resolver: Option<Arc<dyn SubjectResolver>>,
    pub(crate) device_history: Option<Arc<dyn DeviceHistory>>,
    pub(crate) settings: Settings,
}

impl std::fmt::Debug for TokenService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenService")
            .field("validators", &self.validators.len())
            .field("resolver", &self.resolver.is_some())
            .field("device_history", &self.device_history.is_some())
            .finish_non_exhaustive()
    }
}

/// What a new pair is built from (issue and rotation both fill this).
pub(crate) struct PairInput {
    pub user_type: String,
    pub user_id: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub subject: Option<TokenSubject>,
    pub audience: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub session_id: Uuid,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
}

fn metadata_text(ctx: &TokenContext, key: &str, max_chars: usize) -> Option<String> {
    ctx.metadata
        .get(key)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(max_chars).collect())
}

fn random_secret() -> SpJwtResult<String> {
    let mut bytes = [0u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SpJwtError::Crypto("the random source is unavailable".into()))?;
    Ok(to_hex(&bytes))
}

impl TokenService {
    pub fn new(
        codec: Arc<JwtCodec>,
        store: Arc<dyn TokenStore>,
        hasher: Arc<SecretHasher>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: &SpJwtConfig,
    ) -> Self {
        Self {
            codec,
            store,
            hasher,
            clock,
            events,
            validators: Vec::new(),
            resolver: None,
            device_history: None,
            settings: Settings::from_config(cfg),
        }
    }

    /// Validators run before every issue; any `Err` aborts it.
    #[must_use]
    pub fn with_validators(mut self, validators: Vec<Arc<dyn TokenContextValidator>>) -> Self {
        self.validators = validators;
        self
    }

    /// Resolves the subject again on refresh.
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn SubjectResolver>) -> Self {
        self.resolver = Some(resolver);
        self
    }

    /// Wires the new-device seam (see [`DeviceHistory`]).
    #[must_use]
    pub fn with_device_history(mut self, history: Arc<dyn DeviceHistory>) -> Self {
        self.device_history = Some(history);
        self
    }

    /// Builds and signs a pair without storing it. Used by issue and rotation so both follow
    /// the same rules (reserved claims, scope bounds, expiry from config).
    pub(crate) fn build_pair(&self, input: PairInput) -> SpJwtResult<(IssuedRows, TokenPair)> {
        validate_scopes(&input.scopes)?;
        let now = self.clock.now_unix();
        let access_id = Uuid::new_v4();
        let refresh_id = Uuid::new_v4();
        let secret = random_secret()?;
        let claims = self.codec.claims_for(NewAccessClaims {
            sub: input.user_id.clone(),
            jti: access_id,
            sid: input.session_id,
            scopes: input.scopes.clone(),
            subject: input.subject.clone(),
            audience: input.audience.clone(),
            custom: input.claims.clone(),
        })?;
        let (jwt, kid) = self.codec.sign(&claims)?;
        let hashed = self.hasher.hash(&secret);
        let refresh_expires_at = now.saturating_add(self.settings.refresh_ttl_secs);

        let access = AccessTokenRecord {
            id: access_id,
            user_type: input.user_type.clone(),
            user_id: input.user_id.clone(),
            session_id: input.session_id,
            device_id: input.device_id,
            device_name: input.device_name,
            subject_type: input.subject.as_ref().map(|s| s.subject_type.clone()),
            subject_id: input.subject.as_ref().map(|s| s.id.clone()),
            scopes: input.scopes.clone(),
            claims: input.claims.clone(),
            issuer: claims.iss.clone(),
            audience: claims.aud.clone(),
            key_id: Some(kid),
            ip_address: input.ip_address,
            user_agent: input.user_agent,
            last_used_at: None,
            revoked_at: None,
            expires_at: claims.exp,
            created_at: now,
        };
        let refresh = RefreshTokenRecord {
            id: refresh_id,
            access_token_id: access_id,
            user_type: input.user_type,
            user_id: input.user_id,
            session_id: input.session_id,
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            scopes: input.scopes,
            claims: input.claims,
            replaced_by_id: None,
            revoked_at: None,
            expires_at: refresh_expires_at,
            created_at: now,
        };
        let pair = TokenPair {
            access_token: Secret::new(jwt),
            refresh_token: Secret::new(format!("{refresh_id}.{secret}")),
            access_expires_at: claims.exp,
            refresh_expires_at,
            access_id,
            refresh_id,
            session_id: input.session_id,
        };
        Ok((IssuedRows { access, refresh }, pair))
    }

    /// Issues an access and refresh token for `subject`. Order: validators, device-history
    /// check (before the rows exist), sign, store, `TokenIssued`, `NewDeviceLogin`.
    pub async fn issue_token_pair(
        &self,
        subject: &dyn JwtSubject,
        ctx: TokenContext,
    ) -> SpJwtResult<TokenPair> {
        for validator in &self.validators {
            validator.validate(subject, &ctx).await?;
        }

        let user_type = subject.jwt_subject_type().to_owned();
        let user_id = subject.jwt_subject_id();

        let unknown_device = if ctx.session_id.is_none() && self.settings.new_device_event {
            match &self.device_history {
                // An error is "known": a history failure never fails a login.
                Some(history) => history
                    .is_unknown_device(&user_type, &user_id, &ctx)
                    .await
                    .unwrap_or(false),
                None => false,
            }
        } else {
            false
        };

        let scopes = if ctx.scopes.is_empty() {
            subject.jwt_scopes()
        } else {
            ctx.scopes.clone()
        };
        let mut claims = subject.jwt_custom_claims();
        claims.extend(ctx.claims.clone());
        let subject_claim = match (&ctx.subject_type, &ctx.subject_id) {
            (Some(t), Some(i)) => Some(TokenSubject {
                subject_type: t.clone(),
                id: i.clone(),
            }),
            _ => None,
        };
        let (rows, pair) = self.build_pair(PairInput {
            user_type: user_type.clone(),
            user_id: user_id.clone(),
            scopes,
            claims,
            subject: subject_claim,
            audience: ctx.audience.clone(),
            device_id: ctx.device_id.clone(),
            device_name: ctx.device_name.clone(),
            session_id: ctx.session_id.unwrap_or_else(Uuid::new_v4),
            ip_address: metadata_text(&ctx, "ip_address", 45),
            user_agent: metadata_text(&ctx, "user_agent", 1000),
        })?;
        // The rows are persisted before the JWT leaves this function.
        self.store.insert_pair(rows).await?;
        self.events.dispatch(SpJwtEvent::TokenIssued {
            subject_type: user_type.clone(),
            subject_id: user_id.clone(),
            access_token_id: pair.access_id,
            refresh_token_id: pair.refresh_id,
            session_id: pair.session_id,
        });
        if unknown_device {
            self.events.dispatch(SpJwtEvent::NewDeviceLogin {
                subject_type: user_type,
                subject_id: user_id,
                access_token_id: pair.access_id,
                session_id: pair.session_id,
            });
        }
        Ok(pair)
    }
}

impl TokenService {
    /// Verifies the JWT (signature, algorithm, `iss`, `aud`, times) and then checks the row:
    /// present, not revoked, `expires_at + skew` still ahead, and `sub`, `sid` and `scopes` of
    /// the token equal the row's (a token whose claims disagree with its row is refused).
    /// Everything that is not a valid, live token is `Unauthenticated`.
    pub async fn validate_access_token(&self, jwt: &str) -> SpJwtResult<AccessTokenRecord> {
        let claims = self.codec.verify(jwt)?;
        let row = self
            .store
            .find_access(claims.jti)
            .await?
            .ok_or(SpJwtError::Unauthenticated)?;
        let now = self.clock.now_unix();
        if row.revoked_at.is_some()
            || now > row.expires_at.saturating_add(self.settings.skew)
            || row.user_id != claims.sub
            || row.session_id != claims.sid
            || row.scopes != claims.scopes
        {
            return Err(SpJwtError::Unauthenticated);
        }
        Ok(row)
    }
}

impl AccessTokenAuthenticator for TokenService {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, SpJwtResult<JwtPrincipal>> {
        Box::pin(async move {
            let row = self.validate_access_token(bearer).await?;
            let now = self.clock.now_unix();
            if LastUsedThrottle::due(
                row.last_used_at,
                self.settings.last_used_interval_minutes,
                now,
            ) {
                // A failed bookkeeping write never fails authentication.
                let _ = self.store.touch_last_used(row.id, now).await;
            }
            Ok(JwtPrincipal {
                subject_id: row.user_id,
                subject_type: row.user_type,
                session_id: row.session_id,
                token_id: row.id,
                scopes: row.scopes,
                claims: row.claims,
            })
        })
    }
}
