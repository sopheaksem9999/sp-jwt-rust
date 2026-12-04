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
use super::refresh_token::RefreshTokenString;
use super::throttle::LastUsedThrottle;
use crate::clock::Clock;
use crate::config::{ReuseDetection, SpJwtConfig};
use crate::contracts::{
    JwtPrincipal, JwtSubject, SubjectResolver, TokenContext, TokenContextValidator, validate_scopes,
};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::guards::AccessTokenAuthenticator;
use crate::hooks::HookRegistry;
use crate::secret::Secret;
use crate::security::{SecretHasher, to_hex};
use crate::store::{AccessTokenRecord, IssuedRows, RefreshTokenRecord, RotateOutcome, TokenStore};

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
    pub(crate) hooks: Option<Arc<HookRegistry>>,
    pub(crate) settings: Settings,
}

impl std::fmt::Debug for TokenService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenService")
            .field("validators", &self.validators.len())
            .field("resolver", &self.resolver.is_some())
            .field("device_history", &self.device_history.is_some())
            .field("hooks", &self.hooks.is_some())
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
            hooks: None,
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

    /// Wires the registry's validators and `before_token_issue` / `after_token_issue` hooks into
    /// [`issue_token_pair`](Self::issue_token_pair) (rotation runs none of them).
    #[must_use]
    pub fn with_hooks(mut self, hooks: Arc<HookRegistry>) -> Self {
        self.hooks = Some(hooks);
        self
    }

    /// How many dummy HMACs the unknown-id paths performed (tests).
    #[cfg(any(test, feature = "testing"))]
    pub fn dummy_verify_count(&self) -> u64 {
        self.hasher.dummy_verify_count()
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

    /// Issues an access and refresh token for `subject`. Order: validators (the service's, then
    /// the hook registry's), `before_token_issue` hooks, device-history check (before the rows
    /// exist), sign, store, `TokenIssued`, `NewDeviceLogin`, `after_token_issue` hooks (their
    /// errors are logged and swallowed).
    pub async fn issue_token_pair(
        &self,
        subject: &dyn JwtSubject,
        mut ctx: TokenContext,
    ) -> SpJwtResult<TokenPair> {
        for validator in &self.validators {
            validator.validate(subject, &ctx).await?;
        }
        if let Some(hooks) = &self.hooks {
            for validator in hooks.validators() {
                validator.validate(subject, &ctx).await?;
            }
            for hook in hooks.before_hooks() {
                let session_id = ctx.session_id;
                ctx = hook(subject, ctx).await?;
                if ctx.session_id != session_id {
                    return Err(SpJwtError::InvalidInput {
                        field: "session_id",
                    });
                }
                ctx.revalidate()?;
            }
            // A before hook may have changed the scopes or claims: every validator sees the
            // final context too, so a hook cannot bypass a policy (the first pass above keeps
            // the documented order).
            if !hooks.before_hooks().is_empty() {
                for validator in &self.validators {
                    validator.validate(subject, &ctx).await?;
                }
                for validator in hooks.validators() {
                    validator.validate(subject, &ctx).await?;
                }
            }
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
        if let Some(hooks) = &self.hooks {
            for (index, hook) in hooks.after_hooks().iter().enumerate() {
                if !crate::hooks::run_after_hook(hook, subject, &pair).await {
                    hooks.report_after_failure(index);
                }
            }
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

impl TokenService {
    /// Whether the access row behind an already authenticated principal is still live and
    /// belongs to that principal (same id, session, subject type and id). Used where a later
    /// step must not trust a principal read earlier (a revoke in between must win).
    pub async fn principal_is_live(&self, principal: &JwtPrincipal) -> SpJwtResult<bool> {
        let Some(row) = self.store.find_access(principal.token_id).await? else {
            return Ok(false);
        };
        let now = self.clock.now_unix();
        Ok(row.revoked_at.is_none()
            && now <= row.expires_at.saturating_add(self.settings.skew)
            && row.session_id == principal.session_id
            && row.user_id == principal.subject_id
            && row.user_type == principal.subject_type)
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

impl TokenService {
    /// Exchanges a refresh token for a new pair; the old token is consumed.
    ///
    /// Order: parse (malformed input never reaches the store), look up (unknown id costs one
    /// dummy HMAC), **verify the secret in constant time before anything else**, expiry,
    /// consumed-token reuse detection, subject resolution, then the store's atomic `rotate`
    /// (exactly one concurrent caller wins). Unknown id, bad format, bad secret, expiry and a
    /// deleted subject are all `Unauthenticated`. A replay of a consumed token with the right
    /// secret (a stolen token) emits `RefreshTokenReuseDetected` and applies the configured
    /// policy; a wrong secret revokes nothing, so knowing only a token id cannot burn a session.
    ///
    /// `override_ctx` replaces the stored scopes and claims; its subject, audience and device
    /// win when set. The session is always the token's own, and reserved claims are refused
    /// before anything is consumed.
    pub async fn rotate_refresh_token(
        &self,
        refresh_token: &str,
        override_ctx: Option<TokenContext>,
    ) -> SpJwtResult<TokenPair> {
        let (id, secret) = RefreshTokenString::parse(refresh_token)?;
        let Some(row) = self.store.find_refresh(id).await? else {
            self.hasher.dummy_verify();
            return Err(SpJwtError::Unauthenticated);
        };
        if !self
            .hasher
            .verify(secret, &row.secret_hash, row.hash_key_id.as_deref())
        {
            return Err(SpJwtError::Unauthenticated);
        }
        let now = self.clock.now_unix();
        if now > row.expires_at {
            return Err(SpJwtError::Unauthenticated);
        }
        if row.revoked_at.is_some() {
            return Err(self.reuse_detected(&row).await);
        }

        let resolver = self
            .resolver
            .as_ref()
            .ok_or_else(|| SpJwtError::Config("subject resolver is not configured".into()))?;
        let subject = match resolver.find(&row.user_type, &row.user_id).await? {
            Some(subject) if subject.jwt_subject_id() == row.user_id => subject,
            _ => return Err(SpJwtError::Unauthenticated),
        };

        let previous = self.store.find_access(row.access_token_id).await?;
        let (scopes, claims, ctx_subject, audience, device_id, device_name, metadata) =
            match override_ctx {
                Some(o) => (
                    o.scopes.clone(),
                    o.claims.clone(),
                    match (&o.subject_type, &o.subject_id) {
                        (Some(t), Some(i)) => Some(TokenSubject {
                            subject_type: t.clone(),
                            id: i.clone(),
                        }),
                        _ => None,
                    },
                    o.audience.clone(),
                    o.device_id.clone(),
                    o.device_name.clone(),
                    Some(o),
                ),
                None => (
                    row.scopes.clone(),
                    row.claims.clone(),
                    None,
                    None,
                    None,
                    None,
                    None,
                ),
            };
        let kept_subject = previous
            .as_ref()
            .and_then(|a| match (&a.subject_type, &a.subject_id) {
                (Some(t), Some(i)) => Some(TokenSubject {
                    subject_type: t.clone(),
                    id: i.clone(),
                }),
                _ => None,
            });
        let effective_subject = ctx_subject.or(kept_subject);
        let effective_audience =
            audience.or_else(|| previous.as_ref().and_then(|a| a.audience.clone()));
        let effective_device_id =
            device_id.or_else(|| previous.as_ref().and_then(|a| a.device_id.clone()));
        let effective_device_name =
            device_name.or_else(|| previous.as_ref().and_then(|a| a.device_name.clone()));

        // Validators run on every issue, refresh included (PHP parity): a blocked account
        // cannot keep refreshing. A refusal consumes nothing.
        if !self.validators.is_empty() {
            let check = TokenContext {
                scopes: scopes.clone(),
                claims: claims.clone(),
                subject_type: effective_subject.as_ref().map(|s| s.subject_type.clone()),
                subject_id: effective_subject.as_ref().map(|s| s.id.clone()),
                audience: effective_audience.clone(),
                device_id: effective_device_id.clone(),
                device_name: effective_device_name.clone(),
                session_id: Some(row.session_id),
                metadata: metadata
                    .as_ref()
                    .map(|c| c.metadata.clone())
                    .unwrap_or_default(),
            };
            for validator in &self.validators {
                if validator.validate(&*subject, &check).await.is_err() {
                    return Err(SpJwtError::Unauthenticated);
                }
            }
        }

        let (next, pair) = self.build_pair(PairInput {
            user_type: row.user_type.clone(),
            user_id: row.user_id.clone(),
            scopes,
            claims,
            subject: effective_subject,
            audience: effective_audience,
            device_id: effective_device_id,
            device_name: effective_device_name,
            session_id: row.session_id,
            ip_address: metadata
                .as_ref()
                .and_then(|c| metadata_text(c, "ip_address", 45)),
            user_agent: metadata
                .as_ref()
                .and_then(|c| metadata_text(c, "user_agent", 1000)),
        })?;

        match self.store.rotate(row.id, now, next).await? {
            RotateOutcome::Rotated { .. } => {
                self.events.dispatch(SpJwtEvent::TokenIssued {
                    subject_type: row.user_type.clone(),
                    subject_id: row.user_id.clone(),
                    access_token_id: pair.access_id,
                    refresh_token_id: pair.refresh_id,
                    session_id: pair.session_id,
                });
                self.events.dispatch(SpJwtEvent::TokenRefreshed {
                    subject_type: row.user_type,
                    subject_id: row.user_id,
                    previous_refresh_token_id: row.id,
                    refresh_token_id: pair.refresh_id,
                    access_token_id: pair.access_id,
                    session_id: pair.session_id,
                });
                Ok(pair)
            }
            RotateOutcome::Reused { row } => Err(self.reuse_detected(&row).await),
            RotateOutcome::Missing => Err(SpJwtError::Unauthenticated),
        }
    }

    /// A consumed refresh token was presented with its right secret: emit the event, apply the
    /// configured policy and answer `Unauthenticated` (or the store error if the revocation
    /// itself failed, so the failure is not silent).
    async fn reuse_detected(&self, row: &RefreshTokenRecord) -> SpJwtError {
        self.events.dispatch(SpJwtEvent::RefreshTokenReuseDetected {
            refresh_token_id: row.id,
            session_id: row.session_id,
            subject_type: row.user_type.clone(),
            subject_id: row.user_id.clone(),
        });
        let now = self.clock.now_unix();
        let outcome = match self.settings.reuse {
            ReuseDetection::RevokeSession => {
                let done = self.store.revoke_session(row.session_id, now).await;
                if done.is_ok() {
                    self.events.dispatch(SpJwtEvent::SessionRevoked {
                        session_id: row.session_id,
                    });
                }
                done
            }
            ReuseDetection::RevokeUser => {
                self.store
                    .revoke_subject(&row.user_type, &row.user_id, None, now)
                    .await
            }
        };
        match outcome {
            Ok(_) => SpJwtError::Unauthenticated,
            Err(error) => error,
        }
    }
}

impl TokenService {
    /// Revokes every live access and refresh row of the session and emits `SessionRevoked`
    /// (once per call, also when nothing was live: PHP parity).
    pub async fn revoke_session(&self, session_id: Uuid) -> SpJwtResult<()> {
        self.store
            .revoke_session(session_id, self.clock.now_unix())
            .await?;
        self.events
            .dispatch(SpJwtEvent::SessionRevoked { session_id });
        Ok(())
    }

    /// Logout: revokes the session a refresh token belongs to, whether the token is live,
    /// already revoked or expired (so logout is idempotent). The secret is still verified.
    /// `false` when the token is malformed, unknown or has a wrong secret (nothing changes).
    pub async fn revoke_session_by_refresh_token(&self, refresh_token: &str) -> SpJwtResult<bool> {
        let Ok((id, secret)) = RefreshTokenString::parse(refresh_token) else {
            return Ok(false);
        };
        let Some(row) = self.store.find_refresh(id).await? else {
            self.hasher.dummy_verify();
            return Ok(false);
        };
        if !self
            .hasher
            .verify(secret, &row.secret_hash, row.hash_key_id.as_deref())
        {
            return Ok(false);
        }
        self.revoke_session(row.session_id).await?;
        Ok(true)
    }

    /// Revokes every live row of one subject, optionally keeping one session, and emits
    /// `AllUserTokensRevoked`.
    pub async fn revoke_all_for_subject(
        &self,
        subject_type: &str,
        subject_id: &str,
        except_session: Option<Uuid>,
    ) -> SpJwtResult<()> {
        self.store
            .revoke_subject(
                subject_type,
                subject_id,
                except_session,
                self.clock.now_unix(),
            )
            .await?;
        self.events.dispatch(SpJwtEvent::AllUserTokensRevoked {
            subject_type: subject_type.to_owned(),
            subject_id: subject_id.to_owned(),
            except_session,
        });
        Ok(())
    }

    /// Revokes one access token and the refresh rows issued with it (PHP parity) and emits
    /// `TokenRevoked`. An unknown id is not an error.
    pub async fn revoke_access_token(&self, jti: Uuid) -> SpJwtResult<()> {
        self.store.revoke_access(jti, self.clock.now_unix()).await?;
        self.events.dispatch(SpJwtEvent::TokenRevoked {
            access_token_id: jti,
        });
        Ok(())
    }

    /// Revokes every session started on a device (any subject, plus the device's own) and emits
    /// one `SessionRevoked` per session that had live rows. Returns those session ids.
    pub async fn revoke_device(&self, device_id: &str) -> SpJwtResult<Vec<Uuid>> {
        let revoked = self
            .store
            .revoke_device(device_id, self.clock.now_unix())
            .await?;
        for session_id in &revoked {
            self.events.dispatch(SpJwtEvent::SessionRevoked {
                session_id: *session_id,
            });
        }
        Ok(revoked)
    }
}
