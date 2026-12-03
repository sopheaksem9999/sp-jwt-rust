use std::sync::Arc;

use uuid::Uuid;

use super::{MfaChallengeRecord, MfaStore};
use crate::clock::Clock;
use crate::config::SpMfaConfig;
use crate::contracts::{JwtSubject, TokenContext};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};

/// Whether a user has a confirmed authenticator (`TotpFactorBroker` backs it). A challenge
/// offers the `totp` method only when TOTP is enabled and this says yes.
pub trait ConfirmedFactorLookup: Send + Sync {
    fn has_confirmed<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;
}

/// What `create` returns to the host (the challenge id goes to the client).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MfaChallenge {
    pub id: Uuid,
    pub session_id: Uuid,
    pub methods: Vec<String>,
    pub expires_at: i64,
}

/// Creates, resolves and completes MFA challenges (PHP `MfaChallengeBroker`).
pub struct MfaChallengeBroker {
    store: Arc<dyn MfaStore>,
    totp: Option<Arc<dyn ConfirmedFactorLookup>>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpMfaConfig,
}

impl std::fmt::Debug for MfaChallengeBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MfaChallengeBroker").finish_non_exhaustive()
    }
}

/// A challenge id is a canonical hyphenated UUID (36 bytes); every other form, including the
/// simple, braced and URN spellings `Uuid::parse_str` accepts, is refused before any lookup.
pub(crate) fn parse_id(text: &str) -> SpJwtResult<Uuid> {
    if text.len() != 36 {
        return Err(SpJwtError::Unauthenticated);
    }
    Uuid::parse_str(text).map_err(|_| SpJwtError::Unauthenticated)
}

impl MfaChallengeBroker {
    pub fn new(
        store: Arc<dyn MfaStore>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpMfaConfig,
    ) -> Self {
        Self {
            store,
            totp: None,
            clock,
            events,
            cfg,
        }
    }

    #[must_use]
    pub fn with_totp_lookup(mut self, lookup: Arc<dyn ConfirmedFactorLookup>) -> Self {
        self.totp = Some(lookup);
        self
    }

    /// `ttl = mfa.challenge_ttl_minutes`; the session id comes from `ctx` or is generated and
    /// written back into the stored context. Methods are `otp`, plus `totp` when TOTP is
    /// enabled and the user has a confirmed factor.
    pub async fn create(
        &self,
        subject: &dyn JwtSubject,
        ctx: TokenContext,
    ) -> SpJwtResult<MfaChallenge> {
        let ttl_secs = self
            .cfg
            .challenge_ttl_minutes
            .checked_mul(60)
            .filter(|s| *s > 0)
            .ok_or_else(|| {
                SpJwtError::Config("mfa.challenge_ttl_minutes must be positive".into())
            })?;
        let now = self.clock.now_unix();
        let user_type = subject.jwt_subject_type().to_owned();
        let user_id = subject.jwt_subject_id();
        let session_id = ctx.session_id.unwrap_or_else(Uuid::new_v4);
        let ctx = ctx.with_session_id(session_id);

        let mut methods = vec!["otp".to_owned()];
        if self.cfg.totp.enabled
            && let Some(lookup) = &self.totp
            && lookup.has_confirmed(&user_type, &user_id).await?
        {
            methods.push("totp".to_owned());
        }
        let challenge = MfaChallenge {
            id: Uuid::new_v4(),
            session_id,
            methods: methods.clone(),
            expires_at: now.saturating_add(ttl_secs),
        };
        self.store
            .insert_challenge(MfaChallengeRecord {
                id: challenge.id,
                user_type: user_type.clone(),
                user_id: user_id.clone(),
                session_id,
                context: ctx.to_json(),
                methods,
                completed_at: None,
                expires_at: challenge.expires_at,
                created_at: now,
            })
            .await?;
        self.events.dispatch(SpJwtEvent::MfaChallengeCreated {
            challenge_id: challenge.id,
            session_id,
            subject_type: user_type,
            subject_id: user_id,
        });
        Ok(challenge)
    }

    /// The live challenge: a malformed, unknown, expired or completed id is the same
    /// `Unauthenticated`.
    pub async fn resolve(&self, challenge_id: &str) -> SpJwtResult<MfaChallengeRecord> {
        let id = parse_id(challenge_id)?;
        let now = self.clock.now_unix();
        match self.store.find_challenge(id).await? {
            Some(c) if c.completed_at.is_none() && c.expires_at > now => Ok(c),
            _ => Err(SpJwtError::Unauthenticated),
        }
    }

    /// Completes the challenge atomically and returns the `TokenContext` it was created with;
    /// of any number of concurrent callers exactly one gets it.
    pub async fn complete(&self, challenge_id: &str) -> SpJwtResult<TokenContext> {
        let record = self.resolve(challenge_id).await?;
        // Read the stored context first so a corrupt row does not burn the challenge.
        let context = TokenContext::from_json(record.context.clone())
            .map_err(|_| SpJwtError::Store("mfa challenge context is invalid".into()))?;
        if !self
            .store
            .complete_challenge(record.id, self.clock.now_unix())
            .await?
        {
            return Err(SpJwtError::Unauthenticated);
        }
        self.events.dispatch(SpJwtEvent::MfaChallengeCompleted {
            challenge_id: record.id,
            subject_type: record.user_type,
            subject_id: record.user_id,
        });
        Ok(context)
    }

    /// Ends the challenge now. An unknown id is a no-op; a malformed one is `Unauthenticated`.
    pub async fn expire(&self, challenge_id: &str) -> SpJwtResult<()> {
        let id = parse_id(challenge_id)?;
        self.store.expire_challenge(id, self.clock.now_unix()).await
    }
}
