use std::sync::Arc;

use serde_json::Value;

use super::common::{check_metadata, delivery_failed, expiry, hash_pair, subject_key};
use super::token::{ParsedToken, checked_email, generate, mask_email, normalize_email};
use super::{AccountTokenStore, PasswordResetDispatch, PasswordResetRecord, PasswordResetSender};
use crate::clock::Clock;
use crate::config::SpPasswordResetConfig;
use crate::contracts::{JwtSubject, SubjectResolver};
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::SecretHasher;

/// The subject a reset token was issued for. `Debug` shows the subject id and the masked email
/// only.
#[derive(Clone)]
pub struct PasswordResetResult {
    pub subject: Arc<dyn JwtSubject>,
    /// `a***@domain`.
    pub email_masked: String,
    email_hash: String,
    hash_key_id: Option<String>,
}

impl std::fmt::Debug for PasswordResetResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetResult")
            .field("subject_id", &self.subject.jwt_subject_id())
            .field("email_masked", &self.email_masked)
            .finish_non_exhaustive()
    }
}

impl PasswordResetResult {
    /// Whether `email` is the address the token was issued for (constant time on the HMAC of
    /// the normalized address). A host route that takes `{token, email, password}` requires
    /// this: PHP never checked the pairing.
    pub fn email_matches(&self, hasher: &SecretHasher, email: &str) -> bool {
        hasher.verify(
            &normalize_email(email),
            &self.email_hash,
            self.hash_key_id.as_deref(),
        )
    }
}

/// Creates, verifies and consumes password-reset tokens (PHP `PasswordResetBroker`).
///
/// Every check is **reserve-then-compare**: a conditional write counts the attempt before the
/// secret is compared (`... SET attempts = attempts + 1 WHERE ... AND attempts < max_attempts`),
/// so no number of concurrent guesses can run more than `max_attempts` comparisons, and a
/// locked token rejects even the right secret. A correct secret on a non-consuming
/// [`verify_reset_token`](Self::verify_reset_token) gives its attempt back; consuming spends the
/// token with one conditional write (used once under concurrency), and every other pending token
/// of the subject dies with it. Creating a token also kills the subject's older pending ones.
///
/// Every failure is the same `SpJwtError::Unauthenticated`; a refused reservation, an unknown id
/// and a malformed token all run a dummy HMAC, so work and answer do not reveal which ids exist.
/// The broker takes a subject the host already resolved: not leaking whether an email has an
/// account is the host route's job (always answer the same, send mail only when there is one).
pub struct PasswordResetBroker {
    store: Arc<dyn AccountTokenStore>,
    hasher: Arc<SecretHasher>,
    resolver: Arc<dyn SubjectResolver>,
    sender: Option<Arc<dyn PasswordResetSender>>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpPasswordResetConfig,
}

impl std::fmt::Debug for PasswordResetBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordResetBroker")
            .finish_non_exhaustive()
    }
}

impl PasswordResetBroker {
    pub fn new(
        store: Arc<dyn AccountTokenStore>,
        hasher: Arc<SecretHasher>,
        resolver: Arc<dyn SubjectResolver>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpPasswordResetConfig,
    ) -> Self {
        Self {
            store,
            hasher,
            resolver,
            sender: None,
            clock,
            events,
            cfg,
        }
    }

    /// Registers the sender. Without one the broker still creates the token and returns the
    /// dispatch; with one, a sender error removes the new token and fails with
    /// `SpJwtError::DeliveryFailed` (the older tokens it replaced stay dead).
    #[must_use]
    pub fn with_sender(mut self, sender: Arc<dyn PasswordResetSender>) -> Self {
        self.sender = Some(sender);
        self
    }

    fn fail(&self) -> SpJwtError {
        self.hasher.dummy_verify();
        SpJwtError::Unauthenticated
    }

    fn max_attempts(&self) -> u16 {
        u16::try_from(self.cfg.max_attempts.clamp(1, 255)).unwrap_or(5)
    }

    /// Issues a token (TTL and attempt limit from the config); the subject's older pending
    /// tokens die.
    pub async fn create_reset_token(
        &self,
        subject: &dyn JwtSubject,
        email: &str,
        metadata: Value,
    ) -> SpJwtResult<PasswordResetDispatch> {
        let (user_type, user_id) = subject_key(subject)?;
        let email = checked_email(email)?;
        check_metadata(&metadata)?;
        let (id, secret) = generate();
        let (token_hash, email_hash) = hash_pair(&self.hasher, secret.expose(), &email)?;
        let now = self.clock.now_unix();
        let expires_at = expiry(now, self.cfg.ttl_minutes);
        self.store
            .insert_reset(PasswordResetRecord {
                id,
                user_type: user_type.clone(),
                user_id: user_id.clone(),
                email_hash: email_hash.hash,
                email_masked: mask_email(&email),
                token_hash: token_hash.hash,
                hash_key_id: Some(token_hash.hash_key_id),
                attempts: 0,
                max_attempts: self.max_attempts(),
                metadata,
                sent_at: Some(now),
                used_at: None,
                expires_at,
                created_at: now,
            })
            .await?;
        let dispatch = PasswordResetDispatch {
            token_id: id,
            token: Secret::new(format!("{id}.{}", secret.expose())),
            subject_type: user_type.clone(),
            subject_id: user_id.clone(),
            email,
            expires_at,
        };
        if let Some(sender) = &self.sender {
            if sender.send(&dispatch).await.is_err() {
                let _ = self.store.delete_reset(id).await;
                return Err(delivery_failed());
            }
            self.events
                .dispatch(SpJwtEvent::PasswordResetSent { token_id: id });
        }
        self.events.dispatch(SpJwtEvent::PasswordResetTokenCreated {
            token_id: id,
            subject_type: user_type,
            subject_id: user_id,
        });
        Ok(dispatch)
    }

    /// Checks a token without consuming it. A correct secret does not spend an attempt.
    pub async fn verify_reset_token(&self, token: &str) -> SpJwtResult<PasswordResetResult> {
        self.check(token, false).await
    }

    /// Checks and consumes a token (single use).
    pub async fn consume_reset_token(&self, token: &str) -> SpJwtResult<PasswordResetResult> {
        self.check(token, true).await
    }

    /// Kills every pending token of the subject.
    pub async fn revoke_reset_tokens(&self, subject: &dyn JwtSubject) -> SpJwtResult<()> {
        let (user_type, user_id) = subject_key(subject)?;
        self.store
            .revoke_reset_for_subject(&user_type, &user_id, self.clock.now_unix())
            .await
            .map(|_| ())
    }

    async fn check(&self, token: &str, consume: bool) -> SpJwtResult<PasswordResetResult> {
        let Ok(parsed) = ParsedToken::parse(token) else {
            return Err(self.fail());
        };
        let Some(row) = self.store.find_reset(parsed.id).await? else {
            return Err(self.fail());
        };
        let now = self.clock.now_unix();
        // Reserve first: the attempt is counted before the secret is looked at. Used, expired
        // and locked rows are refused here, with the same work (a dummy HMAC) as a miss.
        if !self.store.reserve_reset_attempt(row.id, now).await? {
            return Err(self.fail());
        }
        if !self.hasher.verify(
            parsed.secret.expose(),
            &row.token_hash,
            row.hash_key_id.as_deref(),
        ) {
            // The reserved attempt stays spent: a wrong guess costs the guesser.
            return Err(SpJwtError::Unauthenticated);
        }
        let Some(subject) = self.resolver.find(&row.user_type, &row.user_id).await? else {
            self.store.release_reset_attempt(row.id).await?;
            return Err(SpJwtError::Unauthenticated);
        };
        if consume {
            if !self.store.consume_reset(row.id, now).await? {
                return Err(SpJwtError::Unauthenticated);
            }
            self.events
                .dispatch(SpJwtEvent::PasswordResetTokenConsumed {
                    token_id: row.id,
                    subject_type: row.user_type,
                    subject_id: row.user_id,
                });
        } else {
            self.store.release_reset_attempt(row.id).await?;
        }
        Ok(PasswordResetResult {
            subject,
            email_masked: row.email_masked,
            email_hash: row.email_hash,
            hash_key_id: row.hash_key_id,
        })
    }
}
