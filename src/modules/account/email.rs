use std::sync::Arc;

use serde_json::Value;

use super::common::{check_metadata, delivery_failed, expiry, hash_pair, subject_key};
use super::token::{ParsedToken, checked_email, generate, mask_email, normalize_email};
use super::{
    AccountTokenStore, EmailVerificationDispatch, EmailVerificationRecord, EmailVerificationSender,
};
use crate::clock::Clock;
use crate::config::SpEmailVerificationConfig;
use crate::contracts::{JwtSubject, SubjectResolver};
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::SecretHasher;

/// The subject a verification token was issued for.
#[derive(Clone)]
pub struct EmailVerificationResult {
    pub subject: Arc<dyn JwtSubject>,
    /// `a***@domain`.
    pub email_masked: String,
    email_hash: String,
    hash_key_id: Option<String>,
}

impl std::fmt::Debug for EmailVerificationResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailVerificationResult")
            .field("subject_id", &self.subject.jwt_subject_id())
            .field("email_masked", &self.email_masked)
            .finish_non_exhaustive()
    }
}

impl EmailVerificationResult {
    /// Whether `email` is the address the token was issued for (constant time on the HMAC of
    /// the normalized address): a host that stores the verified address checks it here.
    pub fn email_matches(&self, hasher: &SecretHasher, email: &str) -> bool {
        hasher.verify(
            &normalize_email(email),
            &self.email_hash,
            self.hash_key_id.as_deref(),
        )
    }
}

/// Creates, resends and verifies email-verification tokens (PHP `EmailVerificationBroker`).
///
/// Tokens are `"<uuid>.<64 hex>"`; only the HMAC is stored. Verification compares the secret in
/// constant time first, then consumes with one conditional write, so a token is used once even
/// under concurrency. Every failure is the same `SpJwtError::Unauthenticated`, and an unknown or
/// malformed token runs a dummy HMAC so timing says nothing about which ids exist.
pub struct EmailVerificationBroker {
    store: Arc<dyn AccountTokenStore>,
    hasher: Arc<SecretHasher>,
    resolver: Arc<dyn SubjectResolver>,
    sender: Option<Arc<dyn EmailVerificationSender>>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpEmailVerificationConfig,
}

impl std::fmt::Debug for EmailVerificationBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmailVerificationBroker")
            .finish_non_exhaustive()
    }
}

impl EmailVerificationBroker {
    pub fn new(
        store: Arc<dyn AccountTokenStore>,
        hasher: Arc<SecretHasher>,
        resolver: Arc<dyn SubjectResolver>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpEmailVerificationConfig,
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
    /// dispatch (the host may send it itself); with one, a sender error removes the token and
    /// fails with `SpJwtError::DeliveryFailed`.
    #[must_use]
    pub fn with_sender(mut self, sender: Arc<dyn EmailVerificationSender>) -> Self {
        self.sender = Some(sender);
        self
    }

    fn fail(&self) -> SpJwtError {
        self.hasher.dummy_verify();
        SpJwtError::Unauthenticated
    }

    /// Issues a token for `subject` and `email` (trimmed and lower-cased). Older pending tokens
    /// of the subject stay valid: each token is independently single-use and expires on its own.
    pub async fn create_verification_token(
        &self,
        subject: &dyn JwtSubject,
        email: &str,
        metadata: Value,
    ) -> SpJwtResult<EmailVerificationDispatch> {
        let (user_type, user_id) = subject_key(subject)?;
        let email = checked_email(email)?;
        check_metadata(&metadata)?;
        let (id, secret) = generate();
        let (token_hash, email_hash) = hash_pair(&self.hasher, secret.expose(), &email)?;
        let now = self.clock.now_unix();
        let expires_at = expiry(now, self.cfg.ttl_minutes);
        self.store
            .insert_email(EmailVerificationRecord {
                id,
                user_type: user_type.clone(),
                user_id: user_id.clone(),
                email_hash: email_hash.hash,
                email_masked: mask_email(&email),
                token_hash: token_hash.hash,
                hash_key_id: Some(token_hash.hash_key_id),
                metadata,
                sent_at: Some(now),
                verified_at: None,
                expires_at,
                created_at: now,
            })
            .await?;
        let dispatch = EmailVerificationDispatch {
            token_id: id,
            token: Secret::new(format!("{id}.{}", secret.expose())),
            subject_type: user_type.clone(),
            subject_id: user_id.clone(),
            email,
            expires_at,
        };
        if let Some(sender) = &self.sender {
            if sender.send(&dispatch).await.is_err() {
                // The token never reached anyone: it must not stay usable. The sender's own
                // error text is dropped (gateway errors carry URLs and credentials).
                let _ = self.store.delete_email(id).await;
                return Err(delivery_failed());
            }
            self.events
                .dispatch(SpJwtEvent::EmailVerificationSent { token_id: id });
        }
        self.events
            .dispatch(SpJwtEvent::EmailVerificationTokenCreated {
                token_id: id,
                subject_type: user_type,
                subject_id: user_id,
            });
        Ok(dispatch)
    }

    /// Issues a new token for the subject of `token_id`. The host supplies the plaintext
    /// `email`: it must be the address the first token was issued for (constant-time compare of
    /// its HMAC), so a token id alone never makes the broker send to an address of the caller's
    /// choosing. An unknown id and a different address are the same `Unauthenticated`.
    pub async fn resend_verification_token(
        &self,
        token_id: &str,
        email: &str,
    ) -> SpJwtResult<EmailVerificationDispatch> {
        let Some(id) = super::token::parse_uuid(token_id) else {
            return Err(self.fail());
        };
        let Some(row) = self.store.find_email(id).await? else {
            return Err(self.fail());
        };
        let normalized = normalize_email(email);
        if !self
            .hasher
            .verify(&normalized, &row.email_hash, row.hash_key_id.as_deref())
        {
            return Err(SpJwtError::Unauthenticated);
        }
        let Some(subject) = self.resolver.find(&row.user_type, &row.user_id).await? else {
            return Err(self.fail());
        };
        self.create_verification_token(subject.as_ref(), &normalized, row.metadata)
            .await
    }

    /// Verifies and consumes a token.
    pub async fn verify_email_token(&self, token: &str) -> SpJwtResult<EmailVerificationResult> {
        let Ok(parsed) = ParsedToken::parse(token) else {
            return Err(self.fail());
        };
        let Some(row) = self.store.find_email(parsed.id).await? else {
            return Err(self.fail());
        };
        // The secret first, in constant time: whoever lacks it learns nothing about the row's
        // state (used, expired, subject gone).
        if !self.hasher.verify(
            parsed.secret.expose(),
            &row.token_hash,
            row.hash_key_id.as_deref(),
        ) {
            return Err(SpJwtError::Unauthenticated);
        }
        let Some(subject) = self.resolver.find(&row.user_type, &row.user_id).await? else {
            return Err(SpJwtError::Unauthenticated);
        };
        if !self
            .store
            .consume_email(row.id, self.clock.now_unix())
            .await?
        {
            return Err(SpJwtError::Unauthenticated);
        }
        self.events.dispatch(SpJwtEvent::EmailVerified {
            token_id: row.id,
            subject_type: row.user_type,
            subject_id: row.user_id,
        });
        Ok(EmailVerificationResult {
            subject,
            email_masked: row.email_masked,
            email_hash: row.email_hash,
            hash_key_id: row.hash_key_id,
        })
    }

    /// Kills every pending token of the subject.
    pub async fn revoke_verification_tokens(&self, subject: &dyn JwtSubject) -> SpJwtResult<()> {
        let (user_type, user_id) = subject_key(subject)?;
        self.store
            .revoke_email_for_subject(&user_type, &user_id, self.clock.now_unix())
            .await
            .map(|_| ())
    }
}
