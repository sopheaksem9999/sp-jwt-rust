use std::fmt;
use std::sync::Arc;

use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;
use totp_rs::{Algorithm, Secret as TotpSecret, TOTP};
use uuid::Uuid;

use super::recovery::{
    MAX_INPUT_BYTES, generate_recovery_code, normalize_recovery, recovery_candidate,
};
use super::{
    ConfirmedFactorLookup, MfaChallengeBroker, TotpFactorRecord, TotpRecoveryRecord,
    TotpReservation, TotpSecretCipher, TotpStore,
};
use crate::clock::Clock;
use crate::config::SpMfaTotpConfig;
use crate::contracts::{JwtSubject, TokenContext};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::SecretHasher;

/// What `enrol` returns: the only place the secret and the `otpauth://` URI ever exist outside
/// the encrypted row. No `Serialize`; `Debug` redacts both.
pub struct TotpEnrolment {
    pub factor_id: Uuid,
    /// Base32 secret (for manual entry).
    pub secret: Secret,
    /// `otpauth://totp/...` (for a QR code).
    pub uri: Secret,
}

impl fmt::Debug for TotpEnrolment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpEnrolment")
            .field("factor_id", &self.factor_id)
            .field("secret", &"[redacted]")
            .field("uri", &"[redacted]")
            .finish()
    }
}

/// Backs a challenge's `totp` method: a confirmed factor exists for the user.
pub struct TotpStoreLookup {
    store: Arc<dyn TotpStore>,
}

impl TotpStoreLookup {
    pub fn new(store: Arc<dyn TotpStore>) -> Self {
        Self { store }
    }
}

impl ConfirmedFactorLookup for TotpStoreLookup {
    fn has_confirmed<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            Ok(self
                .store
                .find_factor(user_type, user_id)
                .await?
                .is_some_and(|f| f.confirmed_at.is_some()))
        })
    }
}

/// Authenticator-app (TOTP, RFC 6238) second factor (PHP `TotpFactorBroker`): enrol, confirm,
/// verify, recovery codes, disable. Every check reserves an attempt first, compares in
/// constant time, and commits success with a conditional write, so concurrent submissions of
/// one code (or one recovery code) yield exactly one success and a replayed step never works.
pub struct TotpFactorBroker {
    store: Arc<dyn TotpStore>,
    cipher: Result<TotpSecretCipher, SpJwtError>,
    hasher: Arc<SecretHasher>,
    challenges: Arc<MfaChallengeBroker>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpMfaTotpConfig,
}

impl fmt::Debug for TotpFactorBroker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TotpFactorBroker").finish_non_exhaustive()
    }
}

/// PHP `rawurlencode`: everything but `A-Za-z0-9-._~` is percent-encoded.
fn rawurlencode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Which kind of proof a code may be.
#[derive(Clone, Copy)]
enum CodeKind {
    Totp,
    Recovery,
    Either,
}

/// Largest accepted `mfa.totp.window`.
const MAX_WINDOW: i64 = 10;
/// A fixed secret and code for the dummy comparison (never a real secret).
const DUMMY_SECRET: [u8; 20] = [0x42; 20];

impl TotpFactorBroker {
    pub fn new(
        store: Arc<dyn TotpStore>,
        hasher: Arc<SecretHasher>,
        challenges: Arc<MfaChallengeBroker>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpMfaTotpConfig,
    ) -> Self {
        Self {
            store,
            cipher: TotpSecretCipher::from_config(&cfg),
            hasher,
            challenges,
            clock,
            events,
            cfg,
        }
    }

    pub(super) fn assert_enabled(&self) -> SpJwtResult<()> {
        if self.cfg.enabled {
            Ok(())
        } else {
            Err(SpJwtError::Config(
                "mfa.totp.enabled is false; set SP_JWT_TOTP_ENABLED to use TOTP".into(),
            ))
        }
    }

    fn cipher(&self) -> SpJwtResult<&TotpSecretCipher> {
        self.cipher.as_ref().map_err(Clone::clone)
    }

    fn digits(&self) -> SpJwtResult<usize> {
        usize::try_from(self.cfg.digits)
            .ok()
            .filter(|d| (6..=8).contains(d))
            .ok_or_else(|| SpJwtError::Config("mfa.totp.digits must be between 6 and 8".into()))
    }

    fn period(&self) -> SpJwtResult<u64> {
        u64::try_from(self.cfg.period)
            .ok()
            .filter(|p| *p >= 1)
            .ok_or_else(|| SpJwtError::Config("mfa.totp.period must be positive".into()))
    }

    fn window(&self) -> SpJwtResult<i64> {
        Some(self.cfg.window)
            .filter(|w| (0..=MAX_WINDOW).contains(w))
            .ok_or_else(|| SpJwtError::Config("mfa.totp.window must be between 0 and 10".into()))
    }

    fn max_attempts(&self) -> SpJwtResult<u16> {
        u16::try_from(self.cfg.max_attempts)
            .ok()
            .filter(|m| *m >= 1)
            .ok_or_else(|| SpJwtError::Config("mfa.totp.max_attempts must be positive".into()))
    }

    fn lockout_secs(&self) -> SpJwtResult<i64> {
        self.cfg
            .lockout_minutes
            .checked_mul(60)
            .filter(|s| *s >= 1)
            .ok_or_else(|| SpJwtError::Config("mfa.totp.lockout_minutes must be positive".into()))
    }

    fn recovery_count(&self) -> SpJwtResult<usize> {
        usize::try_from(self.cfg.recovery_codes)
            .ok()
            .filter(|n| (1..=100).contains(n))
            .ok_or_else(|| {
                SpJwtError::Config("mfa.totp.recovery_codes must be between 1 and 100".into())
            })
    }

    fn engine(&self, secret_bytes: Vec<u8>) -> SpJwtResult<TOTP> {
        TOTP::new(
            Algorithm::SHA1,
            self.digits()?,
            0,
            self.period()?,
            secret_bytes,
        )
        .map_err(|_| SpJwtError::Crypto("totp secret is invalid".into()))
    }

    /// Compares `code` with every candidate step `current-window ..= current+window` (no early
    /// exit) and returns the matching step that is later than `last_used`.
    fn match_step(
        &self,
        totp: &TOTP,
        code: &str,
        now: i64,
        last_used: Option<i64>,
    ) -> SpJwtResult<Option<i64>> {
        let (period, window) = (self.period()?, self.window()?);
        let current = now.div_euclid(i64::try_from(period).unwrap_or(30));
        let mut matched = None;
        for step in current.saturating_sub(window)..=current.saturating_add(window) {
            let Ok(step_unsigned) = u64::try_from(step) else {
                continue;
            };
            let expected = totp.generate(step_unsigned.saturating_mul(period));
            let equal: bool = expected.as_bytes().ct_eq(code.as_bytes()).into();
            if equal && last_used.is_none_or(|last| step > last) {
                matched = Some(step);
            }
        }
        Ok(matched)
    }

    /// The same work as a real comparison, against a fixed secret: unknown-factor and
    /// malformed-input paths cost what a real one costs.
    pub(super) fn dummy_work(&self) {
        if let Ok(totp) = self.engine(DUMMY_SECRET.to_vec()) {
            let _ = self.match_step(&totp, "000000", self.clock.now_unix(), None);
        }
        let _ = self.hasher.dummy_verify();
    }

    pub(super) fn event_for(
        &self,
        factor: &TotpFactorRecord,
        build: fn(Uuid, String, String) -> SpJwtEvent,
    ) {
        self.events.dispatch(build(
            factor.id,
            factor.user_type.clone(),
            factor.user_id.clone(),
        ));
    }

    /// Start (or restart) enrolment. The factor counts as MFA only after [`confirm`](Self::confirm).
    /// Refused with `InvalidInput { field: "totp" }` when the user already has a confirmed
    /// authenticator.
    pub async fn enrol(
        &self,
        subject: &dyn JwtSubject,
        account_label: &str,
    ) -> SpJwtResult<TotpEnrolment> {
        self.assert_enabled()?;
        let cipher = self.cipher()?;
        let (digits, period) = (self.digits()?, self.period()?);
        let (user_type, user_id) = (
            subject.jwt_subject_type().to_owned(),
            subject.jwt_subject_id(),
        );
        if self
            .store
            .find_factor(&user_type, &user_id)
            .await?
            .is_some_and(|f| f.confirmed_at.is_some())
        {
            return Err(SpJwtError::InvalidInput { field: "totp" });
        }
        let mut raw = [0u8; 20];
        OsRng.fill_bytes(&mut raw);
        let TotpSecret::Encoded(encoded) = TotpSecret::Raw(raw.to_vec()).to_encoded() else {
            return Err(SpJwtError::Crypto(
                "totp secret could not be encoded".into(),
            ));
        };
        let secret = Secret::new(encoded);
        let factor = TotpFactorRecord {
            id: Uuid::new_v4(),
            user_type: user_type.clone(),
            user_id: user_id.clone(),
            secret_encrypted: cipher.encrypt(&secret)?,
            confirmed_at: None,
            last_used_step: None,
            failed_attempts: 0,
            locked_until: None,
            created_at: self.clock.now_unix(),
        };
        let factor_id = factor.id;
        if !self.store.replace_unconfirmed_factor(factor).await? {
            return Err(SpJwtError::InvalidInput { field: "totp" });
        }
        self.events.dispatch(SpJwtEvent::TotpEnrolled {
            factor_id,
            subject_type: user_type,
            subject_id: user_id.clone(),
        });
        let label = match account_label.trim() {
            "" => user_id.as_str(),
            label => label,
        };
        let issuer = rawurlencode(&self.cfg.issuer);
        let uri = format!(
            "otpauth://totp/{issuer}:{}?secret={}&issuer={issuer}&algorithm=SHA1&digits={digits}&period={period}",
            rawurlencode(label),
            secret.expose(),
        );
        Ok(TotpEnrolment {
            factor_id,
            secret,
            uri: Secret::new(uri),
        })
    }

    /// Confirms enrolment with the first code from the app and returns the recovery codes,
    /// shown to the user once. A wrong code counts toward the lockout.
    pub async fn confirm(&self, subject: &dyn JwtSubject, code: &str) -> SpJwtResult<Vec<Secret>> {
        self.assert_enabled()?;
        self.cipher()?;
        let factor = self
            .store
            .find_factor(subject.jwt_subject_type(), &subject.jwt_subject_id())
            .await?;
        let Some(factor) = factor.filter(|f| f.confirmed_at.is_none()) else {
            self.dummy_work();
            return Err(SpJwtError::Unauthenticated);
        };
        self.consume(&factor, code, CodeKind::Totp, true).await?;
        let codes = self.replace_recovery_codes(&factor).await?;
        self.event_for(&factor, |factor_id, subject_type, subject_id| {
            SpJwtEvent::TotpConfirmed {
                factor_id,
                subject_type,
                subject_id,
            }
        });
        Ok(codes)
    }

    pub async fn has_confirmed_factor(&self, subject: &dyn JwtSubject) -> SpJwtResult<bool> {
        if !self.cfg.enabled {
            return Ok(false);
        }
        Ok(self
            .store
            .find_factor(subject.jwt_subject_type(), &subject.jwt_subject_id())
            .await?
            .is_some_and(|f| f.confirmed_at.is_some()))
    }

    /// Replaces the factor's recovery codes and returns the plaintext once. Only hashes are
    /// stored.
    pub(super) async fn replace_recovery_codes(
        &self,
        factor: &TotpFactorRecord,
    ) -> SpJwtResult<Vec<Secret>> {
        let count = self.recovery_count()?;
        let mut plain = Vec::with_capacity(count);
        let mut rows = Vec::with_capacity(count);
        for _ in 0..count {
            let code = generate_recovery_code();
            let hashed = self.hasher.hash(&normalize_recovery(code.expose()));
            rows.push(TotpRecoveryRecord {
                id: Uuid::new_v4(),
                factor_id: factor.id,
                code_hash: hashed.hash,
                hash_key_id: Some(hashed.hash_key_id),
                used_at: None,
            });
            plain.push(code);
        }
        self.store.replace_recovery_codes(factor.id, rows).await?;
        Ok(plain)
    }

    /// Spends one code against `factor`, or fails with `Unauthenticated`.
    ///
    /// Reserve (one conditional write, before any comparison) -> decrypt -> compare every
    /// candidate step -> commit the accepted step with a conditional write; for recovery codes,
    /// compare against every open row and consume the match with a conditional write. The
    /// counter is persisted before an error is returned, so the brute-force protection cannot
    /// be rolled back. After `max_attempts` consecutive failures the factor locks.
    async fn consume(
        &self,
        factor: &TotpFactorRecord,
        code: &str,
        kind: CodeKind,
        confirming: bool,
    ) -> SpJwtResult<()> {
        let digits = self.digits()?;
        let max = self.max_attempts()?;
        let lockout = self.lockout_secs()?;
        let totp_code = matches!(kind, CodeKind::Totp | CodeKind::Either)
            .then(|| normalize_totp(code, digits))
            .flatten();
        let recovery = matches!(kind, CodeKind::Recovery | CodeKind::Either)
            .then(|| recovery_candidate(code))
            .flatten();
        if totp_code.is_none() && recovery.is_none() {
            // Malformed input can never match: no attempt is spent (it cannot help a guesser).
            self.dummy_work();
            return Err(SpJwtError::Unauthenticated);
        }
        let now = self.clock.now_unix();
        // `Some(until)` when this very attempt reached the cap and locked the factor.
        let locked_by_us = match self
            .store
            .reserve_attempt(factor.id, now, max, lockout)
            .await?
        {
            TotpReservation::Locked => {
                self.dummy_work();
                return Err(SpJwtError::Unauthenticated);
            }
            TotpReservation::Reserved { .. } => None,
            TotpReservation::Exhausted { until } => Some(until),
        };
        if let Some(candidate) = totp_code {
            let secret = self.cipher()?.decrypt(&factor.secret_encrypted)?;
            let bytes = TotpSecret::Encoded(secret.expose().to_owned())
                .to_bytes()
                .map_err(|_| SpJwtError::Crypto("totp secret is invalid".into()))?;
            let totp = self.engine(bytes)?;
            let matched = self.match_step(&totp, &candidate, now, factor.last_used_step)?;
            let accepted = match matched {
                Some(step) if confirming => self.store.confirm_factor(factor.id, step, now).await?,
                Some(step) => self.store.accept_step(factor.id, step).await?,
                None => false,
            };
            if accepted {
                self.release(factor, locked_by_us).await;
                return Ok(());
            }
        }
        if let Some(normalized) = recovery {
            let rows = self.store.open_recovery_codes(factor.id).await?;
            let mut matched = None;
            // Every open row is compared (no early exit).
            for row in &rows {
                if self
                    .hasher
                    .verify(&normalized, &row.code_hash, row.hash_key_id.as_deref())
                {
                    matched = Some(row.id);
                }
            }
            if let Some(id) = matched
                && self.store.consume_recovery_code(id, now).await?
            {
                self.store.reset_failures(factor.id).await?;
                self.release(factor, locked_by_us).await;
                self.event_for(factor, |factor_id, subject_type, subject_id| {
                    SpJwtEvent::TotpRecoveryCodeUsed {
                        factor_id,
                        subject_type,
                        subject_id,
                    }
                });
                return Ok(());
            }
        }
        self.record_failure(factor, locked_by_us.is_some()).await
    }

    async fn confirmed_factor_of(
        &self,
        user_type: &str,
        user_id: &str,
    ) -> SpJwtResult<TotpFactorRecord> {
        match self
            .store
            .find_factor(user_type, user_id)
            .await?
            .filter(|f| f.confirmed_at.is_some())
        {
            Some(factor) => Ok(factor),
            None => {
                self.dummy_work();
                Err(SpJwtError::Unauthenticated)
            }
        }
    }

    async fn verify_challenge(
        &self,
        challenge_id: &str,
        code: &str,
        kind: CodeKind,
    ) -> SpJwtResult<TokenContext> {
        self.assert_enabled()?;
        let challenge = match self.challenges.resolve(challenge_id).await {
            Ok(challenge) => challenge,
            Err(SpJwtError::Unauthenticated) => {
                self.dummy_work();
                return Err(SpJwtError::Unauthenticated);
            }
            Err(other) => return Err(other),
        };
        let factor = self
            .confirmed_factor_of(&challenge.user_type, &challenge.user_id)
            .await?;
        self.consume(&factor, code, kind, false).await?;
        self.challenges.complete(challenge_id).await
    }

    /// Second step of a login with an authenticator code. The challenge's user's factor is the
    /// only one consulted.
    pub async fn verify_totp(&self, challenge_id: &str, code: &str) -> SpJwtResult<TokenContext> {
        self.verify_challenge(challenge_id, code, CodeKind::Totp)
            .await
    }

    /// Second step of a login with a one-time recovery code.
    pub async fn verify_recovery_code(
        &self,
        challenge_id: &str,
        code: &str,
    ) -> SpJwtResult<TokenContext> {
        self.verify_challenge(challenge_id, code, CodeKind::Recovery)
            .await
    }

    /// Removes the authenticator and all its recovery codes; the proof is a TOTP code or a
    /// recovery code (a wrong one counts toward the lock).
    pub async fn disable(&self, subject: &dyn JwtSubject, code: &str) -> SpJwtResult<()> {
        self.assert_enabled()?;
        let factor = self
            .confirmed_factor_of(subject.jwt_subject_type(), &subject.jwt_subject_id())
            .await?;
        self.consume(&factor, code, CodeKind::Either, false).await?;
        self.store.delete_factor(factor.id).await?;
        self.event_for(&factor, |factor_id, subject_type, subject_id| {
            SpJwtEvent::TotpDisabled {
                factor_id,
                subject_type,
                subject_id,
            }
        });
        Ok(())
    }

    /// Replaces the recovery codes (old ones stop working) and returns the new plaintext once.
    /// Needs the same proof as [`disable`](Self::disable).
    pub async fn regenerate_recovery_codes(
        &self,
        subject: &dyn JwtSubject,
        code: &str,
    ) -> SpJwtResult<Vec<Secret>> {
        self.assert_enabled()?;
        let factor = self
            .confirmed_factor_of(subject.jwt_subject_type(), &subject.jwt_subject_id())
            .await?;
        self.consume(&factor, code, CodeKind::Either, false).await?;
        self.replace_recovery_codes(&factor).await
    }

    /// The failure tail shared by every code kind: events (`locked` when this attempt's
    /// reservation also locked the factor). Always `Unauthenticated`.
    async fn record_failure(&self, factor: &TotpFactorRecord, locked: bool) -> SpJwtResult<()> {
        self.event_for(factor, |factor_id, subject_type, subject_id| {
            SpJwtEvent::TotpCodeFailed {
                factor_id,
                subject_type,
                subject_id,
            }
        });
        if locked {
            self.event_for(factor, |factor_id, subject_type, subject_id| {
                SpJwtEvent::TotpLocked {
                    factor_id,
                    subject_type,
                    subject_id,
                }
            });
        }
        Err(SpJwtError::Unauthenticated)
    }

    /// A right code on the attempt that reached the cap gives back the lock that attempt took.
    /// Best effort: the proof is already spent, and a failed release only leaves the factor
    /// locked (the safe side) until the lock expires.
    async fn release(&self, factor: &TotpFactorRecord, locked_by_us: Option<i64>) {
        if let Some(until) = locked_by_us {
            let _ = self.store.release_lock(factor.id, until).await;
        }
    }
}

/// Trim, ignore spaces, accept only exactly `digits` ASCII digits (and at most
/// [`MAX_INPUT_BYTES`] of raw input).
fn normalize_totp(code: &str, digits: usize) -> Option<String> {
    if code.len() > MAX_INPUT_BYTES {
        return None;
    }
    let cleaned: String = code.trim().chars().filter(|c| *c != ' ').collect();
    (cleaned.len() == digits && cleaned.bytes().all(|b| b.is_ascii_digit())).then_some(cleaned)
}
