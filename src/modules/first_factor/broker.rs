use std::sync::Arc;

use uuid::Uuid;

use super::resolver::DefaultUserSerializer;
use super::{
    FirstFactorOtpRatePolicy, FirstFactorOtpRecord, FirstFactorOtpStore, FirstFactorUserResolver,
    FirstFactorUserSerializer, FirstFactorVerification, TestModePolicy,
};
use crate::clock::Clock;
use crate::config::SpFirstFactorOtpConfig;
use crate::contracts::TokenContext;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::modules::otp::{OtpDestination, OtpDispatch, OtpSenders, OtpSent, generate_code};
use crate::security::SecretHasher;
use crate::token::TokenService;

/// Longest purpose, requested type and (in characters) destination the broker accepts: the
/// column and request limits of the PHP routes.
const MAX_LABEL_CHARS: usize = 50;
const MAX_DESTINATION_CHARS: usize = 255;
/// The longest `code` the verify route accepts (`max:10` in PHP).
const MAX_CODE_BYTES: usize = 10;

/// Everything the broker is built from.
pub struct FirstFactorParts {
    pub store: Arc<dyn FirstFactorOtpStore>,
    pub policy: Arc<FirstFactorOtpRatePolicy>,
    pub hasher: Arc<SecretHasher>,
    pub senders: OtpSenders,
    pub testmode: TestModePolicy,
    pub resolver: Arc<dyn FirstFactorUserResolver>,
    pub tokens: Arc<TokenService>,
    pub clock: Arc<dyn Clock>,
    pub events: Arc<dyn EventSink>,
    pub cfg: SpFirstFactorOtpConfig,
}

/// Creates, resends and verifies first-factor OTP codes (PHP `FirstFactorOtpBroker`).
///
/// Every code check is reserve-then-compare (a conditional write counts the attempt before the
/// code is compared) and consumption is a conditional write too, so concurrent guesses can never
/// evaluate more than `max_attempts` comparisons and a code is used once. A resend supersedes
/// the earlier code **after** the new one was delivered, inherits its attempt count and is
/// refused for a locked destination until the locked code expires.
pub struct FirstFactorOtpBroker {
    store: Arc<dyn FirstFactorOtpStore>,
    policy: Arc<FirstFactorOtpRatePolicy>,
    hasher: Arc<SecretHasher>,
    senders: OtpSenders,
    testmode: TestModePolicy,
    resolver: Arc<dyn FirstFactorUserResolver>,
    tokens: Arc<TokenService>,
    serializer: Arc<dyn FirstFactorUserSerializer>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpFirstFactorOtpConfig,
}

impl std::fmt::Debug for FirstFactorOtpBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstFactorOtpBroker")
            .finish_non_exhaustive()
    }
}

fn seconds_until(at: i64, now: i64) -> u64 {
    u64::try_from(at.saturating_sub(now)).unwrap_or(0).max(1)
}

/// A strict hyphenated UUID (36 bytes): no braces, no `urn:`, no simple form.
pub(super) fn parse_otp_id(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    Uuid::parse_str(text).ok()
}

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

impl FirstFactorOtpBroker {
    pub fn new(parts: FirstFactorParts) -> Self {
        Self {
            store: parts.store,
            policy: parts.policy,
            hasher: parts.hasher,
            senders: parts.senders,
            testmode: parts.testmode,
            resolver: parts.resolver,
            tokens: parts.tokens,
            serializer: Arc::new(DefaultUserSerializer),
            clock: parts.clock,
            events: parts.events,
            cfg: parts.cfg,
        }
    }

    /// Replaces the serializer of the `user` member of a non-raw `verify` response.
    #[must_use]
    pub fn with_serializer(mut self, serializer: Arc<dyn FirstFactorUserSerializer>) -> Self {
        self.serializer = serializer;
        self
    }

    /// The `user` member of a non-raw `verify` response.
    pub fn serialize_user(&self, subject: &dyn crate::contracts::JwtSubject) -> serde_json::Value {
        self.serializer.serialize(subject)
    }

    /// `InvalidInput` naming the field: an unusable destination, or a purpose or requested type
    /// that is empty, too long or outside a non-empty allowlist.
    fn validate(
        &self,
        dest: &OtpDestination,
        purpose: &str,
        requested_type: Option<&str>,
    ) -> SpJwtResult<()> {
        let normalized = &dest.normalized;
        if !matches!(dest.channel.as_str(), "email" | "sms")
            || normalized.trim().is_empty()
            || normalized.chars().count() > MAX_DESTINATION_CHARS
            || normalized.chars().any(char::is_control)
        {
            return Err(invalid("destination"));
        }
        let allowed = &self.cfg.purposes;
        if purpose.trim().is_empty()
            || purpose.chars().count() > MAX_LABEL_CHARS
            || purpose.chars().any(char::is_control)
            || (!allowed.is_empty() && !allowed.iter().any(|p| p == purpose))
        {
            return Err(invalid("purpose"));
        }
        if let Some(kind) = requested_type {
            let allowed = &self.cfg.requested_types;
            if kind.chars().count() > MAX_LABEL_CHARS
                || kind.chars().any(char::is_control)
                || (!allowed.is_empty() && !allowed.iter().any(|t| t == kind))
            {
                return Err(invalid("requested_type"));
            }
        }
        Ok(())
    }

    /// Sends a first code for the destination and purpose (or, while one is active, a
    /// replacement subject to the same cooldown and attempt cap as a resend). The plaintext code
    /// only goes to the sender. The answer never depends on whether the destination has an
    /// account: the user is resolved only at `verify`.
    pub async fn request(
        &self,
        dest: OtpDestination,
        purpose: &str,
        requested_type: Option<&str>,
        ip: Option<&str>,
    ) -> SpJwtResult<OtpSent> {
        self.issue(dest, purpose, requested_type, ip, false).await
    }

    /// Sends a new code to the destination of `otp_id`. An unknown id and a different
    /// destination are the same `InvalidInput` (`challenge_destination`), and both count
    /// against the per-IP bucket, so the route is no oracle for live ids.
    pub async fn resend(
        &self,
        otp_id: &str,
        dest: OtpDestination,
        ip: Option<&str>,
    ) -> SpJwtResult<OtpSent> {
        let row = match parse_otp_id(otp_id) {
            Some(id) => self.store.find(id).await?,
            None => None,
        };
        let matched = match &row {
            Some(row) => {
                self.hasher.verify(
                    &dest.normalized,
                    &row.destination_hash,
                    Some(&row.hash_key_id),
                ) && row.channel == dest.channel
            }
            None => {
                self.hasher.dummy_verify();
                false
            }
        };
        let Some(row) = row.filter(|_| matched) else {
            self.policy.hit_probe(ip).await?;
            return Err(invalid("challenge_destination"));
        };
        self.issue(dest, &row.purpose, row.requested_type.as_deref(), ip, true)
            .await
    }

    /// Sends a new code for the latest active challenge of the destination and purpose.
    pub async fn resend_by_destination(
        &self,
        dest: OtpDestination,
        purpose: &str,
        ip: Option<&str>,
    ) -> SpJwtResult<OtpSent> {
        self.validate(&dest, purpose, None)?;
        let now = self.clock.now_unix();
        let hashed = self.hasher.hash(&dest.normalized);
        let Some(row) = self.store.latest_active(&hashed.hash, purpose, now).await? else {
            self.policy.hit_probe(ip).await?;
            return Err(invalid("challenge"));
        };
        self.issue(dest, &row.purpose, row.requested_type.as_deref(), ip, true)
            .await
    }

    /// Checks `code` against the code `otp_id` and signs the user in.
    ///
    /// Every failure that is about the code (unknown or malformed id, malformed or wrong code,
    /// expired, locked, used, a resolver that yields no user) is one `Unauthenticated`; unknown
    /// ids and malformed input cost the same hashing as a real check. A destination that does
    /// not belong to the code is `InvalidInput` (`challenge_destination`) and spends no
    /// attempt. Order: per-IP limit, attempt reservation, constant-time comparison, single-use
    /// consumption, then the user is resolved or created and the tokens are issued.
    ///
    /// `dest` is required (`InvalidInput { field: "destination" }`, answered before any
    /// attempt is spent or the code consumed): the address is stored only as a hash, so the
    /// resolver can learn it from the request alone and must never be handed an empty one.
    /// (The PHP package resolved without it; a client that signs in by code must send
    /// `destination` and `channel` with `verify`.)
    pub async fn verify(
        &self,
        otp_id: &str,
        code: &str,
        dest: Option<OtpDestination>,
        ip: Option<&str>,
    ) -> SpJwtResult<FirstFactorVerification> {
        self.policy.hit_verify(ip).await?;
        // Only a hash of the address is stored, so the resolver can learn the address only from
        // the request. Without it nothing is spent: no attempt, no consumed code.
        let Some(dest) = dest else {
            return Err(invalid("destination"));
        };
        let fail = || {
            // Comparable work whichever check refused the request.
            self.hasher.dummy_verify();
            SpJwtError::Unauthenticated
        };
        if code.is_empty()
            || code.len() > MAX_CODE_BYTES
            || !code.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(fail());
        }
        let Some(id) = parse_otp_id(otp_id) else {
            return Err(fail());
        };
        let Some(row) = self.store.find(id).await? else {
            return Err(fail());
        };
        if !(self.hasher.verify(
            &dest.normalized,
            &row.destination_hash,
            Some(&row.hash_key_id),
        ) && row.channel == dest.channel)
        {
            return Err(invalid("challenge_destination"));
        }

        let now = self.clock.now_unix();
        let Some(count) = self.store.reserve_attempt(id, now).await? else {
            // A lock is announced once, when the last guess spends the budget (below), not on
            // every refused attempt.
            if row.verified_at.is_none() && row.expires_at <= now {
                self.events
                    .dispatch(SpJwtEvent::FirstFactorOtpExpired { otp_id: id });
            }
            return Err(fail());
        };
        if !self
            .hasher
            .verify(code, &row.code_hash, Some(&row.hash_key_id))
        {
            self.events
                .dispatch(SpJwtEvent::FirstFactorOtpFailed { otp_id: id });
            if count >= row.max_attempts {
                self.events
                    .dispatch(SpJwtEvent::FirstFactorOtpLocked { otp_id: id });
            }
            return Err(SpJwtError::Unauthenticated);
        }
        if !self.store.consume(id, now).await? {
            return Err(SpJwtError::Unauthenticated);
        }
        self.events
            .dispatch(SpJwtEvent::FirstFactorOtpVerified { otp_id: id });
        // Nothing is pending any more: the next sign-in must not wait out a cooldown (the send
        // counts per destination and per IP keep counting).
        let _ = self.policy.clear_cooldown(&dest, &row.purpose).await;

        let resolver_error =
            |_: SpJwtError| SpJwtError::Store("first-factor user resolver failed".into());
        let subject = match self
            .resolver
            .resolve(&dest, &row.purpose)
            .await
            .map_err(resolver_error)?
        {
            Some(subject) => subject,
            None => self
                .resolver
                .create(&dest, &row.purpose, row.requested_type.as_deref())
                .await
                .map_err(resolver_error)?
                .ok_or(SpJwtError::Unauthenticated)?,
        };
        self.resolver
            .mark_destination_verified(subject.as_ref(), &row.channel)
            .await
            .map_err(resolver_error)?;

        let context = TokenContext::new()?.with_scopes(self.cfg.default_scopes.clone());
        let pair = self
            .tokens
            .issue_token_pair(subject.as_ref(), context)
            .await?;
        Ok(FirstFactorVerification { subject, pair })
    }

    async fn issue(
        &self,
        dest: OtpDestination,
        purpose: &str,
        requested_type: Option<&str>,
        ip: Option<&str>,
        resend: bool,
    ) -> SpJwtResult<OtpSent> {
        self.validate(&dest, purpose, requested_type)?;
        let now = self.clock.now_unix();
        let ttl_secs = self
            .cfg
            .ttl_minutes
            .checked_mul(60)
            .filter(|s| *s > 0)
            .ok_or_else(|| {
                SpJwtError::Config("first_factor_otp.ttl_minutes must be positive".into())
            })?;
        let max_attempts = u16::try_from(self.cfg.max_attempts)
            .ok()
            .filter(|m| *m > 0)
            .ok_or_else(|| {
                SpJwtError::Config("first_factor_otp.max_attempts must be positive".into())
            })?;
        let digits = u8::try_from(self.cfg.digits)
            .map_err(|_| SpJwtError::Config("first_factor_otp.digits is out of range".into()))?;

        let destination_hash = self.hasher.hash(&dest.normalized);
        // The destination's open code decides: a locked chain is refused until its row expires
        // (a resend must not reset the attempt counter) and the cooldown paces the sends.
        let previous = self
            .store
            .latest_active(&destination_hash.hash, purpose, now)
            .await?;
        let attempts = match &previous {
            Some(prev) => {
                let cooldown = self.cfg.resend_cooldown_seconds.max(0);
                let ready_at = prev.last_sent_at.saturating_add(cooldown);
                if now < ready_at {
                    return Err(SpJwtError::RateLimited {
                        retry_after_secs: seconds_until(ready_at, now),
                    });
                }
                if prev.attempts >= prev.max_attempts {
                    return Err(SpJwtError::RateLimited {
                        retry_after_secs: seconds_until(prev.expires_at, now),
                    });
                }
                prev.attempts
            }
            None => 0,
        };

        let reservation = self.policy.reserve_send(&dest, purpose, ip).await?;
        let sent = self
            .create_and_deliver(
                &dest,
                purpose,
                requested_type,
                &destination_hash.hash,
                attempts,
                (ttl_secs, max_attempts, digits),
                now,
                resend,
            )
            .await;
        match sent {
            Ok(sent) => Ok(sent),
            Err(error) => {
                // Any failure before the code was handed over gives the send allowance back.
                let _ = self.policy.release_send(reservation).await;
                Err(error)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn create_and_deliver(
        &self,
        dest: &OtpDestination,
        purpose: &str,
        requested_type: Option<&str>,
        destination_hash: &str,
        attempts: u16,
        (ttl_secs, max_attempts, digits): (i64, u16, u8),
        now: i64,
        resend: bool,
    ) -> SpJwtResult<OtpSent> {
        let fixed = self.testmode.code_for(dest);
        let code = fixed.clone().unwrap_or_else(|| generate_code(digits));
        let code_hash = self.hasher.hash(code.expose());
        // UUIDv7: ids of rows created one after the other sort in creation order, which is the
        // tie-break of "newest" within one second.
        let otp_id = Uuid::now_v7();
        self.store
            .insert(FirstFactorOtpRecord {
                id: otp_id,
                channel: dest.channel.clone(),
                destination_hash: destination_hash.to_owned(),
                destination_masked: dest.masked.clone(),
                purpose: purpose.to_owned(),
                requested_type: requested_type.map(str::to_owned),
                code_hash: code_hash.hash,
                hash_key_id: code_hash.hash_key_id,
                attempts,
                max_attempts,
                last_sent_at: now,
                expires_at: now.saturating_add(ttl_secs),
                verified_at: None,
                created_at: now,
            })
            .await?;

        if fixed.is_none() {
            let dispatch = OtpDispatch {
                otp_id,
                challenge_id: None,
                code,
                destination: dest.clone(),
            };
            let store = self.store.clone();
            let delivered = self
                .senders
                .deliver(&dispatch, self.events.as_ref(), async move || {
                    // A failed send leaves no row behind, so it cannot arm the cooldown.
                    let _ = store.delete(otp_id).await;
                })
                .await;
            if let Err(error) = delivered {
                // Also covers a missing sender, which returns before the rollback closure.
                let _ = self.store.delete(otp_id).await;
                return Err(error);
            }
        }

        // The code is out: a store hiccup while retiring older codes must not fail (and so
        // roll back the allowance of) a request that was already delivered.
        let _ = self
            .retire_older(otp_id, destination_hash, purpose, now)
            .await;
        self.events.dispatch(SpJwtEvent::OtpCodeCreated {
            otp_id,
            challenge_id: None,
        });
        if resend {
            self.events.dispatch(SpJwtEvent::OtpCodeResent {
                otp_id,
                challenge_id: None,
            });
        }
        Ok(OtpSent {
            otp_id,
            destination_masked: dest.masked.clone(),
            expires_in: ttl_secs,
        })
    }

    /// Only a delivered code retires the older ones (a failed send leaves the previous code
    /// exactly as it was). "Older" means before this row in `(created_at, id)` order, so racing
    /// resends never expire each other's newest code; and because a row inserted after the
    /// newest one already retired its siblings would stay open, the row then checks whether a
    /// newer open code exists and, if so, retires itself too. Exactly one code stays open.
    /// The attempts spent on the retired codes (final once they expired) carry over to the
    /// survivor.
    async fn retire_older(
        &self,
        own: Uuid,
        destination_hash: &str,
        purpose: &str,
        now: i64,
    ) -> SpJwtResult<()> {
        let mut retired = self.store.supersede_older(own, now).await?;
        let mut survivor = own;
        if let Some(newest) = self
            .store
            .latest_active(destination_hash, purpose, now)
            .await?
            && newest.id != own
        {
            retired.extend(self.store.supersede_older(newest.id, now).await?);
            survivor = newest.id;
        }
        let mut inherited = 0u16;
        for id in &retired {
            self.events
                .dispatch(SpJwtEvent::FirstFactorOtpExpired { otp_id: *id });
            if let Some(row) = self.store.find(*id).await? {
                inherited = inherited.max(row.attempts);
            }
        }
        if inherited > 0 {
            self.store.raise_attempts(survivor, inherited).await?;
        }
        Ok(())
    }
}
