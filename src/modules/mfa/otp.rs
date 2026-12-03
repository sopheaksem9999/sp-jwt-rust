use std::sync::Arc;

use uuid::Uuid;

use super::challenge::parse_id;
use super::{MfaChallengeBroker, MfaChallengeRecord, MfaOtpRecord, MfaStore};
use crate::clock::Clock;
use crate::config::SpMfaOtpConfig;
use crate::contracts::TokenContext;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::modules::otp::{OtpDestination, OtpDispatch, OtpSenders, OtpSent, generate_code};
use crate::security::SecretHasher;

/// Creates, resends, verifies and revokes the one-time codes of an MFA challenge (PHP
/// `OtpChallengeBroker`).
///
/// Every code check is reserve-then-compare: an attempt is reserved with one conditional write
/// before the code is compared, so no number of concurrent guesses evaluates more than
/// `max_attempts` comparisons. A resend expires the earlier code and inherits its attempt
/// count, so resending never grants fresh guesses.
pub struct OtpChallengeBroker {
    challenges: Arc<MfaChallengeBroker>,
    store: Arc<dyn MfaStore>,
    hasher: Arc<SecretHasher>,
    senders: OtpSenders,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
    cfg: SpMfaOtpConfig,
}

impl std::fmt::Debug for OtpChallengeBroker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OtpChallengeBroker").finish_non_exhaustive()
    }
}

/// How many seconds from `now` until `at` (at least one).
fn seconds_until(at: i64, now: i64) -> u64 {
    u64::try_from(at.saturating_sub(now)).unwrap_or(0).max(1)
}

impl OtpChallengeBroker {
    pub fn new(
        challenges: Arc<MfaChallengeBroker>,
        store: Arc<dyn MfaStore>,
        hasher: Arc<SecretHasher>,
        senders: OtpSenders,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpMfaOtpConfig,
    ) -> Self {
        Self {
            challenges,
            store,
            hasher,
            senders,
            clock,
            events,
            cfg,
        }
    }

    fn digits(&self) -> usize {
        usize::try_from(self.cfg.digits).unwrap_or(6)
    }

    /// Sends a first code for the challenge (or, when a code exists, a replacement subject to
    /// the same cooldown and attempt cap as a resend). The plaintext code only goes to the
    /// sender.
    pub async fn create_otp(
        &self,
        challenge_id: &str,
        dest: OtpDestination,
    ) -> SpJwtResult<OtpSent> {
        let challenge = self.challenges.resolve(challenge_id).await?;
        self.issue(&challenge, dest, false).await
    }

    /// Sends a new code to the destination of `otp_id`, which must belong to the challenge.
    /// The row stores only a hash and a masked form of the destination, so the host passes
    /// the destination again and the broker refuses a different one (constant time).
    pub async fn resend_otp(
        &self,
        challenge_id: &str,
        otp_id: &str,
        dest: OtpDestination,
    ) -> SpJwtResult<OtpSent> {
        let challenge = self.challenges.resolve(challenge_id).await?;
        let row = match parse_id(otp_id) {
            Ok(id) => self.store.find_otp(id).await?,
            Err(_) => None,
        };
        let matches = match &row {
            Some(row) if row.challenge_id == challenge.id => {
                let hash_matches = self.hasher.verify(
                    &dest.normalized,
                    &row.destination_hash,
                    row.hash_key_id.as_deref(),
                );
                hash_matches && row.channel == dest.channel
            }
            _ => {
                self.hasher.dummy_verify();
                false
            }
        };
        if !matches {
            return Err(SpJwtError::Unauthenticated);
        }
        self.issue(&challenge, dest, true).await
    }

    async fn issue(
        &self,
        challenge: &MfaChallengeRecord,
        dest: OtpDestination,
        resend: bool,
    ) -> SpJwtResult<OtpSent> {
        let now = self.clock.now_unix();
        let ttl_secs = self
            .cfg
            .ttl_minutes
            .checked_mul(60)
            .filter(|s| *s > 0)
            .ok_or_else(|| SpJwtError::Config("mfa.otp.ttl_minutes must be positive".into()))?;
        let max_attempts = u16::try_from(self.cfg.max_attempts)
            .ok()
            .filter(|m| *m > 0)
            .ok_or_else(|| SpJwtError::Config("mfa.otp.max_attempts must be positive".into()))?;
        let digits = u8::try_from(self.cfg.digits)
            .map_err(|_| SpJwtError::Config("mfa.otp.digits is out of range".into()))?;

        // The chain's earlier code decides: a locked chain is refused until the challenge ends
        // (a resend must not reset the attempt counter) and the cooldown paces the sends.
        let previous = self.store.latest_otp(challenge.id).await?;
        let (attempts, resend_count) = match &previous {
            Some(prev) => {
                if prev.attempts >= prev.max_attempts {
                    return Err(SpJwtError::RateLimited {
                        retry_after_secs: seconds_until(challenge.expires_at, now),
                    });
                }
                let cooldown = self.cfg.resend_cooldown_seconds.max(0);
                if let Some(sent) = prev.last_sent_at {
                    let ready_at = sent.saturating_add(cooldown);
                    if now < ready_at {
                        return Err(SpJwtError::RateLimited {
                            retry_after_secs: seconds_until(ready_at, now),
                        });
                    }
                }
                (prev.attempts, prev.resend_count.saturating_add(1))
            }
            None => (0, 0),
        };

        let code = generate_code(digits);
        let code_hash = self.hasher.hash(code.expose());
        let destination_hash = self.hasher.hash(&dest.normalized);
        let otp_id = Uuid::new_v4();
        self.store
            .insert_otp(MfaOtpRecord {
                id: otp_id,
                challenge_id: challenge.id,
                channel: dest.channel.clone(),
                destination_hash: destination_hash.hash,
                destination_masked: dest.masked.clone(),
                code_hash: code_hash.hash,
                hash_key_id: Some(code_hash.hash_key_id),
                attempts,
                max_attempts,
                resend_count,
                last_sent_at: Some(now),
                verified_at: None,
                expires_at: now.saturating_add(ttl_secs),
                created_at: now,
            })
            .await?;

        let dispatch = OtpDispatch {
            otp_id,
            challenge_id: Some(challenge.id),
            code,
            destination: dest.clone(),
        };
        let store = self.store.clone();
        self.senders
            .deliver(&dispatch, self.events.as_ref(), async move || {
                // A failed send leaves no row behind, so it cannot arm the cooldown.
                let _ = store.delete_otp(otp_id).await;
            })
            .await?;

        // Only a delivered code retires the older ones: a failed send deletes the new row and
        // leaves the previous code exactly as it was. Older means "before this row", so two
        // resends racing each retire the other's earlier code but never each other's newest.
        for id in self.store.supersede_older_otps(otp_id, now).await? {
            self.events
                .dispatch(SpJwtEvent::OtpCodeExpired { otp_id: id });
        }

        self.events.dispatch(SpJwtEvent::OtpCodeCreated {
            otp_id,
            challenge_id: Some(challenge.id),
        });
        if resend {
            self.events.dispatch(SpJwtEvent::OtpCodeResent {
                otp_id,
                challenge_id: Some(challenge.id),
            });
        }
        Ok(OtpSent {
            otp_id,
            destination_masked: dest.masked,
            expires_in: ttl_secs,
        })
    }

    /// Verifies `code` against the challenge's current code and, on success, completes the
    /// challenge and returns its `TokenContext`. Every failure is `Unauthenticated`.
    pub async fn verify_otp(&self, challenge_id: &str, code: &str) -> SpJwtResult<TokenContext> {
        let fail = || {
            // Comparable work whichever check refused the request.
            self.hasher.dummy_verify();
            SpJwtError::Unauthenticated
        };
        if code.len() != self.digits() || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(fail());
        }
        let Ok(challenge) = self.challenges.resolve(challenge_id).await else {
            return Err(fail());
        };
        let now = self.clock.now_unix();
        let Some(otp) = self.store.latest_otp(challenge.id).await? else {
            return Err(fail());
        };
        if otp.verified_at.is_some() {
            return Err(fail());
        }
        let Some(count) = self.store.reserve_otp_attempt(otp.id, now).await? else {
            if otp.attempts >= otp.max_attempts && otp.expires_at > now {
                self.events.dispatch(SpJwtEvent::OtpCodeLocked {
                    otp_id: otp.id,
                    challenge_id: Some(challenge.id),
                });
            }
            return Err(fail());
        };
        if !self
            .hasher
            .verify(code, &otp.code_hash, otp.hash_key_id.as_deref())
        {
            self.events.dispatch(SpJwtEvent::OtpCodeFailed {
                otp_id: otp.id,
                challenge_id: Some(challenge.id),
            });
            if count >= otp.max_attempts {
                self.events.dispatch(SpJwtEvent::OtpCodeLocked {
                    otp_id: otp.id,
                    challenge_id: Some(challenge.id),
                });
            }
            return Err(SpJwtError::Unauthenticated);
        }
        if !self.store.consume_otp(otp.id, now).await? {
            return Err(SpJwtError::Unauthenticated);
        }
        self.events.dispatch(SpJwtEvent::OtpCodeVerified {
            otp_id: otp.id,
            challenge_id: Some(challenge.id),
        });
        self.challenges.complete(challenge_id).await
    }

    /// Expires the code now (`OtpCodeExpired`). An unknown id, or a row that is already
    /// expired or used, is a no-op; a malformed id is `Unauthenticated`.
    pub async fn revoke_otp(&self, otp_id: &str) -> SpJwtResult<()> {
        let id = parse_id(otp_id)?;
        let now = self.clock.now_unix();
        let Some(row) = self.store.find_otp(id).await? else {
            return Ok(());
        };
        // Only the open code is expired; an older row never takes the current one with it.
        if row.verified_at.is_some() || row.expires_at <= now {
            return Ok(());
        }
        for expired in self
            .store
            .supersede_open_otps(row.challenge_id, now)
            .await?
        {
            self.events
                .dispatch(SpJwtEvent::OtpCodeExpired { otp_id: expired });
        }
        Ok(())
    }
}
