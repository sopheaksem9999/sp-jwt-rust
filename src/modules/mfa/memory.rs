use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{MfaChallengeRecord, MfaOtpRecord, MfaStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

#[derive(Default)]
struct State {
    challenges: HashMap<Uuid, MfaChallengeRecord>,
    /// id -> (insertion sequence, row); the sequence breaks ties between equal timestamps.
    otps: HashMap<Uuid, (u64, MfaOtpRecord)>,
    seq: u64,
}

/// In-memory [`MfaStore`] for tests and the harness. One mutex, never held across an `.await`,
/// makes every conditional write a single critical section. Bounded: it never prunes, and
/// refuses inserts beyond `max_rows` (challenges and OTP rows together). Refused in production
/// by `sp-jwt:validate` unless acknowledged.
pub struct MemoryMfaStore {
    state: Mutex<State>,
    max_rows: usize,
}

impl Default for MemoryMfaStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryMfaStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryMfaStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryMfaStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| SpJwtError::Store("mfa store lock poisoned".into()))
    }

    /// Every OTP row of a challenge, oldest first (tests).
    pub fn otps_of(&self, challenge_id: Uuid) -> Vec<MfaOtpRecord> {
        let Ok(state) = self.lock() else {
            return Vec::new();
        };
        let mut rows: Vec<&(u64, MfaOtpRecord)> = state
            .otps
            .values()
            .filter(|(_, o)| o.challenge_id == challenge_id)
            .collect();
        rows.sort_by_key(|(seq, _)| *seq);
        rows.into_iter().map(|(_, o)| o.clone()).collect()
    }
}

impl MfaStore for MemoryMfaStore {
    fn insert_challenge<'a>(&'a self, c: MfaChallengeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if state.challenges.len() + state.otps.len() >= self.max_rows {
                return Err(SpJwtError::Store("mfa store is full".into()));
            }
            if state.challenges.contains_key(&c.id) {
                return Err(SpJwtError::Store("duplicate challenge id".into()));
            }
            state.challenges.insert(c.id, c);
            Ok(())
        })
    }

    fn find_challenge<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaChallengeRecord>>> {
        Box::pin(async move { Ok(self.lock()?.challenges.get(&id).cloned()) })
    }

    fn complete_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            match state.challenges.get_mut(&id) {
                Some(c) if c.completed_at.is_none() && c.expires_at > now => {
                    c.completed_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn expire_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(c) = self.lock()?.challenges.get_mut(&id)
                && c.expires_at > now
            {
                c.expires_at = now;
            }
            Ok(())
        })
    }

    fn insert_otp<'a>(&'a self, o: MfaOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if state.challenges.len() + state.otps.len() >= self.max_rows {
                return Err(SpJwtError::Store("mfa store is full".into()));
            }
            if state.otps.contains_key(&o.id) {
                return Err(SpJwtError::Store("duplicate otp id".into()));
            }
            state.seq += 1;
            let seq = state.seq;
            state.otps.insert(o.id, (seq, o));
            Ok(())
        })
    }

    fn delete_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.lock()?.otps.remove(&id);
            Ok(())
        })
    }

    fn find_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        Box::pin(async move { Ok(self.lock()?.otps.get(&id).map(|(_, o)| o.clone())) })
    }

    fn latest_otp<'a>(
        &'a self,
        challenge_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        Box::pin(async move {
            let state = self.lock()?;
            Ok(state
                .otps
                .values()
                .filter(|(_, o)| o.challenge_id == challenge_id)
                .max_by_key(|(seq, o)| (o.resend_count, o.created_at, *seq))
                .map(|(_, o)| o.clone()))
        })
    }

    fn supersede_open_otps<'a>(
        &'a self,
        challenge_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let mut ids = Vec::new();
            for (_, o) in state.otps.values_mut() {
                if o.challenge_id == challenge_id && o.verified_at.is_none() && o.expires_at > now {
                    o.expires_at = now;
                    ids.push(o.id);
                }
            }
            Ok(ids)
        })
    }

    fn supersede_older_otps<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let Some((keep_seq, kept)) = state.otps.get(&keep) else {
                return Ok(Vec::new());
            };
            let (challenge_id, newest) = (
                kept.challenge_id,
                (kept.resend_count, kept.created_at, *keep_seq),
            );
            let mut ids = Vec::new();
            for (seq, o) in state.otps.values_mut() {
                if o.challenge_id == challenge_id
                    && o.verified_at.is_none()
                    && o.expires_at > now
                    && (o.resend_count, o.created_at, *seq) < newest
                {
                    o.expires_at = now;
                    ids.push(o.id);
                }
            }
            Ok(ids)
        })
    }

    fn reserve_otp_attempt<'a>(
        &'a self,
        otp_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            match state.otps.get_mut(&otp_id) {
                Some((_, o))
                    if o.verified_at.is_none()
                        && o.expires_at > now
                        && o.attempts < o.max_attempts =>
                {
                    o.attempts += 1;
                    Ok(Some(o.attempts))
                }
                _ => Ok(None),
            }
        })
    }

    fn consume_otp<'a>(&'a self, otp_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            match state.otps.get_mut(&otp_id) {
                Some((_, o)) if o.verified_at.is_none() && o.expires_at > now => {
                    o.verified_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }
}
