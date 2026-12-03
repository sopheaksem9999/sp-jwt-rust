use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{TotpFactorRecord, TotpRecoveryRecord, TotpReservation, TotpStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

#[derive(Default)]
struct State {
    factors: HashMap<Uuid, TotpFactorRecord>,
    recovery: HashMap<Uuid, TotpRecoveryRecord>,
}

impl State {
    fn factor_of(&self, user_type: &str, user_id: &str) -> Option<&TotpFactorRecord> {
        self.factors
            .values()
            .find(|f| f.user_type == user_type && f.user_id == user_id)
    }

    fn drop_factor(&mut self, id: Uuid) {
        self.factors.remove(&id);
        self.recovery.retain(|_, r| r.factor_id != id);
    }
}

/// In-memory [`TotpStore`] (tests and the harness): one mutex, bounded, never pruned.
pub struct MemoryTotpStore {
    state: Mutex<State>,
    max_rows: usize,
}

impl Default for MemoryTotpStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryTotpStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTotpStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryTotpStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| SpJwtError::Store("totp store lock poisoned".into()))
    }

    /// Number of factor rows (tests).
    pub fn factor_count(&self) -> usize {
        self.lock().map_or(0, |s| s.factors.len())
    }
}

impl TotpStore for MemoryTotpStore {
    fn find_factor<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<TotpFactorRecord>>> {
        Box::pin(async move { Ok(self.lock()?.factor_of(user_type, user_id).cloned()) })
    }

    fn replace_unconfirmed_factor<'a>(
        &'a self,
        f: TotpFactorRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if f.confirmed_at.is_some() {
                return Err(SpJwtError::Store("totp factor must be unconfirmed".into()));
            }
            let mut state = self.lock()?;
            if let Some(existing) = state.factor_of(&f.user_type, &f.user_id) {
                if existing.confirmed_at.is_some() {
                    return Ok(false);
                }
                let old = existing.id;
                state.drop_factor(old);
            }
            if state.factors.len() + state.recovery.len() >= self.max_rows {
                return Err(SpJwtError::Store("totp store is full".into()));
            }
            state.factors.insert(f.id, f);
            Ok(true)
        })
    }

    fn confirm_factor<'a>(
        &'a self,
        id: Uuid,
        step: i64,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            match self.lock()?.factors.get_mut(&id) {
                Some(f) if f.confirmed_at.is_none() => {
                    f.confirmed_at = Some(now);
                    f.last_used_step = Some(step);
                    f.failed_attempts = 0;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn delete_factor<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.lock()?.drop_factor(id);
            Ok(())
        })
    }

    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
        max_attempts: u16,
        lockout_secs: i64,
    ) -> BoxFuture<'a, SpJwtResult<TotpReservation>> {
        Box::pin(async move {
            match self.lock()?.factors.get_mut(&id) {
                Some(f)
                    if f.failed_attempts < max_attempts
                        && f.locked_until.is_none_or(|until| until <= now) =>
                {
                    if f.failed_attempts.saturating_add(1) >= max_attempts {
                        let until = now.saturating_add(lockout_secs);
                        f.failed_attempts = 0;
                        f.locked_until = Some(until);
                        return Ok(TotpReservation::Exhausted { until });
                    }
                    f.failed_attempts += 1;
                    Ok(TotpReservation::Reserved {
                        count: f.failed_attempts,
                    })
                }
                _ => Ok(TotpReservation::Locked),
            }
        })
    }

    fn release_lock<'a>(&'a self, id: Uuid, until: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(f) = self.lock()?.factors.get_mut(&id)
                && f.locked_until == Some(until)
            {
                f.locked_until = None;
            }
            Ok(())
        })
    }

    fn accept_step<'a>(&'a self, id: Uuid, step: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            match self.lock()?.factors.get_mut(&id) {
                Some(f) if f.last_used_step.is_none_or(|last| last < step) => {
                    f.last_used_step = Some(step);
                    f.failed_attempts = 0;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn reset_failures<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(f) = self.lock()?.factors.get_mut(&id) {
                f.failed_attempts = 0;
            }
            Ok(())
        })
    }

    fn replace_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
        rows: Vec<TotpRecoveryRecord>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if !state.factors.contains_key(&factor_id) {
                return Err(SpJwtError::Store("unknown totp factor".into()));
            }
            if rows.iter().any(|r| r.factor_id != factor_id) {
                return Err(SpJwtError::Store("recovery code of another factor".into()));
            }
            state.recovery.retain(|_, r| r.factor_id != factor_id);
            if state.factors.len() + state.recovery.len() + rows.len() > self.max_rows {
                return Err(SpJwtError::Store("totp store is full".into()));
            }
            for row in rows {
                state.recovery.insert(row.id, row);
            }
            Ok(())
        })
    }

    fn open_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Vec<TotpRecoveryRecord>>> {
        Box::pin(async move {
            let state = self.lock()?;
            let mut rows: Vec<TotpRecoveryRecord> = state
                .recovery
                .values()
                .filter(|r| r.factor_id == factor_id && r.used_at.is_none())
                .cloned()
                .collect();
            rows.sort_by_key(|r| r.id);
            Ok(rows)
        })
    }

    fn consume_recovery_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            match self.lock()?.recovery.get_mut(&id) {
                Some(r) if r.used_at.is_none() => {
                    r.used_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }
}
