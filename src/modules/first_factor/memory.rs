use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{FirstFactorOtpRecord, FirstFactorOtpStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

/// In-memory [`FirstFactorOtpStore`] for tests and the harness. One mutex, never held across an
/// `.await`, makes every conditional write a single critical section. Bounded: an insert into a
/// full store first evicts rows that are expired or used (as of the new row's `created_at`) and
/// is refused only when every row is still live. Refused in production by `sp-jwt:validate`
/// unless acknowledged.
pub struct MemoryFirstFactorOtpStore {
    rows: Mutex<HashMap<Uuid, FirstFactorOtpRecord>>,
    max_rows: usize,
}

impl Default for MemoryFirstFactorOtpStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryFirstFactorOtpStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryFirstFactorOtpStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryFirstFactorOtpStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, HashMap<Uuid, FirstFactorOtpRecord>>> {
        self.rows
            .lock()
            .map_err(|_| SpJwtError::Store("first-factor otp store lock poisoned".into()))
    }

    /// Number of stored rows (tests).
    pub fn len(&self) -> usize {
        self.lock().map(|rows| rows.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every row of a destination hash, oldest first (tests).
    pub fn rows_of(&self, destination_hash: &str) -> Vec<FirstFactorOtpRecord> {
        let Ok(rows) = self.lock() else {
            return Vec::new();
        };
        let mut found: Vec<FirstFactorOtpRecord> = rows
            .values()
            .filter(|r| r.destination_hash == destination_hash)
            .cloned()
            .collect();
        found.sort_by_key(FirstFactorOtpRecord::order_key);
        found
    }
}

fn is_active(r: &FirstFactorOtpRecord, now: i64) -> bool {
    r.verified_at.is_none() && r.expires_at > now
}

impl FirstFactorOtpStore for MemoryFirstFactorOtpStore {
    fn insert<'a>(&'a self, r: FirstFactorOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            if rows.contains_key(&r.id) {
                return Err(SpJwtError::Store("duplicate otp id".into()));
            }
            if rows.len() >= self.max_rows {
                let now = r.created_at;
                rows.retain(|_, row| is_active(row, now));
                if rows.len() >= self.max_rows {
                    return Err(SpJwtError::Store("first-factor otp store is full".into()));
                }
            }
            rows.insert(r.id, r);
            Ok(())
        })
    }

    fn delete<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.lock()?.remove(&id);
            Ok(())
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        Box::pin(async move { Ok(self.lock()?.get(&id).cloned()) })
    }

    fn latest_active<'a>(
        &'a self,
        destination_hash: &'a str,
        purpose: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        Box::pin(async move {
            let rows = self.lock()?;
            Ok(rows
                .values()
                .filter(|r| {
                    r.destination_hash == destination_hash
                        && r.purpose == purpose
                        && is_active(r, now)
                })
                .max_by_key(|r| r.order_key())
                .cloned())
        })
    }

    fn supersede_older<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            let Some(kept) = rows.get(&keep).cloned() else {
                return Ok(Vec::new());
            };
            let newest = kept.order_key();
            let mut changed = Vec::new();
            for row in rows.values_mut() {
                if row.id != keep
                    && row.destination_hash == kept.destination_hash
                    && row.purpose == kept.purpose
                    && is_active(row, now)
                    && row.order_key() < newest
                {
                    row.expires_at = now;
                    changed.push(row.id);
                }
            }
            Ok(changed)
        })
    }

    fn raise_attempts<'a>(&'a self, id: Uuid, at_least: u16) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            match rows.get_mut(&id) {
                Some(row) if row.attempts < at_least.min(row.max_attempts) => {
                    row.attempts = at_least.min(row.max_attempts);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            let (count, hash, purpose) = match rows.get_mut(&id) {
                Some(row) if is_active(row, now) && row.attempts < row.max_attempts => {
                    row.attempts += 1;
                    (
                        row.attempts,
                        row.destination_hash.clone(),
                        row.purpose.clone(),
                    )
                }
                _ => return Ok(None),
            };
            // One budget for every open code of the destination and purpose (a resend whose
            // new code is not delivered yet leaves two): a guess spends it on all of them.
            for row in rows.values_mut() {
                if row.id != id
                    && row.destination_hash == hash
                    && row.purpose == purpose
                    && is_active(row, now)
                    && row.attempts < row.max_attempts
                {
                    row.attempts += 1;
                }
            }
            Ok(Some(count))
        })
    }

    fn consume<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            match rows.get_mut(&id) {
                Some(row) if is_active(row, now) => {
                    row.verified_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }
}
