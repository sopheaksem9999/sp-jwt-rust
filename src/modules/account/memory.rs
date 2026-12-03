use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{AccountTokenStore, EmailVerificationRecord, PasswordResetRecord};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

#[derive(Default)]
struct Tables {
    email: HashMap<Uuid, EmailVerificationRecord>,
    reset: HashMap<Uuid, PasswordResetRecord>,
}

/// In-memory [`AccountTokenStore`] for tests and the harness. One mutex, never held across an
/// `.await`, makes every conditional write one critical section. Bounded: an insert into a full
/// table first evicts rows that are expired or spent (as of the new row's `created_at`) and is
/// refused only when every row is still live. Refused in production by `sp-jwt:validate` unless
/// acknowledged.
pub struct MemoryAccountTokenStore {
    tables: Mutex<Tables>,
    max_rows: usize,
}

impl Default for MemoryAccountTokenStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryAccountTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryAccountTokenStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryAccountTokenStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            tables: Mutex::new(Tables::default()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, Tables>> {
        self.tables
            .lock()
            .map_err(|_| SpJwtError::Store("account token store lock poisoned".into()))
    }

    /// Number of stored rows of both kinds (tests).
    pub fn len(&self) -> usize {
        self.lock()
            .map(|t| t.email.len() + t.reset.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Tests only: inserts a reset row **without** marking the subject's other rows used, to
    /// build the state two racing creates can leave behind (two live rows of one subject).
    #[cfg(any(test, feature = "testing"))]
    #[doc(hidden)]
    pub fn insert_reset_keeping_others(&self, r: PasswordResetRecord) -> SpJwtResult<()> {
        self.lock()?.reset.insert(r.id, r);
        Ok(())
    }
}

fn email_live(r: &EmailVerificationRecord, now: i64) -> bool {
    r.verified_at.is_none() && r.expires_at > now
}

fn reset_live(r: &PasswordResetRecord, now: i64) -> bool {
    r.used_at.is_none() && r.expires_at > now
}

impl AccountTokenStore for MemoryAccountTokenStore {
    fn insert_email<'a>(&'a self, r: EmailVerificationRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            if t.email.contains_key(&r.id) {
                return Err(SpJwtError::Store("duplicate verification token id".into()));
            }
            if t.email.len() >= self.max_rows {
                let now = r.created_at;
                t.email.retain(|_, row| email_live(row, now));
                if t.email.len() >= self.max_rows {
                    return Err(SpJwtError::Store("account token store is full".into()));
                }
            }
            t.email.insert(r.id, r);
            Ok(())
        })
    }

    fn find_email<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<EmailVerificationRecord>>> {
        Box::pin(async move { Ok(self.lock()?.email.get(&id).cloned()) })
    }

    fn consume_email<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            match t.email.get_mut(&id) {
                Some(row) if email_live(row, now) => {
                    row.verified_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn revoke_email_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            let mut changed = 0;
            for row in t.email.values_mut() {
                if row.user_type == user_type && row.user_id == user_id && row.verified_at.is_none()
                {
                    row.verified_at = Some(now);
                    changed += 1;
                }
            }
            Ok(changed)
        })
    }

    fn delete_email<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.lock()?.email.remove(&id);
            Ok(())
        })
    }

    fn insert_reset<'a>(&'a self, r: PasswordResetRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            if t.reset.contains_key(&r.id) {
                return Err(SpJwtError::Store("duplicate reset token id".into()));
            }
            if t.reset.len() >= self.max_rows {
                let now = r.created_at;
                t.reset.retain(|_, row| reset_live(row, now));
                if t.reset.len() >= self.max_rows {
                    return Err(SpJwtError::Store("account token store is full".into()));
                }
            }
            for row in t.reset.values_mut() {
                if row.user_type == r.user_type && row.user_id == r.user_id && row.used_at.is_none()
                {
                    row.used_at = Some(r.created_at);
                }
            }
            t.reset.insert(r.id, r);
            Ok(())
        })
    }

    fn find_reset<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<PasswordResetRecord>>> {
        Box::pin(async move { Ok(self.lock()?.reset.get(&id).cloned()) })
    }

    fn reserve_reset_attempt<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            match t.reset.get_mut(&id) {
                Some(row) if reset_live(row, now) && row.attempts < row.max_attempts => {
                    row.attempts += 1;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn release_reset_attempt<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(row) = self.lock()?.reset.get_mut(&id) {
                row.attempts = row.attempts.saturating_sub(1);
            }
            Ok(())
        })
    }

    fn consume_reset<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            let (user_type, user_id) = match t.reset.get_mut(&id) {
                Some(row) if reset_live(row, now) => {
                    row.used_at = Some(now);
                    (row.user_type.clone(), row.user_id.clone())
                }
                _ => return Ok(false),
            };
            for row in t.reset.values_mut() {
                if row.user_type == user_type && row.user_id == user_id && row.used_at.is_none() {
                    row.used_at = Some(now);
                }
            }
            Ok(true)
        })
    }

    fn revoke_reset_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut t = self.lock()?;
            let mut changed = 0;
            for row in t.reset.values_mut() {
                if row.user_type == user_type && row.user_id == user_id && row.used_at.is_none() {
                    row.used_at = Some(now);
                    changed += 1;
                }
            }
            Ok(changed)
        })
    }

    fn delete_reset<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.lock()?.reset.remove(&id);
            Ok(())
        })
    }
}
