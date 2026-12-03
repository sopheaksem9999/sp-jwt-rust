use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{ApiKeyInsertOutcome, ApiKeyRecord, ApiKeyRotateOutcome, ApiKeyStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

/// In-memory [`ApiKeyStore`] for tests and the harness. One mutex, never held across an
/// `.await`, makes every conditional write one critical section. Bounded: an insert into a full
/// store first evicts keys that are revoked or expired and is refused only when every key is
/// still live. Refused in production by `sp-jwt:validate` unless acknowledged.
pub struct MemoryApiKeyStore {
    rows: Mutex<HashMap<Uuid, ApiKeyRecord>>,
    max_rows: usize,
}

impl Default for MemoryApiKeyStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryApiKeyStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryApiKeyStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryApiKeyStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, HashMap<Uuid, ApiKeyRecord>>> {
        self.rows
            .lock()
            .map_err(|_| SpJwtError::Store("api key store lock poisoned".into()))
    }

    /// Number of stored keys (tests).
    pub fn len(&self) -> usize {
        self.lock().map(|rows| rows.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn insert_locked(
        &self,
        rows: &mut HashMap<Uuid, ApiKeyRecord>,
        r: ApiKeyRecord,
    ) -> SpJwtResult<ApiKeyInsertOutcome> {
        if rows.contains_key(&r.id) {
            return Err(SpJwtError::Store("duplicate api key id".into()));
        }
        if rows.values().any(|row| row.public_id == r.public_id) {
            return Ok(ApiKeyInsertOutcome::DuplicatePublicId);
        }
        if rows.len() >= self.max_rows {
            let now = r.created_at;
            rows.retain(|_, row| row.live_at(now));
            if rows.len() >= self.max_rows {
                return Err(SpJwtError::Store("api key store is full".into()));
            }
        }
        rows.insert(r.id, r);
        Ok(ApiKeyInsertOutcome::Inserted)
    }
}

fn owned(row: &ApiKeyRecord, owner: Option<(&str, &str)>) -> bool {
    owner.is_none_or(|(kind, id)| row.owner_type == kind && row.owner_id == id)
}

impl ApiKeyStore for MemoryApiKeyStore {
    fn insert<'a>(&'a self, r: ApiKeyRecord) -> BoxFuture<'a, SpJwtResult<ApiKeyInsertOutcome>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            self.insert_locked(&mut rows, r)
        })
    }

    fn find_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .values()
                .find(|row| row.public_id == public_id)
                .cloned())
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        Box::pin(async move { Ok(self.lock()?.get(&id).cloned()) })
    }

    fn touch_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(row) = self.lock()?.get_mut(&id) {
                row.last_used_at = Some(now);
            }
            Ok(())
        })
    }

    fn revoke<'a>(
        &'a self,
        id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            match rows.get_mut(&id) {
                Some(row) if row.revoked_at.is_none() && owned(row, owner) => {
                    row.revoked_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn revoke_for_owner<'a>(
        &'a self,
        owner_type: &'a str,
        owner_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            let mut changed = 0;
            for row in rows.values_mut() {
                if row.owner_type == owner_type
                    && row.owner_id == owner_id
                    && row.revoked_at.is_none()
                {
                    row.revoked_at = Some(now);
                    changed += 1;
                }
            }
            Ok(changed)
        })
    }

    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
        new_row: ApiKeyRecord,
    ) -> BoxFuture<'a, SpJwtResult<ApiKeyRotateOutcome>> {
        Box::pin(async move {
            let mut rows = self.lock()?;
            let usable = rows
                .get(&old_id)
                .is_some_and(|row| row.live_at(now) && owned(row, owner));
            if !usable {
                return Ok(ApiKeyRotateOutcome::Unavailable);
            }
            if rows.values().any(|row| row.public_id == new_row.public_id) {
                return Ok(ApiKeyRotateOutcome::DuplicatePublicId);
            }
            // The old key is revoked before the new row goes in; a full store refuses the
            // insert and the revoke is undone, so a failed rotation changes nothing.
            if let Some(old) = rows.get_mut(&old_id) {
                old.revoked_at = Some(now);
            }
            match self.insert_locked(&mut rows, new_row) {
                Ok(ApiKeyInsertOutcome::Inserted) => Ok(ApiKeyRotateOutcome::Rotated),
                Ok(ApiKeyInsertOutcome::DuplicatePublicId) => {
                    undo_revoke(&mut rows, old_id);
                    Ok(ApiKeyRotateOutcome::DuplicatePublicId)
                }
                Err(error) => {
                    undo_revoke(&mut rows, old_id);
                    Err(error)
                }
            }
        })
    }
}

fn undo_revoke(rows: &mut HashMap<Uuid, ApiKeyRecord>, id: Uuid) {
    if let Some(old) = rows.get_mut(&id) {
        old.revoked_at = None;
    }
}
