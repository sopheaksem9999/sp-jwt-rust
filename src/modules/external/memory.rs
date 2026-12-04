use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use super::identity::{valid_provider, valid_provider_user_id};
use super::{ExternalIdentityRecord, ExternalIdentityStore, LinkMode, UpsertOutcome};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

type Key = (String, String);

/// In-memory [`ExternalIdentityStore`] for tests and the harness; bounded by `max_rows` (a new
/// pair beyond it is a `Store` error, an existing one still updates). One mutex, never held
/// across an `.await`.
pub struct MemoryExternalIdentityStore {
    rows: Mutex<HashMap<Key, ExternalIdentityRecord>>,
    max_rows: usize,
}

impl Default for MemoryExternalIdentityStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryExternalIdentityStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryExternalIdentityStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryExternalIdentityStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            rows: Mutex::new(HashMap::new()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, HashMap<Key, ExternalIdentityRecord>>> {
        self.rows
            .lock()
            .map_err(|_| SpJwtError::Store("external identity store lock poisoned".into()))
    }
}

fn key(provider: &str, provider_user_id: &str) -> Key {
    (provider.to_owned(), provider_user_id.to_owned())
}

impl ExternalIdentityStore for MemoryExternalIdentityStore {
    fn upsert<'a>(
        &'a self,
        row: ExternalIdentityRecord,
        link: LinkMode,
    ) -> BoxFuture<'a, SpJwtResult<UpsertOutcome>> {
        Box::pin(async move {
            row.validate_for_storage(&link)?;
            let mut rows = self.lock()?;
            let k = key(&row.provider, &row.provider_user_id);
            let at_capacity = rows.len() >= self.max_rows;
            let Some(existing) = rows.get_mut(&k) else {
                if at_capacity {
                    return Err(SpJwtError::Store("external identity store is full".into()));
                }
                let mut created = row;
                (created.user_type, created.user_id) = match link {
                    LinkMode::Keep => (None, None),
                    LinkMode::LinkTo(t, i) => (Some(t), Some(i)),
                };
                rows.insert(k, created.clone());
                return Ok(UpsertOutcome::Created(created));
            };
            if let LinkMode::LinkTo(t, i) = &link
                && existing.user_id.is_some()
                && (existing.user_type.as_ref() != Some(t) || existing.user_id.as_ref() != Some(i))
            {
                return Ok(UpsertOutcome::ForbiddenAlreadyLinked);
            }
            let tokens = row.stored_provider_tokens().cloned();
            existing.email = row.email;
            existing.email_verified = row.email_verified;
            existing.name = row.name;
            existing.avatar = row.avatar;
            existing.raw_profile = row.raw_profile;
            existing.set_stored_provider_tokens(tokens);
            existing.last_resolved_at = row.last_resolved_at;
            if let LinkMode::LinkTo(t, i) = link {
                existing.user_type = Some(t);
                existing.user_id = Some(i);
            }
            Ok(UpsertOutcome::Updated(existing.clone()))
        })
    }

    fn find<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ExternalIdentityRecord>>> {
        Box::pin(async move {
            if !valid_provider(provider) || !valid_provider_user_id(provider_user_id) {
                return Ok(None);
            }
            Ok(self.lock()?.get(&key(provider, provider_user_id)).cloned())
        })
    }

    fn unlink<'a>(
        &'a self,
        provider: &'a str,
        provider_user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if !valid_provider(provider) || !valid_provider_user_id(provider_user_id) {
                return Ok(false);
            }
            let mut rows = self.lock()?;
            match rows.get_mut(&key(provider, provider_user_id)) {
                Some(row) => {
                    row.user_type = None;
                    row.user_id = None;
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }
}
