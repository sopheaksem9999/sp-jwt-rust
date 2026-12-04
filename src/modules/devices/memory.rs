use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{DeviceRecord, DeviceStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;
const LIST_CAP: usize = 500;

#[derive(Debug, Clone, Copy)]
struct Link {
    revoked_at: Option<i64>,
}

#[derive(Default)]
struct State {
    devices: HashMap<String, DeviceRecord>,
    by_public: HashMap<Uuid, String>,
    links: HashMap<(String, String, String), Link>,
}

/// In-memory [`DeviceStore`] for tests and the harness; bounded by `max_rows` devices (more
/// is a `Store` error). One mutex, never held across an `.await`.
pub struct MemoryDeviceStore {
    state: Mutex<State>,
    max_rows: usize,
}

impl Default for MemoryDeviceStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryDeviceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryDeviceStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryDeviceStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| SpJwtError::Store("device store lock poisoned".into()))
    }
}

impl DeviceStore for MemoryDeviceStore {
    fn insert<'a>(&'a self, d: DeviceRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if state.devices.contains_key(&d.id) || state.by_public.contains_key(&d.public_id) {
                return Err(SpJwtError::Store("duplicate device".into()));
            }
            if state.devices.len() >= self.max_rows {
                return Err(SpJwtError::Store("device store is full".into()));
            }
            state.by_public.insert(d.public_id, d.id.clone());
            state.devices.insert(d.id.clone(), d);
            Ok(())
        })
    }

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        Box::pin(async move { Ok(self.lock()?.devices.get(id).cloned()) })
    }

    fn find_by_public_id<'a>(
        &'a self,
        public_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        Box::pin(async move {
            let state = self.lock()?;
            Ok(state
                .by_public
                .get(&public_id)
                .and_then(|id| state.devices.get(id))
                .cloned())
        })
    }

    fn touch<'a>(
        &'a self,
        id: &'a str,
        last_seen_at: i64,
        attested_at: Option<i64>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(d) = self.lock()?.devices.get_mut(id) {
                d.last_seen_at = Some(last_seen_at);
                if attested_at.is_some() {
                    d.attested_at = attested_at;
                }
            }
            Ok(())
        })
    }

    fn revoke<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            match state.devices.get_mut(id) {
                Some(d) if d.revoked_at.is_none() => {
                    d.revoked_at = Some(now);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn upsert_link<'a>(
        &'a self,
        device_id: &'a str,
        user_type: &'a str,
        user_id: &'a str,
        _now: i64,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if !state
                .devices
                .get(device_id)
                .is_some_and(|d| d.revoked_at.is_none())
            {
                return Err(SpJwtError::Unauthenticated);
            }
            state.links.insert(
                (
                    device_id.to_owned(),
                    user_type.to_owned(),
                    user_id.to_owned(),
                ),
                Link { revoked_at: None },
            );
            Ok(())
        })
    }

    fn revoke_links<'a>(
        &'a self,
        device_id: &'a str,
        user: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let mut changed = 0;
            for ((d, t, i), link) in &mut state.links {
                if d == device_id
                    && link.revoked_at.is_none()
                    && user.is_none_or(|(ut, ui)| ut == t && ui == i)
                {
                    link.revoked_at = Some(now);
                    changed += 1;
                }
            }
            Ok(changed)
        })
    }

    fn devices_for_user<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Vec<DeviceRecord>>> {
        Box::pin(async move {
            let state = self.lock()?;
            let mut out: Vec<DeviceRecord> = state
                .links
                .iter()
                .filter(|((_, t, i), link)| {
                    t == user_type && i == user_id && link.revoked_at.is_none()
                })
                .filter_map(|((d, _, _), _)| state.devices.get(d))
                .filter(|d| d.revoked_at.is_none())
                .cloned()
                .collect();
            out.sort_by(|a, b| {
                b.last_seen_at
                    .cmp(&a.last_seen_at)
                    .then(b.created_at.cmp(&a.created_at))
                    .then(a.id.cmp(&b.id))
            });
            out.truncate(LIST_CAP);
            Ok(out)
        })
    }

    fn prune_candidates<'a>(
        &'a self,
        cutoff: i64,
        limit: u32,
    ) -> BoxFuture<'a, SpJwtResult<Vec<String>>> {
        Box::pin(async move {
            let state = self.lock()?;
            let mut hits: Vec<&DeviceRecord> = state
                .devices
                .values()
                .filter(|d| {
                    d.last_seen_at.is_some_and(|s| s < cutoff)
                        || (d.last_seen_at.is_none() && d.created_at < cutoff)
                        || d.revoked_at.is_some_and(|r| r < cutoff)
                })
                .collect();
            hits.sort_by(|a, b| a.created_at.cmp(&b.created_at).then(a.id.cmp(&b.id)));
            Ok(hits
                .into_iter()
                .take(usize::try_from(limit).unwrap_or(usize::MAX))
                .map(|d| d.id.clone())
                .collect())
        })
    }

    fn delete<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let mut deleted = 0;
            for id in ids {
                if let Some(d) = state.devices.remove(id) {
                    state.by_public.remove(&d.public_id);
                    deleted += 1;
                }
                state.links.retain(|(device, _, _), _| device != id);
            }
            Ok(deleted)
        })
    }
}
