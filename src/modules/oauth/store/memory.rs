//! [`MemoryOAuthStore`]: the OAuth stores in memory, behind one mutex that is never held across an
//! `.await`. Bounded per table. For tests and `SP_JWT_STORE=memory` (refused in production by
//! `sp-jwt:validate` unless acknowledged).

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::{OAuthClientStore, OAuthGrantStore, OAuthTokenStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::modules::oauth::records::{
    DeviceCodePatch, DeviceStatus, OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord,
    OAuthConsentRecord, OAuthDeviceCodeRecord, OAuthRefreshRecord, PruneCounts,
};

const DEFAULT_MAX_ROWS: usize = 100_000;

#[derive(Default)]
struct Inner {
    clients: HashMap<Uuid, OAuthClientRecord>,
    access: HashMap<Uuid, OAuthAccessRecord>,
    access_public: HashMap<String, Uuid>,
    refresh: HashMap<Uuid, OAuthRefreshRecord>,
    refresh_public: HashMap<String, Uuid>,
    codes: HashMap<Uuid, OAuthCodeRecord>,
    consents: HashMap<Uuid, OAuthConsentRecord>,
    devices: HashMap<Uuid, OAuthDeviceCodeRecord>,
    device_public: HashMap<String, Uuid>,
}

pub struct MemoryOAuthStore {
    inner: Mutex<Inner>,
    max_rows: usize,
    /// Tests: token lookups fail while set.
    failing: AtomicBool,
}

impl Default for MemoryOAuthStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryOAuthStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryOAuthStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

fn full() -> SpJwtError {
    SpJwtError::Store("oauth memory store is full".into())
}

impl MemoryOAuthStore {
    /// `max_rows` per table; an insert beyond it is a store error.
    pub fn new(max_rows: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            max_rows: max_rows.max(1),
            failing: AtomicBool::new(false),
        }
    }

    /// Tests only: make token lookups fail (a store outage).
    #[cfg(feature = "testing")]
    #[doc(hidden)]
    pub fn set_failing_for_tests(&self, failing: bool) {
        self.failing.store(failing, Ordering::SeqCst);
    }

    fn check_up(&self) -> SpJwtResult<()> {
        if self.failing.load(Ordering::SeqCst) {
            return Err(SpJwtError::Store("oauth memory store is down".into()));
        }
        Ok(())
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, Inner>> {
        self.inner
            .lock()
            .map_err(|_| SpJwtError::Store("oauth memory store lock poisoned".into()))
    }

    /// Row counts `(access, refresh)` (tests).
    pub fn token_counts(&self) -> (usize, usize) {
        self.lock()
            .map(|i| (i.access.len(), i.refresh.len()))
            .unwrap_or_default()
    }
}

fn revoke_row(slot: &mut Option<i64>, now: i64) -> bool {
    if slot.is_some() {
        return false;
    }
    *slot = Some(now);
    true
}

impl Inner {
    fn can_insert_pair(&self, max: usize, access: usize, refresh: usize) -> SpJwtResult<()> {
        if self.access.len() + access > max || self.refresh.len() + refresh > max {
            return Err(full());
        }
        Ok(())
    }

    fn put_access(&mut self, r: OAuthAccessRecord) {
        self.access_public.insert(r.public_id.clone(), r.id);
        self.access.insert(r.id, r);
    }

    fn put_refresh(&mut self, r: OAuthRefreshRecord) {
        self.refresh_public.insert(r.public_id.clone(), r.id);
        self.refresh.insert(r.id, r);
    }
}

impl OAuthClientStore for MemoryOAuthStore {
    fn insert<'a>(&'a self, record: OAuthClientRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if inner.clients.len() >= self.max_rows || inner.clients.contains_key(&record.id) {
                return Err(full());
            }
            inner.clients.insert(record.id, record);
            Ok(())
        })
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthClientRecord>>> {
        Box::pin(async move { Ok(self.lock()?.clients.get(&id).cloned()) })
    }

    fn update_secret<'a>(
        &'a self,
        id: Uuid,
        secret_hash: String,
        hash_key_id: String,
        secret_preview: String,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            match inner
                .clients
                .get_mut(&id)
                .filter(|c| c.revoked_at.is_none())
            {
                Some(client) => {
                    client.confidential = true;
                    client.secret_hash = Some(secret_hash);
                    client.hash_key_id = Some(hash_key_id);
                    client.secret_preview = Some(secret_preview);
                    Ok(true)
                }
                None => Ok(false),
            }
        })
    }

    fn revoke<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            Ok(inner
                .clients
                .get_mut(&id)
                .is_some_and(|c| revoke_row(&mut c.revoked_at, now)))
        })
    }
}

impl OAuthTokenStore for MemoryOAuthStore {
    fn insert_access<'a>(&'a self, record: OAuthAccessRecord) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if inner.access_public.contains_key(&record.public_id) {
                return Ok(false);
            }
            inner.can_insert_pair(self.max_rows, 1, 0)?;
            inner.put_access(record);
            Ok(true)
        })
    }

    fn insert_pair<'a>(
        &'a self,
        access: OAuthAccessRecord,
        refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if inner.access_public.contains_key(&access.public_id)
                || inner.refresh_public.contains_key(&refresh.public_id)
            {
                return Ok(false);
            }
            inner.can_insert_pair(self.max_rows, 1, 1)?;
            inner.put_access(access);
            inner.put_refresh(refresh);
            Ok(true)
        })
    }

    fn find_access_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthAccessRecord>>> {
        Box::pin(async move {
            self.check_up()?;
            let inner = self.lock()?;
            Ok(inner
                .access_public
                .get(public_id)
                .and_then(|id| inner.access.get(id))
                .cloned())
        })
    }

    fn find_refresh_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthRefreshRecord>>> {
        Box::pin(async move {
            self.check_up()?;
            let inner = self.lock()?;
            Ok(inner
                .refresh_public
                .get(public_id)
                .and_then(|id| inner.refresh.get(id))
                .cloned())
        })
    }

    fn touch_access_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(row) = self.lock()?.access.get_mut(&id) {
                row.last_used_at = Some(now);
            }
            Ok(())
        })
    }

    fn rotate_refresh<'a>(
        &'a self,
        old_refresh_id: Uuid,
        now: i64,
        next_access: OAuthAccessRecord,
        next_refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            // Check everything that can fail before changing anything: the loser inserts
            // nothing and a full table leaves the old row usable.
            let Some(old) = inner.refresh.get(&old_refresh_id) else {
                return Ok(false);
            };
            if old.revoked_at.is_some() {
                return Ok(false);
            }
            if inner.access_public.contains_key(&next_access.public_id)
                || inner.refresh_public.contains_key(&next_refresh.public_id)
            {
                return Err(SpJwtError::Store("oauth public id collision".into()));
            }
            inner.can_insert_pair(self.max_rows, 1, 1)?;
            let access_id = old.access_token_id;
            if let Some(old) = inner.refresh.get_mut(&old_refresh_id) {
                old.revoked_at = Some(now);
                old.replaced_by_id = Some(next_refresh.id);
            }
            if let Some(access) = inner.access.get_mut(&access_id) {
                revoke_row(&mut access.revoked_at, now);
            }
            inner.put_access(next_access);
            inner.put_refresh(next_refresh);
            Ok(true)
        })
    }

    fn revoke_access<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .access
                .get_mut(&id)
                .is_some_and(|r| revoke_row(&mut r.revoked_at, now)))
        })
    }

    fn revoke_refresh<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .refresh
                .get_mut(&id)
                .is_some_and(|r| revoke_row(&mut r.revoked_at, now)))
        })
    }

    fn revoke_family<'a>(&'a self, family_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            let mut changed = 0;
            for row in inner.access.values_mut() {
                if row.family_id == Some(family_id) && revoke_row(&mut row.revoked_at, now) {
                    changed += 1;
                }
            }
            for row in inner.refresh.values_mut() {
                if row.family_id == Some(family_id) && revoke_row(&mut row.revoked_at, now) {
                    changed += 1;
                }
            }
            Ok(changed)
        })
    }

    fn prune<'a>(
        &'a self,
        expired_before: i64,
        revoked_before: i64,
        _chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            let stale = |expires: i64, revoked: Option<i64>| {
                expires < expired_before || revoked.is_some_and(|r| r < revoked_before)
            };
            let refresh: Vec<Uuid> = inner
                .refresh
                .values()
                .filter(|r| stale(r.expires_at, r.revoked_at))
                .map(|r| r.id)
                .collect();
            let access: Vec<Uuid> = inner
                .access
                .values()
                .filter(|r| stale(r.expires_at, r.revoked_at))
                .map(|r| r.id)
                .collect();
            let counts = PruneCounts {
                refresh: refresh.len() as u64,
                access: access.len() as u64,
                ..PruneCounts::default()
            };
            if !dry_run {
                for id in refresh {
                    if let Some(row) = inner.refresh.remove(&id) {
                        inner.refresh_public.remove(&row.public_id);
                    }
                }
                for id in access {
                    if let Some(row) = inner.access.remove(&id) {
                        inner.access_public.remove(&row.public_id);
                    }
                }
            }
            Ok(counts)
        })
    }
}

impl OAuthGrantStore for MemoryOAuthStore {
    fn insert_code<'a>(&'a self, record: OAuthCodeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if inner.codes.len() >= self.max_rows || inner.codes.contains_key(&record.id) {
                return Err(full());
            }
            inner.codes.insert(record.id, record);
            Ok(())
        })
    }

    fn find_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthCodeRecord>>> {
        Box::pin(async move { Ok(self.lock()?.codes.get(&id).cloned()) })
    }

    fn consume_code<'a>(
        &'a self,
        id: Uuid,
        family_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            match inner.codes.get_mut(&id) {
                Some(code) if code.revoked_at.is_none() => {
                    code.revoked_at = Some(now);
                    code.family_id = Some(family_id);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn burn_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .codes
                .get_mut(&id)
                .is_some_and(|c| revoke_row(&mut c.revoked_at, now)))
        })
    }

    fn taint_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            match inner.codes.get_mut(&id) {
                Some(code) if code.revoked_at.is_some() && code.family_id.is_some() => {
                    code.family_id = None;
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn untaint_code<'a>(&'a self, id: Uuid, family_id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            match inner.codes.get_mut(&id) {
                Some(code) if code.revoked_at.is_some() && code.family_id.is_none() => {
                    code.family_id = Some(family_id);
                    Ok(true)
                }
                _ => Ok(false),
            }
        })
    }

    fn upsert_consent<'a>(
        &'a self,
        record: OAuthConsentRecord,
    ) -> BoxFuture<'a, SpJwtResult<OAuthConsentRecord>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if let Some(existing) = inner.consents.values_mut().find(|c| {
                c.client_id == record.client_id
                    && c.user_type == record.user_type
                    && c.user_id == record.user_id
            }) {
                existing.scopes = record.scopes;
                existing.revoked_at = None;
                return Ok(existing.clone());
            }
            if inner.consents.len() >= self.max_rows {
                return Err(full());
            }
            inner.consents.insert(record.id, record.clone());
            Ok(record)
        })
    }

    fn find_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthConsentRecord>>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .consents
                .values()
                .find(|c| {
                    c.client_id == client_id && c.user_type == user_type && c.user_id == user_id
                })
                .cloned())
        })
    }

    fn revoke_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .consents
                .values_mut()
                .find(|c| {
                    c.client_id == client_id && c.user_type == user_type && c.user_id == user_id
                })
                .is_some_and(|c| revoke_row(&mut c.revoked_at, now)))
        })
    }

    fn prune<'a>(
        &'a self,
        expired_before: i64,
        _chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            let stale: Vec<Uuid> = inner
                .codes
                .values()
                .filter(|c| c.expires_at < expired_before)
                .map(|c| c.id)
                .collect();
            let stale_devices: Vec<Uuid> = inner
                .devices
                .values()
                .filter(|d| d.expires_at < expired_before)
                .map(|d| d.id)
                .collect();
            let counts = PruneCounts {
                codes: stale.len() as u64,
                device_codes: stale_devices.len() as u64,
                ..PruneCounts::default()
            };
            if !dry_run {
                for id in stale {
                    inner.codes.remove(&id);
                }
                for id in stale_devices {
                    if let Some(row) = inner.devices.remove(&id) {
                        inner.device_public.remove(&row.device_public_id);
                    }
                }
            }
            Ok(counts)
        })
    }

    fn insert_device_code<'a>(
        &'a self,
        record: OAuthDeviceCodeRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            let mut inner = self.lock()?;
            if inner.device_public.contains_key(&record.device_public_id) {
                return Ok(false);
            }
            if inner.devices.len() >= self.max_rows || inner.devices.contains_key(&record.id) {
                return Err(full());
            }
            inner
                .device_public
                .insert(record.device_public_id.clone(), record.id);
            inner.devices.insert(record.id, record);
            Ok(true)
        })
    }

    fn find_device_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        Box::pin(async move {
            let inner = self.lock()?;
            Ok(inner
                .device_public
                .get(public_id)
                .and_then(|id| inner.devices.get(id))
                .cloned())
        })
    }

    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        user_code_hash: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        Box::pin(async move {
            let inner = self.lock()?;
            let mut matches = inner.devices.values().filter(|d| {
                d.user_code_hash == user_code_hash
                    && d.status == DeviceStatus::Pending
                    && d.consumed_at.is_none()
                    && d.expires_at > now
            });
            let first = matches.next().cloned();
            Ok(if matches.next().is_some() {
                None
            } else {
                first
            })
        })
    }

    fn count_pending_for_client<'a>(
        &'a self,
        client_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            Ok(self
                .lock()?
                .devices
                .values()
                .filter(|d| {
                    d.client_id == client_id
                        && d.status == DeviceStatus::Pending
                        && d.consumed_at.is_none()
                        && d.expires_at > now
                })
                .count() as u64)
        })
    }

    fn cas_device_code<'a>(
        &'a self,
        before: &'a OAuthDeviceCodeRecord,
        after: DeviceCodePatch,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if before.consumed_at.is_some() {
                return Ok(false);
            }
            let mut inner = self.lock()?;
            let Some(row) = inner.devices.get_mut(&before.id) else {
                return Ok(false);
            };
            if row.consumed_at.is_some()
                || row.status != before.status
                || row.interval_seconds != before.interval_seconds
                || row.last_polled_at != before.last_polled_at
            {
                return Ok(false);
            }
            if let Some(status) = after.status {
                row.status = status;
            }
            if let Some((user_type, user_id)) = after.user {
                row.user_type = Some(user_type);
                row.user_id = Some(user_id);
            }
            if let Some(scopes) = after.scopes {
                row.scopes = scopes;
            }
            if let Some(interval) = after.interval_seconds {
                row.interval_seconds = interval;
            }
            if let Some(at) = after.last_polled_at {
                row.last_polled_at = Some(at);
            }
            if let Some(at) = after.consumed_at {
                row.consumed_at = Some(at);
            }
            Ok(true)
        })
    }
}
