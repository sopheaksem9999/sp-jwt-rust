use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::records::{AccessTokenRecord, IssuedRows, RefreshTokenRecord, RotateOutcome};
use super::{PruneParams, PruneReport, TokenStore};
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

const DEFAULT_MAX_ROWS: usize = 100_000;

#[derive(Default)]
struct State {
    access: HashMap<Uuid, AccessTokenRecord>,
    refresh: HashMap<Uuid, RefreshTokenRecord>,
    /// session -> (access ids, refresh ids): revoke is O(session).
    sessions: HashMap<Uuid, (Vec<Uuid>, Vec<Uuid>)>,
    /// (user_type, user_id) -> sessions.
    subjects: HashMap<(String, String), HashSet<Uuid>>,
}

impl State {
    fn rows(&self) -> usize {
        self.access.len() + self.refresh.len()
    }

    fn check_pair(&self, rows: &IssuedRows, max_rows: usize) -> SpJwtResult<()> {
        let (a, r) = (&rows.access, &rows.refresh);
        if r.access_token_id != a.id
            || r.session_id != a.session_id
            || r.user_type != a.user_type
            || r.user_id != a.user_id
        {
            return Err(SpJwtError::Store("inconsistent token rows".into()));
        }
        if self.access.contains_key(&a.id) || self.refresh.contains_key(&r.id) {
            return Err(SpJwtError::Store("duplicate token id".into()));
        }
        if self.rows() + 2 > max_rows {
            return Err(SpJwtError::Store("token store is full".into()));
        }
        Ok(())
    }

    fn insert(&mut self, rows: IssuedRows) {
        let IssuedRows { access, refresh } = rows;
        let entry = self.sessions.entry(access.session_id).or_default();
        entry.0.push(access.id);
        entry.1.push(refresh.id);
        self.subjects
            .entry((access.user_type.clone(), access.user_id.clone()))
            .or_default()
            .insert(access.session_id);
        self.access.insert(access.id, access);
        self.refresh.insert(refresh.id, refresh);
    }

    /// Removes one refresh row and keeps the session and subject indexes consistent.
    fn drop_refresh(&mut self, id: Uuid) {
        let Some(row) = self.refresh.remove(&id) else {
            return;
        };
        if let Some((_, refresh_ids)) = self.sessions.get_mut(&row.session_id) {
            refresh_ids.retain(|r| *r != id);
        }
        self.forget_session_if_empty(row.session_id, row.user_type, row.user_id);
    }

    /// Removes one access row and, as the foreign key does, the refresh rows that point to it.
    fn drop_access(&mut self, id: Uuid) {
        let children: Vec<Uuid> = self
            .refresh
            .values()
            .filter(|r| r.access_token_id == id)
            .map(|r| r.id)
            .collect();
        for child in children {
            self.drop_refresh(child);
        }
        let Some(row) = self.access.remove(&id) else {
            return;
        };
        if let Some((access_ids, _)) = self.sessions.get_mut(&row.session_id) {
            access_ids.retain(|a| *a != id);
        }
        self.forget_session_if_empty(row.session_id, row.user_type, row.user_id);
    }

    fn forget_session_if_empty(&mut self, session: Uuid, user_type: String, user_id: String) {
        let empty = self
            .sessions
            .get(&session)
            .is_some_and(|(a, r)| a.is_empty() && r.is_empty());
        if !empty {
            return;
        }
        self.sessions.remove(&session);
        let key = (user_type, user_id);
        if let Some(set) = self.subjects.get_mut(&key) {
            set.remove(&session);
            if set.is_empty() {
                self.subjects.remove(&key);
            }
        }
    }

    /// Revokes the live rows of a session that belong to the subject (when given).
    fn revoke_session_rows(
        &mut self,
        session: Uuid,
        subject: Option<(&str, &str)>,
        now: i64,
    ) -> u64 {
        let Some((access_ids, refresh_ids)) = self.sessions.get(&session).cloned() else {
            return 0;
        };
        let mut changed = 0;
        let matches = |t: &str, i: &str| subject.is_none_or(|(st, si)| st == t && si == i);
        for id in access_ids {
            if let Some(row) = self.access.get_mut(&id)
                && row.revoked_at.is_none()
                && matches(&row.user_type, &row.user_id)
            {
                row.revoked_at = Some(now);
                changed += 1;
            }
        }
        for id in refresh_ids {
            if let Some(row) = self.refresh.get_mut(&id)
                && row.revoked_at.is_none()
                && matches(&row.user_type, &row.user_id)
            {
                row.revoked_at = Some(now);
                changed += 1;
            }
        }
        changed
    }
}

/// In-memory [`TokenStore`] for tests and the contract harness. It never prunes: revoked and
/// expired rows stay (bounded only by `max_rows`, after which inserts and rotations fail), so it
/// is not for long-running production use. `rotate` checks that `next` has the same session and
/// subject as the old row; `check_pair` checks `next` is internally consistent. Bounded (`max_rows` counts
/// access and refresh rows together) and refused in production by `sp-jwt:validate` and
/// `boot()` unless acknowledged. One mutex, never held across an `.await`, makes `rotate`
/// trivially single-flight.
pub struct MemoryTokenStore {
    state: Mutex<State>,
    max_rows: usize,
}

impl Default for MemoryTokenStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_ROWS)
    }
}

impl std::fmt::Debug for MemoryTokenStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryTokenStore")
            .field("max_rows", &self.max_rows)
            .finish_non_exhaustive()
    }
}

impl MemoryTokenStore {
    pub fn new(max_rows: usize) -> Self {
        Self {
            state: Mutex::new(State::default()),
            max_rows,
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, State>> {
        self.state
            .lock()
            .map_err(|_| SpJwtError::Store("token store lock poisoned".into()))
    }
}

impl TokenStore for MemoryTokenStore {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            state.check_pair(&rows, self.max_rows)?;
            state.insert(rows);
            Ok(())
        })
    }

    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        Box::pin(async move { Ok(self.lock()?.access.get(&id).cloned()) })
    }

    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        Box::pin(async move { Ok(self.lock()?.refresh.get(&id).cloned()) })
    }

    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let Some(old) = state.refresh.get(&old_id) else {
                return Ok(RotateOutcome::Missing);
            };
            if old.revoked_at.is_some() {
                return Ok(RotateOutcome::Reused { row: old.clone() });
            }
            // The caller builds `next` for the same session and subject; refuse otherwise so a
            // service bug cannot move a rotation into another user's or session's rows.
            if next.access.session_id != old.session_id
                || next.access.user_type != old.user_type
                || next.access.user_id != old.user_id
            {
                return Err(SpJwtError::Store("rotation target mismatch".into()));
            }
            let access_id = old.access_token_id;
            // Validate before mutating so a refused insert changes nothing.
            state.check_pair(&next, self.max_rows)?;
            let next_refresh_id = next.refresh.id;
            let old_refresh = match state.refresh.get_mut(&old_id) {
                Some(row) => {
                    row.revoked_at = Some(now);
                    row.replaced_by_id = Some(next_refresh_id);
                    row.clone()
                }
                None => return Ok(RotateOutcome::Missing),
            };
            if let Some(access) = state.access.get_mut(&access_id)
                && access.revoked_at.is_none()
            {
                access.revoked_at = Some(now);
            }
            state.insert(next);
            Ok(RotateOutcome::Rotated { old_refresh })
        })
    }

    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if let Some(row) = self.lock()?.access.get_mut(&access_id) {
                row.last_used_at = Some(now);
            }
            Ok(())
        })
    }

    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move { Ok(self.lock()?.revoke_session_rows(session_id, None, now)) })
    }

    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let sessions: Vec<Uuid> = state
                .subjects
                .get(&(user_type.to_owned(), user_id.to_owned()))
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            let mut changed = 0;
            for session in sessions {
                if Some(session) == except_session {
                    continue;
                }
                changed += state.revoke_session_rows(session, Some((user_type, user_id)), now);
            }
            Ok(changed)
        })
    }

    fn revoke_device<'a>(
        &'a self,
        device_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let mut sessions: Vec<Uuid> = state
                .access
                .values()
                .filter(|row| {
                    row.device_id.as_deref() == Some(device_id)
                        || (row.user_type == "device" && row.user_id == device_id)
                })
                .map(|row| row.session_id)
                .collect();
            sessions.sort_unstable();
            sessions.dedup();
            let mut revoked = Vec::new();
            for session in sessions {
                if state.revoke_session_rows(session, None, now) > 0 {
                    revoked.push(session);
                }
            }
            Ok(revoked)
        })
    }

    fn prune_expired<'a>(&'a self, params: PruneParams) -> BoxFuture<'a, SpJwtResult<PruneReport>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let stale = |expires: i64, revoked: Option<i64>| {
                expires < params.expired_before
                    || revoked.is_some_and(|at| at < params.revoked_before)
            };
            let chunk = params.chunk as usize;
            let mut refresh: Vec<(i64, Uuid)> = state
                .refresh
                .values()
                .filter(|r| stale(r.expires_at, r.revoked_at))
                .map(|r| (r.expires_at, r.id))
                .collect();
            refresh.sort_unstable();
            if !params.dry_run {
                refresh.truncate(chunk);
                for (_, id) in &refresh {
                    state.drop_refresh(*id);
                }
            }
            // A real run deletes an access row only when no refresh row points at it any more
            // (nothing is cascaded unseen); a dry run counts the rows that will qualify once
            // the stale refresh rows are gone: those without a refresh row that is not stale.
            let protected: HashSet<Uuid> = if params.dry_run {
                state
                    .refresh
                    .values()
                    .filter(|r| !stale(r.expires_at, r.revoked_at))
                    .map(|r| r.access_token_id)
                    .collect()
            } else {
                state.refresh.values().map(|r| r.access_token_id).collect()
            };
            let mut access: Vec<(i64, Uuid)> = state
                .access
                .values()
                .filter(|a| stale(a.expires_at, a.revoked_at) && !protected.contains(&a.id))
                .map(|a| (a.expires_at, a.id))
                .collect();
            access.sort_unstable();
            if !params.dry_run {
                access.truncate(chunk);
                for (_, id) in &access {
                    state.drop_access(*id);
                }
            }
            Ok(PruneReport {
                refresh: refresh.len() as u64,
                access: access.len() as u64,
            })
        })
    }

    fn delete_for_subjects<'a>(
        &'a self,
        user_type: &'a str,
        user_ids: &'a [String],
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            let mut deleted = 0u64;
            for user_id in user_ids {
                let key = (user_type.to_owned(), user_id.clone());
                let Some(sessions) = state.subjects.remove(&key) else {
                    continue;
                };
                for session in sessions {
                    let Some((access_ids, refresh_ids)) = state.sessions.get(&session).cloned()
                    else {
                        continue;
                    };
                    let mine = |t: &str, i: &str| t == user_type && i == user_id;
                    for id in &refresh_ids {
                        if state
                            .refresh
                            .get(id)
                            .is_some_and(|r| mine(&r.user_type, &r.user_id))
                        {
                            state.refresh.remove(id);
                            deleted += 1;
                        }
                    }
                    for id in &access_ids {
                        if state
                            .access
                            .get(id)
                            .is_some_and(|a| mine(&a.user_type, &a.user_id))
                        {
                            state.access.remove(id);
                            deleted += 1;
                        }
                    }
                    let (a, r) = (access_ids, refresh_ids);
                    let remaining_a: Vec<Uuid> = a
                        .into_iter()
                        .filter(|i| state.access.contains_key(i))
                        .collect();
                    let remaining_r: Vec<Uuid> = r
                        .into_iter()
                        .filter(|i| state.refresh.contains_key(i))
                        .collect();
                    if remaining_a.is_empty() && remaining_r.is_empty() {
                        state.sessions.remove(&session);
                    } else {
                        state.sessions.insert(session, (remaining_a, remaining_r));
                    }
                }
            }
            Ok(deleted)
        })
    }

    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut state = self.lock()?;
            if let Some(row) = state.access.get_mut(&access_id)
                && row.revoked_at.is_none()
            {
                row.revoked_at = Some(now);
            }
            for row in state.refresh.values_mut() {
                if row.access_token_id == access_id && row.revoked_at.is_none() {
                    row.revoked_at = Some(now);
                }
            }
            Ok(())
        })
    }
}

#[cfg(feature = "sessions")]
mod sessions {
    use std::cmp::Reverse;

    use uuid::Uuid;

    use super::{MemoryTokenStore, State};
    use crate::error::{BoxFuture, SpJwtResult};
    use crate::store::session::{SessionRow, SessionStore};

    impl State {
        /// The session ids of a subject, ascending (a stable order for results).
        fn subject_sessions(&self, subject_type: &str, subject_id: &str) -> Vec<Uuid> {
            let mut ids: Vec<Uuid> = self
                .subjects
                .get(&(subject_type.to_owned(), subject_id.to_owned()))
                .map(|s| s.iter().copied().collect())
                .unwrap_or_default();
            ids.sort_unstable();
            ids
        }

        /// Access rows of the subject's sessions.
        fn subject_access<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
        ) -> impl Iterator<Item = &'a crate::store::AccessTokenRecord> {
            self.subject_sessions(subject_type, subject_id)
                .into_iter()
                .filter_map(|session| self.sessions.get(&session))
                .flat_map(|(access_ids, _)| access_ids.iter())
                .filter_map(|id| self.access.get(id))
                .filter(move |row| row.user_type == subject_type && row.user_id == subject_id)
        }

        /// Whether the session has a live access or refresh row of the subject.
        fn has_live_rows(&self, session: Uuid, subject: (&str, &str)) -> bool {
            let Some((access_ids, refresh_ids)) = self.sessions.get(&session) else {
                return false;
            };
            let mine = |t: &str, i: &str| t == subject.0 && i == subject.1;
            access_ids
                .iter()
                .filter_map(|id| self.access.get(id))
                .any(|r| r.revoked_at.is_none() && mine(&r.user_type, &r.user_id))
                || refresh_ids
                    .iter()
                    .filter_map(|id| self.refresh.get(id))
                    .any(|r| r.revoked_at.is_none() && mine(&r.user_type, &r.user_id))
        }
    }

    impl SessionStore for MemoryTokenStore {
        fn active_sessions<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
            now: i64,
            limit: usize,
        ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>> {
            Box::pin(async move {
                let state = self.lock()?;
                let mut rows = Vec::new();
                for session in state.subject_sessions(subject_type, subject_id) {
                    let Some((_, refresh_ids)) = state.sessions.get(&session) else {
                        continue;
                    };
                    // the newest usable refresh row of the session (created_at, then id)
                    let newest = refresh_ids
                        .iter()
                        .filter_map(|id| state.refresh.get(id))
                        .filter(|r| {
                            r.user_type == subject_type
                                && r.user_id == subject_id
                                && r.revoked_at.is_none()
                                && r.expires_at > now
                        })
                        .max_by_key(|r| (r.created_at, r.id));
                    let Some(access) = newest
                        .and_then(|r| state.access.get(&r.access_token_id))
                        .filter(|a| a.user_type == subject_type && a.user_id == subject_id)
                    else {
                        continue;
                    };
                    rows.push(SessionRow {
                        session_id: session,
                        device_id: access.device_id.clone(),
                        device_name: access.device_name.clone(),
                        ip_address: access.ip_address.clone(),
                        user_agent: access.user_agent.clone(),
                        last_used_at: access.last_used_at,
                        created_at: access.created_at,
                    });
                }
                rows.sort_by_key(|r| {
                    (
                        Reverse(r.last_used_at.unwrap_or(0)),
                        Reverse(r.created_at),
                        r.session_id,
                    )
                });
                rows.truncate(limit);
                Ok(rows)
            })
        }

        fn revoke_owned_session<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
            session_id: Uuid,
            now: i64,
        ) -> BoxFuture<'a, SpJwtResult<u64>> {
            Box::pin(async move {
                // One critical section: both row kinds change together, and only rows that
                // carry the subject are touched.
                Ok(self.lock()?.revoke_session_rows(
                    session_id,
                    Some((subject_type, subject_id)),
                    now,
                ))
            })
        }

        fn revoke_device_sessions<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
            device_id: &'a str,
            except_session: Option<Uuid>,
            now: i64,
        ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
            Box::pin(async move {
                let mut state = self.lock()?;
                let mut on_device: Vec<Uuid> = state
                    .subject_access(subject_type, subject_id)
                    .filter(|row| row.device_id.as_deref() == Some(device_id))
                    .map(|row| row.session_id)
                    .filter(|session| Some(*session) != except_session)
                    .collect();
                on_device.sort_unstable();
                on_device.dedup();
                let mut revoked = Vec::new();
                for session in on_device {
                    let live = state.has_live_rows(session, (subject_type, subject_id));
                    state.revoke_session_rows(session, Some((subject_type, subject_id)), now);
                    if live {
                        revoked.push(session);
                    }
                }
                Ok(revoked)
            })
        }

        fn device_known<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
            device_id: &'a str,
        ) -> BoxFuture<'a, SpJwtResult<bool>> {
            Box::pin(async move {
                let state = self.lock()?;
                Ok(state
                    .subject_access(subject_type, subject_id)
                    .any(|row| row.device_id.as_deref() == Some(device_id)))
            })
        }

        fn has_login_history<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
        ) -> BoxFuture<'a, SpJwtResult<bool>> {
            Box::pin(async move {
                let state = self.lock()?;
                Ok(state
                    .subject_access(subject_type, subject_id)
                    .next()
                    .is_some())
            })
        }

        fn ip_ua_known<'a>(
            &'a self,
            subject_type: &'a str,
            subject_id: &'a str,
            ip: Option<&'a str>,
            user_agent: Option<&'a str>,
        ) -> BoxFuture<'a, SpJwtResult<bool>> {
            Box::pin(async move {
                let state = self.lock()?;
                Ok(state.subject_access(subject_type, subject_id).any(|row| {
                    row.ip_address.as_deref() == ip && row.user_agent.as_deref() == user_agent
                }))
            })
        }
    }
}
