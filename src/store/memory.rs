use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};

use uuid::Uuid;

use super::TokenStore;
use super::records::{AccessTokenRecord, IssuedRows, RefreshTokenRecord, RotateOutcome};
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
