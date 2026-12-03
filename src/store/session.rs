//! Session queries and ownership-scoped revocation over the token tables
//! (`sp_jwt_access_tokens` / `sp_jwt_refresh_tokens`), a sibling of [`TokenStore`](super::TokenStore).
//!
//! Ownership is part of every statement: a session is only ever read or revoked together with the
//! `(user_type, user_id)` pair stored on its rows, so there is no check-then-act window and a
//! session id on its own never reaches another subject's rows.

use uuid::Uuid;

use crate::error::{BoxFuture, SpJwtResult};

/// One active session, represented by its newest access row (PHP `activeSessionsForUser`).
/// Timestamps are unix seconds. No token, secret or hash is part of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub session_id: Uuid,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

pub trait SessionStore: Send + Sync {
    /// One entry per session of the subject that still has a usable refresh row
    /// (`revoked_at IS NULL AND expires_at > now`), represented by the access row of its newest
    /// usable refresh row. Ordered by `last_used_at` descending (none counts as oldest), then
    /// `created_at` descending, then session id; at most `limit` entries, the newest kept.
    fn active_sessions<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        now: i64,
        limit: usize,
    ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>>;

    /// Revokes the live access and refresh rows of `session_id` **only when the rows belong to
    /// the subject**, in one transaction. Returns how many rows were revoked: `0` for a session
    /// that is foreign, unknown or has nothing live left (the three cannot be told apart).
    fn revoke_owned_session<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        session_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Revokes every live row of the subject's sessions that carry `device_id` (optionally
    /// keeping one session) and returns the ids of the sessions that had live rows, ascending.
    /// Empty means nothing was live (the device may still be known: see
    /// [`device_known`](Self::device_known)).
    fn revoke_device_sessions<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        device_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>>;

    /// Whether any access row of the subject (revoked or expired included) has `device_id`.
    fn device_known<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        device_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Whether the subject has any access row at all.
    fn has_login_history<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Whether any access row of the subject has this `ip_address` **and** `user_agent`; `None`
    /// matches a stored `NULL` and nothing else.
    fn ip_ua_known<'a>(
        &'a self,
        subject_type: &'a str,
        subject_id: &'a str,
        ip: Option<&'a str>,
        user_agent: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;
}
