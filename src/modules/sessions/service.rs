//! [`SessionService`]: a thin policy layer over [`SessionStore`] and [`TokenService`].

use std::sync::Arc;

use uuid::Uuid;

use crate::clock::Clock;
use crate::contracts::JwtPrincipal;
use crate::error::SpJwtResult;
use crate::events::{EventSink, SpJwtEvent};
use crate::store::session::SessionStore;
use crate::token::TokenService;

/// How many sessions one `list` returns (PHP is unbounded).
pub const MAX_LISTED_SESSIONS: usize = 500;

/// Longest accepted `{deviceId}` path value.
const MAX_DEVICE_ID_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionView {
    pub id: Uuid,
    pub current: bool,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub ip_address: Option<String>,
    pub user_agent: Option<String>,
    pub last_used_at: Option<i64>,
    pub created_at: i64,
}

pub struct SessionService {
    store: Arc<dyn SessionStore>,
    tokens: Arc<TokenService>,
    clock: Arc<dyn Clock>,
    events: Arc<dyn EventSink>,
}

impl SessionService {
    pub fn new(
        store: Arc<dyn SessionStore>,
        tokens: Arc<TokenService>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
    ) -> Self {
        Self {
            store,
            tokens,
            clock,
            events,
        }
    }

    /// The principal's own sessions (at most [`MAX_LISTED_SESSIONS`], newest activity first).
    /// The subject always comes from the principal, never from a request value.
    pub async fn list(&self, p: &JwtPrincipal) -> SpJwtResult<Vec<SessionView>> {
        let rows = self
            .store
            .active_sessions(
                &p.subject_type,
                &p.subject_id,
                self.clock.now_unix(),
                MAX_LISTED_SESSIONS,
            )
            .await?;
        Ok(rows
            .into_iter()
            .map(|row| SessionView {
                current: row.session_id == p.session_id,
                id: row.session_id,
                device_id: row.device_id,
                device_name: row.device_name,
                ip_address: row.ip_address,
                user_agent: row.user_agent,
                last_used_at: row.last_used_at,
                created_at: row.created_at,
            })
            .collect())
    }

    /// Signs out every other session of the principal's subject (the current one stays) and
    /// emits `AllUserTokensRevoked`.
    pub async fn revoke_others(&self, p: &JwtPrincipal) -> SpJwtResult<()> {
        self.tokens
            .revoke_all_for_subject(&p.subject_type, &p.subject_id, Some(p.session_id))
            .await
    }

    /// Signs out one session. `false` (a `404`) when the id is malformed, unknown, foreign or has
    /// nothing live left: the store statement carries the owner, so these cannot be told apart.
    /// The current session may be revoked. Emits `SessionRevoked` on `true`.
    pub async fn revoke_session(&self, p: &JwtPrincipal, session_id: &str) -> SpJwtResult<bool> {
        let Some(id) = parse_session_id(session_id) else {
            return Ok(false);
        };
        let revoked = self
            .store
            .revoke_owned_session(&p.subject_type, &p.subject_id, id, self.clock.now_unix())
            .await?;
        if revoked == 0 {
            return Ok(false);
        }
        self.events
            .dispatch(SpJwtEvent::SessionRevoked { session_id: id });
        Ok(true)
    }

    /// Signs out every session of one device of the principal's subject (the current one
    /// included when it is on that device) and emits one `SessionRevoked` per session that had
    /// live rows. `false` (a `404`) when the id is invalid or the subject has no row for the
    /// device; `true` without events when everything was already revoked.
    pub async fn revoke_device(&self, p: &JwtPrincipal, device_id: &str) -> SpJwtResult<bool> {
        if !valid_device_id(device_id) {
            return Ok(false);
        }
        if !self
            .store
            .device_known(&p.subject_type, &p.subject_id, device_id)
            .await?
        {
            return Ok(false);
        }
        let revoked = self
            .store
            .revoke_device_sessions(
                &p.subject_type,
                &p.subject_id,
                device_id,
                None,
                self.clock.now_unix(),
            )
            .await?;
        for session_id in revoked {
            self.events
                .dispatch(SpJwtEvent::SessionRevoked { session_id });
        }
        Ok(true)
    }
}

/// A session id in canonical hyphenated form; anything else never reaches the store.
fn parse_session_id(text: &str) -> Option<Uuid> {
    if text.len() != 36 {
        return None;
    }
    Uuid::parse_str(text).ok()
}

/// A device id of 1 to 128 bytes without control characters.
fn valid_device_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_DEVICE_ID_BYTES && !id.chars().any(char::is_control)
}
