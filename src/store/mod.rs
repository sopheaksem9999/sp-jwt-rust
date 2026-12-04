//! Storage abstraction. Persistence goes through object-safe traits so tokens work against
//! [`MemoryTokenStore`] (tests, harness) and a SQL store (SPAPI-40) alike. Later epics add
//! their own store traits (`SessionStore`, `DeviceStore`, ...) next to this one.

mod memory;
mod records;
#[cfg(feature = "sessions")]
pub mod session;
pub mod sql;

pub use memory::MemoryTokenStore;
pub use records::{AccessTokenRecord, IssuedRows, RefreshTokenRecord, RotateOutcome};
pub use sql::{Dialect, SqlTokenStore};

use uuid::Uuid;

use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

/// The error text of a store that does not implement [`TokenStore::prune_expired`].
pub(crate) const PRUNE_UNSUPPORTED: &str = "prune is not implemented by this store";

/// What one [`TokenStore::prune_expired`] call may delete. A row is stale when its `expires_at`
/// is before `expired_before`, or it is revoked and `revoked_at` is before `revoked_before`
/// (unix seconds, from the caller's clock).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PruneParams {
    pub expired_before: i64,
    pub revoked_before: i64,
    /// At most this many refresh rows and this many access rows per call (1..=10000 is what the
    /// console accepts); ignored by a dry run, which counts everything.
    pub chunk: u32,
    /// Count only: nothing is deleted.
    pub dry_run: bool,
}

/// Rows deleted (or, for a dry run, that would be deleted) by one prune call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PruneReport {
    pub refresh: u64,
    pub access: u64,
}

/// Access and refresh token rows (PHP `sp_jwt_access_tokens` / `sp_jwt_refresh_tokens`).
/// Timestamps are unix seconds supplied by the caller's `Clock`; revoked rows are kept.
pub trait TokenStore: Send + Sync {
    /// Inserts both rows (they must reference each other and share session and subject).
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_access<'a>(&'a self, id: Uuid)
    -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>>;

    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>>;

    /// Atomic single-flight rotation: if refresh row `old_id` is not revoked, revoke it and its
    /// access row (`revoked_at = now`, `replaced_by_id = next.refresh.id`) and insert `next`;
    /// if it is already revoked answer `Reused`, if it does not exist `Missing`. Exactly one
    /// concurrent caller gets `Rotated`. Nothing changes when the insert is refused.
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>>;

    /// Sets `last_used_at`; an unknown id is a no-op.
    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Revokes every live access and refresh row of the session; returns how many rows changed.
    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Revokes every live row of one subject (`user_type` + `user_id`), optionally keeping one
    /// session; returns how many rows changed. Other subjects (including the same id under
    /// another type) are untouched.
    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Revokes one access row and its live refresh rows; an unknown id is a no-op.
    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Revokes every live row of every session that has an access row whose `device_id` is
    /// `device_id` (any subject) or that belongs to the subject `("device", device_id)`, and
    /// returns the ids of the sessions that had live rows, once each. Identifiers compare
    /// exactly. A store that does not implement it answers an error, never a silent no-op: a
    /// revoke that does nothing is a security hole.
    fn revoke_device<'a>(
        &'a self,
        _device_id: &'a str,
        _now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async { Err(SpJwtError::Store("unsupported".into())) })
    }

    /// One retention batch: deletes up to `chunk` stale refresh rows first, then up to `chunk`
    /// stale access rows that have no refresh row left that is not itself stale (so a live
    /// refresh token, and a refresh row inside its retention window, keep their access row);
    /// a dry run only counts. The default is an error, **not** a silent no-op: a prune that
    /// reports success while deleting nothing is a lie, so a store that cannot prune says so and
    /// `sp-jwt:prune` refuses.
    fn prune_expired<'a>(
        &'a self,
        _params: PruneParams,
    ) -> BoxFuture<'a, SpJwtResult<PruneReport>> {
        Box::pin(async {
            Err(SpJwtError::Store(
                "prune is not implemented by this store".into(),
            ))
        })
    }

    /// Hard-deletes the refresh rows, then the access rows, of the given subjects of one type;
    /// returns how many rows were deleted. Same default as [`revoke_device`](Self::revoke_device).
    fn delete_for_subjects<'a>(
        &'a self,
        _user_type: &'a str,
        _user_ids: &'a [String],
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        Box::pin(async { Err(SpJwtError::Store("unsupported".into())) })
    }
}
