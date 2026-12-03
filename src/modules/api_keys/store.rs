use uuid::Uuid;

use super::ApiKeyRecord;
use crate::error::{BoxFuture, SpJwtResult};

/// What inserting a key row did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyInsertOutcome {
    Inserted,
    /// The unique `public_id` is taken: the caller draws a new one.
    DuplicatePublicId,
}

/// What a rotation did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeyRotateOutcome {
    /// The old key was revoked and the new row inserted, in one step.
    Rotated,
    /// The old key is unknown, not the given owner's, revoked or expired: nothing changed.
    Unavailable,
    /// The new row's public id is taken: nothing changed, the caller draws a new one.
    DuplicatePublicId,
}

/// Persistence of API keys. Every race is decided by one conditional write whose affected-row
/// count names the winner.
pub trait ApiKeyStore: Send + Sync {
    fn insert<'a>(&'a self, r: ApiKeyRecord) -> BoxFuture<'a, SpJwtResult<ApiKeyInsertOutcome>>;

    /// The row of an exact public id (indexed, unique).
    fn find_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>>;

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>>;

    /// Sets `last_used_at`; an unknown id is a no-op.
    fn touch_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// `revoked_at = now WHERE id = ? [AND owner_type = ? AND owner_id = ?] AND revoked_at IS
    /// NULL`; `true` iff one row changed (the ownership predicate is part of the statement).
    fn revoke<'a>(
        &'a self,
        id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Revokes every live key of the owner; returns how many rows changed.
    fn revoke_for_owner<'a>(
        &'a self,
        owner_type: &'a str,
        owner_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// One transaction: conditionally revoke the old key (`id = ? [AND owner...] AND revoked_at
    /// IS NULL AND (expires_at IS NULL OR expires_at > now)`; one row changed wins), then insert
    /// `new_row`. Concurrent rotations of one key produce exactly one new row.
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
        new_row: ApiKeyRecord,
    ) -> BoxFuture<'a, SpJwtResult<ApiKeyRotateOutcome>>;
}
