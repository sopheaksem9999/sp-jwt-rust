//! Storage traits of the OAuth server. One `MemoryOAuthStore` and one `SqlOAuthStore` implement
//! all three; the contract tests in `tests/oauth_common` run the same bodies on both.
//!
//! Every "winner" decision is one conditional update (`revoked_at IS NULL`), never a read
//! followed by a write.

mod memory;
mod sql;

pub use memory::MemoryOAuthStore;
pub use sql::{OAuthSql, SqlOAuthStore};

use std::sync::Arc;

use uuid::Uuid;

use super::records::{
    DeviceCodePatch, OAuthAccessRecord, OAuthClientRecord, OAuthCodeRecord, OAuthConsentRecord,
    OAuthDeviceCodeRecord, OAuthRefreshRecord, PruneCounts,
};
use crate::error::{BoxFuture, SpJwtResult};

pub trait OAuthClientStore: Send + Sync {
    fn insert<'a>(&'a self, record: OAuthClientRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    /// The client in any state (revoked included).
    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthClientRecord>>>;

    /// Replaces the secret of an **active** client and makes it confidential. `false` when the
    /// client is unknown or revoked.
    fn update_secret<'a>(
        &'a self,
        id: Uuid,
        secret_hash: String,
        hash_key_id: String,
        secret_preview: String,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// `true` for the one call that revoked it.
    fn revoke<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;
}

pub trait OAuthTokenStore: Send + Sync {
    /// `false` when the public id is already taken (nothing is stored).
    fn insert_access<'a>(&'a self, record: OAuthAccessRecord) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Both rows or neither. `false` when either public id is already taken.
    fn insert_pair<'a>(
        &'a self,
        access: OAuthAccessRecord,
        refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Exact match on the public id.
    fn find_access_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthAccessRecord>>>;

    fn find_refresh_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthRefreshRecord>>>;

    fn touch_access_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Winner test: marks `old` revoked with `replaced_by_id = next_refresh.id` (only if it is
    /// still unrevoked), revokes the access row `old` points at, inserts the next pair, all in
    /// one transaction. `false` = lost the race (nothing inserted).
    fn rotate_refresh<'a>(
        &'a self,
        old_refresh_id: Uuid,
        now: i64,
        next_access: OAuthAccessRecord,
        next_refresh: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// `true` for the call that revoked it.
    fn revoke_access<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    fn revoke_refresh<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Revokes every unrevoked access and refresh row of the family; the count of rows changed.
    /// Rows a concurrent rotation inserts for the family are covered (the SQL store locks the
    /// family's live refresh rows first).
    fn revoke_family<'a>(&'a self, family_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Deletes rows expired before `expired_before` or revoked before `revoked_before`, refresh
    /// rows first, `chunk` rows per statement; `dry_run` only counts.
    fn prune<'a>(
        &'a self,
        expired_before: i64,
        revoked_before: i64,
        chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>>;
}

pub trait OAuthGrantStore: Send + Sync {
    fn insert_code<'a>(&'a self, record: OAuthCodeRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthCodeRecord>>>;

    /// Conditional update `revoked_at IS NULL`: `true` for exactly one caller, which also sets
    /// `family_id` and `revoked_at`.
    fn consume_code<'a>(
        &'a self,
        id: Uuid,
        family_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Burns an unconsumed code (`revoked_at` set, no family). No effect on a consumed one.
    fn burn_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Replay marker: clears the `family_id` of a **consumed** code. The code stays revoked; a
    /// grant that issued tokens under the family sees the family gone and revokes what it issued.
    fn taint_code<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Undoes [`taint_code`](Self::taint_code) after a replay's family revoke failed: sets
    /// `family_id` back on a consumed code whose family was cleared, so the retry that follows
    /// the `server_error` finds the family and revokes it. `true` when a row changed.
    fn untaint_code<'a>(&'a self, id: Uuid, family_id: Uuid) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// One row per `(client, user_type, user_id)`; an upsert replaces the scopes and clears a
    /// revocation.
    fn upsert_consent<'a>(
        &'a self,
        record: OAuthConsentRecord,
    ) -> BoxFuture<'a, SpJwtResult<OAuthConsentRecord>>;

    fn find_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthConsentRecord>>>;

    /// `true` for the call that revoked it.
    fn revoke_consent<'a>(
        &'a self,
        client_id: Uuid,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Deletes auth codes and device codes expired before `expired_before`; `dry_run` only
    /// counts.
    fn prune<'a>(
        &'a self,
        expired_before: i64,
        chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>>;

    /// `false` (nothing stored) when the public id is already taken.
    fn insert_device_code<'a>(
        &'a self,
        record: OAuthDeviceCodeRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Exact match on the public id, any state.
    fn find_device_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>>;

    /// The one pending, unconsumed, unexpired (`expires_at > now`) row with this user-code hash.
    /// `None` when there is none **or more than one**: an ambiguous code matches nothing.
    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        user_code_hash: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>>;

    /// Pending, unconsumed, unexpired rows of the client.
    fn count_pending_for_client<'a>(
        &'a self,
        client_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Compare-and-set: applies `after` only if the stored row still has `before`'s id, status,
    /// interval and `last_polled_at` and is unconsumed. `true` for exactly one caller; a
    /// `before` that is already consumed never wins. One conditional update, never read-write.
    fn cas_device_code<'a>(
        &'a self,
        before: &'a OAuthDeviceCodeRecord,
        after: DeviceCodePatch,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;
}

/// The three stores of one backend, as the provider binds them.
#[derive(Clone)]
pub struct OAuthStores {
    pub clients: Arc<dyn OAuthClientStore>,
    pub tokens: Arc<dyn OAuthTokenStore>,
    pub grants: Arc<dyn OAuthGrantStore>,
}

impl OAuthStores {
    /// One object implementing all three traits (the memory and SQL stores do).
    pub fn from_single<S>(store: Arc<S>) -> Self
    where
        S: OAuthClientStore + OAuthTokenStore + OAuthGrantStore + 'static,
    {
        Self {
            clients: store.clone(),
            tokens: store.clone(),
            grants: store,
        }
    }
}

impl std::fmt::Debug for OAuthStores {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthStores").finish_non_exhaustive()
    }
}
