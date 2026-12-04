use uuid::Uuid;

use super::DeviceRecord;
use crate::error::{BoxFuture, SpJwtResult};

/// Devices and their user links (`sp_jwt_devices` / `sp_jwt_device_users`). Timestamps are unix
/// seconds from the caller's `Clock`. Identifiers (`user_type`, `user_id`) compare exactly.
pub trait DeviceStore: Send + Sync {
    /// Inserts a device; a taken `public_id` or `id` is an error.
    fn insert<'a>(&'a self, d: DeviceRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>>;

    fn find_by_public_id<'a>(
        &'a self,
        public_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>>;

    /// Sets `last_seen_at`; `attested_at` is written only when `Some`.
    fn touch<'a>(
        &'a self,
        id: &'a str,
        last_seen_at: i64,
        attested_at: Option<i64>,
    ) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Marks the device revoked; `true` only for the call that did it (one conditional update).
    fn revoke<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Creates the `(device, user_type, user_id)` link or refreshes it (`last_authenticated_at =
    /// now`, `revoked_at` cleared); one row per triple. A revoked or unknown device is
    /// `Unauthenticated`: a link is never added to a revoked device.
    fn upsert_link<'a>(
        &'a self,
        device_id: &'a str,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Marks live links revoked (all of the device's, or one user's); returns how many changed.
    fn revoke_links<'a>(
        &'a self,
        device_id: &'a str,
        user: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Non-revoked devices with a non-revoked link to the user, newest `last_seen_at` first
    /// (never seen last), at most 500.
    fn devices_for_user<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Vec<DeviceRecord>>>;

    /// Ids of devices last seen before `cutoff`, never seen and created before it, or revoked
    /// before it; oldest first, at most `limit`.
    fn prune_candidates<'a>(
        &'a self,
        cutoff: i64,
        limit: u32,
    ) -> BoxFuture<'a, SpJwtResult<Vec<String>>>;

    /// Deletes the devices and their links; returns how many devices were deleted.
    fn delete<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, SpJwtResult<u64>>;
}
