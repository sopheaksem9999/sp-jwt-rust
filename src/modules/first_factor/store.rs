use uuid::Uuid;

use super::FirstFactorOtpRecord;
use crate::error::{BoxFuture, SpJwtResult};

/// Persistence of first-factor OTP codes. Every state change that decides a race is one
/// conditional write whose affected-row count names the winner.
pub trait FirstFactorOtpStore: Send + Sync {
    /// Inserts a row. A duplicate id is an error.
    fn insert<'a>(&'a self, r: FirstFactorOtpRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Deletes the row (a failed delivery removes the code it just created). Idempotent.
    fn delete<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>>;

    /// The newest row of the destination and purpose that is unverified and unexpired
    /// (`expires_at > now`), ordered by `(created_at, id)`.
    fn latest_active<'a>(
        &'a self,
        destination_hash: &'a str,
        purpose: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>>;

    /// Sets `expires_at = now` on every other unverified, unexpired row of `keep`'s destination
    /// and purpose that is older than `keep` (by `(created_at, id)`, the order of
    /// [`FirstFactorOtpStore::latest_active`]) and returns their ids. A row newer than `keep` is
    /// never touched, so racing resends cannot expire each other's code: exactly one row, the
    /// newest, stays open.
    fn supersede_older<'a>(&'a self, keep: Uuid, now: i64)
    -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>>;

    /// `attempts = at_least` where `attempts < at_least` (never lowers, never above
    /// `max_attempts`): carries the guesses spent on a superseded code over to its successor.
    /// `true` iff the row changed.
    fn raise_attempts<'a>(&'a self, id: Uuid, at_least: u16) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Reserve-then-compare: `attempts + 1` iff the row is unverified, unexpired and
    /// `attempts < max_attempts`; `Some(new count)` iff one row changed. Called before the code
    /// is compared, so no number of concurrent guesses can evaluate more than `max_attempts`
    /// comparisons. The lock is the counter itself: there is no second write that could be lost.
    /// The guess is spent on the one shared budget: every other open code of the same
    /// destination and purpose (a resend whose new code is not yet delivered) is incremented in
    /// the same atomic step, so old and new codes together allow at most `max_attempts` guesses.
    fn reserve_attempt<'a>(&'a self, id: Uuid, now: i64)
    -> BoxFuture<'a, SpJwtResult<Option<u16>>>;

    /// Single use: `verified_at = now` iff the row is unverified and unexpired; `true` iff one
    /// row changed, so exactly one concurrent caller consumes a code.
    fn consume<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;
}
