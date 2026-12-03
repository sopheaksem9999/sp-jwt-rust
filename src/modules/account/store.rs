use uuid::Uuid;

use super::{EmailVerificationRecord, PasswordResetRecord};
use crate::error::{BoxFuture, SpJwtResult};

/// Persistence of email-verification and password-reset tokens. Every state change that decides a
/// race is one conditional write whose affected-row count names the winner.
pub trait AccountTokenStore: Send + Sync {
    /// Inserts a verification row. A duplicate id is an error. Older pending verification rows
    /// of the subject stay valid (a resend must not kill the link already in the inbox).
    fn insert_email<'a>(&'a self, r: EmailVerificationRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_email<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<EmailVerificationRecord>>>;

    /// Single use: `verified_at = now` iff the row is unverified and `expires_at > now`; `true`
    /// iff one row changed, so exactly one concurrent caller consumes a token.
    fn consume_email<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Marks every unverified row of the subject verified (PHP parity: a revoked link is
    /// indistinguishable from a used one); returns how many rows changed.
    fn revoke_email_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    /// Removes a row (a failed delivery removes the token it just created). Idempotent.
    fn delete_email<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Inserts a reset row and, in the same step, marks used every other unused row of the
    /// subject that is **older** than it (by `(created_at, id)`): a new reset kills the pending
    /// ones, and racing creates can never kill each other's newer row. A duplicate id is an
    /// error.
    fn insert_reset<'a>(&'a self, r: PasswordResetRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_reset<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<PasswordResetRecord>>>;

    /// Reserve-then-compare: `attempts + 1` iff the row is unused, unexpired and
    /// `attempts < max_attempts`; `true` iff one row changed. Called before the secret is
    /// compared, so no number of concurrent guesses can evaluate more than `max_attempts`
    /// comparisons. The lock is the counter itself: there is no second write that could be lost.
    fn reserve_reset_attempt<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Gives one reserved attempt back (a correct secret on a non-consuming check); never below
    /// zero.
    fn release_reset_attempt<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Single use: `used_at = now` iff the row is unused and unexpired, and, when it wins, every
    /// other unused row of the same subject is marked used in the same step. `true` iff this
    /// caller won.
    fn consume_reset<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Marks every unused row of the subject used; returns how many rows changed.
    fn revoke_reset_for_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>>;

    fn delete_reset<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;
}
