use uuid::Uuid;

use super::{MfaChallengeRecord, MfaOtpRecord};
use crate::error::{BoxFuture, SpJwtResult};

/// Persistence of MFA challenges and OTP codes. Every state change that decides a race is one
/// conditional write whose affected-row count names the winner.
pub trait MfaStore: Send + Sync {
    fn insert_challenge<'a>(&'a self, c: MfaChallengeRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_challenge<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaChallengeRecord>>>;

    /// Conditional: `completed_at IS NULL AND expires_at > now`. `true` iff one row changed, so
    /// exactly one concurrent caller completes a challenge.
    fn complete_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Sets `expires_at = now` unless it is already at or before `now`.
    fn expire_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    fn insert_otp<'a>(&'a self, o: MfaOtpRecord) -> BoxFuture<'a, SpJwtResult<()>>;

    fn delete_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    fn find_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>>;

    /// The newest row of the challenge in any state (highest `resend_count`, then newest).
    fn latest_otp<'a>(
        &'a self,
        challenge_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>>;

    /// Sets `expires_at = now` on every unverified, unexpired row of the challenge and returns
    /// their ids.
    fn supersede_open_otps<'a>(
        &'a self,
        challenge_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>>;

    /// Reserve-then-compare: `attempts + 1` iff the row is unverified, unexpired and
    /// `attempts < max_attempts`; `Some(new count)` iff one row changed. Called before the
    /// code is compared, so no number of concurrent guesses can evaluate more than
    /// `max_attempts` comparisons.
    fn reserve_otp_attempt<'a>(
        &'a self,
        otp_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>>;

    /// Single use: `verified_at = now` iff the row is unverified and unexpired; `true` iff one
    /// row changed.
    fn consume_otp<'a>(&'a self, otp_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;
}
