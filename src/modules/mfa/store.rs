use uuid::Uuid;

use super::{MfaChallengeRecord, MfaOtpRecord, TotpFactorRecord, TotpRecoveryRecord};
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

    /// Sets `expires_at = now` on every other unverified, unexpired row of `keep`'s challenge
    /// that is older than `keep` (by `resend_count`, then `created_at`, then the store's
    /// tie-break, the same order as [`MfaStore::latest_otp`]) and returns their ids. A row newer
    /// than `keep` is never touched, so racing resends cannot expire each other's code: the
    /// newest row always stays open.
    fn supersede_older_otps<'a>(
        &'a self,
        keep: Uuid,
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

/// The outcome of reserving a TOTP attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpReservation {
    /// The factor is locked (or gone, or already at the attempt cap): no code is compared.
    Locked,
    /// An attempt was reserved; `count` is the factor's failure counter including this one.
    Reserved { count: u16 },
    /// The last allowed attempt was reserved and, in the same write, the factor was locked until
    /// `until` with the counter reset. The comparison still happens (a right code succeeds and
    /// then releases that lock with [`TotpStore::release_lock`]).
    Exhausted { until: i64 },
}

/// Persistence of TOTP factors and recovery codes. Like [`MfaStore`], every race is decided
/// by a conditional write.
pub trait TotpStore: Send + Sync {
    fn find_factor<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<TotpFactorRecord>>>;

    /// Atomically deletes the user's unconfirmed factor(s) and inserts `f` (which must be
    /// unconfirmed). `false` when the user has a confirmed factor (the unique
    /// `(user_type, user_id)` index is the backstop).
    fn replace_unconfirmed_factor<'a>(
        &'a self,
        f: TotpFactorRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// `confirmed_at = now, last_used_step = step, failed_attempts = 0, locked_until = NULL`
    /// where `confirmed_at IS NULL`; `true` iff one row changed.
    fn confirm_factor<'a>(
        &'a self,
        id: Uuid,
        step: i64,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// Deletes the factor and its recovery codes (explicitly, not through the foreign key).
    fn delete_factor<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    /// `failed_attempts + 1` where `failed_attempts < max_attempts` and the factor is not
    /// locked at `now`, in one conditional write before any comparison. The write that reaches
    /// `max_attempts` also sets `locked_until = now + lockout_secs` and resets the counter to 0,
    /// so there is no window in which the cap is reached but the lock is not recorded.
    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
        max_attempts: u16,
        lockout_secs: i64,
    ) -> BoxFuture<'a, SpJwtResult<TotpReservation>>;

    /// `locked_until = NULL` where `locked_until = until`: gives back the lock taken by the
    /// caller's own [`TotpReservation::Exhausted`] when its code turned out right. A lock set by
    /// anyone else is left alone.
    fn release_lock<'a>(&'a self, id: Uuid, until: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// `last_used_step = step` where `last_used_step IS NULL OR last_used_step < step`, and
    /// resets `failed_attempts` (never `locked_until`); `true` iff one row changed (so a
    /// replayed or raced step loses).
    fn accept_step<'a>(&'a self, id: Uuid, step: i64) -> BoxFuture<'a, SpJwtResult<bool>>;

    /// `failed_attempts = 0` (after a recovery code succeeded).
    fn reset_failures<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Transaction: delete the factor's recovery codes, insert `rows`.
    fn replace_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
        rows: Vec<TotpRecoveryRecord>,
    ) -> BoxFuture<'a, SpJwtResult<()>>;

    /// Recovery codes with `used_at IS NULL`.
    fn open_recovery_codes<'a>(
        &'a self,
        factor_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Vec<TotpRecoveryRecord>>>;

    /// `used_at = now` where `used_at IS NULL`; `true` iff one row changed.
    fn consume_recovery_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>>;
}
