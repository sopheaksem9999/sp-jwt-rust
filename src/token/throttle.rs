/// Decides when `last_used_at` is written (PHP `Support/LastUsedThrottle`).
#[derive(Debug, Clone, Copy)]
pub struct LastUsedThrottle;

impl LastUsedThrottle {
    /// Whether to write `last_used_at` now. An interval of 0 (or less) writes every time, as
    /// does a token never used; otherwise a write is due once `interval_minutes` have passed
    /// (exactly at the boundary too). A last use in the future (the clock moved backwards) is
    /// not due. Arithmetic saturates, so no input can overflow.
    pub fn due(last_used_at: Option<i64>, interval_minutes: i64, now: i64) -> bool {
        if interval_minutes <= 0 {
            return true;
        }
        match last_used_at {
            None => true,
            Some(last) => last <= now.saturating_sub(interval_minutes.saturating_mul(60)),
        }
    }
}
