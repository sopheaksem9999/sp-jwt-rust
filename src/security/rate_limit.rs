//! [`RateLimitStore`]: the crate-wide fixed-window rate limiter store.
//!
//! One trait, no cache locks: the primitive is an **atomic multi-bucket reserve**, so a request
//! denied by one bucket consumes nothing from the others. `MemoryRateLimitStore` is bounded and
//! process-local; a deployment with several instances needs a shared implementation supplied by
//! the host (`SpJwtRustServiceProvider::with_rate_limit_store`), because a per-process limiter
//! multiplies every limit by the number of instances.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

/// One bucket a request counts against: at most `max` hits per `decay_secs` window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitSpec {
    pub key: String,
    pub max: u32,
    pub decay_secs: u64,
}

/// The hits a successful [`RateLimitStore::reserve`] took: `(key, decay_secs)` per bucket, so
/// they can be given back with [`RateLimitStore::release`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateReservation {
    pub keys: Vec<(String, u64)>,
}

pub trait RateLimitStore: Send + Sync {
    /// Atomic across all specs: when any bucket is at its maximum return `Err(retry_after_secs)`
    /// (the longest remaining wait among the full buckets, at least 1) and change nothing;
    /// otherwise count one hit in every bucket. A window starts at the first hit and is fixed
    /// (like Laravel's `RateLimiter`).
    fn reserve<'a>(
        &'a self,
        specs: &'a [LimitSpec],
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Result<RateReservation, u64>>>;

    /// Gives one hit back to every bucket of the reservation (never below zero).
    fn release<'a>(&'a self, r: &'a RateReservation, now: i64) -> BoxFuture<'a, SpJwtResult<()>>;

    /// A single bucket: [`reserve`](Self::reserve) of one spec that is never released. Used by
    /// verify, failed lookups, and by the device and OAuth device-code limits.
    /// `Err(retry_after_secs)` when the bucket is at its maximum.
    fn hit<'a>(
        &'a self,
        spec: &'a LimitSpec,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Result<(), u64>>>;
}

const DEFAULT_MAX_KEYS: usize = 100_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    count: u32,
    expires_at: i64,
}

/// In-memory [`RateLimitStore`]. One mutex (never held across an `.await`) makes a reserve one
/// critical section. Bounded: at `max_keys` it evicts expired buckets first, then the earliest
/// expiring ones. Eviction under a flood of distinct keys can forget a live bucket, which is the
/// price of bounded memory; a production deployment uses a shared store (and `sp-jwt:validate`
/// warns when it does not).
pub struct MemoryRateLimitStore {
    buckets: Mutex<HashMap<String, Bucket>>,
    max_keys: usize,
}

impl Default for MemoryRateLimitStore {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_KEYS)
    }
}

impl std::fmt::Debug for MemoryRateLimitStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryRateLimitStore")
            .field("max_keys", &self.max_keys)
            .finish_non_exhaustive()
    }
}

fn decay(secs: u64) -> i64 {
    i64::try_from(secs).unwrap_or(i64::MAX / 4)
}

impl MemoryRateLimitStore {
    pub fn new(max_keys: usize) -> Self {
        Self {
            buckets: Mutex::new(HashMap::new()),
            max_keys: max_keys.max(1),
        }
    }

    fn lock(&self) -> SpJwtResult<MutexGuard<'_, HashMap<String, Bucket>>> {
        self.buckets
            .lock()
            .map_err(|_| SpJwtError::Store("rate limit store lock poisoned".into()))
    }

    /// Number of buckets held (tests).
    pub fn len(&self) -> usize {
        self.lock().map(|b| b.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The bucket keys (tests).
    pub fn keys(&self) -> Vec<String> {
        self.lock()
            .map(|b| b.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Makes room for `needed` new buckets: expired ones go first, then the earliest-expiring
    /// tenth of what is left.
    fn make_room(buckets: &mut HashMap<String, Bucket>, max_keys: usize, needed: usize, now: i64) {
        if buckets.len() + needed <= max_keys {
            return;
        }
        buckets.retain(|_, b| b.expires_at > now);
        while buckets.len() + needed > max_keys && !buckets.is_empty() {
            let mut by_expiry: Vec<(i64, String)> = buckets
                .iter()
                .map(|(k, b)| (b.expires_at, k.clone()))
                .collect();
            by_expiry.sort_unstable();
            let drop = (buckets.len() / 10).max(1);
            for (_, key) in by_expiry.into_iter().take(drop) {
                buckets.remove(&key);
            }
        }
    }

    fn reserve_locked(
        &self,
        specs: &[LimitSpec],
        now: i64,
    ) -> SpJwtResult<Result<RateReservation, u64>> {
        let mut buckets = self.lock()?;
        let mut longest: Option<u64> = None;
        let mut fresh = 0usize;
        for spec in specs {
            match buckets.get(&spec.key) {
                Some(b) if b.expires_at > now => {
                    if b.count >= spec.max {
                        let wait = u64::try_from(b.expires_at.saturating_sub(now))
                            .unwrap_or(1)
                            .max(1);
                        longest = Some(longest.map_or(wait, |l| l.max(wait)));
                    }
                }
                _ => fresh += 1,
            }
        }
        if let Some(wait) = longest {
            return Ok(Err(wait));
        }
        Self::make_room(&mut buckets, self.max_keys, fresh, now);
        for spec in specs {
            let window_end = now.saturating_add(decay(spec.decay_secs));
            let entry = buckets.entry(spec.key.clone()).or_insert(Bucket {
                count: 0,
                expires_at: window_end,
            });
            if entry.expires_at <= now {
                *entry = Bucket {
                    count: 0,
                    expires_at: window_end,
                };
            }
            entry.count = entry.count.saturating_add(1);
        }
        Ok(Ok(RateReservation {
            keys: specs
                .iter()
                .map(|s| (s.key.clone(), s.decay_secs))
                .collect(),
        }))
    }
}

impl RateLimitStore for MemoryRateLimitStore {
    fn reserve<'a>(
        &'a self,
        specs: &'a [LimitSpec],
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Result<RateReservation, u64>>> {
        Box::pin(async move { self.reserve_locked(specs, now) })
    }

    fn release<'a>(&'a self, r: &'a RateReservation, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            let mut buckets = self.lock()?;
            for (key, _) in &r.keys {
                let remove = match buckets.get_mut(key) {
                    Some(b) if b.expires_at > now => {
                        b.count = b.count.saturating_sub(1);
                        b.count == 0
                    }
                    Some(_) => true,
                    None => false,
                };
                if remove {
                    buckets.remove(key);
                }
            }
            Ok(())
        })
    }

    fn hit<'a>(
        &'a self,
        spec: &'a LimitSpec,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Result<(), u64>>> {
        Box::pin(async move {
            Ok(self
                .reserve_locked(std::slice::from_ref(spec), now)?
                .map(|_| ()))
        })
    }
}
