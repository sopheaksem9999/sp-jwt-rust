//! One rate-limit bucket per client address, shared by `POST /devices` and `/devices/token`
//! (PHP `Limit::perMinute(rate_limit_per_minute)->by(ip)`), over the crate-wide
//! [`RateLimitStore`]. No limiter type of its own.

use std::net::IpAddr;
use std::sync::Arc;

use crate::clock::Clock;
use crate::error::{SpJwtError, SpJwtResult};
use crate::security::{LimitSpec, RateLimitStore};

const WINDOW_SECS: u64 = 60;

pub struct DeviceRateLimit {
    store: Arc<dyn RateLimitStore>,
    per_minute: u32,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DeviceRateLimit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRateLimit")
            .field("per_minute", &self.per_minute)
            .finish_non_exhaustive()
    }
}

/// The bucket text of an address: IPv4 as is, IPv6 as its /64 prefix (rotating the low 64 bits
/// must not mint new buckets); no address shares one fixed bucket.
fn bucket(ip: Option<IpAddr>) -> String {
    match ip {
        None => "unknown".to_owned(),
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => {
                let s = v6.segments();
                format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
            }
        },
    }
}

impl DeviceRateLimit {
    pub fn new(store: Arc<dyn RateLimitStore>, per_minute: i64, clock: Arc<dyn Clock>) -> Self {
        Self {
            store,
            per_minute: u32::try_from(per_minute.max(1)).unwrap_or(u32::MAX),
            clock,
        }
    }

    /// Counts one request. `RateLimited` when the bucket is full; a store error is an error
    /// (the request is not waved through).
    pub async fn check(&self, ip: Option<IpAddr>) -> SpJwtResult<()> {
        let spec = LimitSpec {
            key: format!("sp-jwt-devices:ip:{}", bucket(ip)),
            max: self.per_minute,
            decay_secs: WINDOW_SECS,
        };
        match self.store.hit(&spec, self.clock.now_unix()).await? {
            Ok(()) => Ok(()),
            Err(retry_after_secs) => Err(SpJwtError::RateLimited { retry_after_secs }),
        }
    }
}
