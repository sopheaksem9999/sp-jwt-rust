use std::net::IpAddr;
use std::sync::Arc;

use crate::clock::Clock;
use crate::config::{SpFirstFactorOtpConfig, SpLimitPolicy};
use crate::error::{SpJwtError, SpJwtResult};
use crate::modules::otp::OtpDestination;
use crate::security::{LimitSpec, RateLimitStore, RateReservation, SecretHasher};

const PREFIX: &str = "sp-jwt-ffotp:";

/// The first-factor OTP rate policy (PHP `FirstFactorOtpRatePolicy`) over a [`RateLimitStore`].
///
/// Buckets: `send:destination:<channel>:<hmac>`, `send:ip:<ip>`, `send:sms:project` (SMS only,
/// when `sms_per_project` is set), `verify:ip:<ip>`, plus a per destination and purpose
/// `send:cooldown` bucket (one send per `resend_cooldown_seconds`) that makes the resend
/// cooldown atomic under concurrent requests. Destinations are hashed, so the memory per key is
/// constant whatever the input. An IPv6 address is bucketed by its /64 prefix, so rotating the
/// interface identifier does not evade the limit.
pub struct FirstFactorOtpRatePolicy {
    store: Arc<dyn RateLimitStore>,
    hasher: Arc<SecretHasher>,
    cfg: SpFirstFactorOtpConfig,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for FirstFactorOtpRatePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FirstFactorOtpRatePolicy")
            .finish_non_exhaustive()
    }
}

fn count(value: i64) -> u32 {
    u32::try_from(value.max(1)).unwrap_or(u32::MAX)
}

fn seconds(value: i64) -> u64 {
    u64::try_from(value.max(1)).unwrap_or(u64::MAX)
}

fn limited(retry_after_secs: u64) -> SpJwtError {
    SpJwtError::RateLimited { retry_after_secs }
}

/// The bucket text of an address: IPv4 as is, IPv6 as its /64 prefix.
fn ip_bucket(ip: &str) -> String {
    match ip.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        // Not an address (never from the HTTP layer): bound the key length.
        Err(_) => ip.chars().take(64).collect(),
    }
}

impl FirstFactorOtpRatePolicy {
    pub fn new(
        store: Arc<dyn RateLimitStore>,
        hasher: Arc<SecretHasher>,
        cfg: SpFirstFactorOtpConfig,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            hasher,
            cfg,
            clock,
        }
    }

    /// A configured `{max_attempts, decay_seconds}` policy (clamped to at least 1 and 1) or the
    /// legacy count and the shared `decay_minutes` window.
    fn spec(&self, policy: Option<SpLimitPolicy>, legacy_max: i64, key: String) -> LimitSpec {
        match policy {
            Some(p) => LimitSpec {
                key: format!("{PREFIX}{key}"),
                max: count(p.max_attempts),
                decay_secs: seconds(p.decay_seconds),
            },
            None => LimitSpec {
                key: format!("{PREFIX}{key}"),
                max: count(legacy_max),
                decay_secs: seconds(self.cfg.limits.decay_minutes.saturating_mul(60)),
            },
        }
    }

    /// Reserves every send allowance of one code request atomically: destination, IP (when
    /// known), SMS project quota (SMS only, when configured) and the cooldown. `RateLimited` on
    /// denial, and then nothing was consumed. Give the reservation back with
    /// [`release_send`](Self::release_send) when the send fails.
    pub async fn reserve_send(
        &self,
        dest: &OtpDestination,
        purpose: &str,
        ip: Option<&str>,
    ) -> SpJwtResult<RateReservation> {
        let limits = &self.cfg.limits;
        let destination_hash = self.hasher.hash(&dest.normalized).hash;
        let mut specs = vec![self.spec(
            limits.send_per_destination,
            limits.request_per_destination,
            format!("send:destination:{}:{destination_hash}", dest.channel),
        )];
        if let Some(ip) = ip {
            specs.push(self.spec(
                limits.send_per_ip,
                limits.request_per_ip,
                format!("send:ip:{}", ip_bucket(ip)),
            ));
        }
        if dest.channel == "sms"
            && let Some(project) = limits.sms_per_project
        {
            specs.push(self.spec(Some(project), 0, "send:sms:project".to_owned()));
        }
        if let Some(key) = self.cooldown_key(&dest.normalized, &dest.channel, purpose) {
            specs.push(LimitSpec {
                key,
                max: 1,
                decay_secs: seconds(self.cfg.resend_cooldown_seconds),
            });
        }
        let now = self.clock.now_unix();
        self.store.reserve(&specs, now).await?.map_err(limited)
    }

    /// The cooldown bucket key of a destination and purpose, `None` when no cooldown is set.
    fn cooldown_key(&self, dest_normalized: &str, channel: &str, purpose: &str) -> Option<String> {
        (self.cfg.resend_cooldown_seconds > 0).then(|| {
            let scope = self
                .hasher
                .hash(&format!("{dest_normalized}\0{purpose}"))
                .hash;
            format!("{PREFIX}send:cooldown:{channel}:{scope}")
        })
    }

    /// Ends the resend cooldown of a destination and purpose (a code was consumed, so nothing
    /// is pending and the next sign-in must not wait). The per-destination and per-IP send
    /// counts are untouched.
    pub async fn clear_cooldown(&self, dest: &OtpDestination, purpose: &str) -> SpJwtResult<()> {
        let Some(key) = self.cooldown_key(&dest.normalized, &dest.channel, purpose) else {
            return Ok(());
        };
        let reservation = RateReservation {
            keys: vec![(key, seconds(self.cfg.resend_cooldown_seconds))],
        };
        self.store
            .release(&reservation, self.clock.now_unix())
            .await
    }

    pub async fn release_send(&self, r: RateReservation) -> SpJwtResult<()> {
        self.store.release(&r, self.clock.now_unix()).await
    }

    async fn hit_ip(&self, ip: Option<&str>, legacy_max: i64, name: &str) -> SpJwtResult<()> {
        let Some(ip) = ip else {
            return Ok(());
        };
        let spec = self.spec(None, legacy_max, format!("{name}:ip:{}", ip_bucket(ip)));
        self.store
            .hit(&spec, self.clock.now_unix())
            .await?
            .map_err(limited)
    }

    /// One `verify` request from `ip` (`verify_per_ip`). Skipped when the IP is unknown.
    pub async fn hit_verify(&self, ip: Option<&str>) -> SpJwtResult<()> {
        self.hit_ip(ip, self.cfg.limits.verify_per_ip, "verify")
            .await
    }

    /// A failed `resend` / `resend-by-destination` lookup: counts against the same
    /// per-IP bucket as a send (`request_per_ip`), so these routes cannot be used to mass-probe
    /// which destinations hold a pending code.
    pub async fn hit_probe(&self, ip: Option<&str>) -> SpJwtResult<()> {
        let spec_policy = self.cfg.limits.send_per_ip;
        let Some(ip) = ip else {
            return Ok(());
        };
        let spec = self.spec(
            spec_policy,
            self.cfg.limits.request_per_ip,
            format!("send:ip:{}", ip_bucket(ip)),
        );
        self.store
            .hit(&spec, self.clock.now_unix())
            .await?
            .map_err(limited)
    }
}
