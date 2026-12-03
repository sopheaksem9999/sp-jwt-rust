//! Expiry and IP allow-list policy.

use std::net::IpAddr;

use ipnet::{IpNet, Ipv4Net};

use crate::config::SpApiKeysConfig;
use crate::error::{SpJwtError, SpJwtResult};

const SECONDS_PER_DAY: i64 = 86_400;
/// Slack on the lifetime cap (PHP `addMinute()`): a caller computing "now + max days" a moment
/// before the service does is not refused.
const CAP_SLACK_SECS: i64 = 60;
const MAX_ALLOWED_IPS: usize = 64;
const MAX_IP_ENTRY_BYTES: usize = 64;

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

/// The expiry a new (or rotated) key gets (PHP `resolveExpiry`, plus fail-closed rules).
///
/// A missing `requested` becomes `default_ttl_days` when set, else `max_ttl_days` while
/// `allow_never_expires` is off. With `allow_never_expires` off and neither a default nor a cap
/// there is no lifetime to give: a configuration error, never an immortal key. A requested
/// expiry that is not in the future, or later than `now + max_ttl_days` (+60 s), is
/// `InvalidInput { field: "expires_at" }`; `max_ttl_days = 0` means no cap.
pub fn resolve_expiry(
    cfg: &SpApiKeysConfig,
    requested: Option<i64>,
    now: i64,
) -> SpJwtResult<Option<i64>> {
    let max = cfg.max_ttl_days;
    let days_from_now = |days: i64| {
        days.checked_mul(SECONDS_PER_DAY)
            .and_then(|secs| now.checked_add(secs))
            .unwrap_or(i64::MAX)
    };
    let expires_at = match requested {
        Some(at) => at,
        None => match cfg.default_ttl_days {
            Some(days) if days > 0 => days_from_now(days),
            Some(_) => {
                return Err(SpJwtError::Config(
                    "api_keys.default_ttl_days must be positive".into(),
                ));
            }
            None if !cfg.allow_never_expires && max > 0 => days_from_now(max),
            None if cfg.allow_never_expires => return Ok(None),
            None => {
                return Err(SpJwtError::Config(
                    "api_keys.allow_never_expires is off and neither default_ttl_days nor max_ttl_days is set".into(),
                ));
            }
        },
    };
    if expires_at <= now {
        return Err(invalid("expires_at"));
    }
    if max > 0 && expires_at > days_from_now(max).saturating_add(CAP_SLACK_SECS) {
        return Err(invalid("expires_at"));
    }
    Ok(Some(expires_at))
}

fn parse_entry(entry: &str) -> Option<IpNet> {
    if entry.is_empty() || entry.len() > MAX_IP_ENTRY_BYTES || entry != entry.trim() {
        return None;
    }
    entry
        .parse::<IpNet>()
        .ok()
        .or_else(|| entry.parse::<IpAddr>().ok().map(IpNet::from))
}

/// At most 64 entries, each a single IP or a CIDR (IPv4 or IPv6) and at most 64 bytes.
/// `InvalidInput { field: "allowed_ips" }` otherwise.
pub fn validate_allowed_ips(entries: &[String]) -> SpJwtResult<()> {
    if entries.len() > MAX_ALLOWED_IPS || entries.iter().any(|e| parse_entry(e).is_none()) {
        return Err(invalid("allowed_ips"));
    }
    Ok(())
}

/// An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as the IPv4 address it stands for.
fn unmap(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    }
}

/// The IPv4 network a mapped IPv6 network (`::ffff:a.b.c.d/n`, `n >= 96`) stands for.
fn unmap_net(net: IpNet) -> Option<IpNet> {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            let v4 = v6.addr().to_ipv4_mapped()?;
            Ipv4Net::new(v4, v6.prefix_len() - 96).ok().map(IpNet::V4)
        }
        _ => None,
    }
}

/// Whether `ip` may use a key: `None` allows any address (even an unknown one); `Some(list)`
/// needs a known address that an entry covers, so `Some([])` allows nobody. An IPv4-mapped IPv6
/// peer is matched as IPv4 as well, on both sides. An unparsable stored entry matches nothing.
pub fn ip_allowed(allowed: Option<&[String]>, ip: Option<IpAddr>) -> bool {
    let Some(entries) = allowed else {
        return true;
    };
    let Some(ip) = ip else {
        return false;
    };
    let candidates = [ip, unmap(ip)];
    entries.iter().filter_map(|e| parse_entry(e)).any(|net| {
        let unmapped = unmap_net(net);
        candidates
            .iter()
            .any(|c| net.contains(c) || unmapped.is_some_and(|n| n.contains(c)))
    })
}
