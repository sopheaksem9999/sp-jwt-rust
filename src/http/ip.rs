//! The client IP of a request, as laravel-rust resolves it.

use std::net::IpAddr;

use laravel::http::Request;

/// The client's address: the connected peer, or, behind a **trusted proxy** configured with
/// `MiddlewareConfig::trust_proxies`, the address that proxy reports. This crate never parses
/// `X-Forwarded-For` itself: the kernel removes the forwarded headers from every request that
/// does not come from a trusted proxy, so a forged header cannot choose the address.
///
/// `None` when the peer is unknown (a request built by hand reports `0.0.0.0`).
pub fn client_ip(request: &Request) -> Option<IpAddr> {
    let ip = request.ip();
    (!ip.is_unspecified()).then_some(ip)
}
