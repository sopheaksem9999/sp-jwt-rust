//! The refresh cookie and the double-submit CSRF helpers (PHP `Support\RefreshCookie`).
//!
//! Everything here is pure: cookie lines come in as strings, `Set-Cookie` lines go out into a
//! `HeaderMap`. `Set-Cookie` strings are built by hand from **validated parts**: the cookie
//! names, the path, the domain and the CSRF header name are checked once in
//! [`RefreshCookie::new`] (a bad value is a configuration error, so the process refuses to
//! serve rather than emit a cookie an attacker-controlled setting could extend), and every
//! value is checked against the RFC 6265 `cookie-octet` class before it is written.
//!
//! Parsing is strict and fails closed: a request that carries the refresh or CSRF cookie name
//! more than once has no valid cookie (an attacker who can plant a second cookie must not be
//! able to choose which one wins), and a value over 512 bytes is ignored.

use std::sync::Arc;

use laravel::http::header::{HeaderMap, HeaderName, HeaderValue, SET_COOKIE};
use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;

use crate::clock::{Clock, SystemClock};
use crate::config::{RefreshTransport, SpTokenEndpointsConfig};
use crate::error::{SpJwtError, SpJwtResult};
use crate::security::to_hex;
use crate::token::TokenPair;

/// Longest cookie value the parser will look at.
const MAX_COOKIE_VALUE_BYTES: usize = 512;
const MAX_NAME_BYTES: usize = 64;
const MAX_PATH_BYTES: usize = 256;
const MAX_DOMAIN_BYTES: usize = 253;

fn config_error(key: &str) -> SpJwtError {
    SpJwtError::Config(format!("{key} is not a valid cookie setting"))
}

/// RFC 7230 `token` characters (what a cookie or header name may contain).
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= MAX_NAME_BYTES && name.bytes().all(is_token_char)
}

/// RFC 6265 `cookie-octet`: `%x21 / %x23-2B / %x2D-3A / %x3C-5B / %x5D-7E`.
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2b | 0x2d..=0x3a | 0x3c..=0x5b | 0x5d..=0x7e)
}

fn valid_value(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(is_cookie_octet)
}

/// An absolute path made of printable ASCII without `;` (and no space).
fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= MAX_PATH_BYTES
        && path
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b';')
}

/// An optional leading dot, then dot-separated LDH labels (letters, digits, inner hyphens).
fn valid_domain(domain: &str) -> bool {
    let host = domain.strip_prefix('.').unwrap_or(domain);
    !host.is_empty()
        && domain.len() <= MAX_DOMAIN_BYTES
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// `Thu, 01 Jan 1970 00:00:01 GMT` (RFC 7231 IMF-fixdate) for a Unix instant; instants before
/// the epoch clamp to it.
pub fn http_date(unix: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = unix.max(0);
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil-from-days (Howard Hinnant), valid for the whole non-negative range.
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        DAYS[usize::try_from(days % 7).unwrap_or(0)],
        day,
        MONTHS[usize::try_from(month - 1).unwrap_or(0)],
        year,
        rem / 3_600,
        rem % 3_600 / 60,
        rem % 60
    )
}

/// How often a cookie name occurs in a set of `Cookie` header lines.
enum Lookup<'a> {
    Absent,
    One(&'a str),
    /// More than once (even with equal values): never trusted.
    Duplicate,
}

fn lookup<'a>(lines: &[&'a str], name: &str) -> Lookup<'a> {
    let mut found = None;
    for line in lines {
        for pair in line.split(';') {
            let Some((n, v)) = pair.trim_matches([' ', '\t']).split_once('=') else {
                continue;
            };
            if n != name {
                continue;
            }
            if found.replace(v).is_some() {
                return Lookup::Duplicate;
            }
        }
    }
    found.map_or(Lookup::Absent, Lookup::One)
}

/// The lone value of `name` when usable: present once, 1..=512 bytes, cookie-safe characters.
fn usable<'a>(lines: &[&'a str], name: &str) -> Option<&'a str> {
    match lookup(lines, name) {
        Lookup::One(v) if v.len() <= MAX_COOKIE_VALUE_BYTES && valid_value(v) => Some(v),
        _ => None,
    }
}

/// The visible-ASCII `Cookie` header lines of a request (a line that is not text is dropped).
pub fn cookie_lines(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all(laravel::http::header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect()
}

/// The value of header `name` when it is present **exactly once** and visible ASCII; a repeated
/// header yields `None` (fail closed, never "the first one").
pub fn single_header<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    first.to_str().ok()
}

/// Resolved refresh cookie and CSRF settings of `token_endpoints`.
#[derive(Clone)]
pub struct RefreshCookie {
    transport: RefreshTransport,
    name: String,
    path: String,
    domain: Option<String>,
    same_site: &'static str,
    same_site_unknown: bool,
    secure: bool,
    csrf_enabled: bool,
    csrf_cookie: String,
    csrf_header: HeaderName,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for RefreshCookie {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RefreshCookie")
            .field("transport", &self.transport)
            .field("name", &self.name)
            .field("path", &self.path)
            .field("domain", &self.domain)
            .field("same_site", &self.same_site)
            .field("secure", &self.secure)
            .field("csrf_enabled", &self.csrf_enabled)
            .finish_non_exhaustive()
    }
}

impl RefreshCookie {
    /// Validates the cookie and header names, the path and the domain; a bad one is a
    /// `Config` error naming the key.
    pub fn new(cfg: &SpTokenEndpointsConfig) -> SpJwtResult<Self> {
        Self::resolve(cfg).map_err(config_error)
    }

    /// The config key of the first invalid setting, if any (for `sp-jwt:validate`).
    pub fn validate(cfg: &SpTokenEndpointsConfig) -> Result<(), &'static str> {
        Self::resolve(cfg).map(|_| ())
    }

    fn resolve(cfg: &SpTokenEndpointsConfig) -> Result<Self, &'static str> {
        let rc = &cfg.refresh_cookie;
        if !valid_name(&rc.name) {
            return Err("token_endpoints.refresh_cookie.name");
        }
        if !valid_name(&cfg.csrf.cookie) || cfg.csrf.cookie == rc.name {
            return Err("token_endpoints.csrf.cookie");
        }
        if !valid_name(&cfg.csrf.header) || reserved_header(&cfg.csrf.header) {
            return Err("token_endpoints.csrf.header");
        }
        let csrf_header = HeaderName::from_bytes(cfg.csrf.header.as_bytes())
            .map_err(|_| "token_endpoints.csrf.header")?;
        let path = match rc.path.as_deref() {
            Some(p) if !p.is_empty() => p.to_owned(),
            _ => match cfg.route_prefix.trim_matches('/') {
                // The router mounts `/token/refresh` for an empty prefix.
                "" => "/token".to_owned(),
                prefix => format!("/{prefix}/token"),
            },
        };
        if !valid_path(&path) {
            return Err(if rc.path.as_deref().is_some_and(|p| !p.is_empty()) {
                "token_endpoints.refresh_cookie.path"
            } else {
                "token_endpoints.route_prefix"
            });
        }
        let domain = rc.domain.as_deref().filter(|d| !d.is_empty());
        if let Some(domain) = domain
            && !valid_domain(domain)
        {
            return Err("token_endpoints.refresh_cookie.domain");
        }
        Ok(Self {
            transport: cfg.refresh_transport,
            name: rc.name.clone(),
            path,
            domain: domain.map(str::to_owned),
            same_site: rc.same_site_effective(),
            same_site_unknown: rc.same_site_strict().is_none(),
            secure: rc.secure_effective(),
            csrf_enabled: cfg.csrf.enabled,
            csrf_cookie: cfg.csrf.cookie.clone(),
            csrf_header,
            clock: Arc::new(SystemClock),
        })
    }

    /// The clock `Max-Age` is computed from (default: the system clock).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// `cookie` and `both`: the refresh token travels in a cookie.
    pub fn uses_cookie(&self) -> bool {
        self.transport != RefreshTransport::Body
    }

    /// `body` and `both`: the refresh token may be sent in, and is returned in, the JSON body.
    pub fn uses_body(&self) -> bool {
        self.transport != RefreshTransport::Cookie
    }

    pub fn csrf_enabled(&self) -> bool {
        self.csrf_enabled
    }

    /// The header the client echoes the CSRF value in (and the response header that carries
    /// the fresh value).
    pub fn csrf_header_name(&self) -> &HeaderName {
        &self.csrf_header
    }

    /// Whether the configured `same_site` was not `strict`/`lax`/`none` (`Strict` is sent).
    pub fn same_site_was_unknown(&self) -> bool {
        self.same_site_unknown
    }

    /// The refresh token from the cookie lines: `None` when absent, empty, duplicated, over
    /// 512 bytes or not cookie-safe.
    pub fn from_headers(&self, cookie_header: &[&str]) -> Option<String> {
        usable(cookie_header, &self.name).map(str::to_owned)
    }

    /// Whether the request carried a refresh cookie of the configured name at all (even an
    /// empty or duplicated one); logout clears the cookies whenever it did.
    pub fn carries_refresh_cookie(&self, cookie_header: &[&str]) -> bool {
        !matches!(lookup(cookie_header, &self.name), Lookup::Absent)
    }

    /// Double-submit check: the header value must equal the (single, non-empty) CSRF cookie,
    /// compared in constant time. Always `true` when CSRF protection is switched off.
    pub fn csrf_valid(&self, cookie_header: &[&str], csrf_header: Option<&str>) -> bool {
        if !self.csrf_enabled {
            return true;
        }
        let (Some(header), Some(cookie)) = (
            csrf_header.filter(|h| !h.is_empty()),
            usable(cookie_header, &self.csrf_cookie),
        ) else {
            return false;
        };
        header.as_bytes().ct_eq(cookie.as_bytes()).into()
    }

    fn line(
        &self,
        name: &str,
        value: &str,
        expires: i64,
        max_age: i64,
        path: &str,
        http_only: bool,
    ) -> SpJwtResult<HeaderValue> {
        if !valid_value_or_empty(value) {
            return Err(SpJwtError::Crypto(
                "a cookie value is not cookie-safe".to_owned(),
            ));
        }
        let mut line = format!(
            "{name}={value}; Expires={}; Max-Age={max_age}; Path={path}",
            http_date(expires)
        );
        if let Some(domain) = &self.domain {
            line.push_str("; Domain=");
            line.push_str(domain);
        }
        if self.secure {
            line.push_str("; Secure");
        }
        if http_only {
            line.push_str("; HttpOnly");
        }
        line.push_str("; SameSite=");
        line.push_str(self.same_site);
        HeaderValue::from_str(&line)
            .map_err(|_| SpJwtError::Crypto("a cookie is not a valid header".to_owned()))
    }

    /// Sets the rotated refresh cookie (and, with CSRF on, the JS-readable CSRF cookie plus the
    /// CSRF response header) when the transport uses cookies. Nothing is written unless every
    /// part is valid. Returns the fresh CSRF value.
    pub fn try_attach(
        &self,
        headers: &mut HeaderMap,
        pair: &TokenPair,
    ) -> SpJwtResult<Option<String>> {
        if !self.uses_cookie() {
            return Ok(None);
        }
        if pair.refresh_token.expose().is_empty() {
            return Err(SpJwtError::Crypto(
                "a cookie value is not cookie-safe".to_owned(),
            ));
        }
        let expires = pair.refresh_expires_at;
        let max_age = expires.saturating_sub(self.clock.now_unix()).max(0);
        let refresh = self.line(
            &self.name,
            pair.refresh_token.expose(),
            expires,
            max_age,
            &self.path,
            true,
        )?;
        let csrf = if self.csrf_enabled {
            let mut bytes = [0u8; 32];
            OsRng
                .try_fill_bytes(&mut bytes)
                .map_err(|_| SpJwtError::Crypto("the random source is unavailable".to_owned()))?;
            let value = to_hex(&bytes);
            let line = self.line(&self.csrf_cookie, &value, expires, max_age, "/", false)?;
            let header = HeaderValue::from_str(&value)
                .map_err(|_| SpJwtError::Crypto("a cookie is not a valid header".to_owned()))?;
            Some((value, line, header))
        } else {
            None
        };
        headers.append(SET_COOKIE, refresh);
        Ok(csrf.map(|(value, line, header)| {
            headers.append(SET_COOKIE, line);
            // Also readable from the response: a script on another site cannot read the API's
            // cookie. Cross-site callers need this header in CORS `exposed_headers`.
            headers.insert(self.csrf_header.clone(), header);
            value
        }))
    }

    /// [`try_attach`](Self::try_attach) that reports a failure as "nothing written".
    pub fn attach(&self, headers: &mut HeaderMap, pair: &TokenPair) -> Option<String> {
        self.try_attach(headers, pair).ok().flatten()
    }

    /// Expires the refresh and CSRF cookies (a no-op when the transport does not use cookies).
    pub fn forget(&self, headers: &mut HeaderMap) {
        if !self.uses_cookie() {
            return;
        }
        let lines = [
            self.line(&self.name, "", 1, 0, &self.path, true),
            self.line(&self.csrf_cookie, "", 1, 0, "/", false),
        ];
        for line in lines.into_iter().flatten() {
            headers.append(SET_COOKIE, line);
        }
    }
}

fn valid_value_or_empty(value: &str) -> bool {
    value.is_empty() || valid_value(value)
}

/// Headers the CSRF echo must never use: the response header carrying the fresh value is
/// inserted (replacing any existing one), so these would clobber `Set-Cookie` or framing.
fn reserved_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with("content-")
        || matches!(
            lower.as_str(),
            "set-cookie"
                | "cookie"
                | "authorization"
                | "proxy-authorization"
                | "cache-control"
                | "pragma"
                | "host"
                | "connection"
                | "keep-alive"
                | "transfer-encoding"
                | "upgrade"
                | "te"
                | "trailer"
                | "proxy-connection"
                | "location"
                | "vary"
        )
}
