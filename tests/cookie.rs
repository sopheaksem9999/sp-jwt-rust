//! SPAPI-41 Task 2: the refresh cookie and the double-submit CSRF helpers (pure functions).

use std::sync::Arc;

use laravel::http::HeaderMap;
use laravel::http::header::SET_COOKIE;
use sp_jwt_rust::http::RefreshCookie;
use sp_jwt_rust::{FixedClock, RefreshTransport, Secret, SpJwtConfig, TokenPair, config};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;
const REFRESH_EXP: i64 = NOW + 60 * 86_400;
const TOKEN: &str = "0b3d6f1e-1b0e-4c53-9a2a-6f1d1a1d1a1d.0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn cfg() -> config::SpTokenEndpointsConfig {
    let mut c = SpJwtConfig::default().token_endpoints;
    c.enabled = true;
    c.refresh_transport = RefreshTransport::Cookie;
    c
}

fn cookie(cfg: &config::SpTokenEndpointsConfig) -> RefreshCookie {
    RefreshCookie::new(cfg)
        .unwrap()
        .with_clock(Arc::new(FixedClock::new(NOW)))
}

fn pair() -> TokenPair {
    TokenPair {
        access_token: Secret::new("a.b.c"),
        refresh_token: Secret::new(TOKEN),
        access_expires_at: NOW + 900,
        refresh_expires_at: REFRESH_EXP,
        access_id: Uuid::new_v4(),
        refresh_id: Uuid::new_v4(),
        session_id: Uuid::new_v4(),
    }
}

fn set_cookies(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

/// `(name, value, attributes)` of one `Set-Cookie` line.
fn parse(line: &str) -> (String, String, Vec<String>) {
    let mut parts = line.split("; ");
    let (name, value) = parts.next().unwrap().split_once('=').unwrap();
    (
        name.to_owned(),
        value.to_owned(),
        parts.map(str::to_owned).collect(),
    )
}

fn find<'a>(lines: &'a [String], name: &str) -> &'a String {
    lines
        .iter()
        .find(|l| l.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} cookie in {lines:?}"))
}

fn has(attrs: &[String], wanted: &str) -> bool {
    attrs.iter().any(|a| a == wanted)
}

fn attr<'a>(attrs: &'a [String], key: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find_map(|a| a.strip_prefix(&format!("{key}=")))
}

#[test]
fn refresh_cookie_flags_httponly_secure_samesite_strict_path_default() {
    let rc = cookie(&cfg());
    let mut h = HeaderMap::new();
    rc.attach(&mut h, &pair());
    let lines = set_cookies(&h);
    let (name, value, attrs) = parse(find(&lines, "sp_refresh_token"));
    assert_eq!(name, "sp_refresh_token");
    assert_eq!(value, TOKEN);
    assert!(has(&attrs, "HttpOnly"));
    assert!(has(&attrs, "Secure"));
    assert!(has(&attrs, "SameSite=Strict"));
    assert_eq!(attr(&attrs, "Path"), Some("/auth/token"));
    assert_eq!(
        attr(&attrs, "Max-Age"),
        Some((60 * 86_400).to_string().as_str())
    );
    assert!(attr(&attrs, "Expires").unwrap().ends_with(" GMT"));
    // 1_800_000_000 + 60 days = 1_805_184_000.
    assert_eq!(
        attr(&attrs, "Expires"),
        Some("Tue, 16 Mar 2027 08:00:00 GMT")
    );
    // No Domain unless configured.
    assert!(attr(&attrs, "Domain").is_none());

    // The path follows route_prefix (slashes trimmed, as PHP).
    let mut c = cfg();
    c.route_prefix = "/api/v1/".into();
    let mut h = HeaderMap::new();
    cookie(&c).attach(&mut h, &pair());
    let lines = set_cookies(&h);
    let (_, _, attrs) = parse(find(&lines, "sp_refresh_token"));
    assert_eq!(attr(&attrs, "Path"), Some("/api/v1/token"));

    // An explicit path and domain win.
    let mut c = cfg();
    c.refresh_cookie.path = Some("/custom".into());
    c.refresh_cookie.domain = Some("example.test".into());
    let mut h = HeaderMap::new();
    cookie(&c).attach(&mut h, &pair());
    let lines = set_cookies(&h);
    let (_, _, attrs) = parse(find(&lines, "sp_refresh_token"));
    assert_eq!(attr(&attrs, "Path"), Some("/custom"));
    assert_eq!(attr(&attrs, "Domain"), Some("example.test"));
}

#[test]
fn secure_follows_config_and_lax_is_emitted() {
    let mut c = cfg();
    c.refresh_cookie.secure = false;
    c.refresh_cookie.same_site = "Lax".into();
    let mut h = HeaderMap::new();
    cookie(&c).attach(&mut h, &pair());
    for line in set_cookies(&h) {
        let (_, _, attrs) = parse(&line);
        assert!(!has(&attrs, "Secure"), "{line}");
        assert!(has(&attrs, "SameSite=Lax"), "{line}");
    }
}

#[test]
fn samesite_none_forces_secure_even_when_secure_false() {
    let mut c = cfg();
    c.refresh_cookie.secure = false;
    c.refresh_cookie.same_site = "none".into();
    let rc = cookie(&c);
    let mut h = HeaderMap::new();
    rc.attach(&mut h, &pair());
    let lines = set_cookies(&h);
    assert_eq!(lines.len(), 2);
    for line in &lines {
        let (_, _, attrs) = parse(line);
        assert!(has(&attrs, "SameSite=None"), "{line}");
        assert!(has(&attrs, "Secure"), "{line}");
    }
    // The forget cookies keep the same flags (a browser only deletes a matching cookie).
    let mut h = HeaderMap::new();
    rc.forget(&mut h);
    for line in set_cookies(&h) {
        let (_, _, attrs) = parse(&line);
        assert!(has(&attrs, "Secure"), "{line}");
        assert!(has(&attrs, "SameSite=None"), "{line}");
    }
}

#[test]
fn csrf_cookie_is_not_httponly_and_path_root_and_value_is_64_hex() {
    let rc = cookie(&cfg());
    let mut h = HeaderMap::new();
    rc.attach(&mut h, &pair());
    let lines = set_cookies(&h);
    let (_, value, attrs) = parse(find(&lines, "sp_csrf"));
    assert!(!has(&attrs, "HttpOnly"));
    assert_eq!(attr(&attrs, "Path"), Some("/"));
    assert!(has(&attrs, "Secure"));
    assert!(has(&attrs, "SameSite=Strict"));
    assert_eq!(value.len(), 64);
    assert!(
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_eq!(
        attr(&attrs, "Max-Age"),
        Some((60 * 86_400).to_string().as_str())
    );
    // Two attaches give two different values.
    let mut h2 = HeaderMap::new();
    rc.attach(&mut h2, &pair());
    let lines2 = set_cookies(&h2);
    assert_ne!(parse(find(&lines2, "sp_csrf")).1, value);
}

#[test]
fn csrf_response_header_equals_cookie_value() {
    let rc = cookie(&cfg());
    let mut h = HeaderMap::new();
    let returned = rc.attach(&mut h, &pair()).unwrap();
    let lines = set_cookies(&h);
    let (_, cookie_value, _) = parse(find(&lines, "sp_csrf"));
    assert_eq!(returned, cookie_value);
    assert_eq!(h.get("x-sp-csrf").unwrap().to_str().unwrap(), cookie_value);

    // A custom header and cookie name are honoured.
    let mut c = cfg();
    c.csrf.header = "X-Custom-Csrf".into();
    c.csrf.cookie = "my_csrf".into();
    let mut h = HeaderMap::new();
    let value = cookie(&c).attach(&mut h, &pair()).unwrap();
    assert_eq!(h.get("x-custom-csrf").unwrap().to_str().unwrap(), value);
    assert!(h.get("x-sp-csrf").is_none());
    assert!(find(&set_cookies(&h), "my_csrf").starts_with("my_csrf="));

    // Disabled: no csrf cookie, no header, no value.
    let mut c = cfg();
    c.csrf.enabled = false;
    let mut h = HeaderMap::new();
    assert!(cookie(&c).attach(&mut h, &pair()).is_none());
    assert_eq!(set_cookies(&h).len(), 1);
    assert!(h.get("x-sp-csrf").is_none());
}

#[test]
fn body_transport_attaches_nothing() {
    let mut c = cfg();
    c.refresh_transport = RefreshTransport::Body;
    let rc = cookie(&c);
    assert!(!rc.uses_cookie());
    assert!(rc.uses_body());
    let mut h = HeaderMap::new();
    assert!(rc.attach(&mut h, &pair()).is_none());
    assert!(h.is_empty());
    let mut h = HeaderMap::new();
    rc.forget(&mut h);
    assert!(h.is_empty());
}

#[test]
fn transports_report_cookie_and_body_use() {
    for (t, cookie_used, body_used) in [
        (RefreshTransport::Body, false, true),
        (RefreshTransport::Cookie, true, false),
        (RefreshTransport::Both, true, true),
    ] {
        let mut c = cfg();
        c.refresh_transport = t;
        let rc = cookie(&c);
        assert_eq!((rc.uses_cookie(), rc.uses_body()), (cookie_used, body_used));
    }
}

#[test]
fn csrf_valid_requires_equal_nonempty_header_and_cookie() {
    let rc = cookie(&cfg());
    let line = "sp_csrf=abc123";
    // equal
    assert!(rc.csrf_valid(&[line], Some("abc123")));
    // header missing
    assert!(!rc.csrf_valid(&[line], None));
    // cookie missing
    assert!(!rc.csrf_valid(&["other=1"], Some("abc123")));
    assert!(!rc.csrf_valid(&[], Some("abc123")));
    // unequal, same length
    assert!(!rc.csrf_valid(&[line], Some("abc124")));
    // prefix / different length, both directions
    assert!(!rc.csrf_valid(&[line], Some("abc12")));
    assert!(!rc.csrf_valid(&[line], Some("abc1234")));
    // case matters
    assert!(!rc.csrf_valid(&["sp_csrf=ABC123"], Some("abc123")));
    // equal but empty
    assert!(!rc.csrf_valid(&["sp_csrf="], Some("")));
    assert!(!rc.csrf_valid(&["sp_csrf="], None));
    assert!(!rc.csrf_valid(&[line], Some("")));
    // surrounding whitespace in the header is not trimmed
    assert!(!rc.csrf_valid(&[line], Some(" abc123")));
    // the cookie name is matched exactly (no prefix/suffix match)
    assert!(!rc.csrf_valid(&["xsp_csrf=abc123"], Some("abc123")));
    assert!(!rc.csrf_valid(&["sp_csrf2=abc123"], Some("abc123")));
    // disabled => always true
    let mut c = cfg();
    c.csrf.enabled = false;
    let off = cookie(&c);
    assert!(off.csrf_valid(&[], None));
    assert!(off.csrf_valid(&[line], Some("nope")));
}

#[test]
fn duplicate_refresh_or_csrf_cookie_is_rejected_fail_closed() {
    let rc = cookie(&cfg());
    assert_eq!(
        rc.from_headers(&[&format!("sp_refresh_token={TOKEN}")]),
        Some(TOKEN.to_owned())
    );
    // same line twice, different lines, same value twice: all refused
    assert!(
        rc.from_headers(&["sp_refresh_token=a; sp_refresh_token=b"])
            .is_none()
    );
    assert!(
        rc.from_headers(&["sp_refresh_token=a", "sp_refresh_token=b"])
            .is_none()
    );
    assert!(
        rc.from_headers(&["sp_refresh_token=a; sp_refresh_token=a"])
            .is_none()
    );
    // csrf: duplicates with an equal header never validate
    assert!(!rc.csrf_valid(&["sp_csrf=x; sp_csrf=x"], Some("x")));
    assert!(!rc.csrf_valid(&["sp_csrf=x", "sp_csrf=x"], Some("x")));
    assert!(!rc.csrf_valid(&["sp_csrf=x; sp_csrf=y"], Some("y")));
    // the request carried the refresh cookie even when it is unusable
    assert!(rc.carries_refresh_cookie(&["sp_refresh_token=a; sp_refresh_token=b"]));
    assert!(rc.carries_refresh_cookie(&["sp_refresh_token="]));
    assert!(!rc.carries_refresh_cookie(&["other=1"]));
}

#[test]
fn cookie_header_with_many_cookies_and_spaces_is_parsed() {
    let rc = cookie(&cfg());
    let line = format!("a=1;  b=2 ;sp_csrf=tok;sp_refresh_token={TOKEN}; c=3");
    assert_eq!(rc.from_headers(&[&line]), Some(TOKEN.to_owned()));
    assert!(rc.csrf_valid(&[&line], Some("tok")));
    // values containing '=' stay intact for other cookies and do not confuse the name match
    assert_eq!(
        rc.from_headers(&[&format!("x=a=b; sp_refresh_token={TOKEN}")]),
        Some(TOKEN.to_owned())
    );
    // the refresh cookie may live on a second Cookie header line
    assert_eq!(
        rc.from_headers(&["a=1", &format!("sp_refresh_token={TOKEN}")]),
        Some(TOKEN.to_owned())
    );
    // no '=' / empty pieces are skipped
    assert_eq!(
        rc.from_headers(&[&format!(";;junk; sp_refresh_token={TOKEN};")]),
        Some(TOKEN.to_owned())
    );
}

#[test]
fn oversize_cookie_value_ignored() {
    let rc = cookie(&cfg());
    let ok = "a".repeat(512);
    assert_eq!(
        rc.from_headers(&[&format!("sp_refresh_token={ok}")]),
        Some(ok)
    );
    let big = "a".repeat(513);
    assert!(
        rc.from_headers(&[&format!("sp_refresh_token={big}")])
            .is_none()
    );
    assert!(!rc.csrf_valid(&[&format!("sp_csrf={big}")], Some(&big)));
    // empty and a value with a forbidden character are ignored too
    assert!(rc.from_headers(&["sp_refresh_token="]).is_none());
    assert!(rc.from_headers(&["sp_refresh_token=a\"b"]).is_none());
}

#[test]
fn forget_expires_both_cookies() {
    let rc = cookie(&cfg());
    let mut h = HeaderMap::new();
    rc.forget(&mut h);
    let lines = set_cookies(&h);
    assert_eq!(lines.len(), 2);
    let (_, v, attrs) = parse(find(&lines, "sp_refresh_token"));
    assert_eq!(v, "");
    assert!(has(&attrs, "Max-Age=0"));
    assert_eq!(
        attr(&attrs, "Expires"),
        Some("Thu, 01 Jan 1970 00:00:01 GMT")
    );
    assert_eq!(attr(&attrs, "Path"), Some("/auth/token"));
    assert!(has(&attrs, "HttpOnly"));
    let (_, v, attrs) = parse(find(&lines, "sp_csrf"));
    assert_eq!(v, "");
    assert!(has(&attrs, "Max-Age=0"));
    assert_eq!(attr(&attrs, "Path"), Some("/"));
    assert!(!has(&attrs, "HttpOnly"));
}

#[test]
fn invalid_cookie_name_path_domain_or_value_chars_fail_construction() {
    let bad = |edit: &dyn Fn(&mut config::SpTokenEndpointsConfig)| {
        let mut c = cfg();
        edit(&mut c);
        RefreshCookie::new(&c).is_err()
    };
    for evil in [
        "a;b",
        "a,b",
        "a b",
        "a\r\nSet-Cookie: x=1",
        "a=b",
        "",
        "a\"b",
        "né",
    ] {
        assert!(
            bad(&|c| c.refresh_cookie.name = evil.into()),
            "name {evil:?}"
        );
        assert!(
            bad(&|c| c.csrf.cookie = evil.into()),
            "csrf cookie {evil:?}"
        );
    }
    for evil in ["x;y", "x y", "x,y", "x\r\ny", "", "né"] {
        assert!(bad(&|c| c.csrf.header = evil.into()), "header {evil:?}");
    }
    for evil in [
        "no-slash",
        "/a;Domain=evil.test",
        "/a b",
        "/a\r\nX: y",
        "/é",
    ] {
        assert!(
            bad(&|c| c.refresh_cookie.path = Some(evil.into())),
            "path {evil:?}"
        );
    }
    for evil in [
        "evil.test; Path=/",
        "a b.test",
        "a,b.test",
        "ex\r\nample.test",
        "-bad.test",
        "a..b",
        "é.test",
        "exa_mple.test",
    ] {
        assert!(
            bad(&|c| c.refresh_cookie.domain = Some(evil.into())),
            "domain {evil:?}"
        );
    }
    // a route prefix can never leak a ';' into the default path
    assert!(bad(&|c| c.route_prefix = "a;b".into()));
    assert!(bad(&|c| c.route_prefix = "a b".into()));
    // both cookies sharing a name would overwrite each other
    assert!(bad(&|c| c.csrf.cookie = c.refresh_cookie.name.clone()));
    // valid ones pass
    let mut c = cfg();
    c.refresh_cookie.domain = Some(".example.test".into());
    c.refresh_cookie.name = "__Host-refresh_1".into();
    assert!(RefreshCookie::new(&c).is_ok());
}

#[test]
fn value_with_forbidden_characters_is_never_written_to_set_cookie() {
    // A token that is not cookie-safe (cannot come from TokenService, but the writer must not
    // trust it): the cookie is not emitted and the call reports failure.
    let rc = cookie(&cfg());
    for evil in ["a;b", "a b", "a\r\nSet-Cookie: x=1", "a\"b", "é", "a,b", ""] {
        let mut p = pair();
        p.refresh_token = Secret::new(evil);
        let mut h = HeaderMap::new();
        assert!(rc.try_attach(&mut h, &p).is_err(), "{evil:?}");
        assert!(h.is_empty(), "{evil:?}");
    }
}

#[test]
fn unknown_same_site_falls_back_to_strict_and_is_reported() {
    let mut c = cfg();
    c.refresh_cookie.same_site = "bogus".into();
    let rc = cookie(&c);
    assert!(rc.same_site_was_unknown());
    let mut h = HeaderMap::new();
    rc.attach(&mut h, &pair());
    for line in set_cookies(&h) {
        let (_, _, attrs) = parse(&line);
        assert!(has(&attrs, "SameSite=Strict"), "{line}");
    }
    // The configuration check reports it too.
    assert!(
        SpJwtConfig {
            token_endpoints: c,
            ..SpJwtConfig::default()
        }
        .issues()
        .iter()
        .any(|i| i.key == "token_endpoints.refresh_cookie.same_site")
    );
    assert!(!cookie(&cfg()).same_site_was_unknown());
}

#[test]
fn http_date_formats_known_instants() {
    use sp_jwt_rust::http::http_date;
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(1), "Thu, 01 Jan 1970 00:00:01 GMT");
    assert_eq!(http_date(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
    assert_eq!(http_date(1_800_000_000), "Fri, 15 Jan 2027 08:00:00 GMT");
    assert_eq!(http_date(4_102_444_800), "Fri, 01 Jan 2100 00:00:00 GMT");
    // negative instants clamp to the epoch
    assert_eq!(http_date(-5), "Thu, 01 Jan 1970 00:00:00 GMT");
}

#[test]
fn max_age_is_never_negative_for_an_already_expired_pair() {
    let rc = cookie(&cfg());
    let mut p = pair();
    p.refresh_expires_at = NOW - 10;
    let mut h = HeaderMap::new();
    rc.attach(&mut h, &p);
    let lines = set_cookies(&h);
    let (_, _, attrs) = parse(find(&lines, "sp_refresh_token"));
    assert_eq!(attr(&attrs, "Max-Age"), Some("0"));
}

#[test]
fn reserved_csrf_header_names_are_rejected() {
    for name in [
        "Set-Cookie",
        "set-cookie",
        "Cookie",
        "Authorization",
        "Content-Type",
        "Content-Length",
        "content-encoding",
        "Cache-Control",
        "Host",
        "Connection",
        "Transfer-Encoding",
        "Upgrade",
        "Keep-Alive",
        "Proxy-Authorization",
        "TE",
        "Trailer",
    ] {
        let mut c = cfg();
        c.csrf.header = name.into();
        assert!(RefreshCookie::new(&c).is_err(), "{name}");
        assert_eq!(
            RefreshCookie::validate(&c),
            Err("token_endpoints.csrf.header"),
            "{name}"
        );
    }
    let mut ok = cfg();
    ok.csrf.header = "X-SP-CSRF".into();
    assert!(RefreshCookie::new(&ok).is_ok());
}

#[test]
fn empty_or_root_route_prefix_gives_a_cookie_path_that_matches_the_route() {
    for prefix in ["", "/", "//"] {
        let mut c = cfg();
        c.route_prefix = prefix.into();
        let mut headers = HeaderMap::new();
        cookie(&c).attach(&mut headers, &pair());
        let lines = set_cookies(&headers);
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("sp_refresh_token=") && l.contains("Path=/token;")),
            "{prefix:?}: {lines:?}"
        );
        assert!(!lines.iter().any(|l| l.contains("//")), "{prefix:?}");
    }
}
