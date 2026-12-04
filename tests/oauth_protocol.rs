//! SPAPI-47a Task 1: OAuth typed errors, request parsing, client authentication, response shaping.

use laravel::http::header::{AUTHORIZATION, CACHE_CONTROL, PRAGMA, WWW_AUTHENTICATE};
use laravel::http::{HeaderMap, HeaderValue};
use serde_json::{Value, json};
use sp_jwt_rust::modules::oauth::{
    ClientCredentials, MAX_BODY_BYTES, OAuthError, OAuthRequest, client_credentials,
    error_response, token_response_headers,
};

const ALL: [OAuthError; 11] = [
    OAuthError::InvalidRequest,
    OAuthError::InvalidClient,
    OAuthError::InvalidGrant,
    OAuthError::InvalidScope,
    OAuthError::UnsupportedGrantType,
    OAuthError::AccessDenied,
    OAuthError::AuthorizationPending,
    OAuthError::SlowDown,
    OAuthError::ExpiredToken,
    OAuthError::ServerError,
    OAuthError::UnsupportedResponseType,
];

fn basic(raw: &[u8]) -> HeaderMap {
    use base64::Engine;
    let mut h = HeaderMap::new();
    let v = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(raw)
    );
    h.insert(AUTHORIZATION, HeaderValue::from_str(&v).unwrap());
    h
}

fn form(body: &str) -> OAuthRequest {
    OAuthRequest::parse(Some("application/x-www-form-urlencoded"), body.as_bytes()).unwrap()
}

#[test]
fn error_code_status_and_description_table_matches_rfc_6749() {
    let table: [(OAuthError, &str, u16, &str); 11] = [
        (
            OAuthError::InvalidRequest,
            "invalid_request",
            400,
            "The request is invalid.",
        ),
        (
            OAuthError::InvalidClient,
            "invalid_client",
            401,
            "OAuth client is invalid.",
        ),
        (
            OAuthError::InvalidGrant,
            "invalid_grant",
            400,
            "The grant is invalid or has expired.",
        ),
        (
            OAuthError::InvalidScope,
            "invalid_scope",
            400,
            "OAuth scope is not allowed for this client.",
        ),
        (
            OAuthError::UnsupportedGrantType,
            "unsupported_grant_type",
            400,
            "OAuth grant type is unsupported.",
        ),
        (
            OAuthError::AccessDenied,
            "access_denied",
            400,
            "The user denied the request.",
        ),
        (
            OAuthError::AuthorizationPending,
            "authorization_pending",
            400,
            "The user has not approved the request yet.",
        ),
        (
            OAuthError::SlowDown,
            "slow_down",
            400,
            "Polling too fast; wait longer between requests.",
        ),
        (
            OAuthError::ExpiredToken,
            "expired_token",
            400,
            "The device code has expired.",
        ),
        (
            OAuthError::ServerError,
            "server_error",
            500,
            "The server could not process the request.",
        ),
        (
            OAuthError::UnsupportedResponseType,
            "unsupported_response_type",
            400,
            "The response type is not supported.",
        ),
    ];
    for (e, code, status, text) in table {
        assert_eq!(e.code(), code);
        assert_eq!(e.status(), status, "{code}");
        assert_eq!(e.description(), text);
        assert_eq!(
            e.body(false),
            json!({"error": code, "error_description": text})
        );
    }
}

#[test]
fn error_body_never_contains_request_values() {
    // descriptions are constants: no request text can reach a body, whatever the request said
    let probes = [
        "client-id-0123456789",
        "s3cr3t-value-abcdef",
        "spoat_abcdefghijklmnopqrstuvwx.00ff",
        "<script>alert(1)</script>",
        "' OR 1=1 --",
        "\u{0}\u{1}\n",
    ];
    for probe in probes {
        let req = form(&format!(
            "client_id={probe}&client_secret={probe}&code={probe}&token={probe}"
        ));
        for e in ALL {
            for legacy in [false, true] {
                let body = e.body(legacy).to_string();
                for key in ["client_id", "client_secret", "code", "token"] {
                    if let Some(v) = req.get(key) {
                        assert!(!v.is_empty() && !body.contains(v), "{key} echoed in {body}");
                    }
                }
            }
        }
    }
}

#[test]
fn invalid_client_response_has_www_authenticate_basic() {
    let res = error_response(OAuthError::InvalidClient, false);
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(
        res.headers().get(WWW_AUTHENTICATE).unwrap(),
        "Basic realm=\"oauth\""
    );
    assert_eq!(res.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    let other = error_response(OAuthError::InvalidGrant, false);
    assert_eq!(other.status().as_u16(), 400);
    assert!(other.headers().get(WWW_AUTHENTICATE).is_none());
}

#[test]
fn legacy_body_is_message_only_with_same_status() {
    for e in ALL {
        assert_eq!(e.body(true), json!({"message": e.description()}));
        let res = error_response(e, true);
        assert_eq!(res.status().as_u16(), e.status());
    }
}

#[test]
fn parse_form_and_json_bodies_and_reject_arrays_numbers_and_nested_values_as_invalid_request() {
    let r = form("grant_type=client_credentials&scope=a%20b&empty=");
    assert_eq!(r.get("grant_type"), Some("client_credentials"));
    assert_eq!(r.get("scope"), Some("a b"));
    // an empty value is absent (Laravel converts empty strings to null)
    assert_eq!(r.get("empty"), None);
    assert_eq!(r.require("empty"), Err(OAuthError::InvalidRequest));
    assert_eq!(r.require("nope"), Err(OAuthError::InvalidRequest));

    let j = OAuthRequest::parse(
        Some("application/json; charset=utf-8"),
        br#"{"grant_type":"refresh_token","unknown":"x"}"#,
    )
    .unwrap();
    assert_eq!(j.get("grant_type"), Some("refresh_token"));
    for bad in [
        r#"{"a":1}"#,
        r#"{"a":true}"#,
        r#"{"a":null}"#,
        r#"{"a":["x"]}"#,
        r#"{"a":{"b":"c"}}"#,
        r#"["a"]"#,
        r#""str""#,
        "not json",
    ] {
        assert_eq!(
            OAuthRequest::parse(Some("application/json"), bad.as_bytes()).err(),
            Some(OAuthError::InvalidRequest),
            "{bad}"
        );
    }
    // no body and an unknown content type are an empty request
    assert_eq!(OAuthRequest::parse(None, b"").unwrap().get("x"), None);
    assert_eq!(
        OAuthRequest::parse(Some("text/plain"), b"a=b")
            .unwrap()
            .get("a"),
        None
    );
}

#[test]
fn body_over_16kib_is_rejected_before_parsing() {
    assert_eq!(MAX_BODY_BYTES, 16 * 1024);
    let ok = format!("a={}", "x".repeat(MAX_BODY_BYTES - 2));
    assert!(OAuthRequest::parse(Some("application/x-www-form-urlencoded"), ok.as_bytes()).is_ok());
    let big = format!("a={}", "x".repeat(MAX_BODY_BYTES));
    assert_eq!(
        OAuthRequest::parse(Some("application/x-www-form-urlencoded"), big.as_bytes()).err(),
        Some(OAuthError::InvalidRequest)
    );
    // oversize wins even over an unparsable JSON body
    let junk = vec![b'{'; MAX_BODY_BYTES + 1];
    assert_eq!(
        OAuthRequest::parse(Some("application/json"), &junk).err(),
        Some(OAuthError::InvalidRequest)
    );
}

#[test]
fn duplicate_form_keys_use_first_value() {
    let r = form("client_id=first&client_id=second");
    assert_eq!(r.get("client_id"), Some("first"));
}

#[test]
fn basic_auth_wins_over_body_credentials_and_uses_raw_bytes() {
    let req = form("client_id=body-id&client_secret=body-secret");
    let creds = client_credentials(&basic(b"basic-id:basic-secret"), &req, "").unwrap();
    assert_eq!(creds.client_id, "basic-id");
    assert_eq!(
        creds.client_secret.as_ref().unwrap().expose(),
        "basic-secret"
    );
    // raw bytes: a '%' or '+' is not form-decoded, a ':' in the secret stays in the secret
    let creds = client_credentials(&basic(b"a%20b+c:se:cr%41t"), &form(""), "").unwrap();
    assert_eq!(creds.client_id, "a%20b+c");
    assert_eq!(creds.client_secret.unwrap().expose(), "se:cr%41t");
    // body credentials when there is no Authorization header
    let creds = client_credentials(&HeaderMap::new(), &req, "").unwrap();
    assert_eq!(creds.client_id, "body-id");
    assert_eq!(creds.client_secret.unwrap().expose(), "body-secret");
    // a public client sends no secret; an empty one is none
    let creds = client_credentials(&basic(b"pub-id:"), &form(""), "").unwrap();
    assert!(creds.client_secret.is_none());
    // a non-Basic Authorization header is ignored
    let mut bearer = HeaderMap::new();
    bearer.insert(AUTHORIZATION, HeaderValue::from_static("Bearer abc"));
    let creds = client_credentials(&bearer, &req, "").unwrap();
    assert_eq!(creds.client_id, "body-id");
}

#[test]
fn client_secret_in_query_string_is_invalid_client() {
    let req = form("client_id=id&client_secret=body");
    for query in [
        "client_secret=x",
        "a=b&client_secret=",
        "client_secret",
        "x=1&client%5Fsecret=1",
    ] {
        assert_eq!(
            client_credentials(&HeaderMap::new(), &req, query).err(),
            Some(OAuthError::InvalidClient),
            "{query}"
        );
        assert_eq!(
            client_credentials(&basic(b"id:secret"), &req, query).err(),
            Some(OAuthError::InvalidClient),
            "{query}"
        );
    }
    // other query parameters are ignored, including a client_id there
    let creds = client_credentials(&HeaderMap::new(), &req, "client_id=evil&x=1").unwrap();
    assert_eq!(creds.client_id, "id");
}

#[test]
fn client_id_over_64_bytes_is_invalid_client() {
    let long = "a".repeat(65);
    assert_eq!(
        client_credentials(&HeaderMap::new(), &form(&format!("client_id={long}")), "").err(),
        Some(OAuthError::InvalidClient)
    );
    assert_eq!(
        client_credentials(&basic(format!("{long}:s").as_bytes()), &form(""), "").err(),
        Some(OAuthError::InvalidClient)
    );
    let huge = "a".repeat(100 * 1024);
    assert!(client_credentials(&basic(format!("{huge}:s").as_bytes()), &form(""), "").is_err());
    let ok = "a".repeat(64);
    assert!(client_credentials(&HeaderMap::new(), &form(&format!("client_id={ok}")), "").is_ok());
    // a missing client id
    assert_eq!(
        client_credentials(&HeaderMap::new(), &form("client_secret=x"), "").err(),
        Some(OAuthError::InvalidClient)
    );
}

#[test]
fn malformed_basic_header_is_invalid_client() {
    let req = form("client_id=body-id&client_secret=body-secret");
    for value in [
        "Basic !!!notbase64",
        "Basic",
        "Basic ",
        "Basic Zm9v",         /* foo: no colon */
        "Basic OnNlY3JldA==", /* :secret */
    ] {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        assert_eq!(
            client_credentials(&h, &req, "").err(),
            Some(OAuthError::InvalidClient),
            "{value}"
        );
    }
    // not UTF-8 after decoding
    assert_eq!(
        client_credentials(&basic(&[0xff, 0xfe, b':', b'x']), &req, "").err(),
        Some(OAuthError::InvalidClient)
    );
    // two Authorization headers are refused, never "the first wins"
    let mut two = basic(b"a:b");
    two.append(AUTHORIZATION, HeaderValue::from_static("Basic Yzpk"));
    assert_eq!(
        client_credentials(&two, &req, "").err(),
        Some(OAuthError::InvalidClient)
    );
}

#[test]
fn token_response_headers_are_no_store() {
    let h = token_response_headers();
    assert_eq!(h.get(CACHE_CONTROL).unwrap(), "no-store");
    assert_eq!(h.get(PRAGMA).unwrap(), "no-cache");
}

#[test]
fn credentials_debug_never_prints_the_secret() {
    let c = ClientCredentials {
        client_id: "id".into(),
        client_secret: Some(sp_jwt_rust::Secret::new("hunter2-secret")),
    };
    assert!(!format!("{c:?}").contains("hunter2"));
    let _: Value = json!(null);
}
