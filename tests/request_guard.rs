//! SPAPI-38 Task 6: the JWT request guard, driven through the app's HTTP test client.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::auth::{Authenticate, Authenticated};
use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use serde_json::Map;
use sp_jwt_rust::guards::{AccessTokenAuthenticator, JwtGuard, bearer_token};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{BoxFuture, JwtPrincipal, SpJwtError, SpJwtResult, SpJwtRustServiceProvider};
use uuid::Uuid;

#[derive(Default)]
struct Stub {
    calls: Arc<AtomicUsize>,
}

impl AccessTokenAuthenticator for Stub {
    fn authenticate<'a>(&'a self, bearer: &'a str) -> BoxFuture<'a, SpJwtResult<JwtPrincipal>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match bearer {
                "good-token" => Ok(JwtPrincipal {
                    subject_id: "42".into(),
                    subject_type: "user".into(),
                    session_id: Uuid::nil(),
                    token_id: Uuid::nil(),
                    scopes: vec!["orders:read".into(), "orders:write".into()],
                    claims: Map::new(),
                }),
                "limited" => Err(SpJwtError::RateLimited {
                    retry_after_secs: 30,
                }),
                "forbidden" => Err(SpJwtError::Forbidden),
                "csrf" => Err(SpJwtError::CsrfMismatch),
                "broken-store" => Err(SpJwtError::Store("db down".into())),
                _ => Err(SpJwtError::Unauthenticated),
            }
        })
    }
}

async fn me(principal: Authenticated<JwtPrincipal>) -> String {
    format!(
        "sub={} type={} scopes={}",
        principal.subject_id,
        principal.subject_type,
        principal.scopes.join(",")
    )
}

fn builder(provider: SpJwtRustServiceProvider) -> ApplicationBuilder {
    test_builder(provider).with_routing(|routing, _| {
        routing.routes(|route| {
            route
                .get("/me", me)
                .middleware(Authenticate::via::<JwtGuard>());
            // the host forgot the middleware
            route.get("/bare", me);
        });
    })
}

thread_local! {
    static CALLS: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
}

fn with_stub() -> Application {
    let calls = CALLS.with(Arc::clone);
    calls.store(0, Ordering::SeqCst);
    builder(SpJwtRustServiceProvider::new().with_authenticator(Arc::new(Stub { calls }))).create()
}

fn without_authenticator() -> Application {
    builder(SpJwtRustServiceProvider::new()).create()
}

fn calls() -> usize {
    CALLS.with(|c| c.load(Ordering::SeqCst))
}

#[laravel::test(app = with_stub)]
async fn missing_header_is_unauthenticated_and_authenticator_not_called(app: Application) {
    app.get("/me").await.assert_unauthorized();
    assert_eq!(calls(), 0);
}

#[laravel::test(app = with_stub)]
async fn non_bearer_scheme_and_empty_token_are_unauthenticated(app: Application) {
    for value in [
        "Basic good-token",
        "Bearer",
        "Bearer   ",
        "good-token",
        "Token good-token",
    ] {
        app.get("/me")
            .header("authorization", value)
            .await
            .assert_unauthorized();
    }
    assert_eq!(calls(), 0);
}

#[laravel::test(app = with_stub)]
async fn header_over_16kib_is_rejected_before_authenticator(app: Application) {
    let huge = format!("Bearer {}", "a".repeat(1024 * 1024));
    app.get("/me")
        .header("authorization", huge.as_str())
        .await
        .assert_unauthorized();
    let edge = format!("Bearer {}", "a".repeat(16 * 1024));
    app.get("/me")
        .header("authorization", edge.as_str())
        .await
        .assert_unauthorized();
    assert_eq!(calls(), 0);
}

#[laravel::test(app = with_stub)]
async fn valid_stub_token_inserts_jwt_principal_with_scopes(app: Application) {
    app.get("/me")
        .header("authorization", "Bearer good-token")
        .await
        .assert_ok()
        .assert_see("sub=42 type=user scopes=orders:read,orders:write");
    app.get("/me")
        .header("authorization", "bEaReR good-token")
        .await
        .assert_ok();
    app.get("/me")
        .header("authorization", "Bearer wrong")
        .await
        .assert_unauthorized();
    assert_eq!(calls(), 3);
}

#[laravel::test(app = with_stub)]
async fn a_store_failure_is_a_server_error_that_never_echoes_detail(app: Application) {
    app.get("/me")
        .header("authorization", "Bearer broken-store")
        .await
        .assert_server_error()
        .assert_dont_see("db down");
}

#[laravel::test(app = without_authenticator)]
async fn guard_with_no_authenticator_bound_fails_closed_401(app: Application) {
    app.get("/me")
        .header("authorization", "Bearer good-token")
        .await
        .assert_unauthorized();
}

#[test]
fn bearer_token_parses_case_insensitive_scheme_and_refuses_blank_oversized_and_non_utf8_values() {
    use laravel::http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
    let get = |v: &[u8]| {
        let mut h = HeaderMap::new();
        h.insert(AUTHORIZATION, HeaderValue::from_bytes(v).unwrap());
        bearer_token(&h).map(str::to_owned)
    };
    assert_eq!(get(b"Bearer abc.def.ghi").as_deref(), Some("abc.def.ghi"));
    assert_eq!(get(b"bearer abc").as_deref(), Some("abc"));
    assert_eq!(get(b"BEARER abc").as_deref(), Some("abc"));
    assert_eq!(get(b"Bearer    abc").as_deref(), Some("abc"));
    assert_eq!(get(b"Bearer "), None);
    assert_eq!(get(b"Bearer"), None);
    assert_eq!(get(b""), None);
    assert_eq!(get(b"Basic abc"), None);
    assert_eq!(get(b"Bearerabc"), None);
    assert_eq!(get(b"Bearer a b"), None);
    assert_eq!(get(b"Bearer \xff\xfe"), None); // non-UTF-8
    let big = format!("Bearer {}", "a".repeat(16 * 1024));
    assert_eq!(get(big.as_bytes()), None);
    let ok = format!("Bearer {}", "a".repeat(16 * 1024 - 7));
    assert!(get(ok.as_bytes()).is_some());
    assert_eq!(bearer_token(&HeaderMap::new()), None);
    // two Authorization headers are ambiguous: refused
    let mut two = HeaderMap::new();
    two.append(AUTHORIZATION, HeaderValue::from_static("Bearer a"));
    two.append(AUTHORIZATION, HeaderValue::from_static("Bearer b"));
    assert_eq!(bearer_token(&two), None);
}

/// An authenticator may answer RateLimited / Forbidden / CsrfMismatch, but a laravel-rust
/// `RequestGuard` can only return a user or none, so these are a guest: 401, never 200, 403
/// or 429. (Rate limiting belongs in middleware in front of the guard.)
#[laravel::test(app = with_stub)]
async fn rate_limited_forbidden_and_csrf_authenticator_errors_are_a_guest_401(app: Application) {
    for token in ["limited", "forbidden", "csrf"] {
        let value = format!("Bearer {token}");
        app.get("/me")
            .header("authorization", value.as_str())
            .await
            .assert_unauthorized();
    }
    assert_eq!(calls(), 3);
}

/// `Authenticated<JwtPrincipal>` without `Authenticate::via::<JwtGuard>()` never yields a
/// principal: it fails closed with a server error, even with a valid token.
#[laravel::test(app = with_stub)]
async fn route_without_the_guard_middleware_fails_closed_never_200(app: Application) {
    app.get("/bare")
        .header("authorization", "Bearer good-token")
        .await
        .assert_server_error();
    app.get("/bare").await.assert_server_error();
    assert_eq!(calls(), 0);
}
