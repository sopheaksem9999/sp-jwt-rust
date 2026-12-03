//! SPAPI-40 Task 3: access-token validation, `LastUsedThrottle`, the authenticator binding.

mod common;

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{CountingStore, NOW, Rig, rig, rig_over, rig_with};
use laravel::auth::{Authenticate, Authenticated};
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::Map;
use sp_jwt_rust::guards::AccessTokenAuthenticator;
use sp_jwt_rust::testing::{TestSubject, test_builder};
use sp_jwt_rust::token::{JwtCodec, LastUsedThrottle, NewAccessClaims};
use sp_jwt_rust::{
    AccessTokenRecord, ConfigSigningKeyRepository, IssuedRows, JwtGuard, JwtPrincipal,
    RefreshTokenRecord, SpJwtError, SpJwtRustServiceProvider, TokenContext, TokenStore,
};
use uuid::Uuid;

fn ctx() -> TokenContext {
    TokenContext::new().unwrap()
}

async fn issue(r: &Rig) -> sp_jwt_rust::TokenPair {
    r.service
        .issue_token_pair(
            &TestSubject::new("1"),
            ctx().with_scopes(vec!["orders:read".into()]),
        )
        .await
        .unwrap()
}

/// Signs a JWT with `jti`/`sub`/`sid`/`scopes` and inserts rows built from the given values
/// (so a test can make the row disagree with the token).
struct Crafted {
    jwt: String,
}

async fn craft(
    r: &Rig,
    jti: Uuid,
    claim: (&str, Uuid, &[&str]),
    row: (&str, Uuid, &[&str], i64),
) -> Crafted {
    let repo = Arc::new(ConfigSigningKeyRepository::new(&r.cfg).unwrap());
    let codec = JwtCodec::new(repo, &r.cfg, r.clock.clone());
    let claims = codec
        .claims_for(NewAccessClaims {
            sub: claim.0.to_owned(),
            jti,
            sid: claim.1,
            scopes: claim.2.iter().map(|s| (*s).to_owned()).collect(),
            subject: None,
            audience: None,
            custom: Map::new(),
        })
        .unwrap();
    let (jwt, _) = codec.sign(&claims).unwrap();
    let access = AccessTokenRecord {
        id: jti,
        user_type: "user".into(),
        user_id: row.0.to_owned(),
        session_id: row.1,
        device_id: None,
        device_name: None,
        subject_type: None,
        subject_id: None,
        scopes: row.2.iter().map(|s| (*s).to_owned()).collect(),
        claims: Map::new(),
        issuer: "https://issuer.test".into(),
        audience: None,
        key_id: Some("test-key".into()),
        ip_address: None,
        user_agent: None,
        last_used_at: None,
        revoked_at: None,
        expires_at: row.3,
        created_at: NOW,
    };
    let refresh = RefreshTokenRecord {
        id: Uuid::new_v4(),
        access_token_id: jti,
        user_type: "user".into(),
        user_id: row.0.to_owned(),
        session_id: row.1,
        secret_hash: "0".repeat(64),
        hash_key_id: None,
        scopes: vec![],
        claims: Map::new(),
        replaced_by_id: None,
        revoked_at: None,
        expires_at: NOW + 1000,
        created_at: NOW,
    };
    r.store
        .insert_pair(IssuedRows { access, refresh })
        .await
        .unwrap();
    Crafted { jwt }
}

#[tokio::test]
async fn issued_token_validates_and_returns_row() {
    let r = rig();
    let pair = issue(&r).await;
    let row = r
        .service
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(row.id, pair.access_id);
    assert_eq!(row.user_id, "1");
    assert_eq!(row.session_id, pair.session_id);
    assert_eq!(row.scopes, ["orders:read"]);
    // garbage and a token with a bad signature are Unauthenticated
    assert_eq!(
        r.service.validate_access_token("not.a.jwt").await,
        Err(SpJwtError::Unauthenticated)
    );
    let mut forged = pair.access_token.expose().to_owned();
    forged.push('x');
    assert_eq!(
        r.service.validate_access_token(&forged).await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn revoked_row_rejected() {
    let r = rig();
    let pair = issue(&r).await;
    r.store.revoke_access(pair.access_id, NOW).await.unwrap();
    assert_eq!(
        r.service
            .validate_access_token(pair.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn row_missing_rejected() {
    let r = rig();
    let pair = issue(&r).await;
    // a second service with its own empty store accepts the same signature but has no row
    let other = rig();
    assert_eq!(
        other
            .service
            .validate_access_token(pair.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn expired_row_rejected_but_within_skew_accepted() {
    // The real flow: exp = NOW + 900, skew 60.
    let r = rig();
    let pair = issue(&r).await;
    r.clock.set(NOW + 900 + 59);
    assert!(
        r.service
            .validate_access_token(pair.access_token.expose())
            .await
            .is_ok()
    );
    r.clock.set(NOW + 900 + 61);
    assert_eq!(
        r.service
            .validate_access_token(pair.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );

    // The row's own expiry, independent of the JWT's `exp` (the row was shortened).
    let r = rig();
    let sid = Uuid::from_u128(5);
    let ok = craft(
        &r,
        Uuid::from_u128(10),
        ("1", sid, &["a"]),
        ("1", sid, &["a"], NOW - 59),
    )
    .await;
    let late = craft(
        &r,
        Uuid::from_u128(11),
        ("1", sid, &["a"]),
        ("1", sid, &["a"], NOW - 61),
    )
    .await;
    assert!(r.service.validate_access_token(&ok.jwt).await.is_ok());
    assert_eq!(
        r.service.validate_access_token(&late.jwt).await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn claims_that_disagree_with_row_sub_or_sid_rejected() {
    let r = rig();
    let sid = Uuid::from_u128(5);
    let exp = NOW + 900;
    let same = craft(
        &r,
        Uuid::from_u128(20),
        ("1", sid, &["a"]),
        ("1", sid, &["a"], exp),
    )
    .await;
    let sub = craft(
        &r,
        Uuid::from_u128(21),
        ("1", sid, &["a"]),
        ("2", sid, &["a"], exp),
    )
    .await;
    let sid_mismatch = craft(
        &r,
        Uuid::from_u128(22),
        ("1", sid, &["a"]),
        ("1", Uuid::from_u128(6), &["a"], exp),
    )
    .await;
    let scopes = craft(
        &r,
        Uuid::from_u128(23),
        ("1", sid, &["a"]),
        ("1", sid, &["a", "admin"], exp),
    )
    .await;
    assert!(r.service.validate_access_token(&same.jwt).await.is_ok());
    for bad in [&sub, &sid_mismatch, &scopes] {
        assert_eq!(
            r.service.validate_access_token(&bad.jwt).await,
            Err(SpJwtError::Unauthenticated)
        );
    }
}

#[test]
fn throttle_due_matrix() {
    let now = 10_000;
    // interval 0 (and negative): always
    assert!(LastUsedThrottle::due(Some(now), 0, now));
    assert!(LastUsedThrottle::due(Some(now), -3, now));
    // never used: always
    assert!(LastUsedThrottle::due(None, 5, now));
    // interval 5: skip inside the window, write at exactly 5 minutes
    assert!(!LastUsedThrottle::due(Some(now - 299), 5, now));
    assert!(LastUsedThrottle::due(Some(now - 300), 5, now));
    assert!(LastUsedThrottle::due(Some(now - 301), 5, now));
    // clock moved backwards (last use in the future): not due, no overflow
    assert!(!LastUsedThrottle::due(Some(now + 10), 5, now));
    assert!(!LastUsedThrottle::due(Some(i64::MAX), 5, i64::MIN));
    assert!(!LastUsedThrottle::due(Some(0), i64::MAX, now));
    assert!(LastUsedThrottle::due(Some(i64::MIN), 5, i64::MAX));
}

async fn last_used(r: &Rig, id: Uuid) -> Option<i64> {
    r.store.find_access(id).await.unwrap().unwrap().last_used_at
}

#[tokio::test]
async fn last_used_written_per_throttle_and_store_error_does_not_fail_auth() {
    // interval 0: every authenticated request writes
    let r = rig();
    let pair = issue(&r).await;
    let bearer = pair.access_token.expose().to_owned();
    r.service.authenticate(&bearer).await.unwrap();
    r.clock.advance(1);
    r.service.authenticate(&bearer).await.unwrap();
    assert_eq!(r.store.count("touch_last_used"), 2);
    assert_eq!(last_used(&r, pair.access_id).await, Some(NOW + 1));

    // interval 5: first write, skipped inside the window, written at exactly 5 minutes
    let r = rig_with(|c| c.last_used_interval_minutes = 5);
    let pair = issue(&r).await;
    let bearer = pair.access_token.expose().to_owned();
    r.service.authenticate(&bearer).await.unwrap();
    assert_eq!(r.store.count("touch_last_used"), 1);
    r.clock.set(NOW + 299);
    r.service.authenticate(&bearer).await.unwrap();
    assert_eq!(r.store.count("touch_last_used"), 1);
    assert_eq!(last_used(&r, pair.access_id).await, Some(NOW));
    r.clock.set(NOW + 300);
    r.service.authenticate(&bearer).await.unwrap();
    assert_eq!(r.store.count("touch_last_used"), 2);
    assert_eq!(last_used(&r, pair.access_id).await, Some(NOW + 300));
    // clock moves backwards: no panic, no write, still authenticated
    r.clock.set(NOW + 100);
    r.service.authenticate(&bearer).await.unwrap();
    assert_eq!(r.store.count("touch_last_used"), 2);

    // a failing write never fails the request
    let r = rig();
    let pair = issue(&r).await;
    r.store.fail_touch.store(true, Ordering::SeqCst);
    let principal = r.service.authenticate(pair.access_token.expose()).await;
    assert!(principal.is_ok());
    assert_eq!(r.store.count("touch_last_used"), 1);

    // an invalid token never touches anything
    let r = rig_over(r.cfg.clone(), Arc::new(CountingStore::default()));
    assert_eq!(
        r.service.authenticate("bogus").await,
        Err(SpJwtError::Unauthenticated)
    );
    assert_eq!(r.store.count("touch_last_used"), 0);
}

#[tokio::test]
async fn authenticator_returns_principal_from_the_row() {
    let r = rig();
    let pair = issue(&r).await;
    let p: JwtPrincipal = r
        .service
        .authenticate(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(p.subject_id, "1");
    assert_eq!(p.subject_type, "user");
    assert_eq!(p.session_id, pair.session_id);
    assert_eq!(p.token_id, pair.access_id);
    assert_eq!(p.scopes, ["orders:read"]);
}

thread_local! {
    static RIG: RefCell<Option<Rig>> = const { RefCell::new(None) };
}

async fn me(principal: Authenticated<JwtPrincipal>) -> String {
    format!(
        "sub={} scopes={}",
        principal.subject_id,
        principal.scopes.join(",")
    )
}

fn guarded_app() -> Application {
    let r = rig();
    let provider = SpJwtRustServiceProvider::new().with_authenticator(r.service.clone());
    RIG.with(|slot| *slot.borrow_mut() = Some(r));
    test_builder(provider)
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .get("/me", me)
                    .middleware(Authenticate::via::<JwtGuard>());
            });
        })
        .create()
}

#[laravel::test(app = guarded_app)]
async fn guard_end_to_end_inserts_principal_with_scopes_and_revoked_token_gets_401(
    app: Application,
) {
    let (pair, store) = RIG.with(|slot| {
        let slot = slot.borrow();
        let r = slot.as_ref().unwrap();
        (r.service.clone(), r.store.clone())
    });
    let issued = pair
        .issue_token_pair(
            &TestSubject::new("1"),
            ctx().with_scopes(vec!["orders:read".into(), "orders:write".into()]),
        )
        .await
        .unwrap();
    let bearer = format!("Bearer {}", issued.access_token.expose());
    app.get("/me")
        .header("authorization", bearer.as_str())
        .await
        .assert_ok()
        .assert_see("sub=1 scopes=orders:read,orders:write");
    app.get("/me").await.assert_unauthorized();
    app.get("/me")
        .header("authorization", "Bearer not-a-jwt")
        .await
        .assert_unauthorized();
    store.revoke_access(issued.access_id, NOW).await.unwrap();
    app.get("/me")
        .header("authorization", bearer.as_str())
        .await
        .assert_unauthorized();
}
