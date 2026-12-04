//! SPAPI-47a Task 4: opaque tokens, resource-token validation, introspection and revocation.

mod oauth_common;

use std::sync::atomic::Ordering;

use oauth_common::rig::{NOW, Rig, SpyTokens, data};
use serde_json::json;
use sp_jwt_rust::modules::oauth::{
    ClientCredentials, OAuthClientData, OAuthError, OAuthIntrospection, OAuthTokenStore,
};
use sp_jwt_rust::{Secret, SpJwtEvent};

async fn client(rig: &Rig, name: &str) -> sp_jwt_rust::modules::oauth::OAuthClientRecord {
    rig.client(data(name)).await.client
}

#[tokio::test]
async fn access_token_roundtrip_validates_and_principal_scopes_are_exact() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, row) = rig
        .plant_access(&c, &["orders:read", "*"], Some(("user", "42")), |_| {})
        .await;
    let p = rig.service().validate_resource_token(&token).await.unwrap();
    assert_eq!(p.client_id, c.id);
    assert_eq!(p.user_type.as_deref(), Some("user"));
    assert_eq!(p.user_id.as_deref(), Some("42"));
    assert_eq!(p.grant_type, "authorization_code");
    assert_eq!(p.token_id, row.id);
    assert_eq!(p.expires_at, NOW + 3600);
    assert_eq!(p.claims["tenant"], json!(7));
    assert!(p.can("orders:read") && p.can("*"));
    assert!(!p.can("orders") && !p.can("orders:read ") && !p.can("ORDERS:READ") && !p.can(""));
    let (token2, _) = rig.plant_access(&c, &["orders:read"], None, |_| {}).await;
    let p2 = rig
        .service()
        .validate_resource_token(&token2)
        .await
        .unwrap();
    assert!(p2.user_id.is_none() && !p2.can("*") && !p2.can("anything"));
}

#[tokio::test]
async fn expired_revoked_wrong_secret_unknown_malformed_oversized_all_invalid_grant() {
    let rig = Rig::new();
    let spy = SpyTokens::new(rig.store.clone());
    let svc = rig.service_with(spy.clone());
    let c = client(&rig, "A").await;
    let (good, row) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    let (expired, _) = rig
        .plant_access(&c, &["a"], None, |r| r.expires_at = NOW - 1)
        .await;
    let (revoked, _) = rig
        .plant_access(&c, &["a"], None, |r| r.revoked_at = Some(NOW - 5))
        .await;
    let wrong_secret = format!("{}.{}", row.public_id, "0".repeat(64));
    let unknown = format!("spoat_{}.{}", "z".repeat(24), "1".repeat(64));
    let base = spy.finds.load(Ordering::SeqCst);
    assert!(svc.validate_resource_token(&good).await.is_ok());
    for bad in [&expired, &revoked, &wrong_secret, &unknown] {
        assert_eq!(
            svc.validate_resource_token(bad).await.unwrap_err(),
            OAuthError::InvalidGrant
        );
    }
    let reached = spy.finds.load(Ordering::SeqCst) - base;
    assert_eq!(reached, 5, "the five well-formed tokens reach the store");
    // malformed and oversized never do
    let before = spy.finds.load(Ordering::SeqCst);
    let junk = [
        String::new(),
        "garbage".into(),
        "spoat_".into(),
        ".".into(),
        format!("{good}."),
        good.to_uppercase(),
        format!("{good}\0"),
        "a.b.c".into(),
        "x".repeat(257),
        format!("spoat_{}.{}", "a".repeat(24), "f".repeat(300)),
        "x".repeat(100_000),
    ];
    for t in &junk {
        assert_eq!(
            svc.validate_resource_token(t).await.unwrap_err(),
            OAuthError::InvalidGrant,
            "{t:.20}"
        );
    }
    assert_eq!(
        spy.finds.load(Ordering::SeqCst),
        before,
        "malformed input never reaches the store"
    );
    // a refresh-prefixed string is not an access token
    assert_eq!(
        svc.validate_resource_token(&good.replacen("spoat_", "sport_", 1))
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    // a store outage is a server error, never "invalid token" and never an accepted one
    spy.fail_find.store(true, Ordering::SeqCst);
    assert_eq!(
        svc.validate_resource_token(&good).await.unwrap_err(),
        OAuthError::ServerError
    );
}

#[tokio::test]
async fn expiry_boundary_now_equals_expires_at_is_invalid() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, _) = rig
        .plant_access(&c, &["a"], None, |r| r.expires_at = NOW + 10)
        .await;
    let svc = rig.service();
    rig.clock.set(NOW + 9);
    assert!(svc.validate_resource_token(&token).await.is_ok());
    rig.clock.set(NOW + 10);
    assert!(svc.validate_resource_token(&token).await.is_err());
    rig.clock.set(NOW + 11);
    assert!(svc.validate_resource_token(&token).await.is_err());
}

#[tokio::test]
async fn client_revoked_after_issue_invalidates_the_token() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let other = client(&rig, "B").await;
    let (token, _) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    let (other_token, _) = rig.plant_access(&other, &["a"], None, |_| {}).await;
    let svc = rig.service();
    assert!(svc.validate_resource_token(&token).await.is_ok());
    rig.clients().revoke_client(c.id).await.unwrap();
    assert!(svc.validate_resource_token(&token).await.is_err());
    assert!(svc.validate_resource_token(&other_token).await.is_ok());
    // the revoked client cannot introspect or revoke either
    let creds = ClientCredentials {
        client_id: c.id.to_string(),
        client_secret: None,
    };
    assert_eq!(
        svc.authenticate_client(&creds).await.unwrap_err(),
        OAuthError::InvalidClient
    );
}

#[tokio::test]
async fn authenticate_client_is_uniform_and_costs_one_hmac_per_failure() {
    let rig = Rig::new();
    let created = rig.client(data("A")).await;
    let secret = created.secret.clone().unwrap();
    let revoked = rig.client(data("R")).await;
    rig.clients()
        .revoke_client(revoked.client.id)
        .await
        .unwrap();
    let svc = rig.service();
    let creds = |id: &str, s: Option<&str>| ClientCredentials {
        client_id: id.into(),
        client_secret: s.map(Secret::new),
    };
    let id = created.client.id.to_string();
    assert!(
        svc.authenticate_client(&creds(&id, Some(secret.expose())))
            .await
            .is_ok()
    );
    let work = || rig.hasher.verify_count() + rig.hasher.dummy_verify_count();
    let cases = [
        creds("not-a-uuid", Some("x")),
        creds(&uuid::Uuid::new_v4().to_string(), Some(secret.expose())),
        creds(
            &revoked.client.id.to_string(),
            revoked.secret.as_ref().map(Secret::expose),
        ),
        creds(&id, None),
        creds(&id, Some("")),
        creds(&id, Some(&"0".repeat(64))),
        creds(&id, Some(&"a".repeat(100_000))),
    ];
    for c in &cases {
        let before = work();
        assert_eq!(
            svc.authenticate_client(c).await.unwrap_err(),
            OAuthError::InvalidClient
        );
        assert_eq!(work() - before, 1, "{}", c.client_id);
    }
}

#[tokio::test]
async fn unknown_public_id_performs_a_dummy_hmac() {
    let rig = Rig::new();
    let svc = rig.service();
    let unknown = format!("spoat_{}.{}", "q".repeat(24), "2".repeat(64));
    let (d, v) = (rig.hasher.dummy_verify_count(), rig.hasher.verify_count());
    assert!(svc.validate_resource_token(&unknown).await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), d + 1);
    assert_eq!(rig.hasher.verify_count(), v);
    // malformed too: the same work
    assert!(svc.validate_resource_token("junk").await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), d + 2);
    // a known id with a wrong secret verifies for real (one HMAC, not a dummy)
    let c = client(&rig, "A").await;
    let (_, row) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    let (d, v) = (rig.hasher.dummy_verify_count(), rig.hasher.verify_count());
    assert!(
        svc.validate_resource_token(&format!("{}.{}", row.public_id, "0".repeat(64)))
            .await
            .is_err()
    );
    assert_eq!(
        (
            rig.hasher.dummy_verify_count() - d,
            rig.hasher.verify_count() - v
        ),
        (0, 1)
    );
}

#[tokio::test]
async fn last_used_written_per_throttle_and_store_error_does_not_fail_validation() {
    let rig = Rig::new();
    let spy = SpyTokens::new(rig.store.clone());
    let svc = rig.service_with(spy.clone());
    let c = client(&rig, "A").await;
    let (token, row) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    assert_eq!(rig.cfg.last_used_interval_minutes, 5);
    svc.validate_resource_token(&token).await.unwrap();
    assert_eq!(spy.touches.load(Ordering::SeqCst), 1);
    let stored = rig
        .store
        .find_access_by_public_id(&row.public_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.last_used_at, Some(NOW));
    // inside the interval: no write
    rig.clock.advance(60);
    svc.validate_resource_token(&token).await.unwrap();
    assert_eq!(spy.touches.load(Ordering::SeqCst), 1);
    // after it: a write, and a failing write does not fail the validation
    rig.clock.advance(300);
    spy.fail_touch.store(true, Ordering::SeqCst);
    assert!(svc.validate_resource_token(&token).await.is_ok());
    assert_eq!(spy.touches.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn introspect_own_active_token_returns_rfc_members_and_no_claims() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, row) = rig
        .plant_access(&c, &["a", "b"], Some(("user", "42")), |_| {})
        .await;
    let i = rig.service().introspect(&token, &c).await.unwrap();
    assert!(i.active);
    assert_eq!(
        i.to_rfc_json(),
        json!({
            "active": true,
            "scope": "a b",
            "client_id": c.id.to_string(),
            "sub": "42",
            "token_type": "Bearer",
            "exp": NOW + 3600,
            "jti": row.id.to_string(),
        })
    );
    let text = i.to_rfc_json().to_string();
    assert!(!text.contains("tenant") && !text.contains("claims"));
}

#[tokio::test]
async fn introspect_other_clients_token_is_inactive_identical_to_unknown_token() {
    let rig = Rig::new();
    let a = client(&rig, "A").await;
    let b = client(&rig, "B").await;
    let (token, row) = rig
        .plant_access(&a, &["a"], Some(("user", "1")), |_| {})
        .await;
    let svc = rig.service();
    let foreign = svc
        .introspect(&token, &b)
        .await
        .unwrap()
        .to_rfc_json()
        .to_string();
    let unknown = svc
        .introspect(&format!("spoat_{}.{}", "k".repeat(24), "3".repeat(64)), &b)
        .await
        .unwrap()
        .to_rfc_json()
        .to_string();
    let garbage = svc
        .introspect("garbage", &b)
        .await
        .unwrap()
        .to_rfc_json()
        .to_string();
    let wrong = svc
        .introspect(&format!("{}.{}", row.public_id, "9".repeat(64)), &a)
        .await
        .unwrap()
        .to_rfc_json()
        .to_string();
    assert_eq!(foreign, r#"{"active":false}"#);
    assert_eq!(
        (foreign.as_str(), unknown.as_str(), garbage.as_str()),
        (wrong.as_str(), wrong.as_str(), wrong.as_str())
    );
    // the same work for every inactive outcome: one HMAC, never zero
    let work = || rig.hasher.verify_count() + rig.hasher.dummy_verify_count();
    for t in [
        &token,
        "garbage",
        &format!("{}.{}", row.public_id, "9".repeat(64)),
    ] {
        let before = work();
        assert!(!svc.introspect(t, &b).await.unwrap().active);
        assert_eq!(work() - before, 1);
    }
    // revoked, expired, and a revoked owner client are inactive for the owner too
    let (revoked, _) = rig
        .plant_access(&a, &["a"], None, |r| r.revoked_at = Some(NOW))
        .await;
    let (expired, _) = rig
        .plant_access(&a, &["a"], None, |r| r.expires_at = NOW)
        .await;
    assert!(!svc.introspect(&revoked, &a).await.unwrap().active);
    assert!(!svc.introspect(&expired, &a).await.unwrap().active);
    assert!(svc.introspect(&token, &a).await.unwrap().active);
    rig.clients().revoke_client(a.id).await.unwrap();
    assert!(!svc.introspect(&token, &a).await.unwrap().active);
}

#[tokio::test]
async fn introspect_machine_token_has_no_sub() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, _) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    let json = rig
        .service()
        .introspect(&token, &c)
        .await
        .unwrap()
        .to_rfc_json();
    assert_eq!(json["active"], json!(true));
    assert!(json.get("sub").is_none());
}

#[tokio::test]
async fn introspection_store_failure_is_an_error_not_inactive() {
    let rig = Rig::new();
    let spy = SpyTokens::new(rig.store.clone());
    let svc = rig.service_with(spy.clone());
    let c = client(&rig, "A").await;
    let (token, _) = rig.plant_access(&c, &["a"], None, |_| {}).await;
    spy.fail_find.store(true, Ordering::SeqCst);
    assert!(svc.introspect(&token, &c).await.is_err());
    assert!(svc.revoke_token(&token, None, &c).await.is_err());
}

#[tokio::test]
async fn legacy_introspection_is_camel_case() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, row) = rig
        .plant_access(&c, &["a"], Some(("user", "42")), |_| {})
        .await;
    let i = rig.service().introspect(&token, &c).await.unwrap();
    assert_eq!(
        i.to_legacy_json(),
        json!({
            "active": true,
            "clientId": c.id.to_string(),
            "userType": "user",
            "userId": "42",
            "grantType": "authorization_code",
            "scopes": ["a"],
            "claims": {"tenant": 7},
            "tokenId": row.id.to_string(),
            "expiresAt": "2027-01-15T09:00:00.000000Z",
        })
    );
    let inactive = OAuthIntrospection::inactive().to_legacy_json();
    assert_eq!(inactive["active"], json!(false));
    assert!(inactive["clientId"].is_null() && inactive["expiresAt"].is_null());
}

fn refresh_pair(
    rig: &Rig,
    c: &sp_jwt_rust::modules::oauth::OAuthClientRecord,
    family: Option<u128>,
) -> (
    String,
    sp_jwt_rust::modules::oauth::OAuthAccessRecord,
    sp_jwt_rust::modules::oauth::OAuthRefreshRecord,
    String,
) {
    use oauth_common::rig::fresh_parts;
    let (apub, asec) = fresh_parts("spoat_");
    let (rpub, rsec) = fresh_parts("sport_");
    let (ah, rh) = (rig.hasher.hash(&asec), rig.hasher.hash(&rsec));
    let mut access = oauth_common::access_row(0, 0, &apub, family);
    access.id = uuid::Uuid::new_v4();
    access.client_id = c.id;
    access.secret_hash = ah.hash;
    access.hash_key_id = Some(ah.hash_key_id);
    let mut refresh = oauth_common::refresh_row(0, 0, 0, &rpub, family);
    refresh.id = uuid::Uuid::new_v4();
    refresh.client_id = c.id;
    refresh.access_token_id = access.id;
    refresh.secret_hash = rh.hash;
    refresh.hash_key_id = Some(rh.hash_key_id);
    (
        format!("{apub}.{asec}"),
        access,
        refresh,
        format!("{rpub}.{rsec}"),
    )
}

#[tokio::test]
async fn revoke_own_access_token_then_validate_fails_and_refresh_survives() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (access_token, access, refresh, refresh_token) = refresh_pair(&rig, &c, Some(5));
    assert!(
        rig.store
            .insert_pair(access, refresh.clone())
            .await
            .unwrap()
    );
    let svc = rig.service();
    assert!(svc.validate_resource_token(&access_token).await.is_ok());
    svc.revoke_token(&access_token, None, &c).await.unwrap();
    assert!(svc.validate_resource_token(&access_token).await.is_err());
    let r = rig
        .store
        .find_refresh_by_public_id(&refresh.public_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        r.revoked_at, None,
        "an access revoke touches that token only"
    );
    let _ = refresh_token;
}

#[tokio::test]
async fn revoke_own_refresh_token_revokes_family_and_linked_access() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (access_token, access, refresh, refresh_token) = refresh_pair(&rig, &c, Some(5));
    rig.store
        .insert_pair(access, refresh.clone())
        .await
        .unwrap();
    // another pair of the same family and one of another family
    let (sibling_token, sa, sr, _) = refresh_pair(&rig, &c, Some(5));
    rig.store.insert_pair(sa, sr).await.unwrap();
    let (other_token, oa, or, _) = refresh_pair(&rig, &c, Some(6));
    rig.store.insert_pair(oa, or).await.unwrap();
    let svc = rig.service();
    svc.revoke_token(&refresh_token, Some("refresh_token"), &c)
        .await
        .unwrap();
    for t in [&access_token, &sibling_token] {
        assert!(svc.validate_resource_token(t).await.is_err());
    }
    assert!(svc.validate_resource_token(&other_token).await.is_ok());
    let r = rig
        .store
        .find_refresh_by_public_id(&refresh.public_id)
        .await
        .unwrap()
        .unwrap();
    assert!(r.revoked_at.is_some());
    // a legacy refresh token without a family revokes itself and its linked access token
    let (legacy_access, la, lr, legacy_refresh) = refresh_pair(&rig, &c, None);
    rig.store.insert_pair(la, lr).await.unwrap();
    svc.revoke_token(&legacy_refresh, None, &c).await.unwrap();
    assert!(svc.validate_resource_token(&legacy_access).await.is_err());
    assert!(svc.validate_resource_token(&other_token).await.is_ok());
}

#[tokio::test]
async fn revoke_with_wrong_secret_other_clients_token_or_garbage_is_a_noop_ok() {
    let rig = Rig::new();
    let a = client(&rig, "A").await;
    let b = client(&rig, "B").await;
    let (access_token, access, refresh, refresh_token) = refresh_pair(&rig, &a, Some(5));
    rig.store
        .insert_pair(access.clone(), refresh.clone())
        .await
        .unwrap();
    let svc = rig.service();
    let wrong_access = format!("{}.{}", access.public_id, "0".repeat(64));
    let wrong_refresh = format!("{}.{}", refresh.public_id, "0".repeat(64));
    let work = || rig.hasher.verify_count() + rig.hasher.dummy_verify_count();
    let attempts: [(
        &str,
        &sp_jwt_rust::modules::oauth::OAuthClientRecord,
        Option<&str>,
    ); 9] = [
        (&wrong_access, &a, None),
        (&wrong_refresh, &a, None),
        (&wrong_refresh, &a, Some("refresh_token")),
        (&access_token, &b, None),
        (&refresh_token, &b, None),
        (&refresh_token, &b, Some("refresh_token")),
        ("garbage", &a, None),
        ("", &a, Some("refresh_token")),
        (&"x".repeat(5000), &a, None),
    ];
    for (token, client, hint) in attempts {
        let before = work();
        svc.revoke_token(token, hint, client).await.unwrap();
        assert_eq!(
            work() - before,
            1,
            "one HMAC whatever the failure: {token:.12}"
        );
    }
    assert!(svc.validate_resource_token(&access_token).await.is_ok());
    let r = rig
        .store
        .find_refresh_by_public_id(&refresh.public_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(r.revoked_at, None);
    assert!(
        rig.events
            .events()
            .iter()
            .all(|e| !matches!(e, SpJwtEvent::OAuthTokenRevoked { .. }))
    );
    // a refresh token sent with an access hint, and an access token sent with a refresh hint
    svc.revoke_token(&access_token, Some("refresh_token"), &a)
        .await
        .unwrap();
    assert!(
        svc.validate_resource_token(&access_token).await.is_ok(),
        "the refresh hint looks at refresh tokens only"
    );
    svc.revoke_token(&refresh_token, Some("access_token"), &a)
        .await
        .unwrap();
    assert!(
        svc.validate_resource_token(&access_token).await.is_err(),
        "wrong hint still finds the refresh token"
    );
}

#[tokio::test]
async fn revoked_event_has_ids_only_never_the_token() {
    let rig = Rig::new();
    let c = client(&rig, "A").await;
    let (token, row) = rig
        .plant_access(&c, &["a"], Some(("user", "42")), |_| {})
        .await;
    let svc = rig.service();
    svc.revoke_token(&token, None, &c).await.unwrap();
    svc.revoke_token(&token, None, &c).await.unwrap(); // second revoke: no second event
    let events: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::OAuthTokenRevoked { .. }))
        .collect();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0],
        SpJwtEvent::OAuthTokenRevoked {
            client_id: c.id,
            token_id: row.id
        }
    );
    let text = format!("{events:?}");
    let secret = token.split('.').nth(1).unwrap();
    assert!(!text.contains(secret) && !text.contains(&row.public_id));
    let _ = OAuthClientData::default();
}
