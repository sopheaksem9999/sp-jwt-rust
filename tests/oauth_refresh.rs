//! SPAPI-47a Task 8: the `refresh_token` grant, rotation and reuse detection.

mod oauth_common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use oauth_common::http_rig::{FORM, app, basic, client_data, handles, make_client, service};
use serde_json::Value;
use sp_jwt_rust::modules::oauth::{
    ClientCredentials, OAuthClientData, OAuthRequest, OAuthServerService,
};
use sp_jwt_rust::{JwtSubject, Secret};
use uuid::Uuid;

const CB: &str = "https://app.example.test/cb";
const REFRESH: &str = "grant_type=refresh_token&refresh_token=";

struct User;
impl JwtSubject for User {
    fn jwt_subject_id(&self) -> String {
        "42".into()
    }
}

fn js(res: &laravel::testing::TestResponse) -> Value {
    res.json()
}

struct Ctx {
    svc: Arc<OAuthServerService>,
    id: String,
    secret: String,
}

fn data() -> OAuthClientData {
    client_data(
        &["authorization_code", "refresh_token"],
        &["orders:read", "orders:write"],
    )
}

async fn ctx(app: &Application) -> Ctx {
    let c = make_client(app, data()).await;
    Ctx {
        svc: service(app).await,
        id: c.client.id.to_string(),
        secret: c.secret.unwrap().expose().to_owned(),
    }
}

async fn post(app: &Application, c: &Ctx, body: &str) -> laravel::testing::TestResponse {
    app.post("/oauth/token")
        .header("content-type", FORM)
        .header("authorization", basic(&c.id, &c.secret))
        .body(body.to_owned())
        .await
}

/// A fresh `(access, refresh)` pair issued by the code grant.
async fn pair(app: &Application, c: &Ctx) -> (String, String) {
    let p = sp_jwt_rust::modules::oauth::AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(c.id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read orders:write".into()),
        ..Default::default()
    };
    let r = c.svc.validate_authorization_request(&p).await.unwrap();
    let mut ctx_ = sp_jwt_rust::modules::oauth::OAuthConsentContext::default();
    ctx_.claims.insert("tenant".into(), Value::from(7));
    let code = c
        .svc
        .approve_authorization_request(&r, &User, ctx_)
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let res = post(app, c, &body).await;
    assert_eq!(res.status().as_u16(), 200);
    let b = js(&res);
    (
        b["access_token"].as_str().unwrap().to_owned(),
        b["refresh_token"].as_str().unwrap().to_owned(),
    )
}

async fn live(c: &Ctx, access: &str) -> bool {
    c.svc.validate_resource_token(access).await.is_ok()
}

#[laravel::test(app = app)]
async fn refresh_rotates_and_retires_the_old_pair_keeping_claims_and_user(app: Application) {
    let c = ctx(&app).await;
    let (a1, r1) = pair(&app, &c).await;
    handles().clock.advance(60);
    let res = post(&app, &c, &format!("{REFRESH}{r1}")).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let b = js(&res);
    let (a2, r2) = (
        b["access_token"].as_str().unwrap(),
        b["refresh_token"].as_str().unwrap(),
    );
    assert_ne!(a2, a1);
    assert_ne!(r2, r1);
    assert_eq!(b["scope"], "orders:read orders:write");
    assert!(
        !live(&c, &a1).await,
        "rotation retires the old access token"
    );
    let principal = c.svc.validate_resource_token(a2).await.unwrap();
    assert_eq!(principal.claims.get("tenant"), Some(&Value::from(7)));
    assert_eq!(principal.user_id.as_deref(), Some("42"));
    assert_eq!(principal.grant_type, "refresh_token");
}

#[laravel::test(app = app)]
async fn reusing_a_retired_refresh_token_revokes_the_whole_family(app: Application) {
    let c = ctx(&app).await;
    let (_, r1) = pair(&app, &c).await;
    let b = js(&post(&app, &c, &format!("{REFRESH}{r1}")).await);
    let (a2, r2) = (
        b["access_token"].as_str().unwrap().to_owned(),
        b["refresh_token"].as_str().unwrap().to_owned(),
    );
    assert!(live(&c, &a2).await);
    let res = post(&app, &c, &format!("{REFRESH}{r1}")).await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(js(&res)["error"], "invalid_grant");
    assert!(!live(&c, &a2).await);
    let res = post(&app, &c, &format!("{REFRESH}{r2}")).await;
    assert_eq!(
        js(&res)["error"],
        "invalid_grant",
        "the successor died with the family"
    );
}

#[laravel::test(app = app)]
async fn wrong_secret_changes_nothing(app: Application) {
    let c = ctx(&app).await;
    let (a1, r1) = pair(&app, &c).await;
    let (public, _) = r1.split_once('.').unwrap();
    let forged = format!("{public}.{}", "0".repeat(64));
    assert_eq!(
        js(&post(&app, &c, &format!("{REFRESH}{forged}")).await)["error"],
        "invalid_grant"
    );
    assert!(live(&c, &a1).await);
    assert_eq!(
        post(&app, &c, &format!("{REFRESH}{r1}"))
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test(app = app)]
async fn fifty_concurrent_refreshes_have_exactly_one_winner(app: Application) {
    let c = Arc::new(ctx(&app).await);
    let (_, r1) = pair(&app, &c).await;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let (c, r1) = (c.clone(), r1.clone());
        set.spawn(async move {
            let body = format!("{REFRESH}{r1}");
            let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
            let creds = ClientCredentials {
                client_id: c.id.clone(),
                client_secret: Some(Secret::new(c.secret.clone())),
            };
            c.svc.issue_token(&req, &creds).await.is_ok()
        });
    }
    let mut wins = 0;
    while let Some(r) = set.join_next().await {
        wins += usize::from(r.unwrap());
    }
    assert_eq!(wins, 1);
}

#[laravel::test(app = app)]
async fn scope_narrowing_persists_and_cannot_widen(app: Application) {
    let c = ctx(&app).await;
    let (_, r1) = pair(&app, &c).await;
    let res = post(&app, &c, &format!("{REFRESH}{r1}&scope=orders%3Aread")).await;
    let b = js(&res);
    assert_eq!(b["scope"], "orders:read");
    let r2 = b["refresh_token"].as_str().unwrap().to_owned();
    // narrowed set is what the next refresh holds; widening back is refused and changes nothing
    let res = post(
        &app,
        &c,
        &format!("{REFRESH}{r2}&scope=orders%3Aread+orders%3Awrite"),
    )
    .await;
    assert_eq!(js(&res)["error"], "invalid_scope");
    let res = post(&app, &c, &format!("{REFRESH}{r2}&scope=admin")).await;
    assert_eq!(js(&res)["error"], "invalid_scope");
    let res = post(&app, &c, &format!("{REFRESH}{r2}")).await;
    assert_eq!(js(&res)["scope"], "orders:read");
}

#[tokio::test]
async fn scope_the_client_can_no_longer_hold_is_invalid_scope() {
    use oauth_common::rig::{Rig, data as rig_data, fresh_parts};
    use sp_jwt_rust::modules::oauth::{OAuthRefreshRecord, OAuthTokenStore};
    let rig = Rig::new();
    let secret = rig.client(rig_data("narrowed")).await;
    let svc = rig.service();
    let creds = ClientCredentials {
        client_id: secret.client.id.to_string(),
        client_secret: secret.secret.clone(),
    };
    // the token holds `admin`, which the client's registration does not allow (any more)
    let (_, mut access) = rig
        .plant_access(
            &secret.client,
            &["orders:read", "admin"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    access.id = Uuid::new_v4();
    access.public_id = fresh_parts("spoat_").0;
    let (rpub, rsec) = fresh_parts("sport_");
    let hashed = rig.hasher.hash(&rsec);
    let refresh = OAuthRefreshRecord {
        id: Uuid::new_v4(),
        access_token_id: access.id,
        client_id: secret.client.id,
        user_type: Some("user".into()),
        user_id: Some("42".into()),
        public_id: rpub.clone(),
        secret_hash: hashed.hash,
        hash_key_id: Some(hashed.hash_key_id),
        scopes: vec!["orders:read".into(), "admin".into()],
        claims: Default::default(),
        resource: None,
        family_id: Some(Uuid::new_v4()),
        replaced_by_id: None,
        revoked_at: None,
        expires_at: oauth_common::NOW + 86_400,
        created_at: oauth_common::NOW,
    };
    assert!(rig.store.insert_pair(access, refresh).await.unwrap());
    let body = format!("{REFRESH}{rpub}.{rsec}&scope=admin");
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    let err = svc.issue_token(&req, &creds).await.unwrap_err();
    assert_eq!(err.code(), "invalid_scope");
    // the refusal retired nothing
    let body = format!("{REFRESH}{rpub}.{rsec}&scope=orders%3Aread");
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    assert!(svc.issue_token(&req, &creds).await.is_ok());
}

#[laravel::test(app = app)]
async fn other_clients_token_expired_and_malformed_inputs_are_invalid_grant(app: Application) {
    let c = ctx(&app).await;
    let other = ctx(&app).await;
    let (a1, r1) = pair(&app, &c).await;
    // another client presenting the token: invalid_grant, nothing revoked
    assert_eq!(
        js(&post(&app, &other, &format!("{REFRESH}{r1}")).await)["error"],
        "invalid_grant"
    );
    assert!(live(&c, &a1).await);
    // malformed / oversized / NUL
    for bad in [
        "",
        "garbage",
        "sport_x.y",
        &"a".repeat(1000),
        "sport_aaaaaaaaaaaaaaaaaaaaaaaa.00%00",
    ] {
        let res = post(&app, &c, &format!("{REFRESH}{bad}")).await;
        let e = js(&res)["error"].as_str().unwrap().to_owned();
        assert!(e == "invalid_grant" || e == "invalid_request", "{bad}: {e}");
        assert_eq!(res.status().as_u16(), 400);
    }
    // expired: invalid_grant and the family is NOT revoked
    handles().clock.advance(31 * 86_400);
    assert_eq!(
        js(&post(&app, &c, &format!("{REFRESH}{r1}")).await)["error"],
        "invalid_grant"
    );
    handles().clock.set(oauth_common::http_rig::NOW);
    assert_eq!(
        post(&app, &c, &format!("{REFRESH}{r1}"))
            .await
            .status()
            .as_u16(),
        200,
        "expiry did not revoke"
    );
}

#[laravel::test(app = app)]
async fn client_without_the_grant_is_invalid_client(app: Application) {
    let cc = make_client(&app, client_data(&["client_credentials"], &["orders:read"])).await;
    let c = Ctx {
        svc: service(&app).await,
        id: cc.client.id.to_string(),
        secret: cc.secret.unwrap().expose().to_owned(),
    };
    let res = post(
        &app,
        &c,
        &format!("{REFRESH}sport_aaaaaaaaaaaaaaaaaaaaaaaa.{}", "0".repeat(64)),
    )
    .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(js(&res)["error"], "invalid_client");
}

#[tokio::test]
async fn legacy_row_without_family_rotates_into_a_new_family_and_its_reuse_kills_only_its_access() {
    use oauth_common::rig::{Rig, data as rig_data, fresh_parts};
    use sp_jwt_rust::modules::oauth::{OAuthRefreshRecord, OAuthTokenStore};
    let rig = Rig::new();
    let secret = rig.client(rig_data("legacy")).await;
    let svc = rig.service();
    let creds = ClientCredentials {
        client_id: secret.client.id.to_string(),
        client_secret: secret.secret.clone(),
    };
    // a PHP-style pair: no family ids anywhere
    let (_, mut access) = rig
        .plant_access(
            &secret.client,
            &["orders:read"],
            Some(("user", "42")),
            |_| {},
        )
        .await;
    access.id = Uuid::new_v4();
    access.public_id = fresh_parts("spoat_").0;
    let (rpub, rsec) = fresh_parts("sport_");
    let hashed = rig.hasher.hash(&rsec);
    let refresh = OAuthRefreshRecord {
        id: Uuid::new_v4(),
        access_token_id: access.id,
        client_id: secret.client.id,
        user_type: Some("user".into()),
        user_id: Some("42".into()),
        public_id: rpub.clone(),
        secret_hash: hashed.hash,
        hash_key_id: Some(hashed.hash_key_id),
        scopes: vec!["orders:read".into()],
        claims: Default::default(),
        resource: None,
        family_id: None,
        replaced_by_id: None,
        revoked_at: None,
        expires_at: oauth_common::NOW + 86_400,
        created_at: oauth_common::NOW,
    };
    let token = format!("{rpub}.{rsec}");
    let body = format!("{REFRESH}{token}");
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    assert!(
        rig.store
            .insert_pair(access.clone(), refresh)
            .await
            .unwrap()
    );
    let out = svc.issue_token(&req, &creds).await.expect("rotated");
    let new_access = out.access_token.expose().to_owned();
    let new_row = rig
        .store
        .find_access_by_public_id(new_access.split_once('.').unwrap().0)
        .await
        .unwrap()
        .unwrap();
    assert!(new_row.family_id.is_some(), "a legacy chain gets a family");
    let old = rig
        .store
        .find_access_by_public_id(&access.public_id)
        .await
        .unwrap()
        .unwrap();
    assert!(old.revoked_at.is_some(), "old access retired");
    assert!(svc.validate_resource_token(&new_access).await.is_ok());
    // reuse of the legacy token: invalid_grant; the successor belongs to a family and the legacy
    // row has none, so only its own access token is revoked (documented limit)
    assert!(svc.issue_token(&req, &creds).await.is_err());
}

#[tokio::test]
async fn a_refresh_that_loses_the_rotation_race_is_reuse_and_revokes_the_family() {
    use oauth_common::rig::{Rig, SpyTokens, data as rig_data};
    let rig = Rig::new();
    let secret = rig.client(rig_data("race")).await;
    let spy = SpyTokens::new(rig.store.clone());
    let svc = rig.service_with(spy.clone());
    let creds = ClientCredentials {
        client_id: secret.client.id.to_string(),
        client_secret: secret.secret.clone(),
    };
    let p = sp_jwt_rust::modules::oauth::AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(creds.client_id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let code = svc
        .approve_authorization_request(&r, &User, Default::default())
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let out = svc
        .issue_token(
            &OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap(),
            &creds,
        )
        .await
        .unwrap();
    let access = out.access_token.expose().to_owned();
    let refresh = out.refresh_token.as_ref().unwrap().expose().to_owned();
    spy.retire_on_find
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let body = format!("{REFRESH}{refresh}");
    let err = svc
        .issue_token(
            &OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap(),
            &creds,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), "invalid_grant");
    assert!(
        svc.validate_resource_token(&access).await.is_err(),
        "the family is revoked"
    );
}

async fn failing_rig() -> (
    oauth_common::rig::Rig,
    Arc<oauth_common::rig::SpyTokens>,
    Arc<OAuthServerService>,
    ClientCredentials,
) {
    use oauth_common::rig::{Rig, SpyTokens, data as rig_data};
    let rig = Rig::new();
    let secret = rig.client(rig_data("fail")).await;
    let spy = SpyTokens::new(rig.store.clone());
    let svc = Arc::new(rig.service_with(spy.clone()));
    let creds = ClientCredentials {
        client_id: secret.client.id.to_string(),
        client_secret: secret.secret.clone(),
    };
    (rig, spy, svc, creds)
}

async fn issue_pair_via_code(
    svc: &OAuthServerService,
    creds: &ClientCredentials,
) -> (String, String) {
    let p = sp_jwt_rust::modules::oauth::AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(creds.client_id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let code = svc
        .approve_authorization_request(&r, &User, Default::default())
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let out = svc
        .issue_token(
            &OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap(),
            creds,
        )
        .await
        .unwrap();
    (
        out.access_token.expose().to_owned(),
        out.refresh_token.as_ref().unwrap().expose().to_owned(),
    )
}

#[tokio::test]
async fn reuse_whose_family_revoke_fails_is_a_retryable_server_error_not_invalid_grant() {
    let (_rig, spy, svc, creds) = failing_rig().await;
    let (_a1, r1) = issue_pair_via_code(&svc, &creds).await;
    let body = format!("{REFRESH}{r1}");
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    let r2 = svc.issue_token(&req, &creds).await.unwrap();
    let successor = r2.access_token.expose().to_owned();
    spy.fail_revoke_family
        .store(true, std::sync::atomic::Ordering::SeqCst);
    // the stolen, already rotated token is replayed while the store cannot revoke
    let err = svc.issue_token(&req, &creds).await.unwrap_err();
    assert_eq!(err.code(), "server_error");
    assert_eq!(err.status(), 500);
    assert!(!format!("{}", err.body(false)).contains("secret detail"));
    // nothing was hidden: the successor is still live, and the client's retry detects again
    assert!(svc.validate_resource_token(&successor).await.is_ok());
    spy.fail_revoke_family
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        svc.issue_token(&req, &creds).await.unwrap_err().code(),
        "invalid_grant"
    );
    assert!(svc.validate_resource_token(&successor).await.is_err());
}

#[tokio::test]
async fn code_replay_whose_family_revoke_fails_is_a_server_error() {
    let (_rig, spy, svc, creds) = failing_rig().await;
    let p = sp_jwt_rust::modules::oauth::AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(creds.client_id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let code = svc
        .approve_authorization_request(&r, &User, Default::default())
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    let first = svc.issue_token(&req, &creds).await.unwrap();
    spy.fail_revoke_family
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err = svc.issue_token(&req, &creds).await.unwrap_err();
    assert_eq!(err.code(), "server_error");
    assert!(
        svc.validate_resource_token(first.access_token.expose())
            .await
            .is_ok()
    );
    spy.fail_revoke_family
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        svc.issue_token(&req, &creds).await.unwrap_err().code(),
        "invalid_grant"
    );
    assert!(
        svc.validate_resource_token(first.access_token.expose())
            .await
            .is_err()
    );
}

// ---- review round: reuse must revoke whatever else is wrong with the replayed token ----

async fn rotated_once() -> (
    oauth_common::rig::Rig,
    Arc<OAuthServerService>,
    ClientCredentials,
    String,
    String,
) {
    let (rig, _spy, svc, creds) = failing_rig().await;
    let (_a1, r1) = issue_pair_via_code(&svc, &creds).await;
    let req = OAuthRequest::parse(Some(FORM), format!("{REFRESH}{r1}").as_bytes()).unwrap();
    let out = svc.issue_token(&req, &creds).await.unwrap();
    let a2 = out.access_token.expose().to_owned();
    let r2 = out.refresh_token.as_ref().unwrap().expose().to_owned();
    (rig, svc, creds, r1, format!("{a2} {r2}"))
}

#[tokio::test]
async fn reusing_a_revoked_and_expired_refresh_token_still_revokes_the_family() {
    use sp_jwt_rust::modules::oauth::OAuthTokenStore;
    let (rig, svc, creds, r1, pair) = rotated_once().await;
    let r2 = pair.split_once(' ').unwrap().1;
    rig.clock.advance(31 * 86_400);
    let req = OAuthRequest::parse(Some(FORM), format!("{REFRESH}{r1}").as_bytes()).unwrap();
    assert_eq!(
        svc.issue_token(&req, &creds).await.unwrap_err().code(),
        "invalid_grant"
    );
    let successor = rig
        .store
        .find_refresh_by_public_id(r2.split_once('.').unwrap().0)
        .await
        .unwrap()
        .unwrap();
    assert!(
        successor.revoked_at.is_some(),
        "expiry did not stop the family revoke"
    );
}

#[tokio::test]
async fn reusing_a_revoked_refresh_token_with_an_over_wide_scope_still_revokes_the_family() {
    let (_rig, svc, creds, r1, pair) = rotated_once().await;
    let a2 = pair.split_once(' ').unwrap().0;
    let req =
        OAuthRequest::parse(Some(FORM), format!("{REFRESH}{r1}&scope=admin").as_bytes()).unwrap();
    assert_eq!(
        svc.issue_token(&req, &creds).await.unwrap_err().code(),
        "invalid_grant"
    );
    assert!(svc.validate_resource_token(a2).await.is_err());
}

#[tokio::test]
async fn refresh_expiry_boundary_and_unknown_public_id_costs_a_dummy_hmac() {
    let (rig, _spy, svc, creds) = failing_rig().await;
    let (_a, r1) = issue_pair_via_code(&svc, &creds).await;
    let req = OAuthRequest::parse(Some(FORM), format!("{REFRESH}{r1}").as_bytes()).unwrap();
    let ttl = 30 * 86_400;
    // the last second it is valid, at `expires_at` it is not
    rig.clock.advance(ttl - 1);
    let ok = svc.issue_token(&req, &creds).await;
    assert!(ok.is_ok());
    let (_a, r1b) = issue_pair_via_code(&svc, &creds).await;
    let req = OAuthRequest::parse(Some(FORM), format!("{REFRESH}{r1b}").as_bytes()).unwrap();
    rig.clock.advance(ttl);
    assert_eq!(
        svc.issue_token(&req, &creds).await.unwrap_err().code(),
        "invalid_grant"
    );
    // an unknown public id burns one dummy HMAC
    let before = rig.hasher.dummy_verify_count();
    let unknown = format!("sport_{}.{}", "z".repeat(24), "0".repeat(64));
    let req = OAuthRequest::parse(Some(FORM), format!("{REFRESH}{unknown}").as_bytes()).unwrap();
    assert!(svc.issue_token(&req, &creds).await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), before + 1);
}
