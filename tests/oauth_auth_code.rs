//! SPAPI-47a Task 7: the `authorization_code` grant with PKCE.

mod oauth_common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use oauth_common::http_rig::{FORM, app, basic, build, client_data, handles, make_client, service};
use serde_json::Value;
use sp_jwt_rust::JwtSubject;
use sp_jwt_rust::Secret;
use sp_jwt_rust::SpJwtEvent;
use sp_jwt_rust::modules::oauth::{
    AuthorizeError, AuthorizeParams, OAuthAuthorizationRequest, OAuthClientData,
    OAuthConsentContext, OAuthServerService,
};
use sp_jwt_rust::modules::oauth::{ClientCredentials, OAuthError, OAuthGrantStore, OAuthRequest};
use uuid::Uuid;

// RFC 7636 appendix B
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const CB: &str = "https://app.example.test/cb";

struct User(&'static str);
impl JwtSubject for User {
    fn jwt_subject_id(&self) -> String {
        self.0.to_owned()
    }
}

fn strict_app() -> Application {
    build(&[("SP_JWT_OAUTH_PKCE_STRICT", "true")])
}

fn js(res: &laravel::testing::TestResponse) -> Value {
    res.json()
}

fn data(public: bool) -> OAuthClientData {
    let mut d = client_data(
        &["authorization_code", "refresh_token"],
        &["orders:read", "orders:write"],
    );
    d.confidential = !public;
    d
}

struct Ctx {
    svc: Arc<OAuthServerService>,
    id: String,
    secret: Option<String>,
}

async fn ctx(app: &Application, public: bool) -> Ctx {
    let c = make_client(app, data(public)).await;
    Ctx {
        svc: service(app).await,
        id: c.client.id.to_string(),
        secret: c.secret.map(|s| s.expose().to_owned()),
    }
}

fn params(c: &Ctx, challenge: Option<&str>, method: Option<&str>) -> AuthorizeParams {
    AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(c.id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read orders:write".into()),
        state: Some("xyz".into()),
        code_challenge: challenge.map(Into::into),
        code_challenge_method: method.map(Into::into),
        resource: None,
    }
}

async fn request(c: &Ctx, challenge: Option<&str>) -> OAuthAuthorizationRequest {
    let method = challenge.map(|_| "S256");
    c.svc
        .validate_authorization_request(&params(c, challenge, method))
        .await
        .expect("valid request")
}

async fn code_for(c: &Ctx, challenge: Option<&str>) -> String {
    let r = request(c, challenge).await;
    c.svc
        .approve_authorization_request(&r, &User("42"), OAuthConsentContext::default())
        .await
        .expect("approved")
        .code
        .expose()
        .to_owned()
}

async fn exchange(
    app: &Application,
    c: &Ctx,
    code: &str,
    verifier: Option<&str>,
    redirect: &str,
) -> laravel::testing::TestResponse {
    let mut body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={}",
        url::form_urlencoded::byte_serialize(redirect.as_bytes()).collect::<String>()
    );
    if let Some(v) = verifier {
        body.push_str(&format!("&code_verifier={v}"));
    }
    let mut req = app.post("/oauth/token").header("content-type", FORM);
    match &c.secret {
        Some(s) => req = req.header("authorization", basic(&c.id, s)),
        None => body.push_str(&format!("&client_id={}", c.id)),
    }
    req.body(body).await
}

async fn active(app: &Application, c: &Ctx, token: &str) -> bool {
    // introspection needs a confidential client; any client works for the service call
    let _ = app;
    c.svc.validate_resource_token(token).await.is_ok()
}

#[laravel::test(app = app)]
async fn exchange_issues_access_and_refresh_with_no_store_and_hash_at_rest(app: Application) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    let res = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(res.header("cache-control"), Some("no-store"));
    let body = js(&res);
    assert_eq!(body["token_type"], "Bearer");
    assert_eq!(body["scope"], "orders:read orders:write");
    let access = body["access_token"].as_str().unwrap().to_owned();
    assert!(
        body["refresh_token"]
            .as_str()
            .unwrap()
            .starts_with("sport_")
    );
    assert!(active(&app, &c, &access).await);
    // events carry ids only, never a code, token or secret
    let dump = format!("{:?}", handles().events.events());
    let secret_part = code.split('.').nth(1).unwrap();
    assert!(!dump.contains(secret_part) && !dump.contains(&access));
    assert!(dump.contains("OAuthAuthorizationApproved") && dump.contains("OAuthTokenIssued"));
    // the code row holds an HMAC, not the code
    let row = handles()
        .store
        .find_code(Uuid::parse_str(code.split('.').next().unwrap()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_ne!(row.code_hash, secret_part);
    assert!(!format!("{row:?}").contains(secret_part));
}

#[laravel::test(app = app)]
async fn replaying_a_consumed_code_revokes_what_it_issued(app: Application) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    let first = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    let access = js(&first)["access_token"].as_str().unwrap().to_owned();
    assert!(active(&app, &c, &access).await);
    let replay = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    assert_eq!(replay.status().as_u16(), 400);
    assert_eq!(js(&replay)["error"], "invalid_grant");
    assert!(
        !active(&app, &c, &access).await,
        "replay revokes the family"
    );
}

#[laravel::test(app = app)]
async fn replay_with_wrong_secret_revokes_nothing(app: Application) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    let first = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    let access = js(&first)["access_token"].as_str().unwrap().to_owned();
    let forged = format!("{}.{}", code.split('.').next().unwrap(), "0".repeat(64));
    let replay = exchange(&app, &c, &forged, Some(VERIFIER), CB).await;
    assert_eq!(js(&replay)["error"], "invalid_grant");
    assert!(active(&app, &c, &access).await);
}

#[laravel::test(app = app)]
async fn fifty_concurrent_exchanges_yield_one_token_set(app: Application) {
    let c = Arc::new(ctx(&app, false).await);
    let code = code_for(&c, Some(CHALLENGE)).await;
    let mut set = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let svc = c.svc.clone();
        let (id, secret, code) = (c.id.clone(), c.secret.clone().unwrap(), code.clone());
        set.spawn(async move {
            let body = format!(
                "grant_type=authorization_code&code={code}&redirect_uri={CB}&code_verifier={VERIFIER}"
            );
            let req = sp_jwt_rust::modules::oauth::OAuthRequest::parse(Some(FORM), body.as_bytes())
                .unwrap();
            let creds = sp_jwt_rust::modules::oauth::ClientCredentials {
                client_id: id,
                client_secret: Some(Secret::new(secret)),
            };
            svc.issue_token(&req, &creds).await.is_ok()
        });
    }
    let mut wins = 0;
    while let Some(r) = set.join_next().await {
        wins += usize::from(r.unwrap());
    }
    assert!(wins <= 1, "at most one winner, got {wins}");
    // a replay in the race revokes the winner's family: whatever remains is never usable twice
    let (access, refresh) = handles().store.token_counts();
    assert!(access <= 1 && refresh <= 1);
}

#[laravel::test(app = app)]
async fn binding_to_client_redirect_and_challenge_with_burn(app: Application) {
    let c = ctx(&app, false).await;
    let other = ctx(&app, false).await;
    // another client's code is invalid_grant and is not burned
    let code = code_for(&c, Some(CHALLENGE)).await;
    let res = exchange(&app, &other, &code, Some(VERIFIER), CB).await;
    assert_eq!(js(&res)["error"], "invalid_grant");
    // wrong redirect burns
    let res = exchange(
        &app,
        &c,
        &code,
        Some(VERIFIER),
        "https://app.example.test/other",
    )
    .await;
    assert_eq!(js(&res)["error"], "invalid_grant");
    let res = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    assert_eq!(
        js(&res)["error"],
        "invalid_grant",
        "burned by the earlier failure"
    );
    // wrong verifier burns
    let code = code_for(&c, Some(CHALLENGE)).await;
    let bad = "A".repeat(43);
    assert_eq!(
        js(&exchange(&app, &c, &code, Some(&bad), CB).await)["error"],
        "invalid_grant"
    );
    assert_eq!(
        js(&exchange(&app, &c, &code, Some(VERIFIER), CB).await)["error"],
        "invalid_grant"
    );
    // missing verifier burns
    let code = code_for(&c, Some(CHALLENGE)).await;
    assert_eq!(
        js(&exchange(&app, &c, &code, None, CB).await)["error"],
        "invalid_grant"
    );
    assert_eq!(
        js(&exchange(&app, &c, &code, Some(VERIFIER), CB).await)["error"],
        "invalid_grant"
    );
}

#[laravel::test(app = app)]
async fn expired_code_is_invalid_grant(app: Application) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    handles().clock.advance(601);
    let res = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    assert_eq!(js(&res)["error"], "invalid_grant");
}

#[laravel::test(app = app)]
async fn malformed_codes_are_invalid_grant(app: Application) {
    let c = ctx(&app, false).await;
    for code in [
        "",
        "abc",
        "x.y",
        &format!("{}.{}", Uuid::new_v4(), "G".repeat(64)),
        &"a".repeat(300),
    ] {
        let res = exchange(&app, &c, code, Some(VERIFIER), CB).await;
        assert!(matches!(res.status().as_u16(), 400), "{code}");
        let e = js(&res)["error"].as_str().unwrap().to_owned();
        assert!(e == "invalid_grant" || e == "invalid_request", "{e}");
    }
    let unknown = format!("{}.{}", Uuid::new_v4(), "a".repeat(64));
    assert_eq!(
        js(&exchange(&app, &c, &unknown, Some(VERIFIER), CB).await)["error"],
        "invalid_grant"
    );
}

#[laravel::test(app = app)]
async fn public_client_needs_pkce_confidential_may_skip_when_not_strict(app: Application) {
    let public = ctx(&app, true).await;
    let r = public
        .svc
        .validate_authorization_request(&params(&public, None, None))
        .await;
    match r {
        Err(AuthorizeError::Redirect { error, .. }) => {
            assert_eq!(error, OAuthError::InvalidRequest)
        }
        other => panic!("expected redirect error, got {other:?}"),
    }
    let code = code_for(&public, Some(CHALLENGE)).await;
    assert_eq!(
        exchange(&app, &public, &code, Some(VERIFIER), CB)
            .await
            .status()
            .as_u16(),
        200
    );
    // confidential without challenge: fine
    let conf = ctx(&app, false).await;
    let code = code_for(&conf, None).await;
    assert_eq!(
        exchange(&app, &conf, &code, None, CB)
            .await
            .status()
            .as_u16(),
        200
    );
    // plain accepted, missing method defaults to plain
    let p = params(&conf, Some("plain-verifier-value"), None);
    let r = conf.svc.validate_authorization_request(&p).await.unwrap();
    assert_eq!(r.code_challenge_method.as_deref(), Some("plain"));
}

#[laravel::test(app = strict_app)]
async fn strict_mode_requires_s256_for_everyone(app: Application) {
    let conf = ctx(&app, false).await;
    for (challenge, method) in [
        (None, None),
        (
            Some("plain-verifier-value-that-is-long-enough-xx"),
            Some("plain"),
        ),
        (Some(CHALLENGE), None),
        (Some("short"), Some("S256")),
        (Some(CHALLENGE), Some("S512")),
    ] {
        let r = conf
            .svc
            .validate_authorization_request(&params(&conf, challenge, method))
            .await;
        assert!(
            matches!(
                r,
                Err(AuthorizeError::Redirect {
                    error: OAuthError::InvalidRequest,
                    ..
                })
            ),
            "{challenge:?} {method:?}"
        );
    }
    let code = code_for(&conf, Some(CHALLENGE)).await;
    assert_eq!(
        exchange(&app, &conf, &code, Some(VERIFIER), CB)
            .await
            .status()
            .as_u16(),
        200
    );
}

#[laravel::test(app = app)]
async fn open_redirect_cases_never_redirect(app: Application) {
    let c = ctx(&app, false).await;
    for uri in [
        "https://evil.example.test/cb",
        "https://app.example.test/cb/",
        "https://app.example.test/CB",
        "https://app.example.test/cb?x=1",
        "https://app.example.test/cb#f",
        "",
    ] {
        let mut p = params(&c, Some(CHALLENGE), Some("S256"));
        p.redirect_uri = Some(uri.into());
        let e = c.svc.validate_authorization_request(&p).await.unwrap_err();
        assert!(matches!(e, AuthorizeError::Display(_)), "{uri}");
        assert!(e.redirect_url().is_none());
    }
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.redirect_uri = None;
    assert!(matches!(
        c.svc.validate_authorization_request(&p).await,
        Err(AuthorizeError::Display(_))
    ));
    // unknown client, malformed client id, client without the grant: display
    for id in [Uuid::new_v4().to_string(), "nope".to_owned()] {
        let mut p = params(&c, Some(CHALLENGE), Some("S256"));
        p.client_id = Some(id);
        assert!(matches!(
            c.svc.validate_authorization_request(&p).await,
            Err(AuthorizeError::Display(OAuthError::InvalidClient))
        ));
    }
    let cc = make_client(&app, client_data(&["client_credentials"], &["orders:read"])).await;
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.client_id = Some(cc.client.id.to_string());
    assert!(matches!(
        c.svc.validate_authorization_request(&p).await,
        Err(AuthorizeError::Display(OAuthError::InvalidClient))
    ));
    // revoked client
    c.svc
        .clients()
        .revoke_client(c.id.parse().unwrap())
        .await
        .unwrap();
    let p = params(&c, Some(CHALLENGE), Some("S256"));
    assert!(matches!(
        c.svc.validate_authorization_request(&p).await,
        Err(AuthorizeError::Display(OAuthError::InvalidClient))
    ));
}

#[laravel::test(app = app)]
async fn bad_response_type_and_scope_redirect_with_state_after_valid_uri(app: Application) {
    let c = ctx(&app, false).await;
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.response_type = Some("token".into());
    let e = c.svc.validate_authorization_request(&p).await.unwrap_err();
    assert_eq!(e.error(), OAuthError::UnsupportedResponseType);
    let url = e.redirect_url().unwrap();
    assert!(url.starts_with("https://app.example.test/cb?error=unsupported_response_type"));
    assert!(url.ends_with("&state=xyz"));
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.scope = Some("admin".into());
    let e = c.svc.validate_authorization_request(&p).await.unwrap_err();
    assert_eq!(e.error(), OAuthError::InvalidScope);
    assert!(e.redirect_url().is_some());
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.state = Some("s".repeat(5000));
    assert!(matches!(
        c.svc.validate_authorization_request(&p).await,
        Err(AuthorizeError::Display(_))
    ));
}

#[laravel::test(app = app)]
async fn consent_narrows_scopes_and_cannot_widen_or_use_reserved_claims(app: Application) {
    let c = ctx(&app, false).await;
    let mut p = params(&c, Some(CHALLENGE), Some("S256"));
    p.scope = Some("orders:read".into());
    let r = c.svc.validate_authorization_request(&p).await.unwrap();
    // widening beyond the request, even to a scope the client may hold
    let widen = OAuthConsentContext {
        scopes: vec!["orders:write".into()],
        ..Default::default()
    };
    assert!(
        c.svc
            .approve_authorization_request(&r, &User("42"), widen)
            .await
            .is_err()
    );
    for key in [
        "act",
        "exchanged_from",
        "exchange_depth",
        "owner_type",
        "owner_id",
    ] {
        let mut ctx_ = OAuthConsentContext::default();
        ctx_.claims.insert(key.into(), Value::from(1));
        assert!(
            c.svc
                .approve_authorization_request(&r, &User("42"), ctx_)
                .await
                .is_err(),
            "{key}"
        );
    }
    // narrowing works and is what the token carries
    let r = request(&c, Some(CHALLENGE)).await;
    let narrow = OAuthConsentContext {
        scopes: vec!["orders:read".into()],
        ..Default::default()
    };
    let code = c
        .svc
        .approve_authorization_request(&r, &User("42"), narrow)
        .await
        .unwrap();
    let res = exchange(&app, &c, code.code.expose(), Some(VERIFIER), CB).await;
    assert_eq!(js(&res)["scope"], "orders:read");
}

#[laravel::test(app = app)]
async fn remember_consent_and_deny(app: Application) {
    let c = ctx(&app, false).await;
    let r = request(&c, Some(CHALLENGE)).await;
    let remember = OAuthConsentContext {
        remember: true,
        ..Default::default()
    };
    c.svc
        .approve_authorization_request(&r, &User("42"), remember)
        .await
        .unwrap();
    let consent = c
        .svc
        .consents()
        .find(r.client.id, "user", "42")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        consent.scopes,
        vec!["orders:read".to_owned(), "orders:write".to_owned()]
    );
    handles().events.clear();
    let url = c
        .svc
        .deny_authorization_request(&r, Some(&User("42")))
        .await;
    assert!(url.starts_with("https://app.example.test/cb?error=access_denied&error_description="));
    assert!(url.ends_with("&state=xyz"));
    assert!(
        handles()
            .events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::OAuthAuthorizationDenied { .. }))
    );
}

/// A grant store that taints the code right after it is consumed, as a concurrent replay would
/// while the winner is still issuing its tokens.
struct ReplayDuringIssue(Arc<sp_jwt_rust::modules::oauth::MemoryOAuthStore>);

impl OAuthGrantStore for ReplayDuringIssue {
    fn insert_code<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthCodeRecord,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        self.0.insert_code(r)
    }
    fn find_code<'a>(
        &'a self,
        id: Uuid,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthCodeRecord>>,
    > {
        self.0.find_code(id)
    }
    fn consume_code<'a>(
        &'a self,
        id: Uuid,
        family: Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        Box::pin(async move {
            let won = self.0.consume_code(id, family, now).await?;
            self.0.taint_code(id).await?;
            Ok(won)
        })
    }
    fn burn_code<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.burn_code(id, now)
    }
    fn taint_code<'a>(
        &'a self,
        id: Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.taint_code(id)
    }
    fn untaint_code<'a>(
        &'a self,
        id: Uuid,
        family: Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.untaint_code(id, family)
    }
    fn upsert_consent<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthConsentRecord,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<sp_jwt_rust::modules::oauth::OAuthConsentRecord>,
    > {
        self.0.upsert_consent(r)
    }
    fn find_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthConsentRecord>>,
    > {
        self.0.find_consent(c, t, u)
    }
    fn revoke_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.revoke_consent(c, t, u, now)
    }
    fn prune<'a>(
        &'a self,
        e: i64,
        chunk: u32,
        dry: bool,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<sp_jwt_rust::modules::oauth::PruneCounts>,
    > {
        self.0.prune(e, chunk, dry)
    }
    fn insert_device_code<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.insert_device_code(r)
    }
    fn find_device_by_public_id<'a>(
        &'a self,
        p: &'a str,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord>>,
    > {
        self.0.find_device_by_public_id(p)
    }
    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        h: &'a str,
        n: i64,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord>>,
    > {
        self.0.find_pending_by_user_code_hash(h, n)
    }
    fn count_pending_for_client<'a>(
        &'a self,
        c: Uuid,
        n: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<u64>> {
        self.0.count_pending_for_client(c, n)
    }
    fn cas_device_code<'a>(
        &'a self,
        b: &'a sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord,
        a: sp_jwt_rust::modules::oauth::DeviceCodePatch,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.0.cas_device_code(b, a)
    }
}

#[tokio::test]
async fn a_replay_that_lands_while_the_winner_issues_revokes_the_winners_tokens() {
    let rig = oauth_common::rig::Rig::new();
    let secret = rig.client(oauth_common::rig::data("c")).await;
    let id = secret.client.id.to_string();
    let svc = {
        let mut cfg = rig.cfg.oauth_server.clone();
        cfg.enabled = true;
        OAuthServerService::new(
            rig.store.clone(),
            rig.store.clone(),
            Arc::new(ReplayDuringIssue(rig.store.clone())),
            rig.hasher.clone(),
            Arc::new(sp_jwt_rust::security::MemoryRateLimitStore::default()),
            rig.clock.clone(),
            rig.events.clone(),
            cfg,
            5,
        )
    };
    let p = AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let code = svc
        .approve_authorization_request(&r, &User("42"), OAuthConsentContext::default())
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let req =
        sp_jwt_rust::modules::oauth::OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    let creds = sp_jwt_rust::modules::oauth::ClientCredentials {
        client_id: id,
        client_secret: secret.secret,
    };
    let out = svc.issue_token(&req, &creds).await;
    assert_eq!(out.unwrap_err(), OAuthError::InvalidGrant);
    // the code stays tainted (no family): nothing can chain from it
    let family_rows_revoked = rig
        .store
        .find_code(Uuid::parse_str(code.code.expose().split('.').next().unwrap()).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(family_rows_revoked.family_id.is_none());
}

// ---- review round ----

#[laravel::test(app = app)]
async fn replay_of_a_consumed_code_that_has_since_expired_still_revokes_the_family(
    app: Application,
) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    let first = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    let access = js(&first)["access_token"].as_str().unwrap().to_owned();
    handles().clock.advance(601); // the code (10 min) is gone, the access token (1 h) is not
    assert!(active(&app, &c, &access).await);
    let replay = exchange(&app, &c, &code, Some(VERIFIER), CB).await;
    assert_eq!(js(&replay)["error"], "invalid_grant");
    assert!(!active(&app, &c, &access).await);
}

#[laravel::test(app = app)]
async fn code_expiry_boundary_is_exclusive(app: Application) {
    let c = ctx(&app, false).await;
    let code = code_for(&c, Some(CHALLENGE)).await;
    handles().clock.advance(599);
    assert_eq!(
        exchange(&app, &c, &code, Some(VERIFIER), CB)
            .await
            .status()
            .as_u16(),
        200
    );
    let code = code_for(&c, Some(CHALLENGE)).await;
    handles().clock.advance(600);
    assert_eq!(
        js(&exchange(&app, &c, &code, Some(VERIFIER), CB).await)["error"],
        "invalid_grant"
    );
}

#[laravel::test(app = app)]
async fn no_refresh_token_for_a_client_without_the_refresh_grant(app: Application) {
    let made = make_client(&app, client_data(&["authorization_code"], &["orders:read"])).await;
    let c = Ctx {
        svc: service(&app).await,
        id: made.client.id.to_string(),
        secret: made.secret.map(|s| s.expose().to_owned()),
    };
    let p = AuthorizeParams {
        scope: Some("orders:read".into()),
        ..params(&c, Some(CHALLENGE), Some("S256"))
    };
    let r = c.svc.validate_authorization_request(&p).await.unwrap();
    let code = c
        .svc
        .approve_authorization_request(&r, &User("42"), OAuthConsentContext::default())
        .await
        .unwrap();
    let res = exchange(&app, &c, code.code.expose(), Some(VERIFIER), CB).await;
    assert_eq!(res.status().as_u16(), 200);
    assert!(js(&res).get("refresh_token").is_none());
    assert_eq!(handles().store.token_counts(), (1, 0));
}

#[laravel::test(app = app)]
async fn unknown_code_id_costs_a_dummy_hmac(app: Application) {
    let c = ctx(&app, false).await;
    let before = oauth_common::http_rig::hasher_counts(&app).await;
    let unknown = format!("{}.{}", Uuid::new_v4(), "a".repeat(64));
    let _ = exchange(&app, &c, &unknown, Some(VERIFIER), CB).await;
    assert_eq!(
        oauth_common::http_rig::hasher_counts(&app).await,
        before + 2,
        "the client secret check plus one dummy for the unknown code"
    );
}

/// A grant store that runs a real replay of the same code right after the winner consumed it.
struct RealReplayDuringIssue {
    inner: Arc<sp_jwt_rust::modules::oauth::MemoryOAuthStore>,
    service: Arc<std::sync::OnceLock<Arc<OAuthServerService>>>,
    request: std::sync::Mutex<Option<(OAuthRequest, ClientCredentials)>>,
}

impl OAuthGrantStore for RealReplayDuringIssue {
    fn insert_code<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthCodeRecord,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<()>> {
        self.inner.insert_code(r)
    }
    fn find_code<'a>(
        &'a self,
        id: Uuid,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthCodeRecord>>,
    > {
        self.inner.find_code(id)
    }
    fn consume_code<'a>(
        &'a self,
        id: Uuid,
        family: Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        Box::pin(async move {
            let won = self.inner.consume_code(id, family, now).await?;
            let replay = self.request.lock().unwrap().take();
            if let (Some((req, creds)), Some(svc)) = (replay, self.service.get()) {
                let out = svc.issue_token(&req, &creds).await;
                assert_eq!(out.unwrap_err(), OAuthError::InvalidGrant);
            }
            Ok(won)
        })
    }
    fn burn_code<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.burn_code(id, now)
    }
    fn taint_code<'a>(
        &'a self,
        id: Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.taint_code(id)
    }
    fn untaint_code<'a>(
        &'a self,
        id: Uuid,
        f: Uuid,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.untaint_code(id, f)
    }
    fn upsert_consent<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthConsentRecord,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<sp_jwt_rust::modules::oauth::OAuthConsentRecord>,
    > {
        self.inner.upsert_consent(r)
    }
    fn find_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthConsentRecord>>,
    > {
        self.inner.find_consent(c, t, u)
    }
    fn revoke_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
        now: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.revoke_consent(c, t, u, now)
    }
    fn prune<'a>(
        &'a self,
        e: i64,
        chunk: u32,
        dry: bool,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<sp_jwt_rust::modules::oauth::PruneCounts>,
    > {
        self.inner.prune(e, chunk, dry)
    }
    fn insert_device_code<'a>(
        &'a self,
        r: sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.insert_device_code(r)
    }
    fn find_device_by_public_id<'a>(
        &'a self,
        p: &'a str,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord>>,
    > {
        self.inner.find_device_by_public_id(p)
    }
    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        h: &'a str,
        n: i64,
    ) -> sp_jwt_rust::BoxFuture<
        'a,
        sp_jwt_rust::SpJwtResult<Option<sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord>>,
    > {
        self.inner.find_pending_by_user_code_hash(h, n)
    }
    fn count_pending_for_client<'a>(
        &'a self,
        c: Uuid,
        n: i64,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<u64>> {
        self.inner.count_pending_for_client(c, n)
    }
    fn cas_device_code<'a>(
        &'a self,
        b: &'a sp_jwt_rust::modules::oauth::OAuthDeviceCodeRecord,
        a: sp_jwt_rust::modules::oauth::DeviceCodePatch,
    ) -> sp_jwt_rust::BoxFuture<'a, sp_jwt_rust::SpJwtResult<bool>> {
        self.inner.cas_device_code(b, a)
    }
}

#[tokio::test]
async fn a_real_replay_between_consume_and_issue_makes_the_winner_fail_via_the_taint_marker() {
    let rig = oauth_common::rig::Rig::new();
    let secret = rig.client(oauth_common::rig::data("c")).await;
    let cell = Arc::new(std::sync::OnceLock::new());
    let grants = Arc::new(RealReplayDuringIssue {
        inner: rig.store.clone(),
        service: cell.clone(),
        request: std::sync::Mutex::new(None),
    });
    let mut cfg = rig.cfg.oauth_server.clone();
    cfg.enabled = true;
    let svc = Arc::new(OAuthServerService::new(
        rig.store.clone(),
        rig.store.clone(),
        grants.clone(),
        rig.hasher.clone(),
        Arc::new(sp_jwt_rust::security::MemoryRateLimitStore::default()),
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
        5,
    ));
    cell.set(svc.clone()).ok();
    let id = secret.client.id.to_string();
    let p = AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(id.clone()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let code = svc
        .approve_authorization_request(&r, &User("42"), OAuthConsentContext::default())
        .await
        .unwrap();
    let body = format!(
        "grant_type=authorization_code&code={}&redirect_uri={CB}",
        code.code.expose()
    );
    let req = OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap();
    let creds = ClientCredentials {
        client_id: id,
        client_secret: secret.secret,
    };
    *grants.request.lock().unwrap() = Some((req.clone(), creds.clone()));
    let out = svc.issue_token(&req, &creds).await;
    assert_eq!(
        out.unwrap_err(),
        OAuthError::InvalidGrant,
        "the winner must not keep tokens"
    );
}
