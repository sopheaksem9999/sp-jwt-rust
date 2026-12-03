//! SPAPI-40 Task 2: `TokenService::issue_token_pair`, `TokenPair`, events and the device seam.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::{NOW, rig, rig_with};
use serde_json::{Map, Value, json};
use sp_jwt_rust::testing::{TestSubject, test_config};
use sp_jwt_rust::token::{DeviceHistory, JwtCodec, RefreshTokenString};
use sp_jwt_rust::{
    BoxFuture, ConfigSigningKeyRepository, FixedClock, JwtSubject, SpAlgorithm, SpJwtError,
    SpJwtEvent, SpJwtResult, TokenContext, TokenContextValidator, TokenStore,
};
use uuid::Uuid;

fn ctx() -> TokenContext {
    TokenContext::new().unwrap()
}

fn verifier(cfg: &sp_jwt_rust::SpJwtConfig) -> JwtCodec {
    JwtCodec::new(
        Arc::new(ConfigSigningKeyRepository::new(cfg).unwrap()),
        cfg,
        Arc::new(FixedClock::new(NOW)),
    )
}

#[tokio::test]
async fn issue_creates_access_and_refresh_rows_linked_by_access_token_id() {
    let r = rig();
    let pair = r
        .service
        .issue_token_pair(
            &TestSubject::new("1"),
            ctx()
                .with_scopes(vec!["orders:read".into()])
                .with_audience("api")
                .with_device("dev-1", Some("Phone")),
        )
        .await
        .unwrap();
    let access = r.store.find_access(pair.access_id).await.unwrap().unwrap();
    let refresh = r
        .store
        .find_refresh(pair.refresh_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(refresh.access_token_id, access.id);
    assert_eq!(access.session_id, refresh.session_id);
    assert_eq!(access.session_id, pair.session_id);
    assert_eq!(
        (access.user_type.as_str(), access.user_id.as_str()),
        ("user", "1")
    );
    assert_eq!(
        (refresh.user_type.as_str(), refresh.user_id.as_str()),
        ("user", "1")
    );
    assert_eq!(access.scopes, ["orders:read"]);
    assert_eq!(refresh.scopes, ["orders:read"]);
    assert_eq!(access.issuer, "https://issuer.test");
    assert_eq!(access.audience.as_deref(), Some("api"));
    assert_eq!(access.key_id.as_deref(), Some("test-key"));
    assert_eq!(access.device_id.as_deref(), Some("dev-1"));
    assert_eq!(access.device_name.as_deref(), Some("Phone"));
    assert_eq!(access.created_at, NOW);
    assert_eq!(access.expires_at, NOW + 15 * 60);
    assert!(access.revoked_at.is_none() && refresh.revoked_at.is_none());
    assert!(refresh.replaced_by_id.is_none());
}

#[tokio::test]
async fn refresh_token_string_has_uuid_dot_64_hex_and_hash_is_stored_not_secret() {
    let r = rig();
    let pair = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let token = pair.refresh_token.expose();
    let (id, secret) = RefreshTokenString::parse(token).unwrap();
    assert_eq!(id, pair.refresh_id);
    assert_eq!(secret.len(), 64);
    assert!(
        secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let row = r.store.find_refresh(id).await.unwrap().unwrap();
    assert_ne!(row.secret_hash, secret);
    assert_eq!(row.secret_hash.len(), 64);
    assert_eq!(row.hash_key_id.as_deref(), Some("default"));
    // the stored value is exactly HMAC(secret, active key), and the row never holds the secret
    let hasher = sp_jwt_rust::SecretHasher::new(Arc::new(
        sp_jwt_rust::HashKeyRepository::new(&r.cfg.hash_keys).unwrap(),
    ));
    assert_eq!(row.secret_hash, hasher.hash(secret).hash);
    assert!(!format!("{row:?}").contains(secret));
    // TokenPair Debug never prints a token
    let shown = format!("{pair:?}");
    assert!(!shown.contains(secret) && !shown.contains(pair.access_token.expose()));
}

#[tokio::test]
async fn new_session_gets_fresh_session_id_and_explicit_session_id_is_kept() {
    let r = rig();
    let mut fresh = ctx();
    fresh.session_id = None;
    let a = r
        .service
        .issue_token_pair(&TestSubject::new("1"), fresh.clone())
        .await
        .unwrap();
    let b = r
        .service
        .issue_token_pair(&TestSubject::new("1"), fresh)
        .await
        .unwrap();
    assert_ne!(a.session_id, b.session_id);
    let kept = Uuid::from_u128(77);
    let c = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx().with_session_id(kept))
        .await
        .unwrap();
    assert_eq!(c.session_id, kept);
}

#[tokio::test]
async fn jwt_claims_have_sid_jti_scopes_and_expiry_from_config() {
    let r = rig_with(|c| c.access_ttl_minutes = 7);
    let pair = r
        .service
        .issue_token_pair(
            &TestSubject::new("1"),
            ctx()
                .with_scopes(vec!["a".into(), "b".into()])
                .with_subject("tenant", "t-9"),
        )
        .await
        .unwrap();
    let claims = verifier(&r.cfg).verify(pair.access_token.expose()).unwrap();
    assert_eq!(claims.sub, "1");
    assert_eq!(claims.jti, pair.access_id);
    assert_eq!(claims.sid, pair.session_id);
    assert_eq!(claims.scopes, ["a", "b"]);
    assert_eq!(claims.exp, NOW + 7 * 60);
    assert_eq!(claims.iat, NOW);
    assert_eq!(pair.access_expires_at, NOW + 7 * 60);
    let subject = claims.subject.unwrap();
    assert_eq!(
        (subject.subject_type.as_str(), subject.id.as_str()),
        ("tenant", "t-9")
    );
    assert_eq!(pair.expires_in(NOW), 7 * 60);
    assert_eq!(pair.expires_in(NOW + 10_000), 0);
}

struct Refuse;

impl TokenContextValidator for Refuse {
    fn validate<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        _ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async { Err(SpJwtError::Forbidden) })
    }
}

#[tokio::test]
async fn validator_error_aborts_issuance_and_inserts_nothing() {
    let r = rig();
    let service = Arc::try_unwrap(r.service)
        .unwrap()
        .with_validators(vec![Arc::new(Refuse)]);
    let err = service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Forbidden);
    assert_eq!(r.store.count("insert_pair"), 0);
    assert!(r.events.events().is_empty());
}

#[tokio::test]
async fn store_failure_returns_store_error_and_no_pair() {
    let r = rig();
    r.store.fail_insert.store(true, Ordering::SeqCst);
    let err = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    assert!(r.events.events().is_empty());
}

#[tokio::test]
async fn token_issued_event_has_ids_only() {
    let r = rig();
    let pair = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let events = r.events.events();
    assert_eq!(events.len(), 1);
    let json = serde_json::to_string(&events[0]).unwrap();
    // positive control: the ids are there
    assert!(json.contains(&pair.access_id.to_string()));
    assert!(json.contains(&pair.refresh_id.to_string()));
    assert!(json.contains(&pair.session_id.to_string()));
    let (_, secret) = RefreshTokenString::parse(pair.refresh_token.expose()).unwrap();
    assert!(!json.contains(pair.access_token.expose()));
    assert!(!json.contains(pair.refresh_token.expose()));
    assert!(!json.contains(secret));
    assert!(matches!(events[0], SpJwtEvent::TokenIssued { .. }));
}

#[tokio::test]
async fn two_issues_produce_distinct_secrets() {
    let r = rig();
    let a = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let b = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let sa = RefreshTokenString::parse(a.refresh_token.expose())
        .unwrap()
        .1
        .to_owned();
    let sb = RefreshTokenString::parse(b.refresh_token.expose())
        .unwrap()
        .1
        .to_owned();
    assert_ne!(sa, sb);
    assert_ne!(a.refresh_id, b.refresh_id);
    assert_ne!(a.access_id, b.access_id);
}

struct StubHistory {
    answer: SpJwtResult<bool>,
    calls: Arc<AtomicUsize>,
    rows_at_call: Arc<std::sync::Mutex<Vec<usize>>>,
    store: Arc<common::CountingStore>,
}

impl DeviceHistory for StubHistory {
    fn is_unknown_device<'a>(
        &'a self,
        _t: &'a str,
        _i: &'a str,
        _ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.rows_at_call
            .lock()
            .unwrap()
            .push(self.store.count("insert_pair"));
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}

fn history_rig(
    answer: SpJwtResult<bool>,
) -> (
    common::Rig,
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<usize>>>,
) {
    let r = rig_with(|c| c.new_device_event = true);
    let calls = Arc::new(AtomicUsize::new(0));
    let at = Arc::new(std::sync::Mutex::new(Vec::new()));
    let history = StubHistory {
        answer,
        calls: calls.clone(),
        rows_at_call: at.clone(),
        store: r.store.clone(),
    };
    let service = Arc::try_unwrap(r.service)
        .unwrap()
        .with_device_history(Arc::new(history));
    (
        common::Rig {
            service: Arc::new(service),
            store: r.store,
            clock: r.clock,
            events: r.events,
            resolver: r.resolver,
            cfg: r.cfg,
        },
        calls,
        at,
    )
}

#[tokio::test]
async fn no_device_history_wired_emits_no_new_device_login_and_a_stub_history_true_emits_it_after_token_issued()
 {
    // nothing wired: nothing emitted even with new_device_event on and no session id
    let r = rig_with(|c| c.new_device_event = true);
    let mut fresh = ctx();
    fresh.session_id = None;
    r.service
        .issue_token_pair(&TestSubject::new("1"), fresh.clone())
        .await
        .unwrap();
    assert_eq!(r.events.events().len(), 1);

    // wired and unknown: TokenIssued then NewDeviceLogin, the check ran before the rows existed
    let (r, calls, rows_at_call) = history_rig(Ok(true));
    let pair = r
        .service
        .issue_token_pair(&TestSubject::new("1"), fresh.clone())
        .await
        .unwrap();
    let events = r.events.events();
    assert_eq!(events.len(), 2);
    assert!(matches!(events[0], SpJwtEvent::TokenIssued { .. }));
    assert!(
        matches!(&events[1], SpJwtEvent::NewDeviceLogin { access_token_id, session_id, .. }
        if *access_token_id == pair.access_id && *session_id == pair.session_id)
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(*rows_at_call.lock().unwrap(), vec![0]);

    // wired but the context already carries a session (a refresh/step-up): not evaluated
    let (r, calls, _) = history_rig(Ok(true));
    r.service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(r.events.events().len(), 1);

    // wired but new_device_event is off: not evaluated
    let r = rig_with(|c| c.new_device_event = false);
    let calls = Arc::new(AtomicUsize::new(0));
    let service = Arc::try_unwrap(r.service)
        .unwrap()
        .with_device_history(Arc::new(StubHistory {
            answer: Ok(true),
            calls: calls.clone(),
            rows_at_call: Default::default(),
            store: r.store.clone(),
        }));
    service
        .issue_token_pair(&TestSubject::new("1"), fresh)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // TokenIssued only: the seam was not consulted, so no NewDeviceLogin
    assert_eq!(r.events.events().len(), 1);
}

#[tokio::test]
async fn device_history_error_is_treated_as_known_and_never_fails_issuance() {
    let (r, calls, _) = history_rig(Err(SpJwtError::Store("down".into())));
    let mut fresh = ctx();
    fresh.session_id = None;
    r.service
        .issue_token_pair(&TestSubject::new("1"), fresh)
        .await
        .unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let events = r.events.events();
    assert_eq!(events.len(), 1);
    assert!(matches!(events[0], SpJwtEvent::TokenIssued { .. }));
}

#[tokio::test]
async fn refresh_expiry_is_now_plus_refresh_ttl_days() {
    let r = rig();
    let pair = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    assert_eq!(pair.refresh_expires_at, NOW + 60 * 86_400);
    let row = r
        .store
        .find_refresh(pair.refresh_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.expires_at, NOW + 60 * 86_400);
    let r = rig_with(|c| c.refresh_ttl_days = 7);
    let pair = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    assert_eq!(pair.refresh_expires_at, NOW + 7 * 86_400);
}

#[tokio::test]
async fn scopes_default_to_the_subject_and_claims_merge_with_context_winning() {
    let r = rig();
    let mut subject = TestSubject::new("1");
    subject.scopes = vec!["sub:scope".into()];
    subject.claims = Map::from_iter([("a".to_owned(), json!(1)), ("b".to_owned(), json!(2))]);
    let pair = r
        .service
        .issue_token_pair(&subject, ctx().with_claim("b", json!(3)).unwrap())
        .await
        .unwrap();
    let row = r.store.find_access(pair.access_id).await.unwrap().unwrap();
    assert_eq!(row.scopes, ["sub:scope"]);
    assert_eq!(row.claims.get("a"), Some(&Value::from(1)));
    assert_eq!(row.claims.get("b"), Some(&Value::from(3)));
}

#[tokio::test]
async fn reserved_claim_from_subject_or_oversized_scopes_refuse_issuance() {
    let r = rig();
    let mut subject = TestSubject::new("1");
    subject.claims = Map::from_iter([("exp".to_owned(), json!(1))]);
    assert!(matches!(
        r.service.issue_token_pair(&subject, ctx()).await,
        Err(SpJwtError::InvalidInput { field: "claims" })
    ));
    let many: Vec<String> = (0..65).map(|i| format!("s{i}")).collect();
    assert!(matches!(
        r.service
            .issue_token_pair(&TestSubject::new("1"), ctx().with_scopes(many))
            .await,
        Err(SpJwtError::InvalidInput { field: "scopes" })
    ));
    assert_eq!(r.store.count("insert_pair"), 0);
    let _ = test_config(SpAlgorithm::Rs256);
}
