//! SPAPI-42 Task 2: `MfaStore`, `MemoryMfaStore` and `MfaChallengeBroker`.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::json;
use sp_jwt_rust::modules::mfa::{
    ConfirmedFactorLookup, MemoryMfaStore, MfaChallengeBroker, MfaChallengeRecord, MfaStore,
};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{
    BoxFuture, FixedClock, RecordingEventSink, SpJwtConfig, SpJwtError, SpJwtEvent, SpJwtResult,
    TokenContext,
};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

struct Rig {
    broker: Arc<MfaChallengeBroker>,
    store: Arc<MemoryMfaStore>,
    clock: Arc<FixedClock>,
    events: Arc<RecordingEventSink>,
}

fn rig_with(
    cfg: impl FnOnce(&mut SpJwtConfig),
    lookup: Option<Arc<dyn ConfirmedFactorLookup>>,
) -> Rig {
    let mut config = SpJwtConfig::default();
    cfg(&mut config);
    let store = Arc::new(MemoryMfaStore::default());
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let mut broker =
        MfaChallengeBroker::new(store.clone(), clock.clone(), events.clone(), config.mfa);
    if let Some(lookup) = lookup {
        broker = broker.with_totp_lookup(lookup);
    }
    Rig {
        broker: Arc::new(broker),
        store,
        clock,
        events,
    }
}

fn rig() -> Rig {
    rig_with(|_| {}, None)
}

fn ctx() -> TokenContext {
    TokenContext::new().unwrap()
}

#[tokio::test]
async fn create_stores_context_methods_and_expiry_now_plus_five_minutes() {
    let r = rig();
    let context = ctx()
        .with_scopes(vec!["orders:read".into()])
        .with_claim("tenant_id", json!(7))
        .unwrap();
    let c = r
        .broker
        .create(&TestSubject::new("1"), context.clone())
        .await
        .unwrap();
    assert_eq!(c.methods, vec!["otp"]);
    assert_eq!(c.expires_at, NOW + 300);
    let row = r.store.find_challenge(c.id).await.unwrap().unwrap();
    assert_eq!(
        (row.user_type.as_str(), row.user_id.as_str()),
        ("user", "1")
    );
    assert_eq!(row.expires_at, NOW + 300);
    assert_eq!(row.created_at, NOW);
    assert_eq!(row.completed_at, None);
    assert_eq!(row.session_id, c.session_id);
    assert_eq!(TokenContext::from_json(row.context).unwrap(), context);
}

#[tokio::test]
async fn create_keeps_context_session_id_or_generates_one() {
    let r = rig();
    let session = Uuid::new_v4();
    let kept = r
        .broker
        .create(&TestSubject::new("1"), ctx().with_session_id(session))
        .await
        .unwrap();
    assert_eq!(kept.session_id, session);
    let mut no_session = ctx();
    no_session.session_id = None;
    let fresh = r
        .broker
        .create(&TestSubject::new("1"), no_session)
        .await
        .unwrap();
    assert_ne!(fresh.session_id, Uuid::nil());
    // The generated id is written back into the stored context (PHP `sessionId($id)`).
    let row = r.store.find_challenge(fresh.id).await.unwrap().unwrap();
    assert_eq!(
        TokenContext::from_json(row.context).unwrap().session_id,
        Some(fresh.session_id)
    );
}

struct Lookup {
    confirmed: bool,
    calls: AtomicUsize,
}

impl ConfirmedFactorLookup for Lookup {
    fn has_confirmed<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            assert_eq!((user_type, user_id), ("user", "1"));
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self.confirmed)
        })
    }
}

#[tokio::test]
async fn methods_include_totp_only_when_enabled_and_user_has_confirmed_factor() {
    for (enabled, confirmed, expected, consulted) in [
        (true, true, vec!["otp", "totp"], 1),
        (true, false, vec!["otp"], 1),
        (false, true, vec!["otp"], 0),
        (false, false, vec!["otp"], 0),
    ] {
        let lookup = Arc::new(Lookup {
            confirmed,
            calls: AtomicUsize::new(0),
        });
        let r = rig_with(|c| c.mfa.totp.enabled = enabled, Some(lookup.clone()));
        let c = r
            .broker
            .create(&TestSubject::new("1"), ctx())
            .await
            .unwrap();
        assert_eq!(
            c.methods, expected,
            "enabled={enabled} confirmed={confirmed}"
        );
        assert_eq!(lookup.calls.load(Ordering::SeqCst), consulted);
    }
}

#[tokio::test]
async fn a_lookup_error_fails_challenge_creation_closed() {
    struct Failing;
    impl ConfirmedFactorLookup for Failing {
        fn has_confirmed<'a>(&'a self, _: &'a str, _: &'a str) -> BoxFuture<'a, SpJwtResult<bool>> {
            Box::pin(async { Err(SpJwtError::Store("down".into())) })
        }
    }
    let r = rig_with(|c| c.mfa.totp.enabled = true, Some(Arc::new(Failing)));
    assert!(
        r.broker
            .create(&TestSubject::new("1"), ctx())
            .await
            .is_err()
    );
    assert!(r.events.events().is_empty());
}

#[tokio::test]
async fn resolve_rejects_unknown_expired_completed_and_malformed_ids_with_same_error() {
    let r = rig();
    let live = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let expired = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    r.broker.expire(&expired.id.to_string()).await.unwrap();
    let done = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    r.broker.complete(&done.id.to_string()).await.unwrap();
    assert!(r.broker.resolve(&live.id.to_string()).await.is_ok());

    let big = "a".repeat(1 << 20);
    let simple = live.id.simple().to_string();
    let braced = format!("{{{}}}", live.id);
    let inputs: Vec<String> = vec![
        Uuid::new_v4().to_string(),
        expired.id.to_string(),
        done.id.to_string(),
        String::new(),
        " ".into(),
        "not-a-uuid".into(),
        big,
        simple,
        braced,
        "\0".into(),
        format!("{} ", live.id),
        "00000000-0000-0000-0000-00000000000\u{ff10}".into(),
    ];
    for input in &inputs {
        let err = r.broker.resolve(input).await.unwrap_err();
        assert_eq!(
            err,
            SpJwtError::Unauthenticated,
            "input of {} bytes",
            input.len()
        );
    }
}

#[tokio::test]
async fn complete_returns_original_token_context_and_second_complete_fails() {
    let r = rig();
    let context = ctx()
        .with_scopes(vec!["a".into(), "b".into()])
        .with_audience("api");
    let c = r
        .broker
        .create(&TestSubject::new("1"), context.clone())
        .await
        .unwrap();
    let got = r.broker.complete(&c.id.to_string()).await.unwrap();
    assert_eq!(got, context);
    assert_eq!(
        r.broker.complete(&c.id.to_string()).await,
        Err(SpJwtError::Unauthenticated)
    );
    assert_eq!(
        r.broker.resolve(&c.id.to_string()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert!(
        r.store
            .find_challenge(c.id)
            .await
            .unwrap()
            .unwrap()
            .completed_at
            .is_some()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_completes_yield_exactly_one_context() {
    let r = rig();
    let c = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let id = c.id.to_string();
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let (broker, id) = (r.broker.clone(), id.clone());
        tasks.push(tokio::spawn(async move { broker.complete(&id).await }));
    }
    let mut won = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => won += 1,
            Err(e) => assert_eq!(e, SpJwtError::Unauthenticated),
        }
    }
    assert_eq!(won, 1);
    let completed = r
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::MfaChallengeCompleted { .. }))
        .count();
    assert_eq!(completed, 1, "exactly one completion event");
}

#[tokio::test]
async fn challenge_of_user_a_never_resolves_into_user_b_context() {
    let r = rig();
    let a = r
        .broker
        .create(
            &TestSubject::new("1"),
            ctx()
                .with_scopes(vec!["a-scope".into()])
                .with_claim("who", json!("A"))
                .unwrap(),
        )
        .await
        .unwrap();
    let b = r
        .broker
        .create(
            &TestSubject::new("2"),
            ctx()
                .with_scopes(vec!["b-scope".into()])
                .with_claim("who", json!("B"))
                .unwrap(),
        )
        .await
        .unwrap();
    let got_b = r.broker.complete(&b.id.to_string()).await.unwrap();
    assert_eq!(got_b.scopes, vec!["b-scope"]);
    assert_eq!(got_b.claims.get("who"), Some(&json!("B")));
    let got_a = r.broker.complete(&a.id.to_string()).await.unwrap();
    assert_eq!(got_a.scopes, vec!["a-scope"]);
    let row = r.store.find_challenge(a.id).await.unwrap().unwrap();
    assert_eq!(row.user_id, "1");
}

#[tokio::test]
async fn expired_at_exact_ttl_boundary_is_rejected() {
    let r = rig();
    let c = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    r.clock.set(c.expires_at - 1);
    assert!(r.broker.resolve(&c.id.to_string()).await.is_ok());
    r.clock.set(c.expires_at);
    assert_eq!(
        r.broker.resolve(&c.id.to_string()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert_eq!(
        r.broker.complete(&c.id.to_string()).await,
        Err(SpJwtError::Unauthenticated)
    );
    // The store itself also refuses to complete at the boundary.
    assert!(
        !r.store
            .complete_challenge(c.id, c.expires_at)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn expire_ends_the_challenge_without_extending_an_expired_one() {
    let r = rig();
    let c = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    r.broker.expire(&c.id.to_string()).await.unwrap();
    assert_eq!(
        r.broker.resolve(&c.id.to_string()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // Expiring later never moves expires_at forward.
    r.clock.advance(1_000);
    r.broker.expire(&c.id.to_string()).await.unwrap();
    assert_eq!(
        r.store
            .find_challenge(c.id)
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        NOW
    );
    assert_eq!(
        r.broker.expire("junk").await,
        Err(SpJwtError::Unauthenticated)
    );
    assert!(r.broker.expire(&Uuid::new_v4().to_string()).await.is_ok());
}

#[tokio::test]
async fn challenge_created_and_completed_events_carry_ids_only() {
    let r = rig();
    let context = ctx()
        .with_scopes(vec!["scope-secret-xyz".into()])
        .with_claim("email", json!("claim-secret@example.test"))
        .unwrap();
    let c = r
        .broker
        .create(&TestSubject::new("42"), context)
        .await
        .unwrap();
    r.broker.complete(&c.id.to_string()).await.unwrap();
    assert_eq!(
        r.events.events(),
        vec![
            SpJwtEvent::MfaChallengeCreated {
                challenge_id: c.id,
                session_id: c.session_id,
                subject_type: "user".into(),
                subject_id: "42".into()
            },
            SpJwtEvent::MfaChallengeCompleted {
                challenge_id: c.id,
                subject_type: "user".into(),
                subject_id: "42".into()
            },
        ]
    );
    let text = format!("{:?}", r.events.events());
    assert!(!text.contains("scope-secret-xyz") && !text.contains("claim-secret"));
}

#[tokio::test]
async fn memory_store_refuses_inserts_beyond_max_rows() {
    let store = Arc::new(MemoryMfaStore::new(2));
    let broker = MfaChallengeBroker::new(
        store.clone(),
        Arc::new(FixedClock::new(NOW)),
        Arc::new(RecordingEventSink::new()),
        SpJwtConfig::default().mfa,
    );
    broker.create(&TestSubject::new("1"), ctx()).await.unwrap();
    broker.create(&TestSubject::new("1"), ctx()).await.unwrap();
    let err = broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)), "{err:?}");
}

#[tokio::test]
async fn a_non_positive_ttl_is_a_config_error_not_an_instantly_expired_challenge() {
    let r = rig_with(|c| c.mfa.challenge_ttl_minutes = 0, None);
    let err = r
        .broker
        .create(&TestSubject::new("1"), ctx())
        .await
        .unwrap_err();
    assert!(
        matches!(err, SpJwtError::Config(ref m) if m.contains("challenge_ttl_minutes")),
        "{err:?}"
    );
}

#[tokio::test]
async fn record_debug_does_not_print_the_context() {
    let row = MfaChallengeRecord {
        id: Uuid::nil(),
        user_type: "user".into(),
        user_id: "1".into(),
        session_id: Uuid::nil(),
        context: json!({"claims": {"k": "context-secret"}}),
        methods: vec!["otp".into()],
        completed_at: None,
        expires_at: 1,
        created_at: 0,
    };
    assert!(!format!("{row:?}").contains("context-secret"));
}
