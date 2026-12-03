//! Shared rig of the SPAPI-45 account tests (verification and reset brokers, store contract).
#![allow(dead_code)]

use serde_json::json;
use sp_jwt_rust::modules::account::{
    AccountTokenStore, EmailVerificationRecord, PasswordResetRecord,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn email_row(n: u128, user: &str, created: i64, expires: i64) -> EmailVerificationRecord {
    EmailVerificationRecord {
        id: id(n),
        user_type: "user".into(),
        user_id: user.into(),
        email_hash: "e".repeat(64),
        email_masked: "a***@example.com".into(),
        token_hash: "t".repeat(64),
        hash_key_id: Some("default".into()),
        metadata: json!({}),
        sent_at: Some(created),
        verified_at: None,
        expires_at: expires,
        created_at: created,
    }
}

pub fn reset_row(n: u128, user: &str, created: i64, expires: i64) -> PasswordResetRecord {
    PasswordResetRecord {
        id: id(n),
        user_type: "user".into(),
        user_id: user.into(),
        email_hash: "e".repeat(64),
        email_masked: "a***@example.com".into(),
        token_hash: "t".repeat(64),
        hash_key_id: Some("default".into()),
        attempts: 0,
        max_attempts: 5,
        metadata: json!({}),
        sent_at: Some(created),
        used_at: None,
        expires_at: expires,
        created_at: created,
    }
}

/// The behaviour every `AccountTokenStore` implementation must have (memory and SQL).
pub async fn account_store_contract(store: &dyn AccountTokenStore) {
    // email rows: round trip, single-use, expiry
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    assert!(
        store
            .insert_email(email_row(1, "u1", NOW, NOW + 3600))
            .await
            .is_err(),
        "a duplicate id is refused"
    );
    let found = store.find_email(id(1)).await.unwrap().unwrap();
    assert_eq!(found.user_id, "u1");
    assert_eq!(found.verified_at, None);
    assert!(store.find_email(id(99)).await.unwrap().is_none());
    assert!(
        !store.consume_email(id(1), NOW + 3600).await.unwrap(),
        "expiry second is rejected"
    );
    assert!(store.consume_email(id(1), NOW + 1).await.unwrap());
    assert!(!store.consume_email(id(1), NOW + 2).await.unwrap());
    assert_eq!(
        store.find_email(id(1)).await.unwrap().unwrap().verified_at,
        Some(NOW + 1)
    );

    // reset rows: reserve, release, consume
    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    }
    assert!(!store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    store.release_reset_attempt(id(10)).await.unwrap();
    assert!(store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    assert!(!store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap());
    assert_eq!(store.find_reset(id(10)).await.unwrap().unwrap().attempts, 5);
}

// ---- broker rig -------------------------------------------------------------------------

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sp_jwt_rust::modules::account::{
    EmailVerificationDispatch, EmailVerificationSender, MemoryAccountTokenStore,
    PasswordResetDispatch, PasswordResetSender,
};
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_config};
use sp_jwt_rust::{
    BoxFuture, FixedClock, HashKeyRepository, RecordingEventSink, Secret, SecretHasher,
    SpAlgorithm, SpJwtConfig, SpJwtError, SpJwtEvent, SpJwtResult,
};

pub const EMAIL: &str = "ann@example.com";

/// Everything a broker test needs: shared store, hasher, resolver, clock and event recorder.
pub struct Rig {
    pub store: Arc<MemoryAccountTokenStore>,
    pub hasher: Arc<SecretHasher>,
    pub resolver: Arc<StaticSubjectResolver>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub cfg: SpJwtConfig,
}

impl Rig {
    pub fn new() -> Self {
        let cfg = test_config(SpAlgorithm::Rs256);
        let hasher = Arc::new(SecretHasher::new(Arc::new(
            HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
        )));
        let resolver = Arc::new(StaticSubjectResolver::new());
        resolver.add(TestSubject::new("u1"));
        resolver.add(TestSubject::new("u2"));
        Self {
            store: Arc::new(MemoryAccountTokenStore::new(10_000)),
            hasher,
            resolver,
            clock: Arc::new(FixedClock::new(NOW)),
            events: Arc::new(RecordingEventSink::new()),
            cfg,
        }
    }

    pub fn subject(&self, id: &str) -> TestSubject {
        TestSubject::new(id)
    }
}

/// Remembers what a sender was handed (plaintext token and email) and can be told to fail.
#[derive(Default)]
pub struct CaptureSender {
    pub sent: Mutex<Vec<(Uuid, Secret, String)>>,
    pub fail: AtomicBool,
}

impl CaptureSender {
    pub fn last_token(&self) -> Secret {
        self.sent
            .lock()
            .unwrap()
            .last()
            .expect("a token was sent")
            .1
            .clone()
    }

    pub fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }

    fn record(&self, id: Uuid, token: &Secret, email: &str) -> SpJwtResult<()> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(SpJwtError::DeliveryFailed {
                reason: "smtp password hunter2 rejected".into(),
            });
        }
        self.sent
            .lock()
            .unwrap()
            .push((id, token.clone(), email.to_owned()));
        Ok(())
    }
}

impl EmailVerificationSender for CaptureSender {
    fn send<'a>(&'a self, d: &'a EmailVerificationDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move { self.record(d.token_id, &d.token, &d.email) })
    }
}

impl PasswordResetSender for CaptureSender {
    fn send<'a>(&'a self, d: &'a PasswordResetDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move { self.record(d.token_id, &d.token, &d.email) })
    }
}

/// Every event rendered as JSON (what a log line or webhook would carry).
pub fn events_text(events: &RecordingEventSink) -> String {
    events
        .events()
        .iter()
        .map(|e| serde_json::to_string(e).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn event_names(events: &RecordingEventSink) -> Vec<&'static str> {
    events.events().iter().map(SpJwtEvent::name).collect()
}
