//! Shared rig of the SPAPI-42 MFA tests (kept out of `tests/common`, which also builds without
//! the `mfa` feature).
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use sp_jwt_rust::modules::mfa::{
    MemoryMfaStore, MfaChallengeBroker, MfaChallengeRecord, MfaOtpRecord, MfaStore,
    OtpChallengeBroker,
};
use sp_jwt_rust::modules::otp::{OtpChannelSender, OtpDestination, OtpDispatch, OtpSenders};
use sp_jwt_rust::testing::{TestSubject, test_config};
use sp_jwt_rust::{
    BoxFuture, FixedClock, HashKeyRepository, RecordingEventSink, SecretHasher, SpAlgorithm,
    SpJwtConfig, SpJwtError, SpJwtEvent, SpJwtResult, TokenContext,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

/// A legacy sender that remembers the plaintext codes it was handed.
#[derive(Default)]
pub struct Capture {
    pub sent: Mutex<Vec<(Uuid, String, String)>>,
    pub fail: AtomicBool,
}

impl Capture {
    pub fn last_code(&self) -> String {
        self.sent
            .lock()
            .unwrap()
            .last()
            .map(|(_, code, _)| code.clone())
            .expect("a code was sent")
    }

    pub fn count(&self) -> usize {
        self.sent.lock().unwrap().len()
    }
}

impl OtpChannelSender for Capture {
    fn send<'a>(&'a self, d: &'a OtpDispatch) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if self.fail.load(Ordering::SeqCst) {
                return Err(SpJwtError::Store(
                    "https://gateway.invalid/?key=SECRET".into(),
                ));
            }
            self.sent.lock().unwrap().push((
                d.otp_id,
                d.code.expose().to_owned(),
                d.destination.normalized.clone(),
            ));
            Ok(())
        })
    }
}

/// An `MfaStore` that counts successful attempt reservations (= comparisons evaluated).
pub struct CountingMfaStore {
    pub inner: MemoryMfaStore,
    pub reserved: AtomicUsize,
    pub refused: AtomicUsize,
}

impl CountingMfaStore {
    pub fn new() -> Self {
        Self {
            inner: MemoryMfaStore::default(),
            reserved: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
        }
    }
}

impl MfaStore for CountingMfaStore {
    fn insert_challenge<'a>(&'a self, c: MfaChallengeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert_challenge(c)
    }
    fn find_challenge<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaChallengeRecord>>> {
        self.inner.find_challenge(id)
    }
    fn complete_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.complete_challenge(id, now)
    }
    fn expire_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.expire_challenge(id, now)
    }
    fn insert_otp<'a>(&'a self, o: MfaOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert_otp(o)
    }
    fn delete_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.delete_otp(id)
    }
    fn find_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        self.inner.find_otp(id)
    }
    fn latest_otp<'a>(&'a self, c: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        self.inner.latest_otp(c)
    }
    fn supersede_open_otps<'a>(
        &'a self,
        c: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.inner.supersede_open_otps(c, now)
    }
    fn reserve_otp_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        Box::pin(async move {
            let r = self.inner.reserve_otp_attempt(id, now).await?;
            match r {
                Some(_) => self.reserved.fetch_add(1, Ordering::SeqCst),
                None => self.refused.fetch_add(1, Ordering::SeqCst),
            };
            Ok(r)
        })
    }
    fn consume_otp<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.consume_otp(id, now)
    }
}

/// A store whose `consume_otp` always loses the race (returns `false`).
pub struct RacingMfaStore {
    pub inner: MemoryMfaStore,
    pub consume_calls: AtomicUsize,
}

impl RacingMfaStore {
    pub fn new() -> Self {
        Self {
            inner: MemoryMfaStore::default(),
            consume_calls: AtomicUsize::new(0),
        }
    }
}

impl MfaStore for RacingMfaStore {
    fn insert_challenge<'a>(&'a self, c: MfaChallengeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert_challenge(c)
    }
    fn find_challenge<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<MfaChallengeRecord>>> {
        self.inner.find_challenge(id)
    }
    fn complete_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.complete_challenge(id, now)
    }
    fn expire_challenge<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.expire_challenge(id, now)
    }
    fn insert_otp<'a>(&'a self, o: MfaOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert_otp(o)
    }
    fn delete_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.delete_otp(id)
    }
    fn find_otp<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        self.inner.find_otp(id)
    }
    fn latest_otp<'a>(&'a self, c: Uuid) -> BoxFuture<'a, SpJwtResult<Option<MfaOtpRecord>>> {
        self.inner.latest_otp(c)
    }
    fn supersede_open_otps<'a>(
        &'a self,
        c: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.inner.supersede_open_otps(c, now)
    }
    fn reserve_otp_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        self.inner.reserve_otp_attempt(id, now)
    }
    fn consume_otp<'a>(&'a self, _id: Uuid, _now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.consume_calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(false) })
    }
}

pub fn hasher() -> Arc<SecretHasher> {
    let cfg = test_config(SpAlgorithm::Rs256);
    Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
    )))
}

pub struct OtpRig {
    pub challenges: Arc<MfaChallengeBroker>,
    pub otp: Arc<OtpChallengeBroker>,
    pub store: Arc<CountingMfaStore>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub sender: Arc<Capture>,
    pub hasher: Arc<SecretHasher>,
}

pub fn otp_rig() -> OtpRig {
    otp_rig_with(|_| {})
}

pub fn otp_rig_with(tweak: impl FnOnce(&mut SpJwtConfig)) -> OtpRig {
    let mut cfg = SpJwtConfig::default();
    tweak(&mut cfg);
    let store = Arc::new(CountingMfaStore::new());
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let sender = Arc::new(Capture::default());
    let hasher = hasher();
    let challenges = Arc::new(MfaChallengeBroker::new(
        store.clone(),
        clock.clone(),
        events.clone(),
        cfg.mfa.clone(),
    ));
    let otp = Arc::new(OtpChallengeBroker::new(
        challenges.clone(),
        store.clone(),
        hasher.clone(),
        OtpSenders::new(None, Some(sender.clone())),
        clock.clone(),
        events.clone(),
        cfg.mfa.otp.clone(),
    ));
    OtpRig {
        challenges,
        otp,
        store,
        clock,
        events,
        sender,
        hasher,
    }
}

impl OtpRig {
    pub fn subject(&self) -> TestSubject {
        TestSubject::new("1")
    }

    /// A fresh challenge for user 1 with a fresh context.
    pub async fn challenge(&self) -> String {
        self.challenges
            .create(&self.subject(), TokenContext::new().unwrap())
            .await
            .unwrap()
            .id
            .to_string()
    }

    pub fn dest() -> OtpDestination {
        OtpDestination::email("ann@example.com")
    }

    pub fn names(&self) -> Vec<&'static str> {
        self.events.events().iter().map(SpJwtEvent::name).collect()
    }

    pub fn count_events(&self, name: &str) -> usize {
        self.names().iter().filter(|n| **n == name).count()
    }
}

/// A 6-digit code that is not `not`.
pub fn wrong_code(not: &str, salt: u32) -> String {
    let guess = format!("{:06}", (salt * 7919 + 13) % 1_000_000);
    if guess == not {
        format!("{:06}", (salt * 7919 + 14) % 1_000_000)
    } else {
        guess
    }
}

fn challenge_row(id: u128, expires_at: i64) -> MfaChallengeRecord {
    MfaChallengeRecord {
        id: Uuid::from_u128(id),
        user_type: "user".into(),
        user_id: "1".into(),
        session_id: Uuid::from_u128(id + 1000),
        context: serde_json::json!({"scopes": ["a"]}),
        methods: vec!["otp".into()],
        completed_at: None,
        expires_at,
        created_at: NOW,
    }
}

pub fn otp_row(
    id: u128,
    challenge: u128,
    resend: u16,
    created_at: i64,
    expires_at: i64,
) -> MfaOtpRecord {
    MfaOtpRecord {
        id: Uuid::from_u128(id),
        challenge_id: Uuid::from_u128(challenge),
        channel: "email".into(),
        destination_hash: "d".repeat(64),
        destination_masked: "a***@x.test".into(),
        code_hash: "c".repeat(64),
        hash_key_id: Some("default".into()),
        attempts: 0,
        max_attempts: 3,
        resend_count: resend,
        last_sent_at: Some(created_at),
        verified_at: None,
        expires_at,
        created_at,
    }
}

/// The behaviour every `MfaStore` implementation must have (run against memory and SQL).
pub async fn mfa_store_contract(store: &dyn MfaStore) {
    // Challenges: complete once, only before expiry; expire never extends.
    store
        .insert_challenge(challenge_row(1, NOW + 300))
        .await
        .unwrap();
    assert!(
        store
            .insert_challenge(challenge_row(1, NOW + 300))
            .await
            .is_err(),
        "duplicate id"
    );
    assert_eq!(
        store.find_challenge(Uuid::from_u128(1)).await.unwrap(),
        Some(challenge_row(1, NOW + 300))
    );
    assert_eq!(
        store.find_challenge(Uuid::from_u128(99)).await.unwrap(),
        None
    );
    assert!(
        !store
            .complete_challenge(Uuid::from_u128(1), NOW + 300)
            .await
            .unwrap(),
        "at the boundary"
    );
    assert!(
        store
            .complete_challenge(Uuid::from_u128(1), NOW + 299)
            .await
            .unwrap()
    );
    assert!(
        !store
            .complete_challenge(Uuid::from_u128(1), NOW + 1)
            .await
            .unwrap(),
        "second completion"
    );
    assert!(
        !store
            .complete_challenge(Uuid::from_u128(99), NOW)
            .await
            .unwrap()
    );
    let done = store
        .find_challenge(Uuid::from_u128(1))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(done.completed_at, Some(NOW + 299));
    store
        .insert_challenge(challenge_row(2, NOW + 300))
        .await
        .unwrap();
    store
        .expire_challenge(Uuid::from_u128(2), NOW + 10)
        .await
        .unwrap();
    assert_eq!(
        store
            .find_challenge(Uuid::from_u128(2))
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        NOW + 10
    );
    store
        .expire_challenge(Uuid::from_u128(2), NOW + 100)
        .await
        .unwrap();
    assert_eq!(
        store
            .find_challenge(Uuid::from_u128(2))
            .await
            .unwrap()
            .unwrap()
            .expires_at,
        NOW + 10
    );
    store
        .expire_challenge(Uuid::from_u128(99), NOW)
        .await
        .unwrap();

    // OTP rows.
    store
        .insert_challenge(challenge_row(3, NOW + 600))
        .await
        .unwrap();
    let first = otp_row(10, 3, 0, NOW, NOW + 300);
    store.insert_otp(first.clone()).await.unwrap();
    assert_eq!(store.find_otp(first.id).await.unwrap(), Some(first.clone()));
    assert!(
        store.insert_otp(first.clone()).await.is_err(),
        "duplicate id"
    );
    // latest: higher resend_count wins even with an older timestamp; then newer created_at.
    store
        .insert_otp(otp_row(11, 3, 1, NOW - 5, NOW + 300))
        .await
        .unwrap();
    assert_eq!(
        store
            .latest_otp(Uuid::from_u128(3))
            .await
            .unwrap()
            .unwrap()
            .id,
        Uuid::from_u128(11)
    );
    store
        .insert_otp(otp_row(12, 3, 1, NOW + 1, NOW + 300))
        .await
        .unwrap();
    assert_eq!(
        store
            .latest_otp(Uuid::from_u128(3))
            .await
            .unwrap()
            .unwrap()
            .id,
        Uuid::from_u128(12)
    );
    assert_eq!(store.latest_otp(Uuid::from_u128(98)).await.unwrap(), None);
    // supersede: unverified + unexpired rows only, returns their ids.
    let mut ids = store
        .supersede_open_otps(Uuid::from_u128(3), NOW + 50)
        .await
        .unwrap();
    ids.sort();
    assert_eq!(
        ids,
        vec![
            Uuid::from_u128(10),
            Uuid::from_u128(11),
            Uuid::from_u128(12)
        ]
    );
    assert_eq!(
        store.find_otp(first.id).await.unwrap().unwrap().expires_at,
        NOW + 50
    );
    assert!(
        store
            .supersede_open_otps(Uuid::from_u128(3), NOW + 60)
            .await
            .unwrap()
            .is_empty()
    );

    // reserve: counts up to max, refuses expired, verified and unknown rows.
    store
        .insert_challenge(challenge_row(4, NOW + 600))
        .await
        .unwrap();
    store
        .insert_otp(otp_row(20, 4, 0, NOW, NOW + 300))
        .await
        .unwrap();
    for expected in 1..=3u16 {
        assert_eq!(
            store
                .reserve_otp_attempt(Uuid::from_u128(20), NOW + 1)
                .await
                .unwrap(),
            Some(expected)
        );
    }
    assert_eq!(
        store
            .reserve_otp_attempt(Uuid::from_u128(20), NOW + 1)
            .await
            .unwrap(),
        None,
        "cap"
    );
    assert_eq!(
        store
            .find_otp(Uuid::from_u128(20))
            .await
            .unwrap()
            .unwrap()
            .attempts,
        3
    );
    store
        .insert_otp(otp_row(21, 4, 1, NOW, NOW + 300))
        .await
        .unwrap();
    assert_eq!(
        store
            .reserve_otp_attempt(Uuid::from_u128(21), NOW + 300)
            .await
            .unwrap(),
        None,
        "expired at boundary"
    );
    assert_eq!(
        store
            .reserve_otp_attempt(Uuid::from_u128(21), NOW + 299)
            .await
            .unwrap(),
        Some(1)
    );
    assert_eq!(
        store
            .reserve_otp_attempt(Uuid::from_u128(97), NOW)
            .await
            .unwrap(),
        None
    );
    // consume: once, only while unexpired.
    assert!(
        !store
            .consume_otp(Uuid::from_u128(21), NOW + 300)
            .await
            .unwrap(),
        "expired"
    );
    assert!(
        store
            .consume_otp(Uuid::from_u128(21), NOW + 299)
            .await
            .unwrap()
    );
    assert!(
        !store
            .consume_otp(Uuid::from_u128(21), NOW + 299)
            .await
            .unwrap(),
        "second consume"
    );
    assert_eq!(
        store
            .reserve_otp_attempt(Uuid::from_u128(21), NOW + 299)
            .await
            .unwrap(),
        None,
        "verified"
    );
    assert_eq!(
        store
            .find_otp(Uuid::from_u128(21))
            .await
            .unwrap()
            .unwrap()
            .verified_at,
        Some(NOW + 299)
    );
    assert!(!store.consume_otp(Uuid::from_u128(97), NOW).await.unwrap());
    // delete
    store.delete_otp(Uuid::from_u128(21)).await.unwrap();
    assert_eq!(store.find_otp(Uuid::from_u128(21)).await.unwrap(), None);
    store.delete_otp(Uuid::from_u128(21)).await.unwrap();
}
