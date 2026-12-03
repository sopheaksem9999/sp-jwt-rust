//! Shared rig of the SPAPI-43 first-factor OTP tests.
#![allow(dead_code)]

use std::sync::Arc;

use sp_jwt_rust::modules::first_factor::{FirstFactorOtpRecord, FirstFactorOtpStore};
use sp_jwt_rust::testing::test_config;
use sp_jwt_rust::{HashKeyRepository, SecretHasher, SpAlgorithm};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

/// A hasher over the test hash key.
pub fn hasher() -> Arc<SecretHasher> {
    let cfg = test_config(SpAlgorithm::Rs256);
    Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
    )))
}

pub fn id(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// A row of destination `dest` hash, purpose `login`, created at `created`, expiring at
/// `expires`.
pub fn row(n: u128, dest: &str, purpose: &str, created: i64, expires: i64) -> FirstFactorOtpRecord {
    FirstFactorOtpRecord {
        id: id(n),
        channel: "email".into(),
        destination_hash: dest.repeat(64)[..64].to_owned(),
        destination_masked: "a***@example.com".into(),
        purpose: purpose.into(),
        requested_type: None,
        code_hash: "c".repeat(64),
        hash_key_id: "default".into(),
        attempts: 0,
        max_attempts: 5,
        last_sent_at: created,
        expires_at: expires,
        verified_at: None,
        created_at: created,
    }
}

pub fn dest_hash(dest: &str) -> String {
    dest.repeat(64)[..64].to_owned()
}

/// The behaviour every `FirstFactorOtpStore` implementation must have (memory and SQL).
pub async fn ffotp_store_contract(store: &dyn FirstFactorOtpStore) {
    let a = dest_hash("a");
    // insert / find / duplicate
    store
        .insert(row(1, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    assert!(
        store
            .insert(row(1, "a", "login", NOW, NOW + 300))
            .await
            .is_err(),
        "duplicate id"
    );
    assert_eq!(
        store.find(id(1)).await.unwrap(),
        Some(row(1, "a", "login", NOW, NOW + 300))
    );
    assert_eq!(store.find(id(99)).await.unwrap(), None);
    // other purpose / destination / expired / verified rows are never "active"
    store
        .insert(row(2, "a", "signup", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(3, "b", "login", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(4, "a", "login", NOW - 400, NOW - 100))
        .await
        .unwrap();
    let latest = store.latest_active(&a, "login", NOW).await.unwrap();
    assert_eq!(latest.map(|r| r.id), Some(id(1)));
    assert_eq!(
        store
            .latest_active(&a, "signup", NOW)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id(2))
    );
    assert!(
        store
            .latest_active(&a, "other", NOW)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .latest_active(&a, "login", NOW + 300)
            .await
            .unwrap()
            .is_none(),
        "expiry boundary: expires_at > now"
    );
    // newest = (created_at, id): a later second wins, then the larger id
    store
        .insert(row(5, "a", "login", NOW + 1, NOW + 301))
        .await
        .unwrap();
    store
        .insert(row(6, "a", "login", NOW + 1, NOW + 301))
        .await
        .unwrap();
    assert_eq!(
        store
            .latest_active(&a, "login", NOW + 2)
            .await
            .unwrap()
            .map(|r| r.id),
        Some(id(6))
    );
    // supersede_older expires strictly older active rows of the same destination+purpose
    let mut changed = store.supersede_older(id(6), NOW + 2).await.unwrap();
    changed.sort();
    assert_eq!(changed, vec![id(1), id(5)]);
    assert_eq!(
        store.find(id(1)).await.unwrap().unwrap().expires_at,
        NOW + 2
    );
    assert_eq!(
        store.find(id(6)).await.unwrap().unwrap().expires_at,
        NOW + 301,
        "the kept row is untouched"
    );
    assert_eq!(
        store.find(id(2)).await.unwrap().unwrap().expires_at,
        NOW + 300,
        "another purpose is untouched"
    );
    assert!(
        store
            .supersede_older(id(6), NOW + 2)
            .await
            .unwrap()
            .is_empty(),
        "already expired rows are not reported twice"
    );
    // a newer row is never touched by an older keeper
    assert!(
        store
            .supersede_older(id(5), NOW + 2)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.find(id(6)).await.unwrap().unwrap().expires_at,
        NOW + 301
    );
    // reserve_attempt: exactly max_attempts times
    for expected in 1..=5u16 {
        assert_eq!(
            store.reserve_attempt(id(6), NOW + 2).await.unwrap(),
            Some(expected)
        );
    }
    assert_eq!(store.reserve_attempt(id(6), NOW + 2).await.unwrap(), None);
    assert_eq!(store.find(id(6)).await.unwrap().unwrap().attempts, 5);
    assert_eq!(
        store.reserve_attempt(id(99), NOW).await.unwrap(),
        None,
        "unknown row"
    );
    assert_eq!(
        store.reserve_attempt(id(2), NOW + 300).await.unwrap(),
        None,
        "expired row"
    );
    // raise_attempts never lowers and never exceeds max_attempts
    assert!(store.raise_attempts(id(2), 3).await.unwrap());
    assert!(!store.raise_attempts(id(2), 2).await.unwrap());
    assert!(!store.raise_attempts(id(2), 3).await.unwrap());
    assert!(store.raise_attempts(id(2), 200).await.unwrap());
    assert_eq!(store.find(id(2)).await.unwrap().unwrap().attempts, 5);
    // consume: single use, only before expiry, then not active
    assert!(!store.consume(id(4), NOW).await.unwrap(), "expired");
    assert!(!store.consume(id(99), NOW).await.unwrap(), "unknown");
    assert!(store.consume(id(3), NOW + 1).await.unwrap());
    assert!(!store.consume(id(3), NOW + 1).await.unwrap(), "single use");
    assert_eq!(
        store.find(id(3)).await.unwrap().unwrap().verified_at,
        Some(NOW + 1)
    );
    assert!(
        store
            .latest_active(&dest_hash("b"), "login", NOW + 1)
            .await
            .unwrap()
            .is_none(),
        "a verified row is not active"
    );
    assert_eq!(
        store.reserve_attempt(id(3), NOW + 1).await.unwrap(),
        None,
        "a verified row takes no attempts"
    );
    // delete is idempotent
    store.delete(id(4)).await.unwrap();
    store.delete(id(4)).await.unwrap();
    assert_eq!(store.find(id(4)).await.unwrap(), None);
}

// ---------------------------------------------------------------------------------------------
// Broker rig (Tasks 3 and 4)
// ---------------------------------------------------------------------------------------------

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sp_jwt_rust::modules::first_factor::{
    FirstFactorOtpBroker, FirstFactorOtpRatePolicy, FirstFactorParts, FirstFactorUserResolver,
    MemoryFirstFactorOtpStore, TestModePolicy,
};
use sp_jwt_rust::modules::otp::{OtpChannelSender, OtpDestination, OtpDispatch, OtpSenders};
use sp_jwt_rust::security::MemoryRateLimitStore;
use sp_jwt_rust::testing::{TestSubject, token_service_with};
use sp_jwt_rust::{
    AppEnv, BoxFuture, FixedClock, JwtSubject, MemoryTokenStore, RecordingEventSink,
    SpFirstFactorOtpConfig, SpJwtError, SpJwtResult, TokenService,
};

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

/// A resolver over a fixed set of users keyed by normalized destination; `create` registers a
/// new user unless `reject_signup` is set. Counts its calls.
#[derive(Default)]
pub struct StubResolver {
    pub users: Mutex<Vec<(String, String)>>,
    pub resolves: AtomicUsize,
    pub creates: AtomicUsize,
    pub created_types: Mutex<Vec<Option<String>>>,
    pub verified_marks: Mutex<Vec<(String, String)>>,
    pub reject_signup: AtomicBool,
    pub fail: AtomicBool,
    next: AtomicUsize,
}

impl StubResolver {
    pub fn with_user(self, destination: &str, id: &str) -> Self {
        self.users
            .lock()
            .unwrap()
            .push((destination.to_owned(), id.to_owned()));
        self
    }

    fn lookup(&self, destination: &str) -> Option<Arc<dyn JwtSubject>> {
        self.users
            .lock()
            .unwrap()
            .iter()
            .find(|(d, _)| d == destination)
            .map(|(_, id)| Arc::new(TestSubject::new(id)) as Arc<dyn JwtSubject>)
    }
}

impl FirstFactorUserResolver for StubResolver {
    fn resolve<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            self.resolves.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(SpJwtError::Store("db password=hunter2 refused".into()));
            }
            Ok(self.lookup(&dest.normalized))
        })
    }

    fn create<'a>(
        &'a self,
        dest: &'a OtpDestination,
        _purpose: &'a str,
        requested_type: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            self.creates.fetch_add(1, Ordering::SeqCst);
            self.created_types
                .lock()
                .unwrap()
                .push(requested_type.map(str::to_owned));
            if self.reject_signup.load(Ordering::SeqCst) {
                return Ok(None);
            }
            let n = self.next.fetch_add(1, Ordering::SeqCst) + 100;
            self.users
                .lock()
                .unwrap()
                .push((dest.normalized.clone(), n.to_string()));
            Ok(self.lookup(&dest.normalized))
        })
    }

    fn mark_destination_verified<'a>(
        &'a self,
        subject: &'a dyn JwtSubject,
        channel: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.verified_marks
                .lock()
                .unwrap()
                .push((subject.jwt_subject_id(), channel.to_owned()));
            Ok(())
        })
    }
}

pub struct FfRig {
    pub broker: Arc<FirstFactorOtpBroker>,
    pub store: Arc<dyn FirstFactorOtpStore>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub sender: Arc<Capture>,
    pub resolver: Arc<StubResolver>,
    pub hasher: Arc<SecretHasher>,
    pub rate_store: Arc<MemoryRateLimitStore>,
    pub tokens: Arc<TokenService>,
    pub token_store: Arc<MemoryTokenStore>,
    pub cfg: SpFirstFactorOtpConfig,
}

pub const EMAIL: &str = "ann@example.com";

impl FfRig {
    pub fn dest() -> OtpDestination {
        OtpDestination::email(EMAIL)
    }

    pub fn dest_hash(&self, dest: &OtpDestination) -> String {
        self.hasher.hash(&dest.normalized).hash
    }

    pub fn active_rows(&self, rows: &MemoryFirstFactorOtpStore, dest: &OtpDestination) -> usize {
        let now = self.clock.now_unix();
        rows.rows_of(&self.dest_hash(dest))
            .iter()
            .filter(|r| r.verified_at.is_none() && r.expires_at > now)
            .count()
    }
}

use sp_jwt_rust::Clock;

pub fn base_cfg() -> SpFirstFactorOtpConfig {
    sp_jwt_rust::SpJwtConfig::default().first_factor_otp
}

pub fn rig() -> FfRig {
    rig_with(|_| {})
}

pub fn rig_with(tweak: impl FnOnce(&mut SpFirstFactorOtpConfig)) -> FfRig {
    rig_full(
        Arc::new(MemoryFirstFactorOtpStore::default()),
        "testing",
        StubResolver::default(),
        tweak,
    )
}

pub fn rig_with_store(
    store: Arc<dyn FirstFactorOtpStore>,
    tweak: impl FnOnce(&mut SpFirstFactorOtpConfig),
) -> FfRig {
    rig_full(store, "testing", StubResolver::default(), tweak)
}

pub fn rig_full(
    store: Arc<dyn FirstFactorOtpStore>,
    env: &str,
    resolver: StubResolver,
    tweak: impl FnOnce(&mut SpFirstFactorOtpConfig),
) -> FfRig {
    let mut cfg = base_cfg();
    tweak(&mut cfg);
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let sender = Arc::new(Capture::default());
    let resolver = Arc::new(resolver);
    let hasher = hasher();
    let rate_store = Arc::new(MemoryRateLimitStore::default());
    let policy = Arc::new(FirstFactorOtpRatePolicy::new(
        rate_store.clone(),
        hasher.clone(),
        cfg.clone(),
        clock.clone(),
    ));
    let token_store = Arc::new(MemoryTokenStore::default());
    let tokens = Arc::new(token_service_with(
        &test_config(SpAlgorithm::Rs256),
        clock.clone(),
        token_store.clone(),
        events.clone(),
    ));
    let broker = Arc::new(FirstFactorOtpBroker::new(FirstFactorParts {
        store: store.clone(),
        policy,
        hasher: hasher.clone(),
        senders: OtpSenders::new(None, Some(sender.clone())),
        testmode: TestModePolicy::new(&cfg, &AppEnv::new(env, false)),
        resolver: resolver.clone(),
        tokens: tokens.clone(),
        clock: clock.clone(),
        events: events.clone(),
        cfg: cfg.clone(),
    }));
    FfRig {
        broker,
        store,
        clock,
        events,
        sender,
        resolver,
        hasher,
        rate_store,
        tokens,
        token_store,
        cfg,
    }
}

// ---------------------------------------------------------------------------------------------
// A store wrapper whose `latest_active` can run a hook after reading (races between steps).
// ---------------------------------------------------------------------------------------------

type Hook =
    Box<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

pub struct HookedStore {
    inner: Arc<MemoryFirstFactorOtpStore>,
    hook: Mutex<Option<Arc<Hook>>>,
}

impl HookedStore {
    pub fn new(inner: Arc<MemoryFirstFactorOtpStore>) -> Self {
        Self {
            inner,
            hook: Mutex::new(None),
        }
    }

    /// Runs `hook` once, right after the next `latest_active` read.
    pub fn after_latest_active(&self, hook: Hook) {
        *self.hook.lock().unwrap() = Some(Arc::new(hook));
    }
}

impl FirstFactorOtpStore for HookedStore {
    fn insert<'a>(&'a self, r: FirstFactorOtpRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert(r)
    }
    fn delete<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.delete(id)
    }
    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        self.inner.find(id)
    }
    fn latest_active<'a>(
        &'a self,
        destination_hash: &'a str,
        purpose: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<FirstFactorOtpRecord>>> {
        Box::pin(async move {
            let found = self
                .inner
                .latest_active(destination_hash, purpose, now)
                .await;
            let hook = self.hook.lock().unwrap().take();
            if let Some(hook) = hook {
                (hook)().await;
            }
            found
        })
    }
    fn supersede_older<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.inner.supersede_older(keep, now)
    }
    fn raise_attempts<'a>(&'a self, id: Uuid, at_least: u16) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.raise_attempts(id, at_least)
    }
    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<u16>>> {
        self.inner.reserve_attempt(id, now)
    }
    fn consume<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.consume(id, now)
    }
}
