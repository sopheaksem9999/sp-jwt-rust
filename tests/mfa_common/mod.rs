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
    /// When set, every `latest_otp` waits here after reading, so racing issuers all see the
    /// same previous code.
    pub latest_gate: Mutex<Option<Arc<tokio::sync::Barrier>>>,
    /// When set, every supersede call waits here after it ran, so racing issuers interleave
    /// their supersede and insert steps.
    pub supersede_gate: Mutex<Option<Arc<tokio::sync::Barrier>>>,
}

impl CountingMfaStore {
    async fn pass_supersede_gate(&self) {
        let gate = self.supersede_gate.lock().ok().and_then(|g| g.clone());
        if let Some(gate) = gate {
            gate.wait().await;
        }
    }

    pub fn new() -> Self {
        Self {
            inner: MemoryMfaStore::default(),
            reserved: AtomicUsize::new(0),
            refused: AtomicUsize::new(0),
            latest_gate: Mutex::new(None),
            supersede_gate: Mutex::new(None),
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
        Box::pin(async move {
            let found = self.inner.latest_otp(c).await;
            let gate = self.latest_gate.lock().ok().and_then(|g| g.clone());
            if let Some(gate) = gate {
                gate.wait().await;
            }
            found
        })
    }
    fn supersede_open_otps<'a>(
        &'a self,
        c: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let ids = self.inner.supersede_open_otps(c, now).await;
            self.pass_supersede_gate().await;
            ids
        })
    }
    fn supersede_older_otps<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        Box::pin(async move {
            let ids = self.inner.supersede_older_otps(keep, now).await;
            self.pass_supersede_gate().await;
            ids
        })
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
    fn supersede_older_otps<'a>(
        &'a self,
        keep: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.inner.supersede_older_otps(keep, now)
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

    // supersede_older: only rows older than `keep` (resend_count, then created_at, then id),
    // never `keep` itself or a newer row; verified and expired rows are not reported.
    store
        .insert_challenge(challenge_row(5, NOW + 600))
        .await
        .unwrap();
    for (id, resend, created) in [
        (30, 0, NOW),
        (31, 1, NOW + 5),
        (32, 1, NOW + 5),
        (33, 2, NOW),
    ] {
        store
            .insert_otp(otp_row(id, 5, resend, created, NOW + 300))
            .await
            .unwrap();
    }
    let open = async |id: u128| {
        store
            .find_otp(Uuid::from_u128(id))
            .await
            .unwrap()
            .unwrap()
            .expires_at
            > NOW + 10
    };
    // Keeping 32 retires 30 (older resend_count) and never 33 (newer). 31 ties with 32 on
    // (resend_count, created_at): whichever the store orders first is retired, never both.
    let retired = store
        .supersede_older_otps(Uuid::from_u128(32), NOW + 10)
        .await
        .unwrap();
    assert!(retired.contains(&Uuid::from_u128(30)));
    assert!(!retired.contains(&Uuid::from_u128(32)) && !retired.contains(&Uuid::from_u128(33)));
    assert!(open(32).await && open(33).await && !open(30).await);
    assert!(open(31).await != retired.contains(&Uuid::from_u128(31)));
    // Keeping the newest retires everything else, and `keep` is never reported.
    let retired = store
        .supersede_older_otps(Uuid::from_u128(33), NOW + 10)
        .await
        .unwrap();
    assert!(!retired.contains(&Uuid::from_u128(33)));
    assert!(open(33).await && !open(31).await && !open(32).await);
    assert!(
        store
            .supersede_older_otps(Uuid::from_u128(99), NOW + 10)
            .await
            .unwrap()
            .is_empty(),
        "unknown keep"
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

// ---------------------------------------------------------------------------------------------
// TOTP rig
// ---------------------------------------------------------------------------------------------

use base64::Engine as _;
use hmac::{Hmac, Mac};
use sp_jwt_rust::modules::mfa::{
    MemoryTotpStore, TotpFactorBroker, TotpFactorRecord, TotpRecoveryRecord, TotpReservation,
    TotpSecretCipher, TotpStore,
};
use sp_jwt_rust::{Secret, SpMfaTotpConfig};

pub const PERIOD: i64 = 30;
/// A step boundary: `NOW` is a multiple of 30.
pub const T0: i64 = NOW;

pub fn totp_key() -> Secret {
    Secret::new(format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD.encode(b"totp-test-key-0123456789abcdef!!")
    ))
}

fn base32_decode(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut bits, mut acc, mut out) = (0u32, 0u32, Vec::new());
    for c in text.bytes() {
        let v = ALPHABET.iter().position(|a| *a == c).expect("base32") as u32;
        acc = (acc << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xff) as u8);
        }
    }
    out
}

/// Independent RFC 6238 oracle (HMAC-SHA1 from the `hmac` + `sha1` crates, not `totp-rs`).
pub fn code_at_step(secret_b32: &str, step: i64, digits: u32) -> String {
    let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&base32_decode(secret_b32)).unwrap();
    mac.update(&(step as u64).to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = (u32::from(h[o] & 0x7f) << 24)
        | (u32::from(h[o + 1]) << 16)
        | (u32::from(h[o + 2]) << 8)
        | u32::from(h[o + 3]);
    format!(
        "{:0width$}",
        bin % 10u32.pow(digits),
        width = digits as usize
    )
}

pub fn code_at(secret_b32: &str, time: i64) -> String {
    code_at_step(secret_b32, time / PERIOD, 6)
}

pub struct TotpRig {
    pub totp: Arc<TotpFactorBroker>,
    pub challenges: Arc<MfaChallengeBroker>,
    pub store: Arc<MemoryTotpStore>,
    pub mfa_store: Arc<MemoryMfaStore>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub hasher: Arc<SecretHasher>,
    pub cipher: TotpSecretCipher,
    pub cfg: SpMfaTotpConfig,
}

pub fn totp_rig() -> TotpRig {
    totp_rig_with(|_| {})
}

pub fn totp_rig_with(tweak: impl FnOnce(&mut SpJwtConfig)) -> TotpRig {
    let mut cfg = SpJwtConfig::default();
    cfg.mfa.totp.enabled = true;
    cfg.mfa.totp.encryption_key = Some(totp_key());
    cfg.mfa.totp.issuer = "Acme Co".into();
    tweak(&mut cfg);
    let store = Arc::new(MemoryTotpStore::default());
    let mfa_store = Arc::new(MemoryMfaStore::default());
    let clock = Arc::new(FixedClock::new(T0));
    let events = Arc::new(RecordingEventSink::new());
    let hasher = hasher();
    let challenges = Arc::new(
        MfaChallengeBroker::new(
            mfa_store.clone(),
            clock.clone(),
            events.clone(),
            cfg.mfa.clone(),
        )
        .with_totp_lookup(Arc::new(sp_jwt_rust::modules::mfa::TotpStoreLookup::new(
            store.clone(),
        ))),
    );
    let totp = Arc::new(TotpFactorBroker::new(
        store.clone(),
        hasher.clone(),
        challenges.clone(),
        clock.clone(),
        events.clone(),
        cfg.mfa.totp.clone(),
    ));
    TotpRig {
        totp,
        challenges,
        store,
        mfa_store,
        clock,
        events,
        hasher,
        cipher: TotpSecretCipher::new(&totp_key()).unwrap(),
        cfg: cfg.mfa.totp,
    }
}

impl TotpRig {
    pub fn names(&self) -> Vec<&'static str> {
        self.events.events().iter().map(SpJwtEvent::name).collect()
    }

    pub fn count_events(&self, name: &str) -> usize {
        self.names().iter().filter(|n| **n == name).count()
    }

    pub fn now(&self) -> i64 {
        sp_jwt_rust::Clock::now_unix(&*self.clock)
    }

    /// Enrols and confirms user `id`; returns (secret, recovery codes).
    pub async fn confirmed(&self, id: &str) -> (String, Vec<String>) {
        let user = TestSubject::new(id);
        let e = self.totp.enrol(&user, "ann@example.com").await.unwrap();
        let secret = e.secret.expose().to_owned();
        let codes = self
            .totp
            .confirm(&user, &code_at(&secret, self.now()))
            .await
            .unwrap()
            .iter()
            .map(|c| c.expose().to_owned())
            .collect();
        (secret, codes)
    }

    pub async fn factor(&self, id: &str) -> TotpFactorRecord {
        self.store.find_factor("user", id).await.unwrap().unwrap()
    }

    pub async fn challenge_for(&self, id: &str) -> String {
        self.challenges
            .create(&TestSubject::new(id), TokenContext::new().unwrap())
            .await
            .unwrap()
            .id
            .to_string()
    }
}

fn factor_row(id: u128, user: &str, confirmed: bool) -> TotpFactorRecord {
    TotpFactorRecord {
        id: Uuid::from_u128(id),
        user_type: "user".into(),
        user_id: user.into(),
        secret_encrypted: "enc".into(),
        confirmed_at: confirmed.then_some(NOW),
        last_used_step: None,
        failed_attempts: 0,
        locked_until: None,
        created_at: NOW,
    }
}

fn recovery_row(id: u128, factor: u128) -> TotpRecoveryRecord {
    TotpRecoveryRecord {
        id: Uuid::from_u128(id),
        factor_id: Uuid::from_u128(factor),
        code_hash: "h".repeat(64),
        hash_key_id: Some("default".into()),
        used_at: None,
    }
}

/// The behaviour every `TotpStore` must have (memory and SQL).
pub async fn totp_store_contract(store: &dyn TotpStore) {
    let id = |n: u128| Uuid::from_u128(n);
    assert_eq!(store.find_factor("user", "1").await.unwrap(), None);
    assert!(
        store
            .replace_unconfirmed_factor(factor_row(1, "1", false))
            .await
            .unwrap()
    );
    assert_eq!(
        store.find_factor("user", "1").await.unwrap(),
        Some(factor_row(1, "1", false))
    );
    // Replacing an unconfirmed factor deletes the old row.
    assert!(
        store
            .replace_unconfirmed_factor(factor_row(2, "1", false))
            .await
            .unwrap()
    );
    assert_eq!(
        store.find_factor("user", "1").await.unwrap().unwrap().id,
        id(2)
    );
    // Other user / other type are separate.
    assert!(
        store
            .replace_unconfirmed_factor(factor_row(3, "2", false))
            .await
            .unwrap()
    );
    assert_eq!(store.find_factor("admin", "1").await.unwrap(), None);
    // Confirm once.
    assert!(store.confirm_factor(id(2), 55, NOW + 5).await.unwrap());
    assert!(!store.confirm_factor(id(2), 56, NOW + 6).await.unwrap());
    let f = store.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!(
        (f.confirmed_at, f.last_used_step, f.failed_attempts),
        (Some(NOW + 5), Some(55), 0)
    );
    // A confirmed factor is never replaced.
    assert!(
        !store
            .replace_unconfirmed_factor(factor_row(4, "1", false))
            .await
            .unwrap()
    );
    assert_eq!(
        store.find_factor("user", "1").await.unwrap().unwrap().id,
        id(2)
    );
    assert!(!store.confirm_factor(id(99), 1, NOW).await.unwrap());

    // reserve_attempt counts up to the cap; the attempt that reaches it locks in the same write
    // (counter reset, `locked_until = now + lockout`), and later ones are Locked.
    for n in 1..=2u16 {
        assert_eq!(
            store.reserve_attempt(id(2), NOW, 3, 900).await.unwrap(),
            TotpReservation::Reserved { count: n }
        );
    }
    assert_eq!(
        store.reserve_attempt(id(2), NOW, 3, 900).await.unwrap(),
        TotpReservation::Exhausted { until: NOW + 900 }
    );
    let f = store.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!((f.failed_attempts, f.locked_until), (0, Some(NOW + 900)));
    assert_eq!(
        store.reserve_attempt(id(2), NOW, 3, 900).await.unwrap(),
        TotpReservation::Locked
    );
    assert_eq!(
        store.reserve_attempt(id(99), NOW, 3, 900).await.unwrap(),
        TotpReservation::Locked
    );
    assert_eq!(
        store
            .reserve_attempt(id(2), NOW + 899, 3, 900)
            .await
            .unwrap(),
        TotpReservation::Locked
    );
    // release_lock only gives back a lock with exactly that deadline.
    store.release_lock(id(2), NOW + 1).await.unwrap();
    let f = store.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!(f.locked_until, Some(NOW + 900), "someone else's lock stays");
    store.release_lock(id(2), NOW + 900).await.unwrap();
    assert_eq!(
        store
            .find_factor("user", "1")
            .await
            .unwrap()
            .unwrap()
            .locked_until,
        None
    );
    // At the boundary an expired lock is reservable again.
    assert_eq!(
        store.reserve_attempt(id(2), NOW, 1, 900).await.unwrap(),
        TotpReservation::Exhausted { until: NOW + 900 }
    );
    assert_eq!(
        store
            .reserve_attempt(id(2), NOW + 900, 3, 900)
            .await
            .unwrap(),
        TotpReservation::Reserved { count: 1 },
        "unlocked at the boundary"
    );
    // accept_step: strictly increasing, resets the counter and leaves `locked_until` alone.
    assert!(
        !store.accept_step(id(2), 55).await.unwrap(),
        "not after last_used_step"
    );
    assert!(!store.accept_step(id(2), 54).await.unwrap());
    assert!(store.accept_step(id(2), 56).await.unwrap());
    assert!(!store.accept_step(id(2), 56).await.unwrap(), "replay");
    let f = store.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!(
        (f.last_used_step, f.failed_attempts, f.locked_until),
        (Some(56), 0, Some(NOW + 900)),
        "accept_step must not clear a lock"
    );
    // reset_failures
    assert_eq!(
        store
            .reserve_attempt(id(2), NOW + 900, 3, 900)
            .await
            .unwrap(),
        TotpReservation::Reserved { count: 1 }
    );
    store.reset_failures(id(2)).await.unwrap();
    assert_eq!(
        store
            .find_factor("user", "1")
            .await
            .unwrap()
            .unwrap()
            .failed_attempts,
        0
    );

    // Recovery codes.
    store
        .replace_recovery_codes(id(2), vec![recovery_row(10, 2), recovery_row(11, 2)])
        .await
        .unwrap();
    store
        .replace_recovery_codes(id(3), vec![recovery_row(12, 3)])
        .await
        .unwrap();
    assert_eq!(store.open_recovery_codes(id(2)).await.unwrap().len(), 2);
    assert!(store.consume_recovery_code(id(10), NOW).await.unwrap());
    assert!(
        !store.consume_recovery_code(id(10), NOW).await.unwrap(),
        "single use"
    );
    assert!(!store.consume_recovery_code(id(98), NOW).await.unwrap());
    assert_eq!(store.open_recovery_codes(id(2)).await.unwrap().len(), 1);
    store
        .replace_recovery_codes(id(2), vec![recovery_row(13, 2)])
        .await
        .unwrap();
    assert_eq!(
        store.open_recovery_codes(id(2)).await.unwrap()[0].id,
        id(13)
    );
    // delete removes the factor and its recovery codes, and only those.
    store.delete_factor(id(2)).await.unwrap();
    assert_eq!(store.find_factor("user", "1").await.unwrap(), None);
    assert!(store.open_recovery_codes(id(2)).await.unwrap().is_empty());
    assert!(!store.consume_recovery_code(id(13), NOW).await.unwrap());
    assert_eq!(store.open_recovery_codes(id(3)).await.unwrap().len(), 1);
    store.delete_factor(id(2)).await.unwrap();
}
