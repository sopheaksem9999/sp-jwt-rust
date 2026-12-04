//! Shared builders of the SPAPI-46 tests.
#![allow(dead_code)]

use std::cell::RefCell;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::Map;
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::modules::devices::DeviceRecord;
use sp_jwt_rust::testing::test_builder;
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

pub fn device(n: u128) -> DeviceRecord {
    DeviceRecord {
        id: Uuid::from_u128(n).to_string(),
        public_id: Uuid::from_u128(n + 1_000_000).to_owned(),
        platform: "ios".into(),
        name: Some("Phone".into()),
        client_version: Some("1.2.3".into()),
        secret_hash: "ab".repeat(32),
        hash_key_id: Some("default".into()),
        metadata: Map::new(),
        attested_at: None,
        last_seen_at: Some(NOW - 100),
        revoked_at: None,
        created_at: NOW - 1000,
    }
}

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

/// An application over a file-backed SQLite database (WAL, busy timeout).
pub fn sqlite_app() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("devices.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

pub async fn migrated(app: &Application) {
    app.command("migrate").await.assert_successful();
}

// ---- service rig ----------------------------------------------------------------------------

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sp_jwt_rust::modules::devices::{
    AttestationSubject, AttestationVerifier, ChainedSubjectResolver, DeviceService, DeviceStore,
    DeviceSubjectResolver, MemoryDeviceStore,
};
use sp_jwt_rust::security::{HashKeyRepository, SecretHasher};
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_config, token_service_with};
use sp_jwt_rust::{
    BoxFuture, FixedClock, MemoryTokenStore, RecordingEventSink, SpAlgorithm, SpJwtConfig,
    SpJwtError, SpJwtResult, SubjectResolver, TokenService, TokenStore,
};

/// A device store that counts calls and can be told to fail.
pub struct CountingDevices {
    pub inner: MemoryDeviceStore,
    calls: Mutex<HashMap<&'static str, usize>>,
    pub fail_touch: AtomicBool,
    pub fail_link: AtomicBool,
}

impl CountingDevices {
    pub fn new() -> Self {
        Self {
            inner: MemoryDeviceStore::default(),
            calls: Mutex::new(HashMap::new()),
            fail_touch: AtomicBool::new(false),
            fail_link: AtomicBool::new(false),
        }
    }
    pub fn count(&self, name: &str) -> usize {
        self.calls.lock().unwrap().get(name).copied().unwrap_or(0)
    }
    pub fn total(&self) -> usize {
        self.calls.lock().unwrap().values().sum()
    }
    fn hit(&self, name: &'static str) {
        *self.calls.lock().unwrap().entry(name).or_default() += 1;
    }
}

impl DeviceStore for CountingDevices {
    fn insert<'a>(&'a self, d: DeviceRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("insert");
        self.inner.insert(d)
    }
    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        self.hit("find");
        self.inner.find(id)
    }
    fn find_by_public_id<'a>(
        &'a self,
        public_id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<DeviceRecord>>> {
        self.hit("find_by_public_id");
        self.inner.find_by_public_id(public_id)
    }
    fn touch<'a>(
        &'a self,
        id: &'a str,
        last_seen_at: i64,
        attested_at: Option<i64>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("touch");
        if self.fail_touch.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("touch failed".into())) });
        }
        self.inner.touch(id, last_seen_at, attested_at)
    }
    fn revoke<'a>(&'a self, id: &'a str, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.hit("revoke");
        self.inner.revoke(id, now)
    }
    fn upsert_link<'a>(
        &'a self,
        device_id: &'a str,
        user_type: &'a str,
        user_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("upsert_link");
        if self.fail_link.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("link failed".into())) });
        }
        self.inner.upsert_link(device_id, user_type, user_id, now)
    }
    fn revoke_links<'a>(
        &'a self,
        device_id: &'a str,
        user: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.hit("revoke_links");
        self.inner.revoke_links(device_id, user, now)
    }
    fn devices_for_user<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Vec<DeviceRecord>>> {
        self.hit("devices_for_user");
        self.inner.devices_for_user(user_type, user_id)
    }
    fn prune_candidates<'a>(
        &'a self,
        cutoff: i64,
        limit: u32,
    ) -> BoxFuture<'a, SpJwtResult<Vec<String>>> {
        self.hit("prune_candidates");
        self.inner.prune_candidates(cutoff, limit)
    }
    fn delete<'a>(&'a self, ids: &'a [String]) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.hit("delete");
        self.inner.delete(ids)
    }
}

/// What a scripted attestation verifier does.
#[derive(Clone, Copy, PartialEq)]
pub enum Verdict {
    Accept,
    Reject,
    Error,
    Hang,
}

pub struct Verifier {
    pub verdict: Verdict,
    pub calls: Mutex<usize>,
    pub seen: Mutex<Vec<String>>,
    /// The `secret_hash` of every `Device` subject the verifier was shown.
    pub device_hashes: Mutex<Vec<String>>,
    /// Debug text of every subject shown.
    pub debug: Mutex<Vec<String>>,
}

impl Verifier {
    pub fn new(verdict: Verdict) -> Arc<Self> {
        Arc::new(Self {
            verdict,
            calls: Mutex::new(0),
            seen: Mutex::new(Vec::new()),
            device_hashes: Mutex::new(Vec::new()),
            debug: Mutex::new(Vec::new()),
        })
    }
    pub fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl AttestationVerifier for Verifier {
    fn verify<'a>(
        &'a self,
        subject: AttestationSubject<'a>,
        attestation: &'a serde_json::Map<String, serde_json::Value>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        *self.calls.lock().unwrap() += 1;
        self.seen.lock().unwrap().push(match subject {
            AttestationSubject::Registration(_) => "registration".into(),
            AttestationSubject::Device(_) => "device".into(),
        });
        if let AttestationSubject::Device(d) = &subject {
            self.device_hashes
                .lock()
                .unwrap()
                .push(d.secret_hash.clone());
        }
        self.debug.lock().unwrap().push(format!("{subject:?}"));
        let _ = attestation;
        let verdict = self.verdict;
        Box::pin(async move {
            match verdict {
                Verdict::Accept => Ok(true),
                Verdict::Reject => Ok(false),
                Verdict::Error => Err(SpJwtError::Store("verifier exploded: secret-detail".into())),
                Verdict::Hang => {
                    std::future::pending::<()>().await;
                    Ok(true)
                }
            }
        })
    }
}

pub struct DeviceRig {
    pub service: Arc<DeviceService>,
    pub devices: Arc<CountingDevices>,
    pub tokens: Arc<TokenService>,
    pub token_store: Arc<dyn TokenStore>,
    pub hasher: Arc<SecretHasher>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub users: Arc<StaticSubjectResolver>,
    pub cfg: SpJwtConfig,
}

pub fn device_rig() -> DeviceRig {
    device_rig_with(|_| {}, None)
}

pub fn device_rig_with(
    tweak: impl FnOnce(&mut SpJwtConfig),
    verifier: Option<Arc<dyn AttestationVerifier>>,
) -> DeviceRig {
    device_rig_over(tweak, verifier, Arc::new(MemoryTokenStore::default()))
}

pub fn device_rig_over<S>(
    tweak: impl FnOnce(&mut SpJwtConfig),
    verifier: Option<Arc<dyn AttestationVerifier>>,
    token_store: Arc<S>,
) -> DeviceRig
where
    S: TokenStore + SessionStore + 'static,
{
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.devices.enabled = true;
    tweak(&mut cfg);
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let devices = Arc::new(CountingDevices::new());
    let users = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2", "3"] {
        users.add(TestSubject::new(id));
    }
    let device_resolver: Arc<dyn SubjectResolver> = Arc::new(DeviceSubjectResolver::new(
        devices.clone(),
        cfg.devices.default_scopes.clone(),
    ));
    let chain = Arc::new(ChainedSubjectResolver::new(
        Some(device_resolver),
        Some(users.clone() as Arc<dyn SubjectResolver>),
    ));
    let tokens = Arc::new(
        token_service_with(
            &cfg,
            clock.clone(),
            token_store.clone() as Arc<dyn TokenStore>,
            events.clone(),
        )
        .with_resolver(chain),
    );
    let hasher = Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("hash keys"),
    )));
    let mut service = DeviceService::new(
        cfg.devices.clone(),
        devices.clone(),
        tokens.clone(),
        token_store.clone() as Arc<dyn SessionStore>,
        hasher.clone(),
        clock.clone(),
        events.clone(),
    );
    if let Some(verifier) = verifier {
        service = service.with_attestation(verifier);
    }
    DeviceRig {
        service: Arc::new(service),
        devices,
        tokens,
        token_store: token_store as Arc<dyn TokenStore>,
        hasher,
        clock,
        events,
        users,
        cfg,
    }
}

use sp_jwt_rust::{TokenContext, TokenPair};

/// A user login (`user_id`, type `user`) that carries `device` as its device id.
pub async fn user_login(
    rig: &DeviceRig,
    user_id: &str,
    device: Option<&DeviceRecord>,
) -> TokenPair {
    let mut ctx = TokenContext::new().unwrap();
    if let Some(d) = device {
        ctx = ctx.with_device(&d.public_id.to_string(), d.name.as_deref());
    }
    rig.tokens
        .issue_token_pair(&TestSubject::new(user_id), ctx)
        .await
        .unwrap()
}

/// Whether the access token still validates.
pub async fn access_ok(rig: &DeviceRig, pair: &TokenPair) -> bool {
    rig.tokens
        .validate_access_token(pair.access_token.expose())
        .await
        .is_ok()
}

/// Whether the refresh token can still be rotated (it is consumed when it can).
pub async fn refresh_ok(rig: &DeviceRig, pair: &TokenPair) -> bool {
    rig.tokens
        .rotate_refresh_token(pair.refresh_token.expose(), None)
        .await
        .is_ok()
}

/// A verifier that revokes the device (through the service) while the attestation is awaited.
pub struct RevokingVerifier {
    pub service: std::sync::OnceLock<Arc<DeviceService>>,
    pub public_id: Mutex<Option<Uuid>>,
}

impl RevokingVerifier {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            service: std::sync::OnceLock::new(),
            public_id: Mutex::new(None),
        })
    }
}

impl AttestationVerifier for RevokingVerifier {
    fn verify<'a>(
        &'a self,
        subject: AttestationSubject<'a>,
        _attestation: &'a serde_json::Map<String, serde_json::Value>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        Box::pin(async move {
            if let AttestationSubject::Device(d) = subject {
                *self.public_id.lock().unwrap() = Some(d.public_id);
                if let Some(service) = self.service.get() {
                    service.revoke(d.public_id).await?;
                }
            }
            Ok(true)
        })
    }
}
