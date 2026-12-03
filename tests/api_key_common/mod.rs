//! Shared rig of the SPAPI-45 API key tests.
#![allow(dead_code)]

use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use sp_jwt_rust::modules::api_keys::{
    ApiKeyContext, ApiKeyInsertOutcome, ApiKeyRecord, ApiKeyRotateOutcome, ApiKeyService,
    ApiKeyStore, MemoryApiKeyStore,
};
use sp_jwt_rust::testing::test_config;
use sp_jwt_rust::{
    BoxFuture, FixedClock, HashKeyRepository, RecordingEventSink, SecretHasher, SpAlgorithm,
    SpApiKeysConfig, SpHashKeyItemConfig, SpJwtConfig, SpJwtError, SpJwtResult,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;
pub const DAY: i64 = 86_400;

pub fn ip(text: &str) -> Option<IpAddr> {
    Some(text.parse().expect("an ip"))
}

pub fn ctx(owner_id: &str) -> ApiKeyContext {
    ApiKeyContext {
        owner_type: "tenant".into(),
        owner_id: owner_id.into(),
        name: "ERP sync".into(),
        scopes: vec!["invoices.write".into()],
        claims: Map::new(),
        expires_at: None,
        allowed_ips: None,
        created_by_type: None,
        created_by_id: None,
    }
}

pub fn claims(pairs: &[(&str, Value)]) -> Map<String, Value> {
    let mut map = Map::new();
    for (k, v) in pairs {
        map.insert((*k).to_owned(), v.clone());
    }
    map
}

pub fn hasher_for(cfg: &SpJwtConfig) -> Arc<SecretHasher> {
    Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
    )))
}

pub struct Rig {
    pub store: Arc<MemoryApiKeyStore>,
    pub hasher: Arc<SecretHasher>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub cfg: SpApiKeysConfig,
    pub last_used_interval: i64,
    pub jwt_cfg: SpJwtConfig,
}

impl Rig {
    pub fn new() -> Self {
        let jwt_cfg = test_config(SpAlgorithm::Rs256);
        Self {
            store: Arc::new(MemoryApiKeyStore::new(10_000)),
            hasher: hasher_for(&jwt_cfg),
            clock: Arc::new(FixedClock::new(NOW)),
            events: Arc::new(RecordingEventSink::new()),
            cfg: jwt_cfg.api_keys.clone(),
            last_used_interval: 5,
            jwt_cfg,
        }
    }

    pub fn service(&self) -> ApiKeyService {
        self.service_over(self.store.clone())
    }

    pub fn service_with(&self, hasher: Arc<SecretHasher>) -> ApiKeyService {
        ApiKeyService::new(
            self.store.clone(),
            hasher,
            self.clock.clone(),
            self.events.clone(),
            self.cfg.clone(),
            self.last_used_interval,
        )
    }

    pub fn service_over(&self, store: Arc<dyn ApiKeyStore>) -> ApiKeyService {
        ApiKeyService::new(
            store,
            self.hasher.clone(),
            self.clock.clone(),
            self.events.clone(),
            self.cfg.clone(),
            self.last_used_interval,
        )
    }

    /// A second hasher whose active key is `k2` and in which `default` is legacy.
    pub fn rotated_hasher(&self) -> Arc<SecretHasher> {
        let mut cfg = self.jwt_cfg.clone();
        cfg.hash_keys.items.get_mut("default").unwrap().state = "legacy".into();
        cfg.hash_keys.items.insert(
            "k2".into(),
            SpHashKeyItemConfig {
                state: "active".into(),
                key: Some(sp_jwt_rust::Secret::new(
                    "second-test-hash-key-0123456789abcdef0123456789",
                )),
            },
        );
        cfg.hash_keys.active_id = "k2".into();
        hasher_for(&cfg)
    }
}

/// Wraps a store: counts reads, can make `touch_last_used` fail and answer `DuplicatePublicId` to
/// the first `duplicates` inserts.
pub struct SpyStore {
    pub inner: Arc<MemoryApiKeyStore>,
    pub finds: AtomicU32,
    pub inserts: AtomicU32,
    pub touches: AtomicU32,
    pub rotates: AtomicU32,
    pub fail_touch: std::sync::atomic::AtomicBool,
    pub duplicates: AtomicU32,
    pub seen_public_ids: Mutex<Vec<String>>,
}

impl SpyStore {
    pub fn new(inner: Arc<MemoryApiKeyStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            finds: AtomicU32::new(0),
            inserts: AtomicU32::new(0),
            touches: AtomicU32::new(0),
            rotates: AtomicU32::new(0),
            fail_touch: Default::default(),
            duplicates: AtomicU32::new(0),
            seen_public_ids: Mutex::new(Vec::new()),
        })
    }
}

impl ApiKeyStore for SpyStore {
    fn insert<'a>(&'a self, r: ApiKeyRecord) -> BoxFuture<'a, SpJwtResult<ApiKeyInsertOutcome>> {
        Box::pin(async move {
            self.inserts.fetch_add(1, Ordering::SeqCst);
            self.seen_public_ids
                .lock()
                .unwrap()
                .push(r.public_id.clone());
            if self
                .duplicates
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |d| d.checked_sub(1))
                .is_ok()
            {
                return Ok(ApiKeyInsertOutcome::DuplicatePublicId);
            }
            self.inner.insert(r).await
        })
    }

    fn find_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        self.finds.fetch_add(1, Ordering::SeqCst);
        self.inner.find_by_public_id(public_id)
    }

    fn find<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<Option<ApiKeyRecord>>> {
        self.inner.find(id)
    }

    fn touch_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            self.touches.fetch_add(1, Ordering::SeqCst);
            if self.fail_touch.load(Ordering::SeqCst) {
                return Err(SpJwtError::Store("boom".into()));
            }
            self.inner.touch_last_used(id, now).await
        })
    }

    fn revoke<'a>(
        &'a self,
        id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.revoke(id, owner, now)
    }

    fn revoke_for_owner<'a>(
        &'a self,
        owner_type: &'a str,
        owner_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.inner.revoke_for_owner(owner_type, owner_id, now)
    }

    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        owner: Option<(&'a str, &'a str)>,
        now: i64,
        new_row: ApiKeyRecord,
    ) -> BoxFuture<'a, SpJwtResult<ApiKeyRotateOutcome>> {
        Box::pin(async move {
            self.rotates.fetch_add(1, Ordering::SeqCst);
            if self
                .duplicates
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |d| d.checked_sub(1))
                .is_ok()
            {
                return Ok(ApiKeyRotateOutcome::DuplicatePublicId);
            }
            self.inner.rotate(old_id, owner, now, new_row).await
        })
    }
}

pub fn events_text(events: &RecordingEventSink) -> String {
    events
        .events()
        .iter()
        .map(|e| serde_json::to_string(e).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn json_claims() -> Map<String, Value> {
    claims(&[("tenant_id", json!(42))])
}
