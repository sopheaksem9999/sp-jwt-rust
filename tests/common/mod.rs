//! Shared helpers for the SPAPI-40 token tests.
#![allow(dead_code)]

pub mod http_rig;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_config, token_service_with};
use sp_jwt_rust::{
    AccessTokenRecord, BoxFuture, FixedClock, IssuedRows, MemoryTokenStore, RecordingEventSink,
    RefreshTokenRecord, RotateOutcome, SpAlgorithm, SpJwtConfig, SpJwtError, SpJwtResult,
    TokenService, TokenStore,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

/// A store that counts calls per method and can be told to fail.
#[derive(Default)]
pub struct CountingStore {
    pub inner: MemoryTokenStore,
    calls: Mutex<HashMap<&'static str, usize>>,
    pub fail_insert: AtomicBool,
    pub fail_touch: AtomicBool,
    pub fail_find: AtomicBool,
}

impl CountingStore {
    pub fn count(&self, name: &str) -> usize {
        self.calls
            .lock()
            .unwrap()
            .get(name)
            .copied()
            .unwrap_or_default()
    }

    pub fn total(&self) -> usize {
        self.calls.lock().unwrap().values().sum()
    }

    fn hit(&self, name: &'static str) {
        *self.calls.lock().unwrap().entry(name).or_default() += 1;
    }
}

impl TokenStore for CountingStore {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("insert_pair");
        if self.fail_insert.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("insert failed".into())) });
        }
        self.inner.insert_pair(rows)
    }
    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        self.hit("find_access");
        if self.fail_find.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("find failed: secret detail".into())) });
        }
        self.inner.find_access(id)
    }
    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        self.hit("find_refresh");
        self.inner.find_refresh(id)
    }
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        self.hit("rotate");
        self.inner.rotate(old_id, now, next)
    }
    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("touch_last_used");
        if self.fail_touch.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("touch failed".into())) });
        }
        self.inner.touch_last_used(access_id, now)
    }
    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.hit("revoke_session");
        self.inner.revoke_session(session_id, now)
    }
    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.hit("revoke_subject");
        self.inner
            .revoke_subject(user_type, user_id, except_session, now)
    }
    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.hit("revoke_access");
        self.inner.revoke_access(access_id, now)
    }
}

pub struct Rig {
    pub service: Arc<TokenService>,
    pub store: Arc<CountingStore>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub resolver: Arc<StaticSubjectResolver>,
    pub cfg: SpJwtConfig,
}

pub fn rig() -> Rig {
    rig_with(|_| {})
}

/// A rig over a counting in-memory store, with users `1` and `2` resolvable.
pub fn rig_with(tweak: impl FnOnce(&mut SpJwtConfig)) -> Rig {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    tweak(&mut cfg);
    rig_over(cfg, Arc::new(CountingStore::default()))
}

pub fn rig_over(cfg: SpJwtConfig, store: Arc<CountingStore>) -> Rig {
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2"] {
        resolver.add(TestSubject::new(id));
    }
    let service = token_service_with(&cfg, clock.clone(), store.clone(), events.clone())
        .with_resolver(resolver.clone());
    Rig {
        service: Arc::new(service),
        store,
        clock,
        events,
        resolver,
        cfg,
    }
}
