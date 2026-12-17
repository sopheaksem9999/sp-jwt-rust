//! Rig of the OAuth service tests: a memory store, hasher, fixed clock and recording sink.
#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use sp_jwt_rust::modules::oauth::{
    MemoryOAuthStore, OAuthAccessRecord, OAuthClientData, OAuthClientRecord, OAuthClientRepository,
    OAuthClientSecret, OAuthConsentRepository, OAuthRefreshRecord, OAuthServerService,
    OAuthTokenStore, PruneCounts,
};
use sp_jwt_rust::security::MemoryRateLimitStore;
use sp_jwt_rust::testing::test_config;
use sp_jwt_rust::{BoxFuture, SpJwtError, SpJwtResult};
use sp_jwt_rust::{
    FixedClock, HashKeyRepository, RecordingEventSink, SecretHasher, SpAlgorithm, SpJwtConfig,
};
use uuid::Uuid;

pub use super::NOW;

pub fn hasher_for(cfg: &SpJwtConfig) -> Arc<SecretHasher> {
    Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"),
    )))
}

pub struct Rig {
    pub store: Arc<MemoryOAuthStore>,
    pub hasher: Arc<SecretHasher>,
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub cfg: SpJwtConfig,
}

impl Rig {
    pub fn new() -> Self {
        let mut cfg = test_config(SpAlgorithm::Rs256);
        cfg.last_used_interval_minutes = 5;
        Self {
            store: Arc::new(MemoryOAuthStore::new(100_000)),
            hasher: hasher_for(&cfg),
            clock: Arc::new(FixedClock::new(NOW)),
            events: Arc::new(RecordingEventSink::new()),
            cfg,
        }
    }

    pub fn clients(&self) -> OAuthClientRepository {
        OAuthClientRepository::new(
            self.store.clone(),
            self.hasher.clone(),
            self.events.clone(),
            self.clock.clone(),
        )
    }

    pub fn consents(&self) -> OAuthConsentRepository {
        OAuthConsentRepository::new(self.store.clone(), self.events.clone(), self.clock.clone())
    }

    pub async fn client(&self, data: OAuthClientData) -> OAuthClientSecret {
        self.clients().create_client(data).await.expect("client")
    }
}

pub fn data(name: &str) -> OAuthClientData {
    OAuthClientData {
        name: name.into(),
        redirect_uris: vec!["https://app.example.test/cb".into()],
        allowed_grants: vec!["authorization_code".into(), "refresh_token".into()],
        allowed_scopes: vec!["orders:read".into(), "orders:write".into()],
        ..OAuthClientData::default()
    }
}

/// A token store that counts calls and can be told to fail.
pub struct SpyTokens {
    pub inner: Arc<MemoryOAuthStore>,
    pub finds: AtomicUsize,
    pub touches: AtomicUsize,
    pub fail_touch: AtomicBool,
    pub fail_find: AtomicBool,
    /// Retire the refresh row right after it was read (a concurrent winner).
    pub retire_on_find: AtomicBool,
    /// Make `revoke_family` fail (a deadlock that outlasted its retries).
    pub fail_revoke_family: AtomicBool,
}

impl SpyTokens {
    pub fn new(inner: Arc<MemoryOAuthStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            finds: AtomicUsize::new(0),
            touches: AtomicUsize::new(0),
            fail_touch: AtomicBool::new(false),
            fail_find: AtomicBool::new(false),
            retire_on_find: AtomicBool::new(false),
            fail_revoke_family: AtomicBool::new(false),
        })
    }

    fn find_gate(&self) -> SpJwtResult<()> {
        self.finds.fetch_add(1, Ordering::SeqCst);
        if self.fail_find.load(Ordering::SeqCst) {
            return Err(SpJwtError::Store("find failed: secret detail".into()));
        }
        Ok(())
    }
}

impl OAuthTokenStore for SpyTokens {
    fn insert_access<'a>(&'a self, r: OAuthAccessRecord) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.insert_access(r)
    }
    fn insert_pair<'a>(
        &'a self,
        a: OAuthAccessRecord,
        r: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.insert_pair(a, r)
    }
    fn find_access_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthAccessRecord>>> {
        if let Err(e) = self.find_gate() {
            return Box::pin(async move { Err(e) });
        }
        self.inner.find_access_by_public_id(public_id)
    }
    fn find_refresh_by_public_id<'a>(
        &'a self,
        public_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthRefreshRecord>>> {
        if let Err(e) = self.find_gate() {
            return Box::pin(async move { Err(e) });
        }
        let retire = self.retire_on_find.load(Ordering::SeqCst);
        let inner = self.inner.clone();
        Box::pin(async move {
            let row = inner.find_refresh_by_public_id(public_id).await?;
            if let (true, Some(row)) = (retire, &row) {
                inner.revoke_refresh(row.id, NOW).await?;
            }
            Ok(row)
        })
    }
    fn touch_access_last_used<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.touches.fetch_add(1, Ordering::SeqCst);
        if self.fail_touch.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("touch failed".into())) });
        }
        self.inner.touch_access_last_used(id, now)
    }
    fn rotate_refresh<'a>(
        &'a self,
        old: Uuid,
        now: i64,
        a: OAuthAccessRecord,
        r: OAuthRefreshRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.rotate_refresh(old, now, a, r)
    }
    fn revoke_access<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.revoke_access(id, now)
    }
    fn revoke_refresh<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.revoke_refresh(id, now)
    }
    fn revoke_family<'a>(&'a self, family: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        if self.fail_revoke_family.load(Ordering::SeqCst) {
            return Box::pin(async {
                Err(SpJwtError::Store("revoke failed: secret detail".into()))
            });
        }
        self.inner.revoke_family(family, now)
    }
    fn prune<'a>(
        &'a self,
        expired_before: i64,
        revoked_before: i64,
        chunk: u32,
        dry_run: bool,
    ) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        self.inner
            .prune(expired_before, revoked_before, chunk, dry_run)
    }
}

impl Rig {
    pub fn clock_now(&self) -> i64 {
        use sp_jwt_rust::Clock;
        self.clock.now_unix()
    }

    pub fn service(&self) -> OAuthServerService {
        self.service_with(self.store.clone())
    }

    pub fn service_with(&self, tokens: Arc<dyn OAuthTokenStore>) -> OAuthServerService {
        let mut cfg = self.cfg.oauth_server.clone();
        cfg.enabled = true;
        OAuthServerService::new(
            self.store.clone(),
            tokens,
            self.store.clone(),
            self.hasher.clone(),
            Arc::new(MemoryRateLimitStore::default()),
            self.clock.clone(),
            self.events.clone(),
            cfg,
            self.cfg.last_used_interval_minutes,
        )
    }

    /// Stores an access token for `client` the way the server would and returns its plaintext
    /// and row. `mut_row` may adjust the row before it is stored.
    pub async fn plant_access(
        &self,
        client: &OAuthClientRecord,
        scopes: &[&str],
        user: Option<(&str, &str)>,
        mut_row: impl FnOnce(&mut OAuthAccessRecord),
    ) -> (String, OAuthAccessRecord) {
        let (public, secret) = fresh_parts("spoat_");
        let hashed = self.hasher.hash(&secret);
        let mut row = OAuthAccessRecord {
            id: Uuid::new_v4(),
            client_id: client.id,
            user_type: user.map(|u| u.0.to_owned()),
            user_id: user.map(|u| u.1.to_owned()),
            grant_type: if user.is_some() {
                "authorization_code"
            } else {
                "client_credentials"
            }
            .into(),
            public_id: public.clone(),
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
            claims: super::claims(&[("tenant", serde_json::json!(7))]),
            resource: None,
            family_id: None,
            last_used_at: None,
            revoked_at: None,
            expires_at: NOW + 3600,
            created_at: NOW,
        };
        mut_row(&mut row);
        assert!(self.store.insert_access(row.clone()).await.unwrap());
        (format!("{public}.{secret}"), row)
    }
}

/// `(public_id, secret)` shaped like the server's: prefix, 24 `[a-z0-9]`, 64 hex.
pub fn fresh_parts(prefix: &str) -> (String, String) {
    let a = Uuid::new_v4().simple().to_string();
    let b = Uuid::new_v4().simple().to_string();
    (
        format!("{prefix}{}", &a[..24]),
        format!("{a}{b}")[..64].to_owned(),
    )
}
