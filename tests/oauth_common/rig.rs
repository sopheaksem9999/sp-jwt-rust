//! Rig of the OAuth service tests: a memory store, hasher, fixed clock and recording sink.
#![allow(dead_code)]

use std::sync::Arc;

use sp_jwt_rust::modules::oauth::{
    MemoryOAuthStore, OAuthClientData, OAuthClientRepository, OAuthClientSecret,
    OAuthConsentRepository,
};
use sp_jwt_rust::testing::test_config;
use sp_jwt_rust::{
    FixedClock, HashKeyRepository, RecordingEventSink, SecretHasher, SpAlgorithm, SpJwtConfig,
};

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
        let cfg = test_config(SpAlgorithm::Rs256);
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
