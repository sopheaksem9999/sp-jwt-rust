// projects/sp-jwt-rust/src/testing.rs
//! Test harness (feature `testing`, never for production): an application with the provider,
//! the in-memory store and a valid test configuration.

mod contract;
#[cfg(feature = "account")]
mod contract_account;
#[cfg(feature = "mfa")]
mod contract_mfa;
#[cfg(feature = "first-factor-otp")]
mod contract_otp;
mod token_helper;
#[cfg(feature = "first-factor-otp")]
pub use contract_otp::{CONTRACT_OTP_CODE, CONTRACT_OTP_DESTINATION, NoDelivery};

#[cfg(feature = "mfa")]
pub use contract::CONTRACT_MFA_EMAIL;
pub use contract::{
    CONTRACT_USER_EMAIL, ContractArgs, ContractDirectory, ContractEnv, ContractFlags,
    ContractOAuth, DEFAULT_CONTRACT_PORT, contract_app, contract_app_events, contract_app_for,
    contract_app_mfa, contract_app_with, parse_contract_args, refuse_production,
    seed_contract_user,
};
pub use token_helper::{JwtTokenTestHelper, TokenOptions};

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use laravel::foundation::{Application, ApplicationBuilder};
use serde_json::{Map, Value};

use crate::SpJwtRustServiceProvider;
use crate::clock::Clock;
use crate::config::{SpHashKeyItemConfig, SpJwtConfig, SpKeyItemConfig};
use crate::contracts::{JwtSubject, SubjectResolver};
use crate::error::{BoxFuture, SpJwtResult};
use crate::events::{EventSink, NullEventSink};
use crate::secret::Secret;
use crate::security::{HashKeyRepository, SecretHasher};
use crate::signing::{ConfigSigningKeyRepository, SpAlgorithm};
use crate::store::TokenStore;
use crate::token::{JwtCodec, TokenService};

/// Directory of the committed, test-only key fixtures (`tests/fixtures/keys`).
pub const TEST_KEY_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/keys");

/// A test-only key pair on disk (the PEM files are committed fixtures; they protect nothing).
#[derive(Debug, Clone)]
pub struct TestKeyMaterial {
    pub algorithm: SpAlgorithm,
    pub private_path: String,
    pub public_path: String,
}

impl TestKeyMaterial {
    /// Reads the private PEM of the fixture (tests only).
    pub fn private_pem(&self) -> String {
        std::fs::read_to_string(&self.private_path).unwrap_or_default()
    }

    /// Reads the public PEM of the fixture.
    pub fn public_pem(&self) -> String {
        std::fs::read_to_string(&self.public_path).unwrap_or_default()
    }

    /// A `keys.items.<kid>` entry that points at this pair.
    pub fn item(&self, state: &str) -> SpKeyItemConfig {
        SpKeyItemConfig {
            state: state.to_owned(),
            private_key_path: Some(self.private_path.clone()),
            public_key_path: Some(self.public_path.clone()),
            ..SpKeyItemConfig::default()
        }
    }

    /// A verify-only entry (public key only).
    pub fn public_item(&self, state: &str) -> SpKeyItemConfig {
        SpKeyItemConfig {
            state: state.to_owned(),
            public_key_path: Some(self.public_path.clone()),
            ..SpKeyItemConfig::default()
        }
    }
}

fn material(stem: &str, algorithm: SpAlgorithm) -> TestKeyMaterial {
    TestKeyMaterial {
        algorithm,
        private_path: format!("{TEST_KEY_DIR}/{stem}_private.pem"),
        public_path: format!("{TEST_KEY_DIR}/{stem}_public.pem"),
    }
}

/// The fixture pair for `algorithm` (RSA 2048 for `RS*`, P-256, P-384, Ed25519).
pub fn test_keys(algorithm: SpAlgorithm) -> TestKeyMaterial {
    let stem = match algorithm {
        SpAlgorithm::Rs256 | SpAlgorithm::Rs384 | SpAlgorithm::Rs512 => "rsa",
        SpAlgorithm::Es256 => "es256",
        SpAlgorithm::Es384 => "es384",
        SpAlgorithm::EdDsa => "ed25519",
    };
    material(stem, algorithm)
}

/// A second, different RSA pair (rotation tests).
pub fn second_rsa_test_keys() -> TestKeyMaterial {
    material("rsa2", SpAlgorithm::Rs256)
}

/// A configuration with one active key `test-key` of `algorithm`, issuer `https://issuer.test`.
pub fn test_config(algorithm: SpAlgorithm) -> SpJwtConfig {
    let mut cfg = SpJwtConfig {
        algorithm: algorithm.as_str().to_owned(),
        ..SpJwtConfig::default()
    };
    cfg.keys.active_kid = Some("test-key".to_owned());
    cfg.keys
        .items
        .insert("test-key".to_owned(), test_keys(algorithm).item("active"));
    cfg.issuer = Some("https://issuer.test".to_owned());
    cfg.hash_keys.active_id = "default".to_owned();
    cfg.hash_keys.items.insert(
        "default".to_owned(),
        SpHashKeyItemConfig {
            state: "active".to_owned(),
            key: Some(Secret::new(TEST_HASH_KEY)),
        },
    );
    cfg
}

/// The test-only refresh-token HMAC key (also in [`TEST_ENV`]).
pub const TEST_HASH_KEY: &str = "test-only-hash-key-0123456789abcdef0123456789abcdef";

/// A [`TokenService`] over `store` with `cfg` (test keys, hash key from `cfg`) and `events`.
/// Panics on an invalid test configuration.
pub fn token_service_with(
    cfg: &SpJwtConfig,
    clock: Arc<dyn Clock>,
    store: Arc<dyn TokenStore>,
    events: Arc<dyn EventSink>,
) -> TokenService {
    let keys = Arc::new(ConfigSigningKeyRepository::new(cfg).expect("test signing keys"));
    let codec = Arc::new(JwtCodec::new(keys, cfg, clock.clone()));
    let hash_keys = Arc::new(HashKeyRepository::new(&cfg.hash_keys).expect("test hash keys"));
    TokenService::new(
        codec,
        store,
        Arc::new(SecretHasher::new(hash_keys)),
        clock,
        events,
        cfg,
    )
}

/// A [`TokenService`] over `store` with the default RS256 test configuration and no event sink.
pub fn token_service(clock: Arc<dyn Clock>, store: Arc<dyn TokenStore>) -> TokenService {
    token_service_with(
        &test_config(SpAlgorithm::Rs256),
        clock,
        store,
        Arc::new(NullEventSink),
    )
}

/// A simple subject for tests: type `user`, configurable id, scopes and claims.
#[derive(Debug, Clone)]
pub struct TestSubject {
    pub id: String,
    pub subject_type: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
}

impl TestSubject {
    pub fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            subject_type: "user".to_owned(),
            scopes: vec!["*".to_owned()],
            claims: Map::new(),
        }
    }
}

impl JwtSubject for TestSubject {
    fn jwt_subject_id(&self) -> String {
        self.id.clone()
    }
    fn jwt_subject_type(&self) -> &str {
        &self.subject_type
    }
    fn jwt_scopes(&self) -> Vec<String> {
        self.scopes.clone()
    }
    fn jwt_custom_claims(&self) -> Map<String, Value> {
        self.claims.clone()
    }
}

/// A resolver over a mutable in-memory set of subjects (tests); `remove` simulates a deleted
/// subject.
#[derive(Debug, Default)]
pub struct StaticSubjectResolver {
    subjects: Mutex<HashMap<(String, String), TestSubject>>,
}

impl StaticSubjectResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add(&self, subject: TestSubject) {
        if let Ok(mut map) = self.subjects.lock() {
            map.insert((subject.subject_type.clone(), subject.id.clone()), subject);
        }
    }

    pub fn remove(&self, subject_type: &str, id: &str) {
        if let Ok(mut map) = self.subjects.lock() {
            map.remove(&(subject_type.to_owned(), id.to_owned()));
        }
    }
}

impl SubjectResolver for StaticSubjectResolver {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            let found = self
                .subjects
                .lock()
                .ok()
                .and_then(|map| map.get(&(subject_type.to_owned(), id.to_owned())).cloned());
            Ok(found.map(|s| Arc::new(s) as Arc<dyn JwtSubject>))
        })
    }
}

/// Environment of a valid test configuration. The hash key is a test-only constant.
pub const TEST_ENV: [(&str, &str); 5] = [
    ("SP_JWT_STORE", "memory"),
    ("SP_JWT_ACTIVE_KID", "test-key"),
    (
        "SP_JWT_PRIVATE_KEY_PATH",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/keys/rsa_private.pem"
        ),
    ),
    (
        "SP_JWT_PUBLIC_KEY_PATH",
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/keys/rsa_public.pem"
        ),
    ),
    (
        "SP_JWT_REFRESH_HASH_KEY",
        "test-only-hash-key-0123456789abcdef0123456789abcdef",
    ),
];

/// A testing application builder with `provider` registered and [`TEST_ENV`] applied.
pub fn test_builder(provider: SpJwtRustServiceProvider) -> ApplicationBuilder {
    // Booting refuses a configuration without a subject resolver, so default one in.
    let provider = if !provider.has_subject_resolver() {
        provider.with_subject_resolver(Arc::new(StaticSubjectResolver::new()))
    } else {
        provider
    };
    bare_builder(provider)
}

/// Like [`test_builder`] but injects nothing: no default subject resolver.
pub fn bare_builder(provider: SpJwtRustServiceProvider) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs(TEST_ENV)
        .with_providers(move |providers| {
            providers.add(provider);
        })
}

/// The default test application.
pub fn test_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new()).create()
}
