// projects/sp-jwt-rust/src/testing.rs
//! Test harness (feature `testing`, never for production): an application with the provider,
//! the in-memory store and a valid test configuration.

use laravel::foundation::{Application, ApplicationBuilder};

use crate::SpJwtRustServiceProvider;
use crate::config::{SpJwtConfig, SpKeyItemConfig};
use crate::signing::SpAlgorithm;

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
    cfg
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
