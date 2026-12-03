// projects/sp-jwt-rust/src/testing.rs
//! Test harness (feature `testing`, never for production): an application with the provider,
//! the in-memory store and a valid test configuration.

use laravel::foundation::{Application, ApplicationBuilder};

use crate::SpJwtRustServiceProvider;

/// Environment of a valid test configuration. The hash key is a test-only constant.
pub const TEST_ENV: [(&str, &str); 3] = [
    ("SP_JWT_STORE", "memory"),
    ("SP_JWT_ACTIVE_KID", "test-key"),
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
