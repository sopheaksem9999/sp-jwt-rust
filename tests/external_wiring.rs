//! SPAPI-48 Task 8: the provider wires `ExternalIdentityService` when
//! `external_identities.enabled`, with the host's store and cipher or the defaults.
#![cfg(feature = "external-identities")]

mod external_common;

use std::sync::Arc;

use external_common::{PHP_TEST_KEY, aes_gcm_cipher, identity};
use laravel::foundation::Application;
use sp_jwt_rust::modules::external::{ExternalIdentityStore, MemoryExternalIdentityStore};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{SpJwtRustServiceProvider, SpJwtServices};

fn app_with(provider: SpJwtRustServiceProvider, envs: &[(&str, &str)]) -> Application {
    let mut b = test_builder(provider);
    for (k, v) in envs {
        b = b.with_env(*k, *v);
    }
    b.create()
}

async fn services(app: &Application) -> Arc<SpJwtServices> {
    app.resolve::<SpJwtServices>().await.into()
}

#[laravel::test]
async fn service_is_absent_when_disabled() {
    let app = app_with(SpJwtRustServiceProvider::new(), &[]);
    assert!(services(&app).await.external_identities.is_none());
}

#[laravel::test]
async fn service_is_present_when_enabled_and_uses_the_app_key_cipher() {
    let app = app_with(
        SpJwtRustServiceProvider::new(),
        &[
            ("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", "true"),
            ("SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS", "true"),
            ("APP_KEY", PHP_TEST_KEY),
        ],
    );
    let service = services(&app)
        .await
        .external_identities
        .clone()
        .expect("service");
    service
        .store(identity("google", "sub-1"), None)
        .await
        .unwrap();
    let found = service.find("google", "sub-1").await.unwrap().expect("row");
    let stored = found.stored_provider_tokens().expect("sealed").to_string();
    assert!(
        stored.contains("enc") && !stored.contains("provider-secret"),
        "{stored}"
    );
}

#[laravel::test]
async fn without_app_key_encrypted_storage_fails_closed_and_validate_says_so() {
    let app = app_with(
        SpJwtRustServiceProvider::new(),
        &[
            ("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", "true"),
            ("SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS", "true"),
            ("APP_KEY", ""),
        ],
    );
    // boot refuses (validate error), and says which key
    let err = app.boot().await.expect_err("must refuse").to_string();
    assert!(
        err.contains("external_identities.encrypt_provider_tokens"),
        "{err}"
    );
}

#[laravel::test]
async fn host_store_and_cipher_override_the_defaults() {
    let store: Arc<dyn ExternalIdentityStore> = Arc::new(MemoryExternalIdentityStore::new(10));
    let app = app_with(
        SpJwtRustServiceProvider::new()
            .with_external_identity_store(store.clone())
            .with_provider_token_cipher(aes_gcm_cipher()),
        &[
            ("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", "true"),
            ("SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS", "true"),
            ("APP_KEY", ""),
        ],
    );
    let service = services(&app)
        .await
        .external_identities
        .clone()
        .expect("service");
    service
        .store(identity("google", "sub-2"), None)
        .await
        .unwrap();
    assert!(store.find("google", "sub-2").await.unwrap().is_some());
}
