//! HTTP rig of the OAuth endpoint tests: an application with the OAuth routes over a
//! `MemoryOAuthStore`, a fixed clock and a recording event sink.
#![allow(dead_code)]

use std::cell::RefCell;
use std::sync::Arc;

use base64::Engine;
use laravel::testing::prelude::*;
use sp_jwt_rust::modules::oauth::{
    MemoryOAuthStore, OAuthClientData, OAuthClientSecret, OAuthServerService,
};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{FixedClock, RecordingEventSink, SpJwtRustServiceProvider};

pub use super::NOW;

#[derive(Clone)]
pub struct Handles {
    pub clock: Arc<FixedClock>,
    pub events: Arc<RecordingEventSink>,
    pub store: Arc<MemoryOAuthStore>,
}

/// Real plus dummy HMAC computations of the application's hasher so far.
pub async fn hasher_counts(app: &Application) -> u64 {
    let hasher: Arc<sp_jwt_rust::SecretHasher> =
        app.resolve::<sp_jwt_rust::SecretHasher>().await.into();
    hasher.verify_count() + hasher.dummy_verify_count()
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

pub fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("an app was built on this thread"))
}

/// An application with the OAuth server enabled plus `env`.
pub fn build(env: &[(&str, &str)]) -> Application {
    build_with(env, |b| b)
}

/// Like [`build`], with the application builder customised (routes, extra providers).
pub fn build_with(
    env: &[(&str, &str)],
    tweak: impl FnOnce(
        laravel::foundation::ApplicationBuilder,
    ) -> laravel::foundation::ApplicationBuilder,
) -> Application {
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let store = Arc::new(MemoryOAuthStore::new(100_000));
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            clock: clock.clone(),
            events: events.clone(),
            store: store.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_event_sink(events)
        .with_oauth_store(store);
    let mut builder = test_builder(provider).with_env("SP_JWT_OAUTH_SERVER_ENABLED", "true");
    for (k, v) in env {
        builder = builder.with_env(*k, *v);
    }
    tweak(builder).create()
}

pub fn app() -> Application {
    build(&[])
}

pub async fn service(app: &Application) -> Arc<OAuthServerService> {
    app.resolve::<OAuthServerService>().await.into()
}

pub async fn make_client(app: &Application, data: OAuthClientData) -> OAuthClientSecret {
    service(app)
        .await
        .clients()
        .create_client(data)
        .await
        .expect("client")
}

pub fn client_data(grants: &[&str], scopes: &[&str]) -> OAuthClientData {
    OAuthClientData {
        name: "Test client".into(),
        redirect_uris: vec!["https://app.example.test/cb".into()],
        allowed_grants: grants.iter().map(|g| (*g).to_owned()).collect(),
        allowed_scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        ..OAuthClientData::default()
    }
}

pub fn basic(id: &str, secret: &str) -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
    )
}

pub const FORM: &str = "application/x-www-form-urlencoded";
