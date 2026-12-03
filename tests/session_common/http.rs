//! Application rig of the session HTTP tests: the token and session routes over one in-memory
//! store, a `FixedClock` and a recording event sink; users `1` and `2` (type `user`) and `7`
//! (type `service`).
#![allow(dead_code)]

use std::cell::RefCell;
use std::sync::Arc;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_builder};
use sp_jwt_rust::{
    FixedClock, MemoryTokenStore, RecordingEventSink, SpJwtRustServiceProvider, TokenContext,
    TokenPair, TokenService,
};

use super::{NOW, SessionSpy};

#[derive(Clone)]
pub struct Handles {
    pub clock: Arc<FixedClock>,
    pub store: Arc<MemoryTokenStore>,
    pub spy: Arc<SessionSpy>,
    pub events: Arc<RecordingEventSink>,
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

pub fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("an app was built on this thread"))
}

pub fn builder_with(
    env: &[(&str, &str)],
    tweak: impl FnOnce(SpJwtRustServiceProvider) -> SpJwtRustServiceProvider,
) -> ApplicationBuilder {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(MemoryTokenStore::default());
    let spy = Arc::new(SessionSpy::new(store.clone()));
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2"] {
        resolver.add(TestSubject::new(id));
    }
    let mut service = TestSubject::new("7");
    service.subject_type = "service".into();
    resolver.add(service);
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            clock: clock.clone(),
            store: store.clone(),
            spy: spy.clone(),
            events: events.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_token_store(store)
        .with_session_store(spy)
        .with_event_sink(events)
        .with_subject_resolver(resolver);
    let mut builder = test_builder(tweak(provider))
        .with_env("SP_JWT_SESSION_ROUTES_ENABLED", "true")
        .with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true");
    for (k, v) in env {
        builder = builder.with_env(*k, *v);
    }
    builder
}

pub fn app_with(env: &[(&str, &str)]) -> Application {
    builder_with(env, |p| p).create()
}

pub async fn tokens(app: &Application) -> Arc<TokenService> {
    app.resolve::<TokenService>().await.into()
}

/// A new session of `user` (type `user`), optionally on a device.
pub async fn login(app: &Application, user: &str, device: Option<&str>) -> TokenPair {
    let mut ctx = TokenContext::new().unwrap();
    if let Some(d) = device {
        ctx = ctx.with_device(d, Some("A device"));
    }
    tokens(app)
        .await
        .issue_token_pair(&TestSubject::new(user), ctx)
        .await
        .unwrap()
}

/// A new session of a `service` subject.
pub async fn login_service(app: &Application, id: &str) -> TokenPair {
    let mut subject = TestSubject::new(id);
    subject.subject_type = "service".into();
    tokens(app)
        .await
        .issue_token_pair(&subject, TokenContext::new().unwrap())
        .await
        .unwrap()
}

pub fn bearer(pair: &TokenPair) -> String {
    format!("Bearer {}", pair.access_token.expose())
}
