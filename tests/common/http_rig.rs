//! Shared rig for the SPAPI-41 HTTP tests: an application with the token routes mounted over a
//! `MemoryTokenStore`, a `FixedClock`, a recording event sink and users `1` and `2`.
#![allow(dead_code)]

use std::cell::RefCell;
use std::sync::Arc;

use laravel::foundation::ApplicationBuilder;
use laravel::http::HeaderMap;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use serde_json::Value;
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_builder};
use sp_jwt_rust::{
    FixedClock, MemoryTokenStore, RecordingEventSink, SpJwtRustServiceProvider, TokenContext,
    TokenPair, TokenService,
};

pub const NOW: i64 = 1_800_000_000;

#[derive(Clone)]
pub struct Handles {
    pub clock: Arc<FixedClock>,
    pub store: Arc<MemoryTokenStore>,
    pub events: Arc<RecordingEventSink>,
    pub resolver: Arc<StaticSubjectResolver>,
}

thread_local! {
    static HANDLES: RefCell<Option<Handles>> = const { RefCell::new(None) };
}

/// The handles of the application the current test thread built last.
pub fn handles() -> Handles {
    HANDLES.with(|h| h.borrow().clone().expect("an app was built on this thread"))
}

/// A builder with the token endpoints on plus `env`, the provider customised by `tweak`.
pub fn builder_with(
    env: &[(&str, &str)],
    tweak: impl FnOnce(SpJwtRustServiceProvider) -> SpJwtRustServiceProvider,
) -> ApplicationBuilder {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(MemoryTokenStore::default());
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2"] {
        resolver.add(TestSubject::new(id));
    }
    HANDLES.with(|h| {
        *h.borrow_mut() = Some(Handles {
            clock: clock.clone(),
            store: store.clone(),
            events: events.clone(),
            resolver: resolver.clone(),
        });
    });
    let provider = SpJwtRustServiceProvider::new()
        .with_clock(clock)
        .with_token_store(store)
        .with_event_sink(events)
        .with_subject_resolver(resolver);
    let mut builder =
        test_builder(tweak(provider)).with_env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true");
    for (k, v) in env {
        builder = builder.with_env(*k, *v);
    }
    builder
}

pub fn app_with(env: &[(&str, &str)]) -> Application {
    builder_with(env, |p| p).create()
}

pub async fn service(app: &Application) -> Arc<TokenService> {
    app.resolve::<TokenService>().await.into()
}

/// Issues a pair for subject `id` (a new session each call).
pub async fn issue(app: &Application, id: &str) -> TokenPair {
    service(app)
        .await
        .issue_token_pair(&TestSubject::new(id), TokenContext::new().unwrap())
        .await
        .unwrap()
}

pub const CSRF: &str = "csrf-value-0123456789";

/// `Cookie` header value carrying a refresh token and a CSRF cookie.
pub fn cookie_header(refresh: &str) -> String {
    format!("sp_refresh_token={refresh}; sp_csrf={CSRF}")
}

pub fn set_cookies(res: &TestResponse) -> Vec<String> {
    res.headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect()
}

pub fn cookie_named(res: &TestResponse, name: &str) -> Option<String> {
    set_cookies(res)
        .into_iter()
        .find(|l| l.starts_with(&format!("{name}=")))
}

/// The value of a `Set-Cookie` line (`name=value; ...`).
pub fn cookie_value(line: &str) -> String {
    line.split(';')
        .next()
        .and_then(|p| p.split_once('='))
        .map(|(_, v)| v.to_owned())
        .unwrap_or_default()
}

pub fn json_of(res: &TestResponse) -> Value {
    res.json()
}

pub fn is_cleared(line: &str) -> bool {
    line.contains("Max-Age=0") && line.contains("Expires=Thu, 01 Jan 1970")
}

pub fn headers_of(res: &TestResponse) -> &HeaderMap {
    res.headers()
}
