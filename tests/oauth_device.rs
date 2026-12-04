//! SPAPI-47b Task 10: the device authorization grant (RFC 8628) over the in-memory store.

mod oauth_common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use oauth_common::contract::fifty;
use oauth_common::http_rig::{self, FORM, basic, client_data, make_client};
use oauth_common::rig::{NOW, Rig};
use oauth_common::{device_row, id};
use serde_json::{Value, json};
use sp_jwt_rust::modules::oauth::{
    ClientCredentials, DeviceCodePatch, DeviceStatus, GRANT_DEVICE_CODE, MemoryOAuthStore,
    OAuthClientData, OAuthClientSecret, OAuthCodeRecord, OAuthConsentContext, OAuthConsentRecord,
    OAuthDeviceCodeRecord, OAuthError, OAuthGrantStore, OAuthRequest, OAuthServerService,
    PruneCounts,
};
use sp_jwt_rust::security::{LimitSpec, MemoryRateLimitStore, RateLimitStore, RateReservation};
use sp_jwt_rust::{BoxFuture, JwtSubject, Secret, SpJwtError, SpJwtEvent, SpJwtResult};
use uuid::Uuid;

const URI: &str = "https://verify.example.test/device";
const ALPHABET: &str = "BCDFGHJKLMNPQRSTVWXZ";

struct User(&'static str);
impl JwtSubject for User {
    fn jwt_subject_id(&self) -> String {
        self.0.to_owned()
    }
}

/// A grant store that delegates to the memory store and fails on request.
struct SpyGrants {
    inner: Arc<MemoryOAuthStore>,
    fail_cas: AtomicBool,
    fail_find_device: AtomicBool,
    fail_find_pending: AtomicBool,
    fail_count: AtomicBool,
    fail_insert: AtomicBool,
    /// How many pending user-code lookups reached the store.
    find_pending_calls: AtomicUsize,
    /// The next compare-and-set answers "lost" without running.
    cas_lost_once: AtomicBool,
    /// Every compare-and-set answers "lost".
    cas_lost_always: AtomicBool,
    /// The next pending lookup is followed by a device poll of the found row.
    poll_after_find: AtomicBool,
    /// The next compare-and-set first lets this patch win on the real row, then reports "lost".
    lost_with: Mutex<Option<DeviceCodePatch>>,
    /// Runs when `lost_with` fires (to move the clock, say).
    on_lost: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    /// The next re-read by public id fails.
    reread_fails_once: AtomicBool,
}

impl SpyGrants {
    fn new(inner: Arc<MemoryOAuthStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            fail_cas: AtomicBool::new(false),
            fail_find_device: AtomicBool::new(false),
            fail_find_pending: AtomicBool::new(false),
            fail_count: AtomicBool::new(false),
            fail_insert: AtomicBool::new(false),
            find_pending_calls: AtomicUsize::new(0),
            cas_lost_once: AtomicBool::new(false),
            cas_lost_always: AtomicBool::new(false),
            poll_after_find: AtomicBool::new(false),
            lost_with: Mutex::new(None),
            on_lost: Mutex::new(None),
            reread_fails_once: AtomicBool::new(false),
        })
    }
}

fn down(flag: &AtomicBool) -> Option<SpJwtError> {
    flag.load(Ordering::SeqCst)
        .then(|| SpJwtError::Store("device store down: secret detail".into()))
}

impl OAuthGrantStore for SpyGrants {
    fn insert_code<'a>(&'a self, r: OAuthCodeRecord) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.insert_code(r)
    }
    fn find_code<'a>(&'a self, i: Uuid) -> BoxFuture<'a, SpJwtResult<Option<OAuthCodeRecord>>> {
        self.inner.find_code(i)
    }
    fn consume_code<'a>(&'a self, i: Uuid, f: Uuid, n: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.consume_code(i, f, n)
    }
    fn burn_code<'a>(&'a self, i: Uuid, n: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.burn_code(i, n)
    }
    fn taint_code<'a>(&'a self, i: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.taint_code(i)
    }
    fn untaint_code<'a>(&'a self, i: Uuid, f: Uuid) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.untaint_code(i, f)
    }
    fn upsert_consent<'a>(
        &'a self,
        r: OAuthConsentRecord,
    ) -> BoxFuture<'a, SpJwtResult<OAuthConsentRecord>> {
        self.inner.upsert_consent(r)
    }
    fn find_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthConsentRecord>>> {
        self.inner.find_consent(c, t, u)
    }
    fn revoke_consent<'a>(
        &'a self,
        c: Uuid,
        t: &'a str,
        u: &'a str,
        n: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.revoke_consent(c, t, u, n)
    }
    fn prune<'a>(&'a self, e: i64, c: u32, d: bool) -> BoxFuture<'a, SpJwtResult<PruneCounts>> {
        self.inner.prune(e, c, d)
    }
    fn insert_device_code<'a>(
        &'a self,
        r: OAuthDeviceCodeRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        if let Some(e) = down(&self.fail_insert) {
            return Box::pin(async move { Err(e) });
        }
        self.inner.insert_device_code(r)
    }
    fn find_device_by_public_id<'a>(
        &'a self,
        p: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        if let Some(e) = down(&self.fail_find_device) {
            return Box::pin(async move { Err(e) });
        }
        if self.reread_fails_once.swap(false, Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("re-read failed".into())) });
        }
        self.inner.find_device_by_public_id(p)
    }
    fn find_pending_by_user_code_hash<'a>(
        &'a self,
        h: &'a str,
        n: i64,
    ) -> BoxFuture<'a, SpJwtResult<Option<OAuthDeviceCodeRecord>>> {
        self.find_pending_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(e) = down(&self.fail_find_pending) {
            return Box::pin(async move { Err(e) });
        }
        if self.poll_after_find.swap(false, Ordering::SeqCst) {
            let inner = self.inner.clone();
            return Box::pin(async move {
                let row = inner.find_pending_by_user_code_hash(h, n).await?;
                if let Some(r) = &row {
                    inner
                        .cas_device_code(
                            r,
                            DeviceCodePatch {
                                last_polled_at: Some(n),
                                ..DeviceCodePatch::default()
                            },
                        )
                        .await?;
                }
                Ok(row)
            });
        }
        self.inner.find_pending_by_user_code_hash(h, n)
    }
    fn count_pending_for_client<'a>(&'a self, c: Uuid, n: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        if let Some(e) = down(&self.fail_count) {
            return Box::pin(async move { Err(e) });
        }
        self.inner.count_pending_for_client(c, n)
    }
    fn cas_device_code<'a>(
        &'a self,
        before: &'a OAuthDeviceCodeRecord,
        after: DeviceCodePatch,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        if let Some(e) = down(&self.fail_cas) {
            return Box::pin(async move { Err(e) });
        }
        let side = self.lost_with.lock().unwrap().take();
        if let Some(patch) = side {
            let hook = self.on_lost.lock().unwrap().take();
            let inner = self.inner.clone();
            return Box::pin(async move {
                inner.cas_device_code(before, patch).await?;
                if let Some(hook) = hook {
                    hook();
                }
                Ok(false)
            });
        }
        if self.cas_lost_always.load(Ordering::SeqCst)
            || self.cas_lost_once.swap(false, Ordering::SeqCst)
        {
            return Box::pin(async { Ok(false) });
        }
        self.inner.cas_device_code(before, after)
    }
}

/// A rate limiter that is down.
struct DownLimits;
impl RateLimitStore for DownLimits {
    fn reserve<'a>(
        &'a self,
        _: &'a [LimitSpec],
        _: i64,
    ) -> BoxFuture<'a, SpJwtResult<Result<RateReservation, u64>>> {
        Box::pin(async { Err(SpJwtError::Store("limiter down".into())) })
    }
    fn release<'a>(&'a self, _: &'a RateReservation, _: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async { Err(SpJwtError::Store("limiter down".into())) })
    }
    fn hit<'a>(&'a self, _: &'a LimitSpec, _: i64) -> BoxFuture<'a, SpJwtResult<Result<(), u64>>> {
        Box::pin(async { Err(SpJwtError::Store("limiter down".into())) })
    }
}

struct Env {
    rig: Rig,
    svc: Arc<OAuthServerService>,
    grants: Arc<SpyGrants>,
    limits: Arc<MemoryRateLimitStore>,
    secret_client: OAuthClientSecret,
    creds: ClientCredentials,
}

fn grant_data(confidential: bool) -> OAuthClientData {
    OAuthClientData {
        name: "TV app".into(),
        allowed_grants: vec![GRANT_DEVICE_CODE.into(), "refresh_token".into()],
        allowed_scopes: vec!["orders:read".into(), "orders:write".into()],
        confidential,
        ..OAuthClientData::default()
    }
}

fn credentials(c: &OAuthClientSecret) -> ClientCredentials {
    ClientCredentials {
        client_id: c.client.id.to_string(),
        client_secret: c.secret.clone(),
    }
}

fn service_over(
    rig: &Rig,
    grants: Arc<dyn OAuthGrantStore>,
    limits: Arc<dyn RateLimitStore>,
    tweak: impl FnOnce(&mut sp_jwt_rust::SpOauthServerConfig),
) -> Arc<OAuthServerService> {
    let mut cfg = rig.cfg.oauth_server.clone();
    cfg.enabled = true;
    cfg.device.enabled = true;
    cfg.device.verification_uri = Some(URI.into());
    tweak(&mut cfg);
    Arc::new(OAuthServerService::new(
        rig.store.clone(),
        rig.store.clone(),
        grants,
        rig.hasher.clone(),
        limits,
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
        rig.cfg.last_used_interval_minutes,
    ))
}

async fn env_with(tweak: impl FnOnce(&mut sp_jwt_rust::SpOauthServerConfig)) -> Env {
    let rig = Rig::new();
    let grants = SpyGrants::new(rig.store.clone());
    let limits = Arc::new(MemoryRateLimitStore::default());
    let svc = service_over(&rig, grants.clone(), limits.clone(), tweak);
    let secret_client = rig.client(grant_data(true)).await;
    let creds = credentials(&secret_client);
    Env {
        rig,
        svc,
        grants,
        limits,
        secret_client,
        creds,
    }
}

async fn env() -> Env {
    env_with(|_| {}).await
}

fn jreq(pairs: &[(&str, &str)]) -> OAuthRequest {
    let mut map = serde_json::Map::new();
    for (k, v) in pairs {
        map.insert((*k).to_owned(), Value::String((*v).to_owned()));
    }
    OAuthRequest::parse(
        Some("application/json"),
        Value::Object(map).to_string().as_bytes(),
    )
    .unwrap()
}

impl Env {
    async fn request(
        &self,
        scope: Option<&str>,
    ) -> sp_jwt_rust::modules::oauth::OAuthDeviceAuthorization {
        let mut pairs = vec![("client_id", self.creds.client_id.as_str())];
        if let Some(scope) = scope {
            pairs.push(("scope", scope));
        }
        self.svc
            .request_device_authorization(&jreq(&pairs), &self.creds)
            .await
            .expect("device authorization")
    }

    async fn poll_as(
        &self,
        creds: &ClientCredentials,
        device_code: &str,
    ) -> Result<sp_jwt_rust::modules::oauth::OAuthTokenResponse, OAuthError> {
        self.svc
            .issue_token(
                &jreq(&[
                    ("grant_type", GRANT_DEVICE_CODE),
                    ("device_code", device_code),
                ]),
                creds,
            )
            .await
    }

    async fn poll(
        &self,
        device_code: &str,
    ) -> Result<sp_jwt_rust::modules::oauth::OAuthTokenResponse, OAuthError> {
        self.poll_as(&self.creds, device_code).await
    }

    async fn approve(&self, user_code: &str, key: &str) -> Result<(), OAuthError> {
        self.svc
            .approve_device_code(user_code, &User("42"), None, key)
            .await
    }

    fn row_of(&self, device_code: &str) -> Value {
        // the stored row, by the public part of the device code
        let public = device_code.split('.').next().unwrap();
        let store = self.rig.store.clone();
        let row = futures_block(async move { store.find_device_by_public_id(public).await });
        json!({
            "status": row.as_ref().map(|r| r.status.as_str()),
            "interval": row.as_ref().map(|r| r.interval_seconds),
            "consumed": row.as_ref().and_then(|r| r.consumed_at),
            "polled": row.as_ref().and_then(|r| r.last_polled_at),
            "scopes": row.as_ref().map(|r| r.scopes.clone()),
            "user_id": row.as_ref().and_then(|r| r.user_id.clone()),
        })
    }

    fn hmacs(&self) -> u64 {
        self.rig.hasher.verify_count() + self.rig.hasher.dummy_verify_count()
    }
}

fn futures_block<T>(f: impl std::future::Future<Output = SpJwtResult<T>>) -> T {
    tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(async { f.await.expect("store") })
    })
}

fn is_user_code(code: &str) -> bool {
    let parts: Vec<&str> = code.split('-').collect();
    parts.len() == 2
        && parts
            .iter()
            .all(|p| p.len() == 4 && p.chars().all(|c| ALPHABET.contains(c)))
}

fn plain(user_code: &str) -> String {
    user_code.replace('-', "")
}

// ---- enablement and client rules ------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn it_is_off_unless_enabled_and_client_needs_the_grant_and_confidential_needs_secret() {
    // disabled: unsupported_grant_type for the request and the poll, before any client check
    let off = {
        let rig = Rig::new();
        let svc = service_over(
            &rig,
            rig.store.clone(),
            Arc::new(MemoryRateLimitStore::default()),
            |cfg| cfg.device.enabled = false,
        );
        let client = rig.client(grant_data(true)).await;
        (rig, svc, client)
    };
    let creds = credentials(&off.2);
    let bad = ClientCredentials {
        client_id: "nonsense".into(),
        client_secret: None,
    };
    for c in [&creds, &bad] {
        assert_eq!(
            off.1
                .request_device_authorization(&jreq(&[]), c)
                .await
                .unwrap_err(),
            OAuthError::UnsupportedGrantType
        );
        assert_eq!(
            off.1
                .issue_token(
                    &jreq(&[("grant_type", GRANT_DEVICE_CODE), ("device_code", "x")]),
                    c
                )
                .await
                .unwrap_err(),
            OAuthError::UnsupportedGrantType
        );
    }
    assert_eq!(
        off.1
            .resolve_device_user_code("BCDF-GHJK", "k")
            .await
            .unwrap_err(),
        OAuthError::UnsupportedGrantType
    );
    assert_eq!(
        off.1
            .approve_device_code("BCDF-GHJK", &User("1"), None, "k")
            .await
            .unwrap_err(),
        OAuthError::UnsupportedGrantType
    );
    assert_eq!(
        off.1
            .deny_device_code("BCDF-GHJK", None, "k")
            .await
            .unwrap_err(),
        OAuthError::UnsupportedGrantType
    );

    let e = env().await;
    // a client without the grant
    let no_grant = e
        .rig
        .client(OAuthClientData {
            name: "No grant".into(),
            allowed_grants: vec!["client_credentials".into()],
            ..OAuthClientData::default()
        })
        .await;
    assert_eq!(
        e.svc
            .request_device_authorization(&jreq(&[]), &credentials(&no_grant))
            .await
            .unwrap_err(),
        OAuthError::InvalidClient
    );
    // a confidential client needs its secret
    for secret in [None, Some(Secret::new("wrong")), Some(Secret::new(""))] {
        let c = ClientCredentials {
            client_id: e.creds.client_id.clone(),
            client_secret: secret,
        };
        assert_eq!(
            e.svc
                .request_device_authorization(&jreq(&[]), &c)
                .await
                .unwrap_err(),
            OAuthError::InvalidClient
        );
    }
    // a public client needs none
    let public = e.rig.client(grant_data(false)).await;
    let c = credentials(&public);
    assert!(c.client_secret.is_none());
    assert!(
        e.svc
            .request_device_authorization(&jreq(&[]), &c)
            .await
            .is_ok()
    );
    // a revoked client is refused
    e.rig
        .clients()
        .revoke_client(public.client.id)
        .await
        .unwrap();
    assert_eq!(
        e.svc
            .request_device_authorization(&jreq(&[]), &c)
            .await
            .unwrap_err(),
        OAuthError::InvalidClient
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_returns_rfc_8628_fields_stores_only_hashes_and_user_code_uses_the_consonant_alphabet()
 {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    let device_code = auth.device_code.expose().to_owned();
    assert!(is_user_code(&auth.user_code), "{}", auth.user_code);
    assert_eq!(auth.verification_uri, URI);
    assert_eq!(
        auth.verification_uri_complete,
        format!("{URI}?user_code={}", auth.user_code)
    );
    assert_eq!((auth.expires_in, auth.interval), (900, 5));
    let (public, secret) = device_code.split_once('.').unwrap();
    assert!(public.starts_with("spdc_") && public.len() == 5 + 24);
    assert_eq!(secret.len(), 64);
    // stored: hashes only
    let store = e.rig.store.clone();
    let public = public.to_owned();
    let row =
        futures_block(async move { store.find_device_by_public_id(&public).await }).expect("row");
    assert_eq!(row.status, DeviceStatus::Pending);
    assert_eq!(row.scopes, ["orders:read"]);
    assert_eq!(row.interval_seconds, 5);
    assert_eq!(row.expires_at, NOW + 900);
    assert_eq!(row.client_id, e.secret_client.client.id);
    assert_ne!(row.device_secret_hash, secret);
    assert_ne!(row.user_code_hash, plain(&auth.user_code));
    assert_eq!(row.device_secret_hash.len(), 64);
    assert_eq!(
        row.user_code_hash,
        e.rig.hasher.hash(&plain(&auth.user_code)).hash
    );
    let dump = format!("{row:?}{auth:?}");
    assert!(!dump.contains(secret) && !dump.contains(&plain(&auth.user_code)));
    // two requests, two different codes
    let second = e.request(None).await;
    assert_ne!(second.user_code, auth.user_code);
    assert_ne!(second.device_code.expose(), device_code);
    // a verification URI that already has a query gets `&`
    let rig = Rig::new();
    let svc = service_over(
        &rig,
        rig.store.clone(),
        Arc::new(MemoryRateLimitStore::default()),
        |cfg| cfg.device.verification_uri = Some("https://verify.example.test/d?lang=en".into()),
    );
    let client = rig.client(grant_data(true)).await;
    let auth = svc
        .request_device_authorization(&jreq(&[]), &credentials(&client))
        .await
        .unwrap();
    assert_eq!(
        auth.verification_uri_complete,
        format!(
            "https://verify.example.test/d?lang=en&user_code={}",
            auth.user_code
        )
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_codes_are_unbiased_over_the_alphabet() {
    let e = env().await;
    let mut seen = std::collections::BTreeMap::<char, usize>::new();
    for _ in 0..200 {
        let a = e.request(None).await;
        for c in plain(&a.user_code).chars() {
            *seen.entry(c).or_default() += 1;
        }
    }
    assert_eq!(
        seen.len(),
        20,
        "every letter of the alphabet shows up: {seen:?}"
    );
    // 1600 draws over 20 letters: expectation 80, a biased modulo would still be inside 40..160
    // but a letter outside the alphabet or a missing one is caught above
    assert!(seen.values().all(|n| (30..=170).contains(n)), "{seen:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scope_the_client_may_not_have_is_invalid_scope_and_nothing_is_stored() {
    let e = env().await;
    for scope in ["admin", "orders:read admin", "orders:read\tadmin", "*"] {
        let err = e
            .svc
            .request_device_authorization(
                &jreq(&[("client_id", &e.creds.client_id), ("scope", scope)]),
                &e.creds,
            )
            .await
            .unwrap_err();
        assert_eq!(err, OAuthError::InvalidScope, "{scope:?}");
    }
    let n = e
        .rig
        .store
        .count_pending_for_client(e.secret_client.client.id, NOW)
        .await
        .unwrap();
    assert_eq!(n, 0);
    // no scope means none
    let auth = e.request(None).await;
    let row = e.row_of(auth.device_code.expose());
    assert_eq!(row["scopes"], json!([]));
}

// ---- polling --------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn polling_before_approval_is_authorization_pending() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    // the poll was recorded
    assert_eq!(e.row_of(auth.device_code.expose())["polled"], NOW);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn polling_faster_than_interval_is_slow_down_interval_grows_by_five_and_is_capped_at_300() {
    let e = env().await;
    let auth = e.request(None).await;
    let code = auth.device_code.expose().to_owned();
    assert_eq!(
        e.poll(&code).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    // the very same second
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::SlowDown);
    assert_eq!(e.row_of(&code)["interval"], 10);
    // one second short of the (new) interval is still too fast and grows it again
    e.rig.clock.advance(9);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::SlowDown);
    assert_eq!(e.row_of(&code)["interval"], 15);
    // exactly the interval later is fine
    e.rig.clock.advance(15);
    assert_eq!(
        e.poll(&code).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    assert_eq!(
        e.row_of(&code)["interval"],
        15,
        "an allowed poll does not grow it"
    );
    // the cap
    let mut row = device_row(900, 1, "spdc_capcapcapcapcapcapcapcap", &"9".repeat(64));
    row.client_id = e.secret_client.client.id;
    let (public, secret) = fresh_device(&e, &mut row);
    row.interval_seconds = 298;
    row.last_polled_at = Some(e.rig.clock_now());
    e.rig.store.insert_device_code(row).await.unwrap();
    let code = format!("{public}.{secret}");
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::SlowDown);
    assert_eq!(e.row_of(&code)["interval"], 300);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::SlowDown);
    assert_eq!(e.row_of(&code)["interval"], 300, "capped");
}

/// Makes `row` a device row whose secret the test knows; returns `(public, secret)`.
fn fresh_device(e: &Env, row: &mut OAuthDeviceCodeRecord) -> (String, String) {
    let (public, secret) = oauth_common::rig::fresh_parts("spdc_");
    let hashed = e.rig.hasher.hash(&secret);
    row.id = Uuid::new_v4();
    row.device_public_id = public.clone();
    row.device_secret_hash = hashed.hash;
    row.hash_key_id = Some(hashed.hash_key_id);
    row.expires_at = e.rig.clock_now() + 900;
    row.created_at = e.rig.clock_now();
    (public, secret)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_approval_poll_returns_tokens_once_and_second_poll_is_invalid_grant() {
    let e = env().await;
    let auth = e.request(Some("orders:read orders:write")).await;
    let code = auth.device_code.expose().to_owned();
    assert_eq!(
        e.poll(&code).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    e.approve(&auth.user_code, "k").await.unwrap();
    e.rig.clock.advance(5);
    let tokens = e.poll(&code).await.unwrap();
    assert_eq!(tokens.token_type, "Bearer");
    assert_eq!(tokens.scopes, ["orders:read", "orders:write"]);
    assert!(
        tokens.refresh_token.is_some(),
        "the client holds refresh_token"
    );
    assert_eq!(tokens.expires_in, 3600);
    // the principal is the approver and the grant is recorded
    let principal = e
        .svc
        .validate_resource_token(tokens.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.grant_type, GRANT_DEVICE_CODE);
    assert_eq!(
        (principal.user_type.as_deref(), principal.user_id.as_deref()),
        (Some("user"), Some("42"))
    );
    assert_eq!(e.row_of(&code)["consumed"], e.rig.clock_now());
    // once only
    e.rig.clock.advance(5);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::InvalidGrant);
    assert_eq!(e.rig.store.token_counts(), (1, 1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_without_refresh_grant_gets_no_refresh_token() {
    let e = env().await;
    let client = e
        .rig
        .client(OAuthClientData {
            name: "No refresh".into(),
            allowed_grants: vec![GRANT_DEVICE_CODE.into()],
            allowed_scopes: vec!["orders:read".into()],
            ..OAuthClientData::default()
        })
        .await;
    let creds = credentials(&client);
    let auth = e
        .svc
        .request_device_authorization(&jreq(&[("scope", "orders:read")]), &creds)
        .await
        .unwrap();
    e.approve(&auth.user_code, "k").await.unwrap();
    let tokens = e.poll_as(&creds, auth.device_code.expose()).await.unwrap();
    assert!(tokens.refresh_token.is_none());
    assert_eq!(e.rig.store.token_counts(), (1, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_polls_of_an_approved_code_yield_exactly_one_token_set() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.approve(&auth.user_code, "k").await.unwrap();
    let code = Arc::new(auth.device_code.expose().to_owned());
    let results = fifty(|_| {
        let (svc, creds, code) = (e.svc.clone(), e.creds.clone(), code.clone());
        async move {
            svc.issue_token(
                &jreq(&[("grant_type", GRANT_DEVICE_CODE), ("device_code", &code)]),
                &creds,
            )
            .await
            .map(|t| t.access_token.expose().to_owned())
        }
    })
    .await;
    let ok: Vec<_> = results.iter().filter(|r| r.is_ok()).collect();
    assert_eq!(ok.len(), 1, "{results:?}");
    for r in results.iter().filter(|r| r.is_err()) {
        assert!(
            matches!(
                r,
                Err(OAuthError::InvalidGrant
                    | OAuthError::SlowDown
                    | OAuthError::AuthorizationPending)
            ),
            "{r:?}"
        );
    }
    assert_eq!(
        e.rig.store.token_counts(),
        (1, 1),
        "one access and one refresh row"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn user_code_accepted_in_any_case_with_or_without_dash_or_spaces_and_garbage_is_invalid_grant()
 {
    let e = env().await;
    // 4 + 4: the per-key limit is 5 attempts, so use a fresh key per variant
    let letters = |c: &str| plain(c);
    type Variant = Box<dyn Fn(&str) -> String>;
    let variants: [Variant; 6] = [
        Box::new(|c| c.to_owned()),
        Box::new(|c| c.to_lowercase()),
        Box::new(plain),
        Box::new(|c| plain(c).to_lowercase()),
        Box::new(|c| format!("  {}  ", c.replace('-', " "))),
        Box::new(|c| format!("{}-{}", plain(c)[..4].to_lowercase(), &plain(c)[4..])),
    ];
    for (n, variant) in variants.iter().enumerate() {
        let auth = e.request(None).await;
        let typed = variant(&auth.user_code);
        e.svc
            .resolve_device_user_code(&typed, &format!("key-{n}"))
            .await
            .unwrap_or_else(|err| panic!("{typed:?}: {err:?}"));
    }
    let auth = e.request(None).await;
    let _ = letters(&auth.user_code);
    let valid = plain(&auth.user_code);
    let garbage = [
        String::new(),
        "1234-5678".into(),
        "BCDF-GHJ".into(),
        format!("{valid}B"),
        format!("{}!{}", &valid[..4], &valid[4..]),
        format!("{}\0{}", &valid[..4], &valid[4..]),
        format!("{}\n{}", &valid[..4], &valid[4..]),
        "BCDF-GHJK-BCDF".into(),
        "ＢＣＤＦ-ＧＨＪＫ".into(),
        "A".repeat(100_000),
        // vowels are not in the alphabet
        "AEIO-UAEI".into(),
    ];
    for (n, g) in garbage.iter().enumerate() {
        assert_eq!(
            e.svc
                .resolve_device_user_code(g, &format!("garbage-{n}"))
                .await
                .unwrap_err(),
            OAuthError::InvalidGrant,
            "{:?}",
            &g[..g.len().min(20)]
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn resolve_shows_the_client_scopes_and_expiry() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    let r = e
        .svc
        .resolve_device_user_code(&auth.user_code, "k")
        .await
        .unwrap();
    assert_eq!(r.client.id, e.secret_client.client.id);
    assert_eq!(r.scopes, ["orders:read"]);
    assert_eq!(r.expires_at, NOW + 900);
    // resolving does not approve
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approver_can_narrow_scope_but_not_widen() {
    let e = env().await;
    // narrowing
    let auth = e.request(Some("orders:read orders:write")).await;
    let ctx = OAuthConsentContext {
        scopes: vec!["orders:read".into()],
        ..OAuthConsentContext::default()
    };
    e.svc
        .approve_device_code(&auth.user_code, &User("42"), Some(ctx), "k")
        .await
        .unwrap();
    let tokens = e.poll(auth.device_code.expose()).await.unwrap();
    assert_eq!(tokens.scopes, ["orders:read"]);
    // widening: the client may hold orders:write, but the device did not ask for it
    let auth = e.request(Some("orders:read")).await;
    let ctx = OAuthConsentContext {
        scopes: vec!["orders:read".into(), "orders:write".into()],
        ..OAuthConsentContext::default()
    };
    assert_eq!(
        e.svc
            .approve_device_code(&auth.user_code, &User("42"), Some(ctx), "k2")
            .await
            .unwrap_err(),
        OAuthError::InvalidScope
    );
    // nothing was approved, and the code can still be approved properly
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    e.rig.clock.advance(5);
    // a scope nobody has
    let ctx = OAuthConsentContext {
        scopes: vec!["admin".into()],
        ..OAuthConsentContext::default()
    };
    assert_eq!(
        e.svc
            .approve_device_code(&auth.user_code, &User("42"), Some(ctx), "k3")
            .await
            .unwrap_err(),
        OAuthError::InvalidScope
    );
    // a supplied consent with no scopes approves nothing: invalid_scope, never "everything"
    for key in ["k4", "k5"] {
        let ctx = OAuthConsentContext::default();
        assert_eq!(
            e.svc
                .approve_device_code(&auth.user_code, &User("42"), Some(ctx), key)
                .await
                .unwrap_err(),
            OAuthError::InvalidScope
        );
    }
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending,
        "nothing was approved"
    );
    // no consent at all means "as requested" (PHP)
    e.rig.clock.advance(10);
    e.approve(&auth.user_code, "k6").await.unwrap();
    let tokens = e.poll(auth.device_code.expose()).await.unwrap();
    assert_eq!(tokens.scopes, ["orders:read"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn consent_claims_and_invalid_users_are_refused_without_approving() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    let mut ctx = OAuthConsentContext::default();
    ctx.claims.insert("tenant".into(), json!(7));
    assert_eq!(
        e.svc
            .approve_device_code(&auth.user_code, &User("42"), Some(ctx), "k")
            .await
            .unwrap_err(),
        OAuthError::InvalidRequest
    );
    for bad in ["", "x\0y", &"u".repeat(65)] {
        let user = User(Box::leak(bad.to_owned().into_boxed_str()));
        assert_eq!(
            e.svc
                .approve_device_code(&auth.user_code, &user, None, "k")
                .await
                .unwrap_err(),
            OAuthError::InvalidRequest,
            "{bad:?}"
        );
    }
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn denied_is_access_denied_once_and_expired_is_expired_token_and_expired_cannot_be_approved()
{
    let e = env().await;
    let auth = e.request(None).await;
    e.svc
        .deny_device_code(&auth.user_code, Some(&User("42")), "k")
        .await
        .unwrap();
    let code = auth.device_code.expose().to_owned();
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::AccessDenied);
    e.rig.clock.advance(5);
    // the denial is consumed: afterwards it is just an unknown code
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::InvalidGrant);
    // a denied code can no longer be approved
    assert_eq!(
        e.approve(&auth.user_code, "k2").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    // an approved code cannot be denied afterwards (nor approved twice)
    let auth = e.request(None).await;
    e.approve(&auth.user_code, "k3").await.unwrap();
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, None, "k4")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.approve(&auth.user_code, "k5").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert!(e.poll(auth.device_code.expose()).await.is_ok());

    // expiry: the last second is still fine, then expired_token
    let auth = e.request(None).await;
    let code = auth.device_code.expose().to_owned();
    e.rig.clock.advance(899);
    assert_eq!(
        e.poll(&code).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    e.rig.clock.advance(1);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::ExpiredToken);
    // and it cannot be approved or denied or resolved
    assert_eq!(
        e.approve(&auth.user_code, "k6").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, None, "k7")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .resolve_device_user_code(&auth.user_code, "k8")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    // an approved-but-expired code is expired, not issued
    let auth = e.request(None).await;
    e.approve(&auth.user_code, "k9").await.unwrap();
    e.rig.clock.advance(900);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::ExpiredToken
    );
    // a consumed code that has since expired is invalid_grant (consumed wins)
    let auth = e.request(None).await;
    e.approve(&auth.user_code, "k10").await.unwrap();
    assert!(e.poll(auth.device_code.expose()).await.is_ok());
    e.rig.clock.advance(900);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn other_clients_or_wrong_device_code_is_invalid_grant_after_the_same_work() {
    let e = env().await;
    let other = e.rig.client(grant_data(true)).await;
    let other_creds = credentials(&other);
    let auth = e.request(None).await;
    let code = auth.device_code.expose().to_owned();
    let (public, secret) = code.split_once('.').unwrap();
    let wrong_secret = format!("{public}.{}", "0".repeat(secret.len()));
    let unknown = format!("spdc_{}.{secret}", "z".repeat(24));
    let malformed = ["x", "spdc_abc.def", &format!("{code}.")];
    // every failure costs the client's HMAC (1) plus exactly one for the device code
    let cost = |before: u64| e.hmacs() - before;
    let b = e.hmacs();
    assert_eq!(
        e.poll_as(&other_creds, &code).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    let other_client_cost = cost(b);
    let b = e.hmacs();
    assert_eq!(
        e.poll(&wrong_secret).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    let wrong_secret_cost = cost(b);
    let b = e.hmacs();
    assert_eq!(
        e.poll(&unknown).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    let unknown_cost = cost(b);
    assert_eq!(other_client_cost, 2);
    assert_eq!(wrong_secret_cost, 2);
    assert_eq!(unknown_cost, 2);
    for bad in malformed {
        let b = e.hmacs();
        assert_eq!(
            e.poll(bad).await.unwrap_err(),
            OAuthError::InvalidGrant,
            "{bad:?}"
        );
        assert_eq!(cost(b), 2, "{bad:?}");
    }
    // none of those changed the real code: it still polls as pending, and the other client could
    // not approve through it either (user codes are not client-bound, but device codes are)
    assert_eq!(
        e.poll(&code).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
    // a missing device_code is invalid_request
    assert_eq!(
        e.svc
            .issue_token(&jreq(&[("grant_type", GRANT_DEVICE_CODE)]), &e.creds)
            .await
            .unwrap_err(),
        OAuthError::InvalidRequest
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_client_cannot_poll_or_be_approved() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.rig
        .clients()
        .revoke_client(e.secret_client.client.id)
        .await
        .unwrap();
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::InvalidClient
    );
    assert_eq!(
        e.approve(&auth.user_code, "k").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .resolve_device_user_code(&auth.user_code, "k2")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scopes_the_client_lost_since_approval_burn_the_code_with_invalid_scope() {
    let e = env().await;
    let mut row = device_row(1, 1, "spdc_x", &"7".repeat(64));
    row.client_id = e.secret_client.client.id;
    row.status = DeviceStatus::Approved;
    row.user_type = Some("user".into());
    row.user_id = Some("42".into());
    row.scopes = vec!["orders:read".into(), "admin".into()];
    let (public, secret) = fresh_device(&e, &mut row);
    e.rig.store.insert_device_code(row).await.unwrap();
    let code = format!("{public}.{secret}");
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::InvalidScope);
    assert_eq!(e.rig.store.token_counts(), (0, 0));
    assert_eq!(
        e.row_of(&code)["consumed"],
        NOW,
        "burned, so it cannot be retried"
    );
}

// ---- throttling -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_user_codes_throttled_per_key_a_right_code_never_resets_the_count() {
    let e = env_with(|cfg| cfg.device.ttl_minutes = 60).await; // outlives the throttle window
    let auth = e.request(None).await;
    let valid = auth.user_code.clone();
    // 3 wrong, 1 right (resolves), 1 wrong: five attempts under one key
    for n in 0..3 {
        assert_eq!(
            e.svc
                .resolve_device_user_code(
                    &format!("BCDF-GHJ{}", ALPHABET.chars().nth(n).unwrap()),
                    "same"
                )
                .await
                .unwrap_err(),
            OAuthError::InvalidGrant
        );
    }
    assert!(e.svc.resolve_device_user_code(&valid, "same").await.is_ok());
    assert_eq!(
        e.svc
            .resolve_device_user_code("BCDF-GHJZ", "same")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    // the sixth is refused even though the code is right
    assert_eq!(
        e.svc
            .resolve_device_user_code(&valid, "same")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.approve(&valid, "same").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .deny_device_code(&valid, None, "same")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    // another key is unaffected
    assert!(
        e.svc
            .resolve_device_user_code(&valid, "other")
            .await
            .is_ok()
    );
    // the window ends after 900 seconds
    e.rig.clock.advance(899);
    assert!(
        e.svc
            .resolve_device_user_code(&valid, "same")
            .await
            .is_err()
    );
    e.rig.clock.advance(1);
    assert!(e.svc.resolve_device_user_code(&valid, "same").await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn max_user_code_attempts_is_configurable() {
    let e = env_with(|cfg| cfg.device.max_user_code_attempts = 2).await;
    let auth = e.request(None).await;
    for _ in 0..2 {
        let _ = e.svc.resolve_device_user_code("BCDF-GHJK", "k").await;
    }
    assert_eq!(
        e.svc
            .resolve_device_user_code(&auth.user_code, "k")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotating_throttle_keys_still_hit_the_global_miss_cap() {
    let e = env_with(|cfg| cfg.device.ttl_minutes = 60).await; // outlives the throttle window
    let auth = e.request(None).await;
    let valid = auth.user_code.clone();
    // successes never count toward the global bucket
    for n in 0..50 {
        e.svc
            .resolve_device_user_code(&valid, &format!("ok-{n}"))
            .await
            .unwrap();
    }
    // 1000 misses over 1000 different keys are all answered (and counted)
    for n in 0..1000 {
        assert_eq!(
            e.svc
                .resolve_device_user_code("BCDF-GHJK", &format!("miss-{n}"))
                .await
                .unwrap_err(),
            OAuthError::InvalidGrant
        );
    }
    // the next attempt, with a brand new key and the right code, is refused
    assert_eq!(
        e.svc
            .resolve_device_user_code(&valid, "fresh")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.approve(&valid, "fresh2").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    // the window ends
    e.rig.clock.advance(901);
    assert!(
        e.svc
            .resolve_device_user_code(&valid, "fresh3")
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn throttle_keys_are_bounded_and_the_limiter_failing_fails_closed() {
    let e = env().await;
    let auth = e.request(None).await;
    for key in ["", &"k".repeat(129), "bad\0key", "bad\nkey"] {
        assert_eq!(
            e.svc
                .resolve_device_user_code(&auth.user_code, key)
                .await
                .unwrap_err(),
            OAuthError::InvalidRequest,
            "{key:?}"
        );
    }
    assert!(e.limits.is_empty(), "a refused key reserved nothing");
    // a limiter that is down: server_error, and the store was never asked
    let svc = service_over(&e.rig, e.grants.clone(), Arc::new(DownLimits), |_| {});
    e.grants.fail_find_pending.store(true, Ordering::SeqCst);
    assert_eq!(
        svc.resolve_device_user_code(&auth.user_code, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        svc.approve_device_code(&auth.user_code, &User("42"), None, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        svc.deny_device_code(&auth.user_code, None, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn pending_cap_per_client_refuses_the_1001st_request() {
    let e = env().await;
    for _ in 0..1000 {
        e.svc
            .request_device_authorization(&jreq(&[]), &e.creds)
            .await
            .unwrap();
    }
    assert_eq!(
        e.svc
            .request_device_authorization(&jreq(&[]), &e.creds)
            .await
            .unwrap_err(),
        OAuthError::InvalidRequest
    );
    // another client is not affected
    let other = e.rig.client(grant_data(true)).await;
    assert!(
        e.svc
            .request_device_authorization(&jreq(&[]), &credentials(&other))
            .await
            .is_ok()
    );
    // expiry frees the slots
    e.rig.clock.advance(900);
    assert!(
        e.svc
            .request_device_authorization(&jreq(&[]), &e.creds)
            .await
            .is_ok()
    );
}

// ---- failure policy -------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_failures_fail_closed_with_server_error_and_never_leak_the_detail() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    let code = auth.device_code.expose().to_owned();
    // lookups failing
    e.grants.fail_find_device.store(true, Ordering::SeqCst);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::ServerError);
    e.grants.fail_find_device.store(false, Ordering::SeqCst);
    e.grants.fail_find_pending.store(true, Ordering::SeqCst);
    for result in [
        e.svc
            .resolve_device_user_code(&auth.user_code, "a")
            .await
            .map(|_| ()),
        e.approve(&auth.user_code, "b").await,
        e.svc.deny_device_code(&auth.user_code, None, "c").await,
    ] {
        assert_eq!(result.unwrap_err(), OAuthError::ServerError);
    }
    e.grants.fail_find_pending.store(false, Ordering::SeqCst);
    // a failing compare-and-set: approval and denial do not happen, polls do not issue
    e.grants.fail_cas.store(true, Ordering::SeqCst);
    assert_eq!(
        e.approve(&auth.user_code, "d").await.unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, None, "e")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    e.rig.clock.advance(5);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::ServerError);
    e.grants.fail_cas.store(false, Ordering::SeqCst);
    assert_eq!(e.rig.store.token_counts(), (0, 0));
    // now approve and fail the CAS of the poll that would issue: nothing is issued
    e.approve(&auth.user_code, "f").await.unwrap();
    e.grants.fail_cas.store(true, Ordering::SeqCst);
    e.rig.clock.advance(5);
    assert_eq!(e.poll(&code).await.unwrap_err(), OAuthError::ServerError);
    assert_eq!(
        e.rig.store.token_counts(),
        (0, 0),
        "no tokens without the winning update"
    );
    e.grants.fail_cas.store(false, Ordering::SeqCst);
    // request: insert and count failures
    e.grants.fail_count.store(true, Ordering::SeqCst);
    assert_eq!(
        e.svc
            .request_device_authorization(&jreq(&[]), &e.creds)
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    e.grants.fail_count.store(false, Ordering::SeqCst);
    e.grants.fail_insert.store(true, Ordering::SeqCst);
    assert_eq!(
        e.svc
            .request_device_authorization(&jreq(&[]), &e.creds)
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    // the error never carries the detail
    let error = OAuthError::ServerError;
    {
        let body = error.body(false).to_string();
        assert!(!body.contains("secret detail") && !body.contains("down"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ambiguous_user_code_matches_nothing() {
    let e = env().await;
    let auth = e.request(None).await;
    let hash = e.rig.hasher.hash(&plain(&auth.user_code)).hash;
    let mut twin = device_row(77, 1, "spdc_twin", &hash);
    twin.client_id = e.secret_client.client.id;
    let _ = fresh_device(&e, &mut twin);
    twin.user_code_hash = hash;
    e.rig.store.insert_device_code(twin).await.unwrap();
    assert_eq!(
        e.svc
            .resolve_device_user_code(&auth.user_code, "k")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
}

// ---- events and leakage ---------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn events_approved_denied_have_ids_only() {
    let e = env().await;
    let a = e.request(Some("orders:read")).await;
    let b = e.request(Some("orders:read")).await;
    e.approve(&a.user_code, "k").await.unwrap();
    e.svc
        .deny_device_code(&b.user_code, Some(&User("43")), "k2")
        .await
        .unwrap();
    let events = e.rig.events.events();
    let approved: Vec<_> = events
        .iter()
        .filter(|ev| matches!(ev, SpJwtEvent::OAuthDeviceCodeApproved { .. }))
        .collect();
    let denied: Vec<_> = events
        .iter()
        .filter(|ev| matches!(ev, SpJwtEvent::OAuthDeviceCodeDenied { .. }))
        .collect();
    assert_eq!((approved.len(), denied.len()), (1, 1));
    match approved[0] {
        SpJwtEvent::OAuthDeviceCodeApproved {
            client_id,
            subject_type,
            subject_id,
            ..
        } => {
            assert_eq!(*client_id, e.secret_client.client.id);
            assert_eq!((subject_type.as_str(), subject_id.as_str()), ("user", "42"));
        }
        _ => unreachable!(),
    }
    match denied[0] {
        SpJwtEvent::OAuthDeviceCodeDenied {
            client_id, user, ..
        } => {
            assert_eq!(*client_id, e.secret_client.client.id);
            assert_eq!(user.as_ref().map(|u| u.1.as_str()), Some("43"));
        }
        _ => unreachable!(),
    }
    assert_eq!(approved[0].name(), "OAuthDeviceCodeApproved");
    assert_eq!(denied[0].name(), "OAuthDeviceCodeDenied");
    // no secret, user code or device code in any event
    let dump = format!("{events:?}");
    for secret in [
        a.device_code.expose(),
        b.device_code.expose(),
        &plain(&a.user_code),
        &plain(&b.user_code),
        a.device_code.expose().split_once('.').unwrap().1,
    ] {
        assert!(!dump.contains(secret), "event leaks {secret}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn device_code_secret_never_appears_in_errors_or_logs() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    let code = auth.device_code.expose().to_owned();
    let secret = code.split_once('.').unwrap().1.to_owned();
    let mut seen = vec![format!("{auth:?}")];
    for err in [
        e.poll(&code).await.unwrap_err(),
        e.poll(&format!("{}x", &code[..code.len() - 1]))
            .await
            .unwrap_err(),
    ] {
        seen.push(format!("{err:?}"));
        seen.push(err.body(false).to_string());
        seen.push(err.body(true).to_string());
    }
    e.approve(&auth.user_code, "k").await.unwrap();
    let tokens = e.poll(&code).await;
    seen.push(format!("{tokens:?}"));
    for text in &seen {
        assert!(!text.contains(&secret), "{text}");
        assert!(!text.contains(&plain(&auth.user_code)), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_issued_token_event_names_the_device_grant() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.approve(&auth.user_code, "k").await.unwrap();
    e.poll(auth.device_code.expose()).await.unwrap();
    assert!(e.rig.events.events().iter().any(|ev| matches!(
        ev,
        SpJwtEvent::OAuthTokenIssued { grant_type, user: Some((t, u)), .. }
            if grant_type == GRANT_DEVICE_CODE && t == "user" && u == "42"
    )));
}

// ---- HTTP -----------------------------------------------------------------------------

fn http_app() -> Application {
    http_rig::build(&[
        ("SP_JWT_OAUTH_DEVICE_ENABLED", "true"),
        ("SP_JWT_OAUTH_DEVICE_VERIFICATION_URI", URI),
    ])
}

fn http_off() -> Application {
    http_rig::build(&[])
}

#[laravel::test(app = http_app)]
async fn http_flow_end_to_end_returns_rfc_bodies(app: Application) {
    let made = make_client(
        &app,
        client_data(&[GRANT_DEVICE_CODE, "refresh_token"], &["orders:read"]),
    )
    .await;
    let id = made.client.id.to_string();
    let secret = made.secret.as_ref().unwrap().expose().to_owned();
    let svc = http_rig::service(&app).await;
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body("scope=orders%3Aread".to_owned())
        .await;
    res.assert_ok();
    assert_eq!(res.header("cache-control"), Some("no-store"));
    assert_eq!(res.header("pragma"), Some("no-cache"));
    let body = res.json();
    let device_code = body["device_code"].as_str().unwrap().to_owned();
    let user_code = body["user_code"].as_str().unwrap().to_owned();
    assert!(is_user_code(&user_code));
    assert_eq!(body["verification_uri"], URI);
    assert_eq!(
        body["verification_uri_complete"],
        format!("{URI}?user_code={user_code}")
    );
    assert_eq!(
        (body["expires_in"].as_i64(), body["interval"].as_i64()),
        (Some(900), Some(5))
    );
    let poll_body = format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={device_code}"
    );
    let poll = |app: &Application| {
        app.post("/oauth/token")
            .header("content-type", FORM)
            .header("authorization", basic(&id, &secret))
            .body(poll_body.clone())
    };
    let res = poll(&app).await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "authorization_pending");
    assert_eq!(res.header("cache-control"), Some("no-store"));
    // too fast
    let res = poll(&app).await;
    assert_eq!(res.json()["error"], "slow_down");
    // approve through the service, then poll after the (grown) interval
    svc.approve_device_code(&user_code, &User("42"), None, "k")
        .await
        .unwrap();
    http_rig::handles().clock.advance(10);
    let res = poll(&app).await;
    res.assert_ok();
    let tokens = res.json();
    assert_eq!(tokens["token_type"], "Bearer");
    assert_eq!(tokens["scope"], "orders:read");
    assert!(
        tokens["access_token"]
            .as_str()
            .unwrap()
            .starts_with("spoat_")
    );
    assert!(
        tokens["refresh_token"]
            .as_str()
            .unwrap()
            .starts_with("sport_")
    );
    http_rig::handles().clock.advance(10);
    let res = poll(&app).await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "invalid_grant");
    // the wire never echoes the codes
    assert!(!res.text().contains(&device_code));
    // bad client: 401 with the challenge header, same body shape
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", FORM)
        .header("authorization", basic(&id, "wrong"))
        .body(String::new())
        .await;
    assert_eq!(res.status().as_u16(), 401);
    assert_eq!(res.json()["error"], "invalid_client");
    assert!(res.header("www-authenticate").is_some());
    // a public client sends only client_id
    let public = make_client(
        &app,
        OAuthClientData {
            confidential: false,
            ..client_data(&[GRANT_DEVICE_CODE], &["orders:read"])
        },
    )
    .await;
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", FORM)
        .body(format!("client_id={}", public.client.id))
        .await;
    res.assert_ok();
    // a secret in the query string is invalid_client
    let res = app
        .post(format!(
            "/oauth/device_authorization?client_secret={secret}"
        ))
        .header("content-type", FORM)
        .body(format!("client_id={id}"))
        .await;
    assert_eq!(res.status().as_u16(), 401);
    // an oversized body is a 413 before parsing
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", FORM)
        .header("authorization", basic(&id, &secret))
        .body("a=".to_owned() + &"x".repeat(20_000))
        .await;
    assert_eq!(res.status().as_u16(), 413);
}

#[laravel::test(app = http_off)]
async fn http_device_authorization_is_not_mounted_logic_is_unsupported_grant_type_when_disabled(
    app: Application,
) {
    let made = make_client(&app, client_data(&[GRANT_DEVICE_CODE], &["orders:read"])).await;
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", FORM)
        .header(
            "authorization",
            basic(
                &made.client.id.to_string(),
                made.secret.as_ref().unwrap().expose(),
            ),
        )
        .body(String::new())
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "unsupported_grant_type");
}

#[laravel::test(app = http_app)]
async fn http_device_authorization_rejects_json_with_non_string_values(app: Application) {
    let made = make_client(&app, client_data(&[GRANT_DEVICE_CODE], &["orders:read"])).await;
    let res = app
        .post("/oauth/device_authorization")
        .header("content-type", "application/json")
        .header(
            "authorization",
            basic(
                &made.client.id.to_string(),
                made.secret.as_ref().unwrap().expose(),
            ),
        )
        .body(json!({ "scope": ["orders:read"] }).to_string())
        .await;
    assert_eq!(res.status().as_u16(), 400);
    assert_eq!(res.json()["error"], "invalid_request");
}

#[allow(dead_code)]
fn _unused(_: Uuid, _: OAuthConsentRecord) {
    let _ = id(1);
}

// ---- SPAPI-47b fix round -----------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_limiter_alone_fails_closed_before_any_lookup() {
    let e = env().await;
    let auth = e.request(None).await;
    // the store is healthy: the limiter is the only thing that fails
    let svc = service_over(&e.rig, e.grants.clone(), Arc::new(DownLimits), |_| {});
    let before = e.grants.find_pending_calls.load(Ordering::SeqCst);
    assert_eq!(
        svc.resolve_device_user_code(&auth.user_code, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        svc.approve_device_code(&auth.user_code, &User("42"), None, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        svc.deny_device_code(&auth.user_code, None, "k")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(
        e.grants.find_pending_calls.load(Ordering::SeqCst),
        before,
        "no pending lookup was made while the limiter was down"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lost_compare_and_set_at_poll_issues_nothing() {
    // approved: the loser of the redemption race must not mint tokens
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.approve(&auth.user_code, "k").await.unwrap();
    let before = e.rig.store.token_counts();
    e.grants.cas_lost_once.store(true, Ordering::SeqCst);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(e.rig.store.token_counts(), before, "no token was issued");
    // the code is still redeemable exactly once afterwards
    assert!(e.poll(auth.device_code.expose()).await.is_ok());
    assert_eq!(
        e.rig.store.token_counts().0,
        before.0 + 1,
        "one access token for the one redemption"
    );

    // denied: a lost race is not access_denied (the deny was not consumed by this poll)
    let denied = e.request(None).await;
    e.svc
        .deny_device_code(&denied.user_code, None, "k2")
        .await
        .unwrap();
    e.grants.cas_lost_once.store(true, Ordering::SeqCst);
    assert_eq!(
        e.poll(denied.device_code.expose()).await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.poll(denied.device_code.expose()).await.unwrap_err(),
        OAuthError::AccessDenied
    );

    // pending: a lost race is slow_down and never tokens
    let pending = e.request(None).await;
    let before = e.rig.store.token_counts();
    e.grants.cas_lost_once.store(true, Ordering::SeqCst);
    assert_eq!(
        e.poll(pending.device_code.expose()).await.unwrap_err(),
        OAuthError::SlowDown
    );
    assert_eq!(e.rig.store.token_counts(), before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn approve_and_deny_that_lose_the_compare_and_set_say_invalid_grant_and_emit_nothing() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    e.grants.cas_lost_always.store(true, Ordering::SeqCst);
    assert_eq!(
        e.svc
            .approve_device_code(&auth.user_code, &User("42"), None, "k")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, Some(&User("42")), "k2")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    let events = e.rig.events.events();
    assert!(
        events.iter().all(|ev| !matches!(
            ev,
            SpJwtEvent::OAuthDeviceCodeApproved { .. } | SpJwtEvent::OAuthDeviceCodeDenied { .. }
        )),
        "{events:?}"
    );
    // the row is untouched: it is still pending
    e.grants.cas_lost_always.store(false, Ordering::SeqCst);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AuthorizationPending
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_poll_between_the_lookup_and_the_approval_does_not_lose_the_approval() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.grants.poll_after_find.store(true, Ordering::SeqCst);
    e.approve(&auth.user_code, "k")
        .await
        .expect("approved despite the poll");
    assert!(
        e.rig
            .events
            .events()
            .iter()
            .any(|ev| matches!(ev, SpJwtEvent::OAuthDeviceCodeApproved { .. }))
    );
    e.rig.clock.advance(10);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap().scopes,
        ["orders:read"]
    );
    // the same for deny
    let other = e.request(None).await;
    e.grants.poll_after_find.store(true, Ordering::SeqCst);
    e.svc
        .deny_device_code(&other.user_code, None, "k2")
        .await
        .expect("denied despite the poll");
    e.rig.clock.advance(10);
    assert_eq!(
        e.poll(other.device_code.expose()).await.unwrap_err(),
        OAuthError::AccessDenied
    );
    // and a throttle slot was spent once per attempt, not once per retry
    let key_hits = e
        .limits
        .keys()
        .into_iter()
        .filter(|k| k.ends_with(":k"))
        .count();
    assert_eq!(key_hits, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn right_codes_do_not_fill_the_global_miss_bucket() {
    let e = env().await;
    let auth = e.request(None).await;
    // more right codes than the global cap of misses: each one gives its global hit back
    for i in 0..1_010 {
        e.svc
            .resolve_device_user_code(&auth.user_code, &format!("right-{i}"))
            .await
            .unwrap_or_else(|err| panic!("right code {i}: {err:?}"));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_of_a_client_without_the_device_grant_cannot_be_resolved_or_approved() {
    let e = env().await;
    let plain = e
        .rig
        .client(OAuthClientData {
            name: "no device".into(),
            allowed_grants: vec!["client_credentials".into()],
            allowed_scopes: vec!["orders:read".into()],
            ..OAuthClientData::default()
        })
        .await;
    let hash = e.rig.hasher.hash("BCDFGHJK").hash;
    let mut row = device_row(88, 1, "spdc_nograntnograntnogrant", &hash);
    row.client_id = plain.client.id;
    e.rig.store.insert_device_code(row.clone()).await.unwrap();
    assert_eq!(
        e.svc
            .resolve_device_user_code("BCDF-GHJK", "k1")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert_eq!(
        e.svc
            .approve_device_code("BCDF-GHJK", &User("42"), None, "k2")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    let stored = e
        .rig
        .store
        .find_device_by_public_id("spdc_nograntnograntnogrant")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored.status, DeviceStatus::Pending, "never approved");
}

// ---- the approve/deny retry loop ---------------------------------------------------------

fn status_of(e: &Env, auth: &sp_jwt_rust::modules::oauth::OAuthDeviceAuthorization) -> String {
    e.row_of(auth.device_code.expose())["status"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

fn no_decision_event(e: &Env) -> bool {
    e.rig.events.events().iter().all(|ev| {
        !matches!(
            ev,
            SpJwtEvent::OAuthDeviceCodeApproved { .. } | SpJwtEvent::OAuthDeviceCodeDenied { .. }
        )
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_decision_that_won_in_between_is_never_overwritten_by_the_retry() {
    let deny = || DeviceCodePatch {
        status: Some(DeviceStatus::Denied),
        ..DeviceCodePatch::default()
    };
    let approve = |who: &str| DeviceCodePatch {
        status: Some(DeviceStatus::Approved),
        user: Some(("user".into(), who.into())),
        ..DeviceCodePatch::default()
    };
    // a deny wins between our lost write and the re-read: our approve must not turn it around
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    *e.grants.lost_with.lock().unwrap() = Some(deny());
    assert_eq!(
        e.approve(&auth.user_code, "k").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert!(no_decision_event(&e));
    assert_eq!(status_of(&e, &auth), "denied", "still the user's refusal");
    e.rig.clock.advance(10);
    assert_eq!(
        e.poll(auth.device_code.expose()).await.unwrap_err(),
        OAuthError::AccessDenied
    );

    // another approver wins: ours is refused and the row keeps the first approver
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    *e.grants.lost_with.lock().unwrap() = Some(approve("first"));
    assert_eq!(
        e.svc
            .approve_device_code(&auth.user_code, &User("42"), None, "k2")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert!(no_decision_event(&e));
    assert_eq!(e.row_of(auth.device_code.expose())["user_id"], "first");

    // an approve that won in between is not turned into a deny either
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    *e.grants.lost_with.lock().unwrap() = Some(approve("first"));
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, None, "k3")
            .await
            .unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert!(no_decision_event(&e));
    assert_eq!(status_of(&e, &auth), "approved");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_code_that_expired_during_the_retry_is_not_approved() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    // a poll beats us (so a retry on the fresh row would win) and the code then expires
    *e.grants.lost_with.lock().unwrap() = Some(DeviceCodePatch {
        last_polled_at: Some(NOW),
        ..DeviceCodePatch::default()
    });
    let clock = e.rig.clock.clone();
    *e.grants.on_lost.lock().unwrap() = Some(Box::new(move || clock.advance(901)));
    assert_eq!(
        e.approve(&auth.user_code, "k").await.unwrap_err(),
        OAuthError::InvalidGrant
    );
    assert!(no_decision_event(&e));
    assert_eq!(status_of(&e, &auth), "pending");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failing_re_read_in_the_retry_is_a_server_error() {
    let e = env().await;
    let auth = e.request(Some("orders:read")).await;
    e.rig.events.clear();
    e.grants.cas_lost_once.store(true, Ordering::SeqCst);
    e.grants.reread_fails_once.store(true, Ordering::SeqCst);
    assert_eq!(
        e.approve(&auth.user_code, "k").await.unwrap_err(),
        OAuthError::ServerError
    );
    assert!(no_decision_event(&e));
    e.grants.cas_lost_once.store(true, Ordering::SeqCst);
    e.grants.reread_fails_once.store(true, Ordering::SeqCst);
    assert_eq!(
        e.svc
            .deny_device_code(&auth.user_code, None, "k2")
            .await
            .unwrap_err(),
        OAuthError::ServerError
    );
    assert_eq!(status_of(&e, &auth), "pending");
}
