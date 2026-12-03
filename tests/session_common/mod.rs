//! Shared rig of the SPAPI-44 session tests: row builders and the `SessionStore` scenarios that
//! both the in-memory and the SQL store must pass.
#![allow(dead_code)]

pub mod http;

use serde_json::Map;
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::{
    AccessTokenRecord, IssuedRows, MemoryTokenStore, RefreshTokenRecord, TokenStore,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;

/// A token pair to insert: one access row and the refresh row that goes with it.
#[derive(Clone)]
pub struct Spec {
    pub user_type: String,
    pub user_id: String,
    pub session: Uuid,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub ip: Option<String>,
    pub ua: Option<String>,
    pub created: i64,
    pub last_used: Option<i64>,
    pub refresh_expires: i64,
    pub refresh_revoked: Option<i64>,
    pub access_revoked: Option<i64>,
}

impl Spec {
    pub fn new(user_id: &str, session: Uuid) -> Self {
        Self {
            user_type: "user".into(),
            user_id: user_id.into(),
            session,
            device_id: None,
            device_name: None,
            ip: None,
            ua: None,
            created: NOW - 1000,
            last_used: None,
            refresh_expires: NOW + 86_400,
            refresh_revoked: None,
            access_revoked: None,
        }
    }
    pub fn of_type(mut self, t: &str) -> Self {
        self.user_type = t.into();
        self
    }
    pub fn device(mut self, d: &str) -> Self {
        self.device_id = Some(d.into());
        self
    }
    pub fn named(mut self, n: &str) -> Self {
        self.device_name = Some(n.into());
        self
    }
    pub fn ip(mut self, v: &str) -> Self {
        self.ip = Some(v.into());
        self
    }
    pub fn ua(mut self, v: &str) -> Self {
        self.ua = Some(v.into());
        self
    }
    pub fn created(mut self, v: i64) -> Self {
        self.created = v;
        self
    }
    pub fn used(mut self, v: i64) -> Self {
        self.last_used = Some(v);
        self
    }
    pub fn refresh_expires(mut self, v: i64) -> Self {
        self.refresh_expires = v;
        self
    }
    pub fn revoked(mut self, v: i64) -> Self {
        self.refresh_revoked = Some(v);
        self.access_revoked = Some(v);
        self
    }

    pub fn rows(&self) -> IssuedRows {
        let access_id = Uuid::new_v4();
        IssuedRows {
            access: AccessTokenRecord {
                id: access_id,
                user_type: self.user_type.clone(),
                user_id: self.user_id.clone(),
                session_id: self.session,
                device_id: self.device_id.clone(),
                device_name: self.device_name.clone(),
                subject_type: None,
                subject_id: None,
                scopes: vec!["*".into()],
                claims: Map::new(),
                issuer: "https://issuer.test".into(),
                audience: None,
                key_id: Some("k1".into()),
                ip_address: self.ip.clone(),
                user_agent: self.ua.clone(),
                last_used_at: self.last_used,
                revoked_at: self.access_revoked,
                expires_at: self.created + 900,
                created_at: self.created,
            },
            refresh: RefreshTokenRecord {
                id: Uuid::new_v4(),
                access_token_id: access_id,
                user_type: self.user_type.clone(),
                user_id: self.user_id.clone(),
                session_id: self.session,
                secret_hash: "HASHED-SECRET-VALUE".into(),
                hash_key_id: Some("default".into()),
                scopes: vec!["*".into()],
                claims: Map::new(),
                replaced_by_id: None,
                revoked_at: self.refresh_revoked,
                expires_at: self.refresh_expires,
                created_at: self.created,
            },
        }
    }
}

pub fn sid() -> Uuid {
    Uuid::new_v4()
}

/// Inserts the pair of `spec`.
pub async fn put(tokens: &dyn TokenStore, spec: &Spec) -> IssuedRows {
    let rows = spec.rows();
    tokens.insert_pair(rows.clone()).await.expect("insert");
    rows
}

pub async fn live_access(tokens: &dyn TokenStore, rows: &IssuedRows) -> bool {
    tokens
        .find_access(rows.access.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none()
}

pub async fn live_refresh(tokens: &dyn TokenStore, rows: &IssuedRows) -> bool {
    tokens
        .find_refresh(rows.refresh.id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none()
}

pub fn memory() -> MemoryTokenStore {
    MemoryTokenStore::default()
}

// ---- scenarios (shared by tests/session_store_memory.rs and tests/session_sql.rs) -----------

/// `tag` makes the subject ids unique so several scenarios can share one database.
pub async fn list_one_entry_per_session_sorted(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let user = format!("{tag}-u");
    let (s1, s2, s3, s4, s5) = (sid(), sid(), sid(), sid(), sid());
    put(
        t,
        &Spec::new(&user, s1)
            .created(NOW - 300)
            .used(NOW - 10)
            .named("one"),
    )
    .await;
    put(t, &Spec::new(&user, s2).created(NOW - 200).named("two")).await;
    put(t, &Spec::new(&user, s3).created(NOW - 100).named("three")).await;
    put(
        t,
        &Spec::new(&user, s4)
            .created(NOW - 500)
            .used(NOW - 10)
            .named("four"),
    )
    .await;
    // a rotated session: the old pair is revoked, the newest access row represents it
    put(
        t,
        &Spec::new(&user, s5)
            .created(NOW - 400)
            .named("old-five")
            .revoked(NOW - 50),
    )
    .await;
    let newest = Spec::new(&user, s5)
        .created(NOW - 50)
        .named("new-five")
        .device("d5");
    put(t, &newest).await;

    // two live pairs in one session (an issue into an existing session): one entry, the newer
    let s6 = sid();
    put(
        t,
        &Spec::new(&user, s6).created(NOW - 700).named("older-six"),
    )
    .await;
    put(
        t,
        &Spec::new(&user, s6).created(NOW - 600).named("newer-six"),
    )
    .await;
    let list = s.active_sessions("user", &user, NOW, 500).await.unwrap();
    let six: Vec<_> = list.iter().filter(|r| r.session_id == s6).collect();
    assert_eq!(six.len(), 1, "one entry per session");
    assert_eq!(six[0].device_name.as_deref(), Some("newer-six"));
    let list: Vec<_> = list.into_iter().filter(|r| r.session_id != s6).collect();
    let order: Vec<Uuid> = list.iter().map(|r| r.session_id).collect();
    // last_used desc (none counts as 0) then created desc
    assert_eq!(order, vec![s1, s4, s5, s3, s2]);
    let five = &list[2];
    assert_eq!(five.device_name.as_deref(), Some("new-five"));
    assert_eq!(five.device_id.as_deref(), Some("d5"));
    assert_eq!(five.created_at, NOW - 50);
    assert_eq!(list[0].last_used_at, Some(NOW - 10));
    assert_eq!(list[3].last_used_at, None);
}

pub async fn revoked_or_expired_not_listed_idle_listed(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let user = format!("{tag}-u");
    let (revoked, expired, boundary, idle, edge) = (sid(), sid(), sid(), sid(), sid());
    put(t, &Spec::new(&user, revoked).revoked(NOW - 5)).await;
    put(t, &Spec::new(&user, expired).refresh_expires(NOW - 1)).await;
    // expires_at == now is no longer usable ("expires_at > now")
    put(t, &Spec::new(&user, boundary).refresh_expires(NOW)).await;
    // the access token expired long ago but the refresh token is usable: an idle session
    put(t, &Spec::new(&user, idle).created(NOW - 100_000)).await;
    put(t, &Spec::new(&user, edge).refresh_expires(NOW + 1)).await;
    let ids: Vec<Uuid> = s
        .active_sessions("user", &user, NOW, 500)
        .await
        .unwrap()
        .iter()
        .map(|r| r.session_id)
        .collect();
    assert_eq!(ids.len(), 2);
    assert!(ids.contains(&idle) && ids.contains(&edge));
}

pub async fn list_never_other_subject_or_type(t: &dyn TokenStore, s: &dyn SessionStore, tag: &str) {
    let (a, b) = (format!("{tag}-a"), format!("{tag}-b"));
    let (mine, theirs, service) = (sid(), sid(), sid());
    put(t, &Spec::new(&a, mine)).await;
    put(t, &Spec::new(&b, theirs)).await;
    put(t, &Spec::new(&a, service).of_type("service")).await;
    let list = s.active_sessions("user", &a, NOW, 500).await.unwrap();
    assert_eq!(
        list.iter().map(|r| r.session_id).collect::<Vec<_>>(),
        vec![mine]
    );
    let list = s.active_sessions("service", &a, NOW, 500).await.unwrap();
    assert_eq!(
        list.iter().map(|r| r.session_id).collect::<Vec<_>>(),
        vec![service]
    );
    assert!(
        s.active_sessions("user", "nobody", NOW, 500)
            .await
            .unwrap()
            .is_empty()
    );
}

pub async fn list_capped_keeps_newest(t: &dyn TokenStore, s: &dyn SessionStore, tag: &str) {
    let user = format!("{tag}-u");
    let ids: Vec<Uuid> = (0..5).map(|_| sid()).collect();
    for (i, id) in ids.iter().enumerate() {
        // session i was last used i seconds before now minus 100: higher i is older
        put(t, &Spec::new(&user, *id).used(NOW - 100 - i as i64)).await;
    }
    let list = s.active_sessions("user", &user, NOW, 3).await.unwrap();
    assert_eq!(
        list.iter().map(|r| r.session_id).collect::<Vec<_>>(),
        vec![ids[0], ids[1], ids[2]]
    );
    assert!(
        s.active_sessions("user", &user, NOW, 0)
            .await
            .unwrap()
            .is_empty()
    );
}

pub async fn revoke_owned_revokes_both_row_kinds(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let user = format!("{tag}-u");
    let (target, other) = (sid(), sid());
    let rows = put(t, &Spec::new(&user, target)).await;
    // a rotated predecessor that is already revoked keeps its original timestamp
    let old = put(t, &Spec::new(&user, target).revoked(NOW - 999)).await;
    let untouched = put(t, &Spec::new(&user, other)).await;
    let n = s
        .revoke_owned_session("user", &user, target, NOW)
        .await
        .unwrap();
    assert_eq!(n, 2, "one live access row and one live refresh row");
    assert!(!live_access(t, &rows).await && !live_refresh(t, &rows).await);
    assert_eq!(
        t.find_access(rows.access.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW)
    );
    assert_eq!(
        t.find_refresh(old.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW - 999)
    );
    assert!(live_access(t, &untouched).await && live_refresh(t, &untouched).await);
    // the session is gone now: a second call changes nothing
    assert_eq!(
        s.revoke_owned_session("user", &user, target, NOW + 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        s.revoke_owned_session("user", &user, sid(), NOW)
            .await
            .unwrap(),
        0
    );
}

pub async fn revoke_owned_foreign_changes_nothing(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let (a, b) = (format!("{tag}-a"), format!("{tag}-b"));
    let session = sid();
    let rows = put(t, &Spec::new(&a, session)).await;
    assert_eq!(
        s.revoke_owned_session("user", &b, session, NOW)
            .await
            .unwrap(),
        0
    );
    assert!(live_access(t, &rows).await && live_refresh(t, &rows).await);
}

pub async fn revoke_owned_same_id_other_type_is_isolated(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let id = format!("{tag}-7");
    let session = sid();
    let rows = put(t, &Spec::new(&id, session)).await;
    assert_eq!(
        s.revoke_owned_session("service", &id, session, NOW)
            .await
            .unwrap(),
        0
    );
    assert!(live_access(t, &rows).await && live_refresh(t, &rows).await);
    assert_eq!(
        s.revoke_owned_session("user", &id, session, NOW)
            .await
            .unwrap(),
        2
    );
}

pub async fn revoke_device_returns_ids_and_honours_except(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let (user, other) = (format!("{tag}-u"), format!("{tag}-o"));
    let (p1, p2, tablet, done) = (sid(), sid(), sid(), sid());
    let r1 = put(t, &Spec::new(&user, p1).device("phone")).await;
    let r2 = put(t, &Spec::new(&user, p2).device("phone")).await;
    let rt = put(t, &Spec::new(&user, tablet).device("tablet")).await;
    put(t, &Spec::new(&user, done).device("phone").revoked(NOW - 9)).await;
    let ro = put(t, &Spec::new(&other, sid()).device("phone")).await;
    let svc = put(
        t,
        &Spec::new(&user, sid()).of_type("service").device("phone"),
    )
    .await;
    // another subject's rows under the same session id as p2 are not the caller's to revoke
    let shared = put(t, &Spec::new(&other, p2).device("phone")).await;

    let first = s
        .revoke_device_sessions("user", &user, "phone", Some(p1), NOW)
        .await
        .unwrap();
    assert_eq!(first, vec![p2]);
    assert!(live_access(t, &r1).await && !live_access(t, &r2).await && !live_refresh(t, &r2).await);
    let second = s
        .revoke_device_sessions("user", &user, "phone", None, NOW)
        .await
        .unwrap();
    assert_eq!(second, vec![p1]);
    assert!(!live_refresh(t, &r1).await);
    // nothing live is left; the already revoked session is not reported again
    assert!(
        s.revoke_device_sessions("user", &user, "phone", None, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        s.revoke_device_sessions("user", &user, "nope", None, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(live_access(t, &rt).await && live_refresh(t, &rt).await);
    assert!(live_access(t, &ro).await && live_refresh(t, &ro).await);
    assert!(live_access(t, &shared).await && live_refresh(t, &shared).await);
    assert!(live_access(t, &svc).await && live_refresh(t, &svc).await);
    // a foreign subject cannot reach the sessions of the device by naming it
    assert!(
        s.revoke_device_sessions("user", "stranger", "tablet", None, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(live_access(t, &rt).await);
}

pub async fn history_sees_revoked_and_expired_rows_for_that_subject_only(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let (user, other, fresh) = (format!("{tag}-u"), format!("{tag}-o"), format!("{tag}-f"));
    assert!(!s.has_login_history("user", &fresh).await.unwrap());
    put(
        t,
        &Spec::new(&user, sid())
            .device("old")
            .revoked(NOW - 10)
            .ip("203.0.113.1")
            .ua("UA-1"),
    )
    .await;
    put(
        t,
        &Spec::new(&user, sid())
            .device("gone")
            .refresh_expires(NOW - 10)
            .created(NOW - 99_999),
    )
    .await;
    put(
        t,
        &Spec::new(&other, sid())
            .device("theirs")
            .ip("198.51.100.7")
            .ua("UA-9"),
    )
    .await;
    assert!(s.has_login_history("user", &user).await.unwrap());
    assert!(!s.has_login_history("service", &user).await.unwrap());
    assert!(!s.has_login_history("user", &fresh).await.unwrap());
    assert!(s.device_known("user", &user, "old").await.unwrap());
    assert!(s.device_known("user", &user, "gone").await.unwrap());
    assert!(!s.device_known("user", &user, "theirs").await.unwrap());
    assert!(!s.device_known("service", &user, "old").await.unwrap());
    // MySQL's default collation compares text case-insensitively (same as the PHP package there).
    if !CASE_INSENSITIVE_TEXT.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(!s.device_known("user", &user, "OLD").await.unwrap());
    }
    assert!(
        s.ip_ua_known("user", &user, Some("203.0.113.1"), Some("UA-1"))
            .await
            .unwrap()
    );
    assert!(
        !s.ip_ua_known("user", &user, Some("198.51.100.7"), Some("UA-9"))
            .await
            .unwrap()
    );
}

pub async fn ip_ua_requires_both_and_none_matches_none_only(
    t: &dyn TokenStore,
    s: &dyn SessionStore,
    tag: &str,
) {
    let user = format!("{tag}-u");
    put(t, &Spec::new(&user, sid()).ip("203.0.113.1").ua("UA-1")).await;
    assert!(
        s.ip_ua_known("user", &user, Some("203.0.113.1"), Some("UA-1"))
            .await
            .unwrap()
    );
    assert!(
        !s.ip_ua_known("user", &user, Some("203.0.113.1"), Some("UA-2"))
            .await
            .unwrap()
    );
    assert!(
        !s.ip_ua_known("user", &user, Some("203.0.113.2"), Some("UA-1"))
            .await
            .unwrap()
    );
    assert!(!s.ip_ua_known("user", &user, None, None).await.unwrap());
    assert!(
        !s.ip_ua_known("user", &user, Some("203.0.113.1"), None)
            .await
            .unwrap()
    );
    put(t, &Spec::new(&user, sid())).await;
    assert!(s.ip_ua_known("user", &user, None, None).await.unwrap());
    assert!(
        !s.ip_ua_known("user", &user, Some("203.0.113.1"), None)
            .await
            .unwrap()
    );
    assert!(
        !s.ip_ua_known("user", &user, None, Some("UA-1"))
            .await
            .unwrap()
    );
}

// ---- a spy over the in-memory store --------------------------------------------------------

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use sp_jwt_rust::store::session::SessionRow;
use sp_jwt_rust::testing::{StaticSubjectResolver, TestSubject, test_config, token_service_with};
use sp_jwt_rust::{
    BoxFuture, FixedClock, JwtPrincipal, RecordingEventSink, SpAlgorithm, SpJwtResult,
    TokenContext, TokenPair, TokenService,
};

/// The session side of one `MemoryTokenStore`, counting calls per method.
pub struct SessionSpy {
    pub inner: Arc<MemoryTokenStore>,
    calls: Mutex<HashMap<&'static str, usize>>,
}

impl SessionSpy {
    pub fn new(inner: Arc<MemoryTokenStore>) -> Self {
        Self {
            inner,
            calls: Mutex::new(HashMap::new()),
        }
    }
    pub fn count(&self, name: &str) -> usize {
        self.calls.lock().unwrap().get(name).copied().unwrap_or(0)
    }
    pub fn total(&self) -> usize {
        self.calls.lock().unwrap().values().sum()
    }
    fn hit(&self, name: &'static str) {
        *self.calls.lock().unwrap().entry(name).or_default() += 1;
    }
}

impl SessionStore for SessionSpy {
    fn active_sessions<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        now: i64,
        limit: usize,
    ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>> {
        self.hit("active_sessions");
        self.inner.active_sessions(t, i, now, limit)
    }
    fn revoke_owned_session<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        session_id: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.hit("revoke_owned_session");
        self.inner.revoke_owned_session(t, i, session_id, now)
    }
    fn revoke_device_sessions<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        device_id: &'a str,
        except: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.hit("revoke_device_sessions");
        self.inner
            .revoke_device_sessions(t, i, device_id, except, now)
    }
    fn device_known<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        device_id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.hit("device_known");
        self.inner.device_known(t, i, device_id)
    }
    fn has_login_history<'a>(&'a self, t: &'a str, i: &'a str) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.hit("has_login_history");
        self.inner.has_login_history(t, i)
    }
    fn ip_ua_known<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        ip: Option<&'a str>,
        ua: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.hit("ip_ua_known");
        self.inner.ip_ua_known(t, i, ip, ua)
    }
}

/// A token service and a session service over one in-memory store.
pub struct Rig {
    pub store: Arc<MemoryTokenStore>,
    pub spy: Arc<SessionSpy>,
    pub tokens: Arc<TokenService>,
    pub svc: sp_jwt_rust::modules::sessions::SessionService,
    pub events: Arc<RecordingEventSink>,
    pub clock: Arc<FixedClock>,
}

pub fn rig() -> Rig {
    rig_with(|_| {}, None)
}

/// A rig with `new_device_event` on and `StoreDeviceHistory` wired over the spy.
pub fn rig_device(on: bool) -> Rig {
    rig_with(
        move |cfg| cfg.new_device_event = on,
        Some(Arc::new(|spy: Arc<SessionSpy>| {
            Arc::new(sp_jwt_rust::modules::sessions::StoreDeviceHistory::new(spy))
                as Arc<dyn sp_jwt_rust::token::DeviceHistory>
        })),
    )
}

pub type HistoryFactory =
    Arc<dyn Fn(Arc<SessionSpy>) -> Arc<dyn sp_jwt_rust::token::DeviceHistory> + Send + Sync>;

pub fn rig_with(
    tweak: impl FnOnce(&mut sp_jwt_rust::SpJwtConfig),
    history: Option<HistoryFactory>,
) -> Rig {
    let store = Arc::new(MemoryTokenStore::default());
    let spy = Arc::new(SessionSpy::new(store.clone()));
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2"] {
        resolver.add(TestSubject::new(id));
    }
    let mut cfg = test_config(SpAlgorithm::Rs256);
    tweak(&mut cfg);
    let mut service = token_service_with(&cfg, clock.clone(), store.clone(), events.clone())
        .with_resolver(resolver);
    if let Some(factory) = history {
        service = service.with_device_history(factory(spy.clone()));
    }
    let tokens = Arc::new(service);
    let svc = sp_jwt_rust::modules::sessions::SessionService::new(
        spy.clone(),
        tokens.clone(),
        clock.clone(),
        events.clone(),
    );
    Rig {
        store,
        spy,
        tokens,
        svc,
        events,
        clock,
    }
}

impl Rig {
    /// Signs `user` in (a new session) with an optional device id.
    pub async fn login(&self, user: &str, device: Option<&str>) -> TokenPair {
        let mut ctx = TokenContext::new().unwrap();
        if let Some(d) = device {
            ctx = ctx.with_device(d, Some("A device"));
        }
        self.tokens
            .issue_token_pair(&TestSubject::new(user), ctx)
            .await
            .unwrap()
    }

    /// Signs `user` in with a full context.
    pub async fn login_ctx(&self, user: &str, ctx: TokenContext) -> SpJwtResult<TokenPair> {
        self.tokens
            .issue_token_pair(&TestSubject::new(user), ctx)
            .await
    }

    /// The principal behind a pair's access token.
    pub async fn principal(&self, pair: &TokenPair) -> JwtPrincipal {
        use sp_jwt_rust::AccessTokenAuthenticator;
        self.tokens
            .authenticate(pair.access_token.expose())
            .await
            .unwrap()
    }

    pub async fn access_works(&self, pair: &TokenPair) -> bool {
        self.tokens
            .validate_access_token(pair.access_token.expose())
            .await
            .is_ok()
    }

    pub async fn refresh_works(&self, pair: &TokenPair) -> bool {
        self.tokens
            .rotate_refresh_token(pair.refresh_token.expose(), None)
            .await
            .is_ok()
    }
}

/// Set by the live MySQL test: its default collation matches text case-insensitively.
#[allow(dead_code)]
pub static CASE_INSENSITIVE_TEXT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
