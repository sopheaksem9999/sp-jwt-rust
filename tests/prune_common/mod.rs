//! Shared rig of the SPAPI-48 retention tests: row builders and the `prune_expired` scenarios
//! that the memory store, SQLite, PostgreSQL and MySQL must all pass.
#![allow(dead_code)]

use serde_json::Map;
use sp_jwt_rust::{
    AccessTokenRecord, BoxFuture, IssuedRows, MemoryTokenStore, PruneParams, PruneReport,
    RefreshTokenRecord, RotateOutcome, SpJwtResult, TokenStore,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;
pub const DAY: i64 = 86_400;

/// A token pair with independent expiry and revocation of its two rows.
#[derive(Clone)]
pub struct Pair {
    pub user: String,
    pub user_type: String,
    pub session: Uuid,
    pub access_expires: i64,
    pub access_revoked: Option<i64>,
    pub refresh_expires: i64,
    pub refresh_revoked: Option<i64>,
}

impl Pair {
    pub fn new(user: &str) -> Self {
        Self {
            user: user.into(),
            user_type: "user".into(),
            session: Uuid::new_v4(),
            access_expires: NOW + 900,
            access_revoked: None,
            refresh_expires: NOW + 60 * DAY,
            refresh_revoked: None,
        }
    }
    pub fn of_type(mut self, t: &str) -> Self {
        self.user_type = t.into();
        self
    }
    /// Both rows expired `days` ago.
    pub fn expired_days_ago(mut self, days: i64) -> Self {
        self.access_expires = NOW - days * DAY;
        self.refresh_expires = NOW - days * DAY;
        self
    }
    pub fn access_expired_days_ago(mut self, days: i64) -> Self {
        self.access_expires = NOW - days * DAY;
        self
    }
    pub fn refresh_expired_days_ago(mut self, days: i64) -> Self {
        self.refresh_expires = NOW - days * DAY;
        self
    }
    /// Both rows revoked `days` ago (still unexpired).
    pub fn revoked_days_ago(mut self, days: i64) -> Self {
        self.access_revoked = Some(NOW - days * DAY);
        self.refresh_revoked = Some(NOW - days * DAY);
        self
    }
    pub fn refresh_revoked_days_ago(mut self, days: i64) -> Self {
        self.refresh_revoked = Some(NOW - days * DAY);
        self
    }

    pub fn rows(&self) -> IssuedRows {
        let access_id = Uuid::new_v4();
        IssuedRows {
            access: AccessTokenRecord {
                id: access_id,
                user_type: self.user_type.clone(),
                user_id: self.user.clone(),
                session_id: self.session,
                device_id: None,
                device_name: None,
                subject_type: None,
                subject_id: None,
                scopes: vec!["*".into()],
                claims: Map::new(),
                issuer: "https://issuer.test".into(),
                audience: None,
                key_id: Some("k1".into()),
                ip_address: None,
                user_agent: None,
                last_used_at: None,
                revoked_at: self.access_revoked,
                expires_at: self.access_expires,
                created_at: NOW - 100 * DAY,
            },
            refresh: RefreshTokenRecord {
                id: Uuid::new_v4(),
                access_token_id: access_id,
                user_type: self.user_type.clone(),
                user_id: self.user.clone(),
                session_id: self.session,
                secret_hash: "HASHED-SECRET-VALUE".into(),
                hash_key_id: Some("default".into()),
                scopes: vec!["*".into()],
                claims: Map::new(),
                replaced_by_id: None,
                revoked_at: self.refresh_revoked,
                expires_at: self.refresh_expires,
                created_at: NOW - 100 * DAY,
            },
        }
    }
}

pub async fn put(store: &dyn TokenStore, pair: &Pair) -> IssuedRows {
    let rows = pair.rows();
    store.insert_pair(rows.clone()).await.expect("insert");
    rows
}

pub async fn has_access(store: &dyn TokenStore, rows: &IssuedRows) -> bool {
    store.find_access(rows.access.id).await.unwrap().is_some()
}

pub async fn has_refresh(store: &dyn TokenStore, rows: &IssuedRows) -> bool {
    store.find_refresh(rows.refresh.id).await.unwrap().is_some()
}

pub fn params(expired_days: i64, revoked_days: i64, chunk: u32, dry_run: bool) -> PruneParams {
    PruneParams {
        expired_before: NOW - expired_days * DAY,
        revoked_before: NOW - revoked_days * DAY,
        chunk,
        dry_run,
    }
}

pub fn report(refresh: u64, access: u64) -> PruneReport {
    PruneReport { refresh, access }
}

/// Unique user tag so scenarios sharing one database do not see each other's rows.
pub fn tag() -> String {
    Uuid::new_v4().simple().to_string()[..12].to_owned()
}

// ---- scenarios ---------------------------------------------------------------------------------

pub async fn prune_deletes_stale_refresh_first_then_access_without_live_refresh_child(
    store: &dyn TokenStore,
) {
    let t = tag();
    let stale = put(store, &Pair::new(&t).expired_days_ago(40)).await;
    let fresh = put(store, &Pair::new(&t)).await;
    let r = store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert!(r.refresh >= 1 && r.access >= 1, "{r:?}");
    assert!(!has_refresh(store, &stale).await);
    assert!(!has_access(store, &stale).await);
    assert!(has_refresh(store, &fresh).await);
    assert!(has_access(store, &fresh).await);
}

pub async fn live_refresh_token_keeps_its_access_row_even_when_the_access_row_is_expired(
    store: &dyn TokenStore,
) {
    let t = tag();
    // the access token expired 40 days ago, its refresh token is still valid for 20 days
    let kept = put(
        store,
        &Pair::new(&t)
            .access_expired_days_ago(40)
            .refresh_expires_in_days(20),
    )
    .await;
    let gone = put(store, &Pair::new(&t).expired_days_ago(40)).await;
    store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert!(
        has_access(store, &kept).await,
        "live refresh token lost its access row"
    );
    assert!(has_refresh(store, &kept).await);
    assert!(!has_access(store, &gone).await);
}

pub async fn revoked_rows_use_revoked_days_expired_rows_use_expired_days(store: &dyn TokenStore) {
    let t = tag();
    // revoked 10 days ago: kept with --revoked-days=30, deleted with --revoked-days=5
    let revoked = put(store, &Pair::new(&t).revoked_days_ago(10)).await;
    // expired 10 days ago: kept with --expired-days=30
    let expired = put(store, &Pair::new(&t).expired_days_ago(10)).await;
    store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert!(has_refresh(store, &revoked).await && has_access(store, &revoked).await);
    assert!(has_refresh(store, &expired).await && has_access(store, &expired).await);
    // only the revoked threshold lowered
    store
        .prune_expired(params(30, 5, 100, false))
        .await
        .unwrap();
    assert!(!has_refresh(store, &revoked).await && !has_access(store, &revoked).await);
    assert!(has_refresh(store, &expired).await && has_access(store, &expired).await);
    // only the expired threshold lowered
    store
        .prune_expired(params(5, 30, 100, false))
        .await
        .unwrap();
    assert!(!has_refresh(store, &expired).await && !has_access(store, &expired).await);
}

pub async fn a_refresh_row_inside_its_retention_window_keeps_its_stale_access_row(
    store: &dyn TokenStore,
) {
    let t = tag();
    // access expired long ago, refresh row revoked 3 days ago (inside the 30 day window)
    let rows = put(
        store,
        &Pair::new(&t)
            .access_expired_days_ago(90)
            .refresh_revoked_days_ago(3),
    )
    .await;
    store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert!(
        has_refresh(store, &rows).await,
        "refresh row inside its window deleted"
    );
    assert!(
        has_access(store, &rows).await,
        "access row deleted under a retained refresh row"
    );
}

pub async fn dry_run_counts_and_deletes_nothing(store: &dyn TokenStore) {
    let t = tag();
    let a = put(store, &Pair::new(&t).expired_days_ago(40)).await;
    let b = put(store, &Pair::new(&t).revoked_days_ago(40)).await;
    let live = put(store, &Pair::new(&t)).await;
    let dry = store.prune_expired(params(30, 30, 1, true)).await.unwrap();
    // a dry run ignores the chunk and counts everything that is stale
    assert!(dry.refresh >= 2 && dry.access >= 2, "{dry:?}");
    for rows in [&a, &b, &live] {
        assert!(has_refresh(store, rows).await && has_access(store, rows).await);
    }
    // the real run reports the same numbers the dry run promised for this data set
    let real = store
        .prune_expired(params(30, 30, 10_000, false))
        .await
        .unwrap();
    assert_eq!(real, dry);
    assert!(!has_refresh(store, &a).await && !has_access(store, &b).await);
    assert!(has_refresh(store, &live).await);
}

pub async fn chunk_bounds_each_call_and_the_whole_backlog_drains(store: &dyn TokenStore) {
    let t = tag();
    let mut all = Vec::new();
    for _ in 0..25 {
        all.push(put(store, &Pair::new(&t).expired_days_ago(40)).await);
    }
    let first = store
        .prune_expired(params(30, 30, 10, false))
        .await
        .unwrap();
    assert!(
        first.refresh <= 10 && first.access <= 10,
        "chunk exceeded: {first:?}"
    );
    assert!(first.refresh > 0, "{first:?}");
    let mut total = (first.refresh, first.access);
    for _ in 0..50 {
        let r = store
            .prune_expired(params(30, 30, 10, false))
            .await
            .unwrap();
        assert!(r.refresh <= 10 && r.access <= 10);
        if r == report(0, 0) {
            break;
        }
        total = (total.0 + r.refresh, total.1 + r.access);
    }
    // other scenarios may leave stale rows behind in a shared database: count only ours
    assert!(total.0 >= 25 && total.1 >= 25, "{total:?}");
    for rows in &all {
        assert!(!has_refresh(store, rows).await && !has_access(store, rows).await);
    }
}

pub async fn other_subjects_and_unexpired_rows_are_untouched(store: &dyn TokenStore) {
    let t = tag();
    let live = put(store, &Pair::new(&t)).await;
    let device_live = put(store, &Pair::new(&t).of_type("device")).await;
    let revoked_soon = put(store, &Pair::new(&t).revoked_days_ago(1)).await;
    store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    for rows in [&live, &device_live, &revoked_soon] {
        assert!(has_refresh(store, rows).await && has_access(store, rows).await);
    }
}

pub async fn all_scenarios(store: &dyn TokenStore) {
    prune_deletes_stale_refresh_first_then_access_without_live_refresh_child(store).await;
    live_refresh_token_keeps_its_access_row_even_when_the_access_row_is_expired(store).await;
    revoked_rows_use_revoked_days_expired_rows_use_expired_days(store).await;
    a_refresh_row_inside_its_retention_window_keeps_its_stale_access_row(store).await;
    dry_run_counts_and_deletes_nothing(store).await;
    chunk_bounds_each_call_and_the_whole_backlog_drains(store).await;
    other_subjects_and_unexpired_rows_are_untouched(store).await;
}

impl Pair {
    pub fn refresh_expires_in_days(mut self, days: i64) -> Self {
        self.refresh_expires = NOW + days * DAY;
        self
    }
}

// ---- a store that cannot prune ------------------------------------------------------------------

/// Delegates everything but `prune_expired` (it keeps the trait's default refusal).
pub struct NoPrune(pub MemoryTokenStore);

impl TokenStore for NoPrune {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.insert_pair(rows)
    }
    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        self.0.find_access(id)
    }
    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        self.0.find_refresh(id)
    }
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        self.0.rotate(old_id, now, next)
    }
    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.touch_last_used(access_id, now)
    }
    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.0.revoke_session(session_id, now)
    }
    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.0
            .revoke_subject(user_type, user_id, except_session, now)
    }
    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.revoke_access(access_id, now)
    }
}

/// A store whose backlog never drains: every prune call reports a full batch.
pub struct Endless(pub MemoryTokenStore);

impl TokenStore for Endless {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.insert_pair(rows)
    }
    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        self.0.find_access(id)
    }
    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        self.0.find_refresh(id)
    }
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        self.0.rotate(old_id, now, next)
    }
    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.touch_last_used(access_id, now)
    }
    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.0.revoke_session(session_id, now)
    }
    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.0
            .revoke_subject(user_type, user_id, except_session, now)
    }
    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.0.revoke_access(access_id, now)
    }
    fn prune_expired<'a>(&'a self, params: PruneParams) -> BoxFuture<'a, SpJwtResult<PruneReport>> {
        Box::pin(async move {
            Ok(PruneReport {
                refresh: u64::from(params.chunk),
                access: 0,
            })
        })
    }
}
