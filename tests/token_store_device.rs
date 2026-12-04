//! SPAPI-46 Task 1: device-wide revoke and the hard delete of the token store, against the
//! in-memory store and a file-backed SQLite database (same scenarios), plus the rendered
//! PostgreSQL / MySQL statements.

mod session_common;

use std::cell::RefCell;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use session_common::*;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AccessTokenRecord, BoxFuture, Dialect, IssuedRows, MemoryTokenStore, RefreshTokenRecord,
    RotateOutcome, SpJwtError, SpJwtResult, SpJwtRustServiceProvider, SqlTokenStore, TokenStore,
};
use uuid::Uuid;

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("device.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

async fn migrated(app: &Application) -> SqlTokenStore {
    app.command("migrate").await.assert_successful();
    SqlTokenStore::new(None)
}

async fn all_dead(t: &dyn TokenStore, rows: &IssuedRows) -> bool {
    !live_access(t, rows).await && !live_refresh(t, rows).await
}

async fn all_live(t: &dyn TokenStore, rows: &IssuedRows) -> bool {
    live_access(t, rows).await && live_refresh(t, rows).await
}

/// Users on the device, a device subject, other devices and a session without a device.
async fn revokes_every_subject_started_on_the_device(t: &dyn TokenStore, tag: &str) {
    let dev = format!("{tag}-pub-1");
    let (s_dev, s_u1, s_u2, s_other, s_none, s_foreign) =
        (sid(), sid(), sid(), sid(), sid(), sid());
    // the device's own session: subject type "device", the device_id claim carries the public id
    let own = put(t, &Spec::new("row-1", s_dev).of_type("device").device(&dev)).await;
    let u1 = put(t, &Spec::new(&format!("{tag}-1"), s_u1).device(&dev)).await;
    let u2 = put(t, &Spec::new(&format!("{tag}-2"), s_u2).device(&dev)).await;
    let other_device = put(
        t,
        &Spec::new(&format!("{tag}-1"), s_other).device(&format!("{tag}-pub-2")),
    )
    .await;
    let no_device = put(t, &Spec::new(&format!("{tag}-1"), s_none)).await;
    let foreign = put(
        t,
        &Spec::new("row-9", s_foreign)
            .of_type("device")
            .device(&format!("{tag}-pub-9")),
    )
    .await;

    let mut revoked = t.revoke_device(&dev, NOW + 5).await.unwrap();
    revoked.sort_unstable();
    let mut expected = vec![s_dev, s_u1, s_u2];
    expected.sort_unstable();
    assert_eq!(revoked, expected);
    for rows in [&own, &u1, &u2] {
        assert!(all_dead(t, rows).await);
    }
    for rows in [&other_device, &no_device, &foreign] {
        assert!(all_live(t, rows).await);
    }
    // nothing is live any more: a second call revokes nothing and reports nothing
    assert!(t.revoke_device(&dev, NOW + 6).await.unwrap().is_empty());
}

async fn leaves_other_devices_and_same_user_sessions_without_device_id(
    t: &dyn TokenStore,
    tag: &str,
) {
    let user = format!("{tag}-u");
    let on_a = put(t, &Spec::new(&user, sid()).device(&format!("{tag}-a"))).await;
    let on_b = put(t, &Spec::new(&user, sid()).device(&format!("{tag}-b"))).await;
    let bare = put(t, &Spec::new(&user, sid())).await;
    // the device's own subject row but another device id
    let device_row = put(
        t,
        &Spec::new(&format!("{tag}-row"), sid())
            .of_type("device")
            .device(&format!("{tag}-b")),
    )
    .await;
    t.revoke_device(&format!("{tag}-a"), NOW + 1).await.unwrap();
    assert!(all_dead(t, &on_a).await);
    for rows in [&on_b, &bare, &device_row] {
        assert!(all_live(t, rows).await);
    }
    // an unknown device revokes nothing and is not an error
    assert!(
        t.revoke_device(&format!("{tag}-nobody"), NOW + 2)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(all_live(t, &on_b).await);
}

/// The device's own subject row (`user_type = device`, `user_id` = the id) is matched even when
/// its access row carries no `device_id`.
async fn matches_the_device_subject_itself(t: &dyn TokenStore, tag: &str) {
    let id = format!("{tag}-row");
    let own = put(t, &Spec::new(&id, sid()).of_type("device")).await;
    let user_with_same_id = put(t, &Spec::new(&id, sid())).await;
    let revoked = t.revoke_device(&id, NOW + 1).await.unwrap();
    assert_eq!(revoked, vec![own.access.session_id]);
    assert!(all_dead(t, &own).await);
    assert!(all_live(t, &user_with_same_id).await);
}

async fn returns_each_session_once(t: &dyn TokenStore, tag: &str) {
    let dev = format!("{tag}-pub");
    let session = sid();
    // a rotated session: three access rows, one device
    for n in 0..3 {
        put(
            t,
            &Spec::new(&format!("{tag}-u"), session)
                .device(&dev)
                .created(NOW - 100 + n),
        )
        .await;
    }
    // a session whose rows are all revoked already is not reported
    put(
        t,
        &Spec::new(&format!("{tag}-v"), sid())
            .device(&dev)
            .revoked(NOW - 50),
    )
    .await;
    let revoked = t.revoke_device(&dev, NOW).await.unwrap();
    assert_eq!(revoked, vec![session]);
}

/// Identifiers compare exactly: a device whose id differs only by case is another device.
async fn compares_device_ids_exactly(t: &dyn TokenStore, tag: &str) {
    let lower = format!("{tag}-abc");
    let upper = format!("{tag}-ABC");
    let a = put(t, &Spec::new(&format!("{tag}-1"), sid()).device(&lower)).await;
    let b = put(t, &Spec::new(&format!("{tag}-2"), sid()).device(&upper)).await;
    t.revoke_device(&lower, NOW).await.unwrap();
    assert!(all_dead(t, &a).await);
    assert!(all_live(t, &b).await, "an id differing by case was revoked");
}

async fn delete_removes_refresh_then_access_rows_of_those_subjects_only(
    t: &dyn TokenStore,
    tag: &str,
    count: impl AsyncFn() -> (usize, usize),
) {
    let (before_a, before_r) = count().await;
    let ids: Vec<String> = (0..3).map(|n| format!("{tag}-dev-{n}")).collect();
    let mut gone = Vec::new();
    for id in &ids {
        gone.push(put(t, &Spec::new(id, sid()).of_type("device")).await);
        gone.push(put(t, &Spec::new(id, sid()).of_type("device")).await);
    }
    // same ids under another type, another id of the same type, a different case
    let same_id_user = put(t, &Spec::new(&ids[0], sid())).await;
    let other_device = put(
        t,
        &Spec::new(&format!("{tag}-dev-9"), sid()).of_type("device"),
    )
    .await;
    let cased = put(
        t,
        &Spec::new(&ids[1].to_uppercase(), sid()).of_type("device"),
    )
    .await;
    let (mid_a, mid_r) = count().await;
    assert_eq!((mid_a - before_a, mid_r - before_r), (9, 9));

    let removed = t.delete_for_subjects("device", &ids[..2]).await.unwrap();
    // two ids, two pairs each: 4 access + 4 refresh rows
    assert_eq!(removed, 8);
    let (after_a, after_r) = count().await;
    assert_eq!((mid_a - after_a, mid_r - after_r), (4, 4));
    for rows in &gone[..4] {
        assert!(t.find_access(rows.access.id).await.unwrap().is_none());
        assert!(t.find_refresh(rows.refresh.id).await.unwrap().is_none());
    }
    for rows in &gone[4..] {
        assert!(t.find_access(rows.access.id).await.unwrap().is_some());
    }
    for rows in [&same_id_user, &other_device, &cased] {
        assert!(t.find_access(rows.access.id).await.unwrap().is_some());
        assert!(t.find_refresh(rows.refresh.id).await.unwrap().is_some());
    }
    assert_eq!(t.delete_for_subjects("device", &[]).await.unwrap(), 0);
    assert_eq!(
        t.delete_for_subjects("device", &["nobody".to_owned()])
            .await
            .unwrap(),
        0
    );
}

// ---- memory ---------------------------------------------------------------------------------

#[tokio::test]
async fn memory_revoke_device_revokes_sessions_of_all_subjects_started_on_the_device() {
    revokes_every_subject_started_on_the_device(&memory(), "m1").await;
}

#[tokio::test]
async fn memory_revoke_device_does_not_touch_other_devices_or_same_user_sessions_without_device_id()
{
    leaves_other_devices_and_same_user_sessions_without_device_id(&memory(), "m2").await;
}

#[tokio::test]
async fn memory_revoke_device_matches_the_device_subject_itself() {
    matches_the_device_subject_itself(&memory(), "m3").await;
}

#[tokio::test]
async fn memory_revoke_device_returns_each_revoked_session_id_once() {
    returns_each_session_once(&memory(), "m4").await;
}

#[tokio::test]
async fn memory_revoke_device_compares_ids_exactly() {
    compares_device_ids_exactly(&memory(), "m5").await;
}

#[tokio::test]
async fn memory_delete_for_subjects_removes_nothing_that_is_not_the_subjects() {
    // the memory store has no row counts: check through lookups and a second delete
    let m = memory();
    let mine = put(&m, &Spec::new("d-1", sid()).of_type("device")).await;
    let theirs = put(&m, &Spec::new("d-1", sid())).await;
    assert_eq!(
        m.delete_for_subjects("device", &["d-1".to_owned()])
            .await
            .unwrap(),
        2
    );
    assert!(m.find_access(mine.access.id).await.unwrap().is_none());
    assert!(m.find_refresh(mine.refresh.id).await.unwrap().is_none());
    assert!(m.find_access(theirs.access.id).await.unwrap().is_some());
    // a deleted session cannot be rotated into
    let next = Spec::new("d-1", mine.access.session_id)
        .of_type("device")
        .rows();
    assert!(matches!(
        m.rotate(mine.refresh.id, NOW, next).await.unwrap(),
        RotateOutcome::Missing
    ));
}

/// A store that implements only the required methods.
struct Bare(MemoryTokenStore);

impl TokenStore for Bare {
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

#[tokio::test]
async fn default_trait_bodies_return_store_error_not_ok() {
    let bare = Bare(memory());
    let rows = put(&bare, &Spec::new("1", sid()).device("d")).await;
    assert!(matches!(
        bare.revoke_device("d", NOW).await,
        Err(SpJwtError::Store(_))
    ));
    assert!(matches!(
        bare.delete_for_subjects("user", &["1".to_owned()]).await,
        Err(SpJwtError::Store(_))
    ));
    // and nothing was revoked or deleted behind the error
    assert!(all_live(&bare, &rows).await);
}

// ---- sqlite ---------------------------------------------------------------------------------

async fn sql_count() -> (usize, usize) {
    let db = laravel::db::default_connection().unwrap();
    let mut out = [0usize; 2];
    for (n, table) in ["sp_jwt_access_tokens", "sp_jwt_refresh_tokens"]
        .into_iter()
        .enumerate()
    {
        out[n] = db
            .query(laravel::db::sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table}"
            )))
            .select()
            .await
            .unwrap()
            .len();
    }
    (out[0], out[1])
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_revokes_sessions_of_all_subjects_started_on_the_device(
    app: Application,
) {
    let s = migrated(&app).await;
    revokes_every_subject_started_on_the_device(&s, "s1").await;
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_does_not_touch_other_devices_or_same_user_sessions_without_device_id(
    app: Application,
) {
    let s = migrated(&app).await;
    leaves_other_devices_and_same_user_sessions_without_device_id(&s, "s2").await;
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_matches_the_device_subject_itself(app: Application) {
    let s = migrated(&app).await;
    matches_the_device_subject_itself(&s, "s3").await;
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_returns_each_revoked_session_id_once(app: Application) {
    let s = migrated(&app).await;
    returns_each_session_once(&s, "s4").await;
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_compares_ids_exactly(app: Application) {
    let s = migrated(&app).await;
    compares_device_ids_exactly(&s, "s5").await;
}

#[laravel::test(app = create)]
async fn sqlite_delete_for_subjects_removes_refresh_then_access_rows_of_those_subjects_only(
    app: Application,
) {
    let s = migrated(&app).await;
    delete_removes_refresh_then_access_rows_of_those_subjects_only(&s, "s6", sql_count).await;
}

#[laravel::test(app = create)]
async fn sqlite_revoke_device_handles_more_than_500_sessions(app: Application) {
    let s = migrated(&app).await;
    let mut expected = Vec::new();
    let mut kept = Vec::new();
    for n in 0..1203 {
        let session = sid();
        expected.push(session);
        put(
            &s,
            &Spec::new(&format!("u{}", n % 7), session).device("big"),
        )
        .await;
        if n % 100 == 0 {
            kept.push(put(&s, &Spec::new("u0", sid()).device("small")).await);
        }
    }
    let mut revoked = s.revoke_device("big", NOW).await.unwrap();
    revoked.sort_unstable();
    expected.sort_unstable();
    assert_eq!(revoked, expected);
    for rows in &kept {
        assert!(all_live(&s, rows).await);
    }
    assert!(s.revoke_device("big", NOW).await.unwrap().is_empty());
}

#[laravel::test(app = create)]
async fn sqlite_delete_for_subjects_handles_more_than_500_ids(app: Application) {
    let s = migrated(&app).await;
    let ids: Vec<String> = (0..620).map(|n| format!("bulk-{n}")).collect();
    for id in &ids {
        put(&s, &Spec::new(id, sid()).of_type("device")).await;
    }
    let keep = put(&s, &Spec::new("bulk-keep", sid()).of_type("device")).await;
    assert_eq!(s.delete_for_subjects("device", &ids).await.unwrap(), 1240);
    assert_eq!(sql_count().await, (1, 1));
    assert!(s.find_access(keep.access.id).await.unwrap().is_some());
}

/// A `FOR UPDATE` lock the SQLite database cannot run proves the lock call site is reached
/// (the same technique as the session store).
#[laravel::test(app = create)]
async fn revoke_device_runs_its_row_lock_on_the_locking_dialects_and_none_on_sqlite(
    app: Application,
) {
    let s = migrated(&app).await;
    put(&s, &Spec::new("1", sid()).device("lock-dev")).await;
    for dialect in [Dialect::Postgres, Dialect::Mysql] {
        let forced = SqlTokenStore::new(None).with_dialect_for_tests(dialect);
        assert!(
            forced.revoke_device("lock-dev", NOW).await.is_err(),
            "{dialect:?} must run the FOR UPDATE lock before revoking"
        );
    }
    // the failed transactions changed nothing, and SQLite itself takes no row lock
    assert_eq!(s.revoke_device("lock-dev", NOW).await.unwrap().len(), 1);
}

#[test]
fn rendered_statements_pin_exact_comparison_locks_and_derived_tables() {
    let pg = SqlTokenStore::render_device_sql(Dialect::Postgres);
    assert_eq!(
        pg.lock.as_deref(),
        Some(
            "SELECT id FROM sp_jwt_refresh_tokens WHERE revoked_at IS NULL AND session_id IN (SELECT session_id FROM (SELECT DISTINCT session_id FROM sp_jwt_access_tokens WHERE device_id = $1 OR (user_type = $2 AND user_id = $3)) d) FOR UPDATE"
        )
    );
    assert_eq!(pg.write_lock, None);
    assert!(pg.live.contains("ORDER BY s.session_id"));
    assert!(pg.access.starts_with(
        "UPDATE sp_jwt_access_tokens SET revoked_at = $1, updated_at = $2 WHERE revoked_at IS NULL AND session_id IN (SELECT session_id FROM (SELECT DISTINCT session_id FROM sp_jwt_access_tokens WHERE device_id = $3 OR (user_type = $4 AND user_id = $5)) d)"
    ));

    // MySQL compares text case-insensitively by default: every identifier comparison is BINARY
    let my = SqlTokenStore::render_device_sql(Dialect::Mysql);
    for text in [
        my.lock.as_deref().unwrap(),
        &my.live,
        &my.access,
        &my.refresh,
    ] {
        assert!(
            text.contains("device_id = BINARY ? OR (user_type = BINARY ? AND user_id = BINARY ?)"),
            "{text}"
        );
        assert!(!text.contains('$'));
    }
    assert!(my.lock.as_deref().unwrap().ends_with("FOR UPDATE"));

    let lite = SqlTokenStore::render_device_sql(Dialect::Sqlite);
    assert_eq!(lite.lock, None);
    assert_eq!(
        lite.write_lock.as_deref(),
        Some("UPDATE sp_jwt_access_tokens SET updated_at = updated_at WHERE 1 = 0")
    );

    let delete_my = SqlTokenStore::render_delete_for_subjects(Dialect::Mysql, 2);
    assert_eq!(
        delete_my.refresh,
        "DELETE FROM sp_jwt_refresh_tokens WHERE user_type = BINARY ? AND user_id IN (BINARY ?, BINARY ?)"
    );
    assert_eq!(
        delete_my.access,
        "DELETE FROM sp_jwt_access_tokens WHERE user_type = BINARY ? AND user_id IN (BINARY ?, BINARY ?)"
    );
    let delete_pg = SqlTokenStore::render_delete_for_subjects(Dialect::Postgres, 2);
    assert_eq!(
        delete_pg.refresh,
        "DELETE FROM sp_jwt_refresh_tokens WHERE user_type = $1 AND user_id IN ($2, $3)"
    );
}
