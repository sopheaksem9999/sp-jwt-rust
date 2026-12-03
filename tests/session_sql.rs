//! SPAPI-44 Task 5: the SQL `SessionStore` against a real, file-backed SQLite database.

mod session_common;

use std::cell::RefCell;
use std::sync::Arc;

use laravel::db::sqlx::AssertSqlSafe;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use session_common::*;
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::store::sql::SessionSql;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{Dialect, RotateOutcome, SpJwtRustServiceProvider, SqlTokenStore, TokenStore};
use uuid::Uuid;

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("sessions.db").display()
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

async fn exec(statement: &str) {
    laravel::db::default_connection()
        .unwrap()
        .query(AssertSqlSafe(statement.to_owned()))
        .statement()
        .await
        .unwrap();
}

async fn live_refresh_rows() -> usize {
    laravel::db::default_connection()
        .unwrap()
        .query(AssertSqlSafe(
            "SELECT id FROM sp_jwt_refresh_tokens WHERE revoked_at IS NULL".to_owned(),
        ))
        .select()
        .await
        .unwrap()
        .len()
}

#[laravel::test(app = create)]
async fn all_task_1_scenarios_pass_against_sql_store(app: Application) {
    let s = migrated(&app).await;
    list_one_entry_per_session_sorted(&s, &s, "q1").await;
    revoked_or_expired_not_listed_idle_listed(&s, &s, "q2").await;
    list_never_other_subject_or_type(&s, &s, "q3").await;
    list_capped_keeps_newest(&s, &s, "q4").await;
    revoke_owned_revokes_both_row_kinds(&s, &s, "q5").await;
    revoke_owned_foreign_changes_nothing(&s, &s, "q6").await;
    revoke_owned_same_id_other_type_is_isolated(&s, &s, "q7").await;
    revoke_device_returns_ids_and_honours_except(&s, &s, "q8").await;
    history_sees_revoked_and_expired_rows_for_that_subject_only(&s, &s, "q9").await;
    ip_ua_requires_both_and_none_matches_none_only(&s, &s, "q10").await;
}

const FAIL_REFRESH_UPDATE: &str = "CREATE TRIGGER fail_refresh_update BEFORE UPDATE ON sp_jwt_refresh_tokens \
     BEGIN SELECT RAISE(ABORT, 'injected failure'); END";

#[laravel::test(app = create)]
async fn revoke_owned_session_runs_in_one_transaction_and_rolls_back_on_failure(app: Application) {
    let s = migrated(&app).await;
    let session = sid();
    let rows = put(&s, &Spec::new("u", session)).await;
    exec(FAIL_REFRESH_UPDATE).await;
    // the access row is updated first, then the refresh update fails: nothing may stick
    let err = s
        .revoke_owned_session("user", "u", session, NOW)
        .await
        .unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(
        !text.contains("injected") && !text.contains("sp_jwt_"),
        "{text}"
    );
    assert!(
        live_access(&s, &rows).await,
        "the access update was rolled back"
    );
    assert!(live_refresh(&s, &rows).await);
    exec("DROP TRIGGER fail_refresh_update").await;
    assert_eq!(
        s.revoke_owned_session("user", "u", session, NOW)
            .await
            .unwrap(),
        2
    );
}

#[laravel::test(app = create)]
async fn revoke_device_sessions_rolls_back_on_failure(app: Application) {
    let s = migrated(&app).await;
    let rows = put(&s, &Spec::new("u", sid()).device("phone")).await;
    exec(FAIL_REFRESH_UPDATE).await;
    assert!(
        s.revoke_device_sessions("user", "u", "phone", None, NOW)
            .await
            .is_err()
    );
    assert!(live_access(&s, &rows).await && live_refresh(&s, &rows).await);
    exec("DROP TRIGGER fail_refresh_update").await;
    assert_eq!(
        s.revoke_device_sessions("user", "u", "phone", None, NOW)
            .await
            .unwrap()
            .len(),
        1
    );
}

#[laravel::test(app = create)]
async fn queries_use_existing_indexes(app: Application) {
    let s = migrated(&app).await;
    let _ = &s;
    let conn = laravel::db::default_connection().unwrap();
    let plan = |text: String, binds: usize| {
        let conn = conn.clone();
        async move {
            let mut q = conn.query(AssertSqlSafe(format!("EXPLAIN QUERY PLAN {text}")));
            for _ in 0..binds {
                q = q.bind("x");
            }
            let rows = q.select().await.unwrap();
            rows.iter()
                .map(|r| r.try_get::<String>("detail").unwrap())
                .collect::<Vec<_>>()
                .join(" | ")
        }
    };
    let sql = SessionSql::render(Dialect::Sqlite, true);
    let known = [
        "sp_jwt_access_tokens_user_index",
        "sp_jwt_access_tokens_device_index",
        "sp_jwt_access_tokens_session_index",
        "sp_jwt_refresh_tokens_user_index",
        "sp_jwt_refresh_tokens_session_index",
        "sp_jwt_refresh_tokens_access_index",
    ];
    for (name, text, binds) in [
        ("list", sql.list.clone(), 5),
        ("owned_access", sql.owned_access.clone(), 5),
        ("owned_refresh", sql.owned_refresh.clone(), 5),
        ("device_live", sql.device_live.clone(), 4),
        ("device_access", sql.device_access.clone(), 8),
        ("device_refresh", sql.device_refresh.clone(), 8),
        ("device_known", sql.device_known.clone(), 3),
        ("login_history", sql.login_history.clone(), 2),
        ("ip_ua", SessionSql::ip_ua(Dialect::Sqlite, true, true), 4),
    ] {
        let details = plan(text, binds).await;
        assert!(
            known.iter().any(|index| details.contains(index)),
            "{name} uses none of the existing indexes: {details}"
        );
    }
    // the list is driven by the subject index of the refresh table, never a full scan of it
    let list = plan(sql.list, 5).await;
    assert!(list.contains("sp_jwt_refresh_tokens_user_index"), "{list}");
    assert!(!list.contains("SCAN r"), "{list}");
}

#[laravel::test(app = create)]
async fn statements_bind_every_value_and_hostile_ids_touch_only_their_subject(app: Application) {
    let s = migrated(&app).await;
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        for except in [false, true] {
            let sql = SessionSql::render(d, except);
            for text in [
                &sql.list,
                &sql.owned_access,
                &sql.device_live,
                &sql.device_access,
                &sql.device_known,
            ] {
                assert!(
                    !text.contains('\'') && !text.contains('"') && !text.contains(';'),
                    "{text}"
                );
            }
        }
    }
    let evil_device = "x' OR 1=1 --";
    let evil_user = "1'); DROP TABLE sp_jwt_access_tokens; --";
    let session = sid();
    let mine = put(
        &s,
        &Spec::new(evil_user, session)
            .device(evil_device)
            .ip("1' OR '1'='1")
            .ua("UA'; --"),
    )
    .await;
    let other = put(&s, &Spec::new("2", sid()).device("phone")).await;
    assert!(
        s.device_known("user", evil_user, evil_device)
            .await
            .unwrap()
    );
    assert!(!s.device_known("user", "2", evil_device).await.unwrap());
    assert!(
        !s.device_known("user", evil_user, "x' OR 1=1 --y")
            .await
            .unwrap()
    );
    assert!(
        s.ip_ua_known("user", evil_user, Some("1' OR '1'='1"), Some("UA'; --"))
            .await
            .unwrap()
    );
    assert!(
        !s.ip_ua_known("user", "2", Some("1' OR '1'='1"), Some("UA'; --"))
            .await
            .unwrap()
    );
    assert!(
        s.revoke_device_sessions("user", "2", evil_device, None, NOW)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(live_access(&s, &mine).await && live_access(&s, &other).await);
    assert_eq!(
        s.revoke_device_sessions("user", evil_user, evil_device, None, NOW)
            .await
            .unwrap(),
        vec![session]
    );
    assert!(!live_access(&s, &mine).await && live_access(&s, &other).await);
    assert_eq!(
        s.active_sessions("user", "2", NOW, 10).await.unwrap().len(),
        1
    );
}

#[laravel::test(app = create)]
async fn the_limit_is_applied_in_sql_and_a_huge_limit_does_not_overflow(app: Application) {
    let s = migrated(&app).await;
    for _ in 0..4 {
        put(&s, &Spec::new("u", sid())).await;
    }
    assert_eq!(
        s.active_sessions("user", "u", NOW, 2).await.unwrap().len(),
        2
    );
    assert_eq!(
        s.active_sessions("user", "u", NOW, usize::MAX)
            .await
            .unwrap()
            .len(),
        4
    );
}

#[laravel::test(app = create)]
async fn fifty_concurrent_revokes_and_rotations_never_leave_a_usable_refresh_in_a_revoked_session(
    app: Application,
) {
    let s = Arc::new(migrated(&app).await);
    let session = sid();
    let first = put(&*s, &Spec::new("u", session)).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for n in 0..50i64 {
        let (s, barrier, old) = (s.clone(), barrier.clone(), first.refresh.id);
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            if n % 2 == 0 {
                let next = Spec::new("u", session).created(NOW + n).rows();
                matches!(
                    s.rotate(old, NOW + 5, next).await,
                    Ok(RotateOutcome::Rotated { .. })
                )
                .then_some(0u64)
            } else if n % 4 == 1 {
                Some(
                    s.revoke_owned_session("user", "u", session, NOW + 10)
                        .await
                        .unwrap(),
                )
            } else {
                s.revoke_device_sessions("user", "u", "none", None, NOW + 10)
                    .await
                    .unwrap();
                Some(
                    s.revoke_owned_session("user", "u", session, NOW + 10)
                        .await
                        .unwrap(),
                )
            }
        }));
    }
    for handle in handles {
        let _ = handle.await.unwrap();
    }
    // every revoke ran: whichever rotation won, the session has nothing usable left
    assert_eq!(
        live_refresh_rows().await,
        0,
        "a usable refresh token survived the revokes"
    );
    assert!(
        s.active_sessions("user", "u", NOW, 10)
            .await
            .unwrap()
            .is_empty()
    );
    let _ = Uuid::nil();
}

#[laravel::test(app = create)]
async fn fifty_concurrent_revokes_of_one_session_one_positive_result(app: Application) {
    let s = Arc::new(migrated(&app).await);
    let session = sid();
    let rows = put(&*s, &Spec::new("u", session)).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (s, barrier) = (s.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            s.revoke_owned_session("user", "u", session, NOW)
                .await
                .unwrap()
        }));
    }
    let mut results = Vec::new();
    for handle in handles {
        results.push(handle.await.unwrap());
    }
    assert_eq!(results.iter().filter(|n| **n > 0).count(), 1);
    assert_eq!(results.iter().sum::<u64>(), 2);
    assert!(!live_access(&*s, &rows).await && !live_refresh(&*s, &rows).await);
}

/// SQLite rejects `FOR UPDATE`, so forcing the MySQL / PostgreSQL rendering onto this database
/// proves that every revoke runs its row lock (a test that cannot reach the live databases).
#[laravel::test(app = create)]
async fn every_revoke_runs_its_row_lock_on_the_locking_dialects_and_none_on_sqlite(
    app: Application,
) {
    let plain = migrated(&app).await;
    let user = format!("lock{}", Uuid::new_v4().simple());
    for dialect in [Dialect::Mysql, Dialect::Postgres] {
        let s = SqlTokenStore::new(None).with_dialect_for_tests(dialect);
        let session = sid();
        put(&plain, &Spec::new(&user, session).device("d")).await;
        let failed = |what: &str, r: Result<(), sp_jwt_rust::SpJwtError>| {
            assert!(r.is_err(), "{dialect:?} {what} did not run its row lock");
        };
        failed(
            "revoke_owned_session",
            s.revoke_owned_session("user", &user, session, NOW)
                .await
                .map(|_| ()),
        );
        failed(
            "revoke_device_sessions",
            s.revoke_device_sessions("user", &user, "d", None, NOW)
                .await
                .map(|_| ()),
        );
        failed(
            "revoke_session",
            s.revoke_session(session, NOW).await.map(|_| ()),
        );
        failed(
            "revoke_subject",
            s.revoke_subject("user", &user, None, NOW).await.map(|_| ()),
        );
        failed(
            "revoke_subject (except)",
            s.revoke_subject("user", &user, Some(sid()), NOW)
                .await
                .map(|_| ()),
        );
        assert_eq!(
            live_refresh_rows().await,
            1,
            "a failed lock changes nothing"
        );
        // The same calls on the SQLite rendering succeed and revoke.
        let lite = SqlTokenStore::new(None).with_dialect_for_tests(Dialect::Sqlite);
        lite.revoke_subject("user", &user, None, NOW).await.unwrap();
        assert_eq!(live_refresh_rows().await, 0);
    }
}
