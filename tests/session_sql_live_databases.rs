//! SPAPI-44 Task 5: the session store against live PostgreSQL / MySQL. Ignored by default; set
//! `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` (a throwaway database the test may create
//! tables in) and run `cargo test --all-features --test session_sql_live_databases -- --ignored --test-threads=1`. The URLs are never printed.

mod session_common;

use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use session_common::*;
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{RotateOutcome, SpJwtRustServiceProvider, SqlTokenStore, TokenStore};

fn app_for(var: &str) -> Application {
    let url = std::env::var(var).unwrap_or_else(|_| panic!("{var} is not set"));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "20")
        .create()
}

fn postgres() -> Application {
    app_for("SP_JWT_TEST_POSTGRES_URL")
}

fn mysql() -> Application {
    app_for("SP_JWT_TEST_MYSQL_URL")
}

/// A tag unique to this run (the throwaway database keeps its rows).
fn tag() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_owned()
}

async fn scenarios() {
    let s = SqlTokenStore::new(None);
    let t = tag();
    list_one_entry_per_session_sorted(&s, &s, &format!("{t}a")).await;
    revoked_or_expired_not_listed_idle_listed(&s, &s, &format!("{t}b")).await;
    list_never_other_subject_or_type(&s, &s, &format!("{t}c")).await;
    list_capped_keeps_newest(&s, &s, &format!("{t}d")).await;
    revoke_owned_revokes_both_row_kinds(&s, &s, &format!("{t}e")).await;
    revoke_owned_foreign_changes_nothing(&s, &s, &format!("{t}f")).await;
    revoke_owned_same_id_other_type_is_isolated(&s, &s, &format!("{t}g")).await;
    revoke_device_returns_ids_and_honours_except(&s, &s, &format!("{t}h")).await;
    history_sees_revoked_and_expired_rows_for_that_subject_only(&s, &s, &format!("{t}i")).await;
    ip_ua_requires_both_and_none_matches_none_only(&s, &s, &format!("{t}j")).await;
}

async fn live_rows(user: &str) -> usize {
    let mut live = 0;
    for table in ["sp_jwt_access_tokens", "sp_jwt_refresh_tokens"] {
        live += laravel::db::default_connection()
            .unwrap()
            .query(laravel::db::sqlx::AssertSqlSafe(format!(
                "SELECT id FROM {table} WHERE user_id = '{user}' AND revoked_at IS NULL"
            )))
            .select()
            .await
            .unwrap()
            .len();
    }
    live
}

/// Rotations of one refresh token race revokes of its session (by session, by device, by
/// subject and by `revoke_session`): whatever interleaving wins, no live access or refresh row
/// may be left once every revoke returned. `jitter` staggers the revokes by up to 4 ms so they
/// land inside the rotation as well as before and after it.
async fn revoke_rotation_race(jitter: bool, iterations: usize) {
    let s = Arc::new(SqlTokenStore::new(None));
    let user = format!("race{}", tag());
    for _ in 0..iterations {
        let session = sid();
        let first = put(&*s, &Spec::new(&user, session).device("race-device")).await;
        let barrier = Arc::new(tokio::sync::Barrier::new(8));
        let mut handles = Vec::new();
        for n in 0..8i64 {
            let (s, barrier, old, user) =
                (s.clone(), barrier.clone(), first.refresh.id, user.clone());
            handles.push(laravel::task::spawn(async move {
                barrier.wait().await;
                if n % 2 == 0 {
                    if jitter {
                        let pause = uuid::Uuid::new_v4().as_u128() % 3000;
                        tokio::time::sleep(std::time::Duration::from_micros(pause as u64)).await;
                    }
                    let next = Spec::new(&user, session)
                        .device("race-device")
                        .created(NOW + n)
                        .rows();
                    let _ = s.rotate(old, NOW + 5, next).await;
                    return;
                }
                if jitter {
                    let pause = uuid::Uuid::new_v4().as_u128() % 4500;
                    tokio::time::sleep(std::time::Duration::from_micros(pause as u64)).await;
                }
                match n {
                    1 => {
                        s.revoke_owned_session("user", &user, session, NOW + 10)
                            .await
                            .unwrap();
                    }
                    3 => {
                        s.revoke_device_sessions("user", &user, "race-device", None, NOW + 10)
                            .await
                            .unwrap();
                    }
                    5 => {
                        s.revoke_subject("user", &user, None, NOW + 10)
                            .await
                            .unwrap();
                    }
                    _ => {
                        s.revoke_session(session, NOW + 10).await.unwrap();
                    }
                }
            }));
        }
        for handle in handles {
            handle.await.unwrap();
        }
        // Every revoke ran after (or inside) at most one rotation: a rotation that lost the
        // race to a revoke fails, one that won is waited for. Nothing may stay usable.
        assert_eq!(live_rows(&user).await, 0, "a live row survived the revokes");
        let _ = RotateOutcome::Missing;
    }
}

#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
#[laravel::test(app = postgres)]
async fn postgres_session_store_scenarios(app: Application) {
    app.command("migrate").await.assert_successful();
    scenarios().await;
}

#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
#[laravel::test(app = postgres)]
async fn postgres_revokes_and_rotations_race_without_resurrecting_a_session(app: Application) {
    app.command("migrate").await.assert_successful();
    revoke_rotation_race(true, 300).await;
    revoke_rotation_race(false, 300).await;
}

#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
#[laravel::test(app = mysql)]
async fn mysql_session_store_scenarios(app: Application) {
    CASE_INSENSITIVE_TEXT.store(true, std::sync::atomic::Ordering::SeqCst);
    app.command("migrate").await.assert_successful();
    scenarios().await;
}

#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
#[laravel::test(app = mysql)]
async fn mysql_revokes_and_rotations_race_without_resurrecting_a_session(app: Application) {
    app.command("migrate").await.assert_successful();
    revoke_rotation_race(true, 300).await;
    revoke_rotation_race(false, 300).await;
}
