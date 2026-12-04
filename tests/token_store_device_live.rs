//! SPAPI-46: device-wide revocation and the SQL device store against live PostgreSQL / MySQL.
//! Ignored by default; set `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` (a throwaway
//! database the test may create tables in) and run
//! `cargo test --all-features --test token_store_device_live -- --ignored --test-threads=1`.
//! The URLs are never printed.

mod device_common;
mod session_common;

use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use session_common::*;
use sp_jwt_rust::modules::devices::{DeviceStore, SqlDeviceStore};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{SpJwtRustServiceProvider, SqlTokenStore, TokenStore};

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

fn tag() -> String {
    uuid::Uuid::new_v4().simple().to_string()[..12].to_owned()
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

/// Rotations of several sessions race one device-wide revoke: whatever interleaving wins, no
/// live access or refresh row of the device may be left once the revoke returned.
async fn revoke_device_rotation_race(jitter: bool, iterations: usize) {
    revoke_device_rotation_race_with(jitter, false, iterations).await;
}

/// `spin`: stagger each racer by a random number of scheduler yields instead of sleeps, which
/// lands the revoke between individual statements of a rotation.
async fn revoke_device_rotation_race_with(jitter: bool, spin: bool, iterations: usize) {
    let s = Arc::new(SqlTokenStore::new(None));
    for _ in 0..iterations {
        let device = format!("dev-{}", tag());
        let users: Vec<String> = (0..3).map(|n| format!("race{n}{}", tag())).collect();
        let mut firsts = Vec::new();
        for user in &users {
            let session = sid();
            let first = put(&*s, &Spec::new(user, session).device(&device)).await;
            firsts.push((user.clone(), session, first.refresh.id));
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(firsts.len() * 2 + 1));
        let mut handles = Vec::new();
        for (n, (user, session, old)) in firsts.iter().cloned().enumerate() {
            for k in 0..2i64 {
                let (s, barrier, device, user) =
                    (s.clone(), barrier.clone(), device.clone(), user.clone());
                handles.push(laravel::task::spawn(async move {
                    barrier.wait().await;
                    if spin {
                        for _ in 0..(uuid::Uuid::new_v4().as_u128() % 40) {
                            tokio::task::yield_now().await;
                        }
                    }
                    if jitter {
                        let pause = uuid::Uuid::new_v4().as_u128() % 3000;
                        tokio::time::sleep(std::time::Duration::from_micros(pause as u64)).await;
                    }
                    let next = Spec::new(&user, session)
                        .device(&device)
                        .created(NOW + n as i64 + k)
                        .rows();
                    let _ = s.rotate(old, NOW + 5, next).await;
                }));
            }
        }
        let revoker = {
            let (s, barrier, device) = (s.clone(), barrier.clone(), device.clone());
            laravel::task::spawn(async move {
                barrier.wait().await;
                if spin {
                    for _ in 0..(uuid::Uuid::new_v4().as_u128() % 40) {
                        tokio::task::yield_now().await;
                    }
                }
                if jitter {
                    let pause = uuid::Uuid::new_v4().as_u128() % 4500;
                    tokio::time::sleep(std::time::Duration::from_micros(pause as u64)).await;
                }
                // a revoke that lost a deadlock more often than the store retries is itself
                // retryable (`DeviceService::revoke` finishes the sweep on a retry)
                let mut attempt = 0;
                while let Err(error) = s.revoke_device(&device, NOW + 10).await {
                    attempt += 1;
                    assert!(attempt < 20, "revoke kept failing: {error}");
                }
            })
        };
        for handle in handles {
            handle.await.unwrap();
        }
        revoker.await.unwrap();
        for user in &users {
            assert_eq!(
                live_rows(user).await,
                0,
                "a live row survived the device revoke"
            );
        }
    }
}

/// The SQL device store: exact-case identifiers, links, and revoke contention.
async fn device_store_scenarios() {
    let store = Arc::new(SqlDeviceStore::new(None));
    let t = tag();
    let n = uuid::Uuid::new_v4().as_u128() >> 8;
    let d = device_common::device(n);
    store.insert(d.clone()).await.unwrap();
    // links are exact: `Abc` and `abc` are different users even on a case-insensitive collation
    let (upper, lower) = (format!("U{t}"), format!("u{t}"));
    store.upsert_link(&d.id, "user", &upper, NOW).await.unwrap();
    assert_eq!(
        store.devices_for_user("user", &upper).await.unwrap().len(),
        1
    );
    assert!(
        store
            .devices_for_user("user", &lower)
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .devices_for_user("User", &upper)
            .await
            .unwrap()
            .is_empty()
    );
    // (a case-insensitive unique index, MySQL's default, refuses a second link that differs only
    // by case: the insert fails and nothing is conflated; the lookups above stayed exact)
    let other = format!("other{t}");
    store.upsert_link(&d.id, "user", &other, NOW).await.unwrap();
    assert_eq!(
        store
            .revoke_links(&d.id, Some(("user", &upper)), NOW + 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .devices_for_user("user", &upper)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        store.devices_for_user("user", &other).await.unwrap().len(),
        1
    );
    assert_eq!(
        store
            .revoke_links(&d.id, Some(("user", &lower)), NOW + 2)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .revoke_links(&d.id, Some(("user", &upper)), NOW + 2)
            .await
            .unwrap(),
        0
    );

    // revoke contention: many links race one revoke; afterwards nobody lists the device
    let e = device_common::device(n + 1);
    store.insert(e.clone()).await.unwrap();
    let mut handles = Vec::new();
    for k in 0..16 {
        let (store, id, user) = (store.clone(), e.id.clone(), format!("r{k}{t}"));
        handles.push(laravel::task::spawn(async move {
            let _ = store.upsert_link(&id, "user", &user, NOW).await;
        }));
    }
    let revoker = {
        let (store, id) = (store.clone(), e.id.clone());
        laravel::task::spawn(async move {
            assert!(store.revoke(&id, NOW + 3).await.unwrap());
            store.revoke_links(&id, None, NOW + 3).await.unwrap();
        })
    };
    for h in handles {
        h.await.unwrap();
    }
    revoker.await.unwrap();
    for k in 0..16 {
        assert!(
            store
                .devices_for_user("user", &format!("r{k}{t}"))
                .await
                .unwrap()
                .is_empty()
        );
    }
    // a second revoke is not a state change
    assert!(!store.revoke(&e.id, NOW + 4).await.unwrap());
    store.delete(&[d.id, e.id]).await.unwrap();
}

async fn delete_for_subjects_is_exact() {
    let s = SqlTokenStore::new(None);
    let t = tag();
    let (upper, lower) = (format!("D{t}"), format!("d{t}"));
    for user in [&upper, &lower] {
        put(&s, &Spec::new(user, sid())).await;
    }
    let deleted = s
        .delete_for_subjects("user", std::slice::from_ref(&upper))
        .await
        .unwrap();
    assert!(deleted > 0);
    assert_eq!(
        live_rows(&lower).await,
        2,
        "the other-case subject keeps its rows"
    );
}

macro_rules! live {
    ($name:ident, $app:ident, $flag:expr) => {
        #[ignore = "needs a live database URL"]
        #[laravel::test(app = $app)]
        async fn $name(app: Application) {
            if $flag {
                CASE_INSENSITIVE_TEXT.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            app.command("migrate").await.assert_successful();
            device_store_scenarios().await;
            delete_for_subjects_is_exact().await;
        }
    };
}

live!(postgres_device_store_scenarios, postgres, false);
live!(mysql_device_store_scenarios, mysql, true);

#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
#[laravel::test(app = postgres)]
async fn postgres_device_revoke_and_rotations_race_without_resurrecting_a_session(
    app: Application,
) {
    app.command("migrate").await.assert_successful();
    revoke_device_rotation_race(true, 200).await;
    revoke_device_rotation_race(false, 200).await;
}

#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
#[laravel::test(app = mysql)]
async fn mysql_device_revoke_and_rotations_race_without_resurrecting_a_session(app: Application) {
    app.command("migrate").await.assert_successful();
    revoke_device_rotation_race(true, 200).await;
    revoke_device_rotation_race(false, 200).await;
}

/// The race under READ COMMITTED, where InnoDB takes no gap locks and the explicit
/// `SELECT ... FOR UPDATE` is what keeps a rotation from outliving a revoke. Start the server
/// (or `SET GLOBAL transaction_isolation = 'READ-COMMITTED'` before the pool opens its
/// connections) so every connection is READ COMMITTED; the test refuses to run otherwise.
/// PostgreSQL's default is already READ COMMITTED, so its race test above covers it.
#[ignore = "needs SP_JWT_TEST_MYSQL_URL on a READ COMMITTED server"]
#[laravel::test(app = mysql)]
async fn mysql_device_revoke_race_under_read_committed(app: Application) {
    app.command("migrate").await.assert_successful();
    let rows = laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(
            "SELECT @@transaction_isolation AS level".to_owned(),
        ))
        .select()
        .await
        .unwrap();
    let level = format!("{:?}", rows.first().expect("one row"));
    assert!(
        level.contains("READ-COMMITTED"),
        "connections are not READ COMMITTED: {level}"
    );
    revoke_device_rotation_race(true, 400).await;
    revoke_device_rotation_race(false, 400).await;
    revoke_device_rotation_race_with(false, true, 800).await;
}
