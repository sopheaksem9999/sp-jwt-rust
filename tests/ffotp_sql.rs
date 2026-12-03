//! SPAPI-43 Task 6: the SQL first-factor store against a real, file-backed SQLite database
//! (WAL, busy timeout). File-backed on purpose: `sqlite::memory:` is one database per
//! connection, which cannot show real concurrency.

mod ffotp_common;

use std::cell::RefCell;
use std::sync::Arc;

use ffotp_common::{FfRig, NOW, ffotp_store_contract, id, rig_with_store, row};
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use sp_jwt_rust::modules::first_factor::{FirstFactorOtpStore, SqlFirstFactorOtpStore};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{Dialect, SpJwtError, SpJwtRustServiceProvider};

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("ffotp.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

async fn migrated(app: &Application) -> Arc<SqlFirstFactorOtpStore> {
    app.command("migrate").await.assert_successful();
    Arc::new(SqlFirstFactorOtpStore::new(None))
}

async fn rows(sql: &str) -> Vec<laravel::db::AnyRow> {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap()
}

async fn names(sql: &str) -> Vec<String> {
    rows(sql)
        .await
        .iter()
        .map(|r| r.try_get::<String>("name").unwrap())
        .collect()
}

#[laravel::test(app = create)]
async fn migration_creates_the_table_with_php_columns_and_indexes(app: Application) {
    migrated(&app).await;
    assert_eq!(
        names("PRAGMA table_info(sp_jwt_first_factor_otp_codes)").await,
        [
            "id",
            "channel",
            "destination_hash",
            "destination_masked",
            "purpose",
            "requested_type",
            "code_hash",
            "hash_key_id",
            "attempts",
            "max_attempts",
            "last_sent_at",
            "expires_at",
            "verified_at",
            "created_at",
            "updated_at"
        ]
    );
    let indexes =
        names("SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'sp_jwt_ffotp_%'")
            .await;
    for expected in [
        "sp_jwt_ffotp_channel_index",
        "sp_jwt_ffotp_destination_index",
        "sp_jwt_ffotp_purpose_index",
        "sp_jwt_ffotp_expiry_index",
        "sp_jwt_ffotp_verified_index",
        "sp_jwt_ffotp_active_index",
    ] {
        assert!(indexes.iter().any(|i| i == expected), "{expected}");
    }
}

#[laravel::test(app = create)]
async fn sql_store_satisfies_the_store_contract(app: Application) {
    let store = migrated(&app).await;
    ffotp_store_contract(store.as_ref()).await;
}

#[laravel::test(app = create)]
async fn stored_row_holds_hashes_never_a_code_or_destination(app: Application) {
    let store = migrated(&app).await;
    let r = rig_no_cooldown(store.clone());
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, None)
        .await
        .unwrap();
    let code = r.sender.last_code();
    let all = rows("SELECT * FROM sp_jwt_first_factor_otp_codes").await;
    assert_eq!(all.len(), 1);
    let id = sent.otp_id.to_string();
    let mut dump = String::new();
    for column in [
        "channel",
        "destination_hash",
        "destination_masked",
        "purpose",
        "code_hash",
        "hash_key_id",
    ] {
        dump.push_str(&all[0].try_get::<String>(column).unwrap());
    }
    assert!(!dump.contains(&code));
    assert!(!dump.contains("ann@example.com"));
    assert!(!id.is_empty());
}

fn rig_no_cooldown(store: Arc<SqlFirstFactorOtpStore>) -> FfRig {
    rig_with_store(store, |cfg| cfg.resend_cooldown_seconds = 0)
}

#[laravel::test(app = create)]
async fn broker_request_then_verify_round_trips_through_sql(app: Application) {
    let store = migrated(&app).await;
    let r = rig_no_cooldown(store);
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, None)
        .await
        .unwrap();
    let code = r.sender.last_code();
    let wrong = if code == "000000" { "111111" } else { "000000" };
    assert!(matches!(
        r.broker
            .verify(&sent.otp_id.to_string(), wrong, Some(FfRig::dest()), None)
            .await,
        Err(SpJwtError::Unauthenticated)
    ));
    let verified = r
        .broker
        .verify(&sent.otp_id.to_string(), &code, Some(FfRig::dest()), None)
        .await
        .unwrap();
    assert!(!verified.pair.access_token.expose().is_empty());
    // single use
    assert!(
        r.broker
            .verify(&sent.otp_id.to_string(), &code, Some(FfRig::dest()), None)
            .await
            .is_err()
    );
}

async fn fifty<T: Send + 'static, F, Fut>(f: F) -> Vec<T>
where
    F: Fn(usize) -> Fut,
    Fut: std::future::Future<Output = T> + Send + 'static,
{
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for n in 0..50 {
        let (barrier, fut) = (barrier.clone(), f(n));
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            fut.await
        }));
    }
    let mut out = Vec::new();
    for h in handles {
        out.push(h.await.unwrap());
    }
    out
}

#[laravel::test(app = create)]
async fn reserve_attempt_is_atomic_across_fifty_tasks_exactly_max_succeed(app: Application) {
    let store = migrated(&app).await;
    store
        .insert(row(10, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    let results = fifty(|_| {
        let store = store.clone();
        async move { store.reserve_attempt(id(10), NOW + 1).await.unwrap() }
    })
    .await;
    let mut counts: Vec<u16> = results.into_iter().flatten().collect();
    counts.sort_unstable();
    assert_eq!(counts, [1, 2, 3, 4, 5]);
    assert_eq!(store.find(id(10)).await.unwrap().unwrap().attempts, 5);
}

#[laravel::test(app = create)]
async fn consume_has_a_single_winner_across_fifty_tasks(app: Application) {
    let store = migrated(&app).await;
    store
        .insert(row(10, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    let wins = fifty(|_| {
        let store = store.clone();
        async move { store.consume(id(10), NOW + 1).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 1);
}

#[laravel::test(app = create)]
async fn raise_attempts_never_exceeds_max_or_lowers_and_one_task_wins_each_value(app: Application) {
    let store = migrated(&app).await;
    store
        .insert(row(10, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    assert!(store.raise_attempts(id(10), 3).await.unwrap());
    assert!(!store.raise_attempts(id(10), 2).await.unwrap());
    assert!(!store.raise_attempts(id(10), 3).await.unwrap());
    assert!(store.raise_attempts(id(10), 200).await.unwrap());
    assert_eq!(store.find(id(10)).await.unwrap().unwrap().attempts, 5);
    let wins = fifty(|_| {
        let store = store.clone();
        async move { store.raise_attempts(id(10), 9).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 0);
}

#[laravel::test(app = create)]
async fn concurrent_resends_leave_exactly_one_open_code(app: Application) {
    let store = migrated(&app).await;
    for _ in 0..3 {
        let r = Arc::new(rig_with_store(store.clone(), |cfg| {
            cfg.resend_cooldown_seconds = 0;
            cfg.limits.request_per_destination = 1000;
            cfg.limits.request_per_ip = 1000;
        }));
        let results = fifty(|_| {
            let r = r.clone();
            async move {
                r.broker
                    .request(FfRig::dest(), "login", None, None)
                    .await
                    .is_ok()
            }
        })
        .await;
        assert!(results.iter().any(|ok| *ok));
        let open = rows(
            "SELECT id FROM sp_jwt_first_factor_otp_codes \
             WHERE verified_at IS NULL AND expires_at > '2027-01-15 08:00:00'",
        )
        .await;
        assert_eq!(open.len(), 1, "exactly one open code remains");
        let h = dest_hash_of(&r);
        let latest = store
            .latest_active(&h, "login", NOW)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            latest.id.to_string(),
            open[0].try_get::<String>("id").unwrap()
        );
        laravel::db::default_connection()
            .unwrap()
            .query(laravel::db::sqlx::AssertSqlSafe(
                "DELETE FROM sp_jwt_first_factor_otp_codes".to_owned(),
            ))
            .update()
            .await
            .unwrap();
    }
}

fn dest_hash_of(r: &FfRig) -> String {
    r.dest_hash(&FfRig::dest())
}

fn expected(d: Dialect, text: &str) -> String {
    (1..=7).fold(text.to_owned(), |acc, n| {
        acc.replace(
            &format!("{{{n}}}"),
            &match d {
                Dialect::Postgres => format!("${n}"),
                _ => "?".to_owned(),
            },
        )
    })
}

#[test]
fn race_deciding_statements_are_single_conditional_updates_on_all_dialects() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let sql = SqlFirstFactorOtpStore::render_sql(d);
        assert_eq!(
            sql.reserve_attempt,
            expected(
                d,
                "UPDATE sp_jwt_first_factor_otp_codes SET attempts = attempts + 1, updated_at = {1} \
                 WHERE id = {2} AND verified_at IS NULL AND expires_at > {3} \
                 AND attempts < max_attempts"
            ),
            "{d:?}"
        );
        assert_eq!(
            sql.reserve_siblings,
            expected(
                d,
                "UPDATE sp_jwt_first_factor_otp_codes SET attempts = attempts + 1, updated_at = {1} \
                 WHERE destination_hash = {2} AND purpose = {3} AND id <> {4} \
                 AND verified_at IS NULL AND expires_at > {5} AND attempts < max_attempts"
            ),
            "{d:?}"
        );
        assert_eq!(
            sql.consume,
            expected(
                d,
                "UPDATE sp_jwt_first_factor_otp_codes SET verified_at = {1}, updated_at = {2} \
                 WHERE id = {3} AND verified_at IS NULL AND expires_at > {4}"
            ),
            "{d:?}"
        );
        assert_eq!(
            sql.raise_attempts,
            expected(
                d,
                "UPDATE sp_jwt_first_factor_otp_codes SET \
                 attempts = CASE WHEN {1} < max_attempts THEN {2} ELSE max_attempts END \
                 WHERE id = {3} AND attempts < CASE WHEN {4} < max_attempts THEN {5} ELSE max_attempts END"
            ),
            "{d:?}"
        );
        assert_eq!(
            sql.supersede_one,
            expected(
                d,
                "UPDATE sp_jwt_first_factor_otp_codes SET expires_at = {1}, updated_at = {2} \
                 WHERE id = {3} AND verified_at IS NULL AND expires_at > {4}"
            ),
            "{d:?}"
        );
        assert!(
            sql.latest_active
                .ends_with("ORDER BY created_at DESC, id DESC LIMIT 1")
        );
    }
}

fn live_app(var: &str) -> Application {
    let url = std::env::var(var).unwrap_or_else(|_| panic!("{var} is not set"));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "20")
        .create()
}

fn postgres() -> Application {
    live_app("SP_JWT_TEST_POSTGRES_URL")
}

fn mysql() -> Application {
    live_app("SP_JWT_TEST_MYSQL_URL")
}

async fn live_races(app: Application) {
    app.command("migrate").await.assert_successful();
    let store = Arc::new(SqlFirstFactorOtpStore::new(None));
    let uid = uuid::Uuid::new_v4().as_u128();
    store
        .insert(row(uid, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    let wins = fifty(|_| {
        let store = store.clone();
        async move { store.consume(id(uid), NOW + 1).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 1);
    let uid2 = uid + 1;
    store
        .insert(row(uid2, "b", "login", NOW, NOW + 300))
        .await
        .unwrap();
    let counts = fifty(|_| {
        let store = store.clone();
        async move { store.reserve_attempt(id(uid2), NOW + 1).await.unwrap() }
    })
    .await;
    assert_eq!(counts.into_iter().flatten().count(), 5);
}

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn live_postgres_races(app: Application) {
    live_races(app).await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn live_mysql_races(app: Application) {
    live_races(app).await;
}

#[laravel::test(app = create)]
async fn a_guess_spends_one_budget_across_the_open_codes_of_a_destination(app: Application) {
    let store = migrated(&app).await;
    store
        .insert(row(1, "a", "login", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(2, "a", "login", NOW + 1, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(3, "b", "login", NOW, NOW + 300))
        .await
        .unwrap();
    store
        .insert(row(4, "a", "other", NOW, NOW + 300))
        .await
        .unwrap();
    assert_eq!(
        store.reserve_attempt(id(1), NOW + 2).await.unwrap(),
        Some(1)
    );
    assert_eq!(store.find(id(2)).await.unwrap().unwrap().attempts, 1);
    assert_eq!(store.find(id(3)).await.unwrap().unwrap().attempts, 0);
    assert_eq!(store.find(id(4)).await.unwrap().unwrap().attempts, 0);
    // 50 racing guesses over both codes spend exactly max_attempts (5) in total
    let wins = fifty(|n| {
        let store = store.clone();
        async move {
            store
                .reserve_attempt(id(if n % 2 == 0 { 1 } else { 2 }), NOW + 2)
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(wins.into_iter().flatten().count(), 4);
    assert_eq!(store.find(id(1)).await.unwrap().unwrap().attempts, 5);
    assert_eq!(store.find(id(2)).await.unwrap().unwrap().attempts, 5);
}
