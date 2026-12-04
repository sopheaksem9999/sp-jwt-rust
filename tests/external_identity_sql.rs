//! SPAPI-48 Task 2: `SqlExternalIdentityStore` and its migration. SQLite offline (file-backed,
//! WAL), the rendered PostgreSQL / MySQL statements, and ignored live PostgreSQL / MySQL runs
//! (`SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL`, a throwaway database; run with
//! `-- --ignored --test-threads=1`; the URLs are never printed).

mod external_common;

use std::cell::RefCell;
use std::sync::Arc;

use external_common::*;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::modules::external::{
    ExternalIdentityStore, LinkMode, SqlExternalIdentityStore, UpsertOutcome,
};
use sp_jwt_rust::testing::{TestSubject, test_builder};
use sp_jwt_rust::{Dialect, SpJwtError, SpJwtRustServiceProvider};

const TABLE: &str = "sp_jwt_external_identities";

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn sqlite_app() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("external.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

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

async fn migrated(app: &Application) {
    app.command("migrate").await.assert_successful();
}

async fn exec(sql: &str) -> u64 {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .update()
        .await
        .unwrap()
}

async fn count(filter: &str) -> i64 {
    let rows = laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS n FROM {TABLE} WHERE {filter}"
        )))
        .select()
        .await
        .unwrap();
    rows[0].try_get::<i64>("n").unwrap()
}

async fn raw_text(column: &str, provider: &str, subject: &str) -> Option<String> {
    let conn = laravel::db::default_connection().unwrap();
    // `CAST(.. AS CHAR)` is char(1) on PostgreSQL and `AS TEXT` does not exist on MySQL
    let text = if matches!(
        conn.driver(),
        laravel::db::Driver::MySql | laravel::db::Driver::MariaDb
    ) {
        "CHAR"
    } else {
        "TEXT"
    };
    let rows = conn
        .query(laravel::db::sqlx::AssertSqlSafe(format!(
            "SELECT CAST({column} AS {text}) AS c FROM {TABLE} WHERE provider = '{provider}' AND provider_user_id = '{subject}'"
        )))
        .select()
        .await
        .unwrap();
    rows.first()
        .and_then(|r| r.try_get::<Option<String>>("c").unwrap())
}

fn store() -> Arc<dyn ExternalIdentityStore> {
    Arc::new(SqlExternalIdentityStore::new(None))
}

// ---- migration --------------------------------------------------------------------------

#[laravel::test(app = sqlite_app)]
async fn sqlite_migration_creates_table_with_unique_constraint_and_indexes(app: Application) {
    migrated(&app).await;
    let db = laravel::db::default_connection().unwrap();
    assert!(db.schema().has_table(TABLE).await.unwrap());
    for index in [
        "sp_jwt_external_identities_email_index",
        "sp_jwt_external_identities_resolved_index",
        "sp_jwt_external_identities_provider_unique",
        "sp_jwt_external_identities_user_index",
    ] {
        assert!(
            db.schema().has_index(TABLE, index).await.unwrap(),
            "{index}"
        );
    }
    for column in [
        "id",
        "provider",
        "provider_user_id",
        "user_type",
        "user_id",
        "email",
        "email_verified",
        "name",
        "avatar",
        "raw_profile",
        "provider_tokens",
        "last_resolved_at",
        "created_at",
        "updated_at",
    ] {
        assert!(
            db.schema().has_column(TABLE, column).await.unwrap(),
            "{column}"
        );
    }
    // the unique key is real: a second row with the same pair is refused by the database
    let insert = |id: &str| {
        format!(
            "INSERT INTO {TABLE} (id, provider, provider_user_id, email_verified, created_at, updated_at) \
             VALUES ('{id}', 'g', 's', 0, '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
        )
    };
    exec(&insert("00000000-0000-0000-0000-000000000001")).await;
    let dup = laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(insert(
            "00000000-0000-0000-0000-000000000002",
        )))
        .update()
        .await;
    assert!(
        dup.is_err(),
        "duplicate (provider, provider_user_id) must be refused"
    );
}

fn php_style_app() -> Application {
    sqlite_app()
}

/// A database the PHP package migrated already has the table (and rows): the Rust migration must
/// neither fail nor touch it.
#[laravel::test(app = php_style_app)]
async fn migration_is_safe_on_a_php_migrated_database_and_idempotent(app: Application) {
    exec(&format!(
        "CREATE TABLE {TABLE} (id varchar(36) NOT NULL PRIMARY KEY, provider varchar(80) NOT NULL, \
         provider_user_id varchar(191) NOT NULL, user_type varchar(255), user_id varchar(255), \
         email varchar(255), email_verified tinyint(1) NOT NULL DEFAULT 0, name varchar(255), \
         avatar text, raw_profile text, provider_tokens text, last_resolved_at datetime, \
         created_at datetime, updated_at datetime, php_marker varchar(10) DEFAULT 'php')"
    ))
    .await;
    exec(&format!(
        "INSERT INTO {TABLE} (id, provider, provider_user_id) VALUES ('11111111-1111-1111-1111-111111111111', 'google', 'kept')"
    ))
    .await;
    migrated(&app).await;
    migrated(&app).await;
    assert_eq!(
        count("provider_user_id = 'kept' AND php_marker = 'php'").await,
        1
    );
    let db = laravel::db::default_connection().unwrap();
    assert!(
        !db.schema()
            .has_index(TABLE, "sp_jwt_external_identities_provider_unique")
            .await
            .unwrap(),
        "an existing table is left exactly as it was"
    );
}

// ---- store ------------------------------------------------------------------------------

#[laravel::test(app = sqlite_app)]
async fn sqlite_store_passes_the_shared_store_suite(app: Application) {
    migrated(&app).await;
    run_store_suite(store()).await;
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_concurrent_upserts_of_one_pair_leave_one_row(app: Application) {
    migrated(&app).await;
    suite_fifty_concurrent_upserts_make_one_row(store()).await;
    assert_eq!(
        count("provider = 'race' AND provider_user_id = 'same'").await,
        1
    );
    suite_fifty_competing_users_one_wins(store()).await;
    assert_eq!(count("provider = 'takeover'").await, 1);
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_conflicting_link_returns_forbidden_and_does_not_modify_the_row(app: Application) {
    migrated(&app).await;
    let s = store();
    s.upsert(
        record("github", "g-9"),
        LinkMode::LinkTo("user".into(), "A".into()),
    )
    .await
    .unwrap();
    let snapshot = async || {
        let rows = laravel::db::default_connection()
            .unwrap()
            .query(laravel::db::sqlx::AssertSqlSafe(format!(
                "SELECT * FROM {TABLE} WHERE provider = 'github'"
            )))
            .select()
            .await
            .unwrap();
        let r = &rows[0];
        (
            r.try_get::<Option<String>>("email").unwrap(),
            r.try_get::<Option<String>>("user_id").unwrap(),
            r.try_get::<Option<String>>("user_type").unwrap(),
            r.try_get::<Option<String>>("updated_at").unwrap(),
            r.try_get::<Option<String>>("last_resolved_at").unwrap(),
            r.try_get::<Option<String>>("provider_tokens").unwrap(),
            r.try_get::<Option<String>>("name").unwrap(),
        )
    };
    let before = snapshot().await;
    let mut hostile = record("github", "g-9");
    hostile.email = Some("attacker@example.com".into());
    hostile.name = Some("Mallory".into());
    hostile.last_resolved_at = Some(NOW + 99_999);
    hostile.set_stored_provider_tokens(Some(json!({"access_token": "evil"})));
    let out = s
        .upsert(hostile, LinkMode::LinkTo("user".into(), "B".into()))
        .await
        .unwrap();
    assert!(matches!(out, UpsertOutcome::ForbiddenAlreadyLinked));
    assert_eq!(
        snapshot().await,
        before,
        "the database row is untouched, timestamps included"
    );
}

#[laravel::test(app = sqlite_app)]
async fn raw_column_never_contains_plaintext_tokens_when_encryption_is_on(app: Application) {
    migrated(&app).await;
    let r = rig_with(&cfg(true, true), store(), Some(aes_gcm_cipher()));
    r.service
        .store(identity("github", "gh-raw"), Some(&TestSubject::new("1")))
        .await
        .unwrap();
    let raw = raw_text("provider_tokens", "github", "gh-raw")
        .await
        .unwrap();
    let parsed: Value = serde_json::from_str(&raw).unwrap();
    assert_eq!(parsed.as_object().unwrap().len(), 1);
    assert!(parsed["enc"].as_str().is_some_and(|s| !s.is_empty()));
    assert!(
        !raw.contains("provider-secret") && !raw.contains("access_token"),
        "{raw}"
    );
    // the record reads back through the cipher
    let found = r.service.find("github", "gh-raw").await.unwrap().unwrap();
    assert_eq!(
        found.provider_tokens(&*aes_gcm_cipher()).unwrap().unwrap()["access_token"],
        "provider-secret"
    );
    // encryption off: plaintext object; a legacy plaintext row is rewritten encrypted
    let off = rig_with(&cfg(true, false), store(), None);
    off.service
        .store(identity("github", "gh-plain"), None)
        .await
        .unwrap();
    let plain = raw_text("provider_tokens", "github", "gh-plain")
        .await
        .unwrap();
    assert!(plain.contains("provider-secret"));
    let upgraded = rig_with(&cfg(true, true), store(), Some(aes_gcm_cipher()));
    upgraded
        .service
        .store(identity("github", "gh-plain"), None)
        .await
        .unwrap();
    let now_raw = raw_text("provider_tokens", "github", "gh-plain")
        .await
        .unwrap();
    assert!(!now_raw.contains("provider-secret") && now_raw.contains("enc"));
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_service_end_to_end_links_and_forbids_takeover(app: Application) {
    migrated(&app).await;
    let r = rig_with(&cfg(false, true), store(), None);
    r.service
        .store(identity("google", "g"), Some(&TestSubject::new("A")))
        .await
        .unwrap();
    assert_eq!(
        r.service
            .store(identity("google", "g"), Some(&TestSubject::new("B")))
            .await
            .unwrap_err(),
        SpJwtError::Forbidden
    );
    r.service.unlink("google", "g").await.unwrap();
    r.service
        .store(identity("google", "g"), Some(&TestSubject::new("B")))
        .await
        .unwrap();
    assert_eq!(count("provider = 'google'").await, 1);
}

#[laravel::test(app = sqlite_app)]
async fn a_store_failure_is_a_fixed_store_error_and_the_service_fails_closed(app: Application) {
    // no migration: the table does not exist
    let _ = &app;
    let r = rig_with(&cfg(false, true), store(), None);
    let err = r
        .service
        .store(identity("google", "g"), None)
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SpJwtError::Store("external identity store query failed".into())
    );
    assert!(r.events.events().is_empty());
    assert!(matches!(
        r.service.find("google", "g").await,
        Err(SpJwtError::Store(_))
    ));
}

// ---- rendered SQL -----------------------------------------------------------------------

#[test]
fn rendered_sql_snapshots_for_postgres_and_mysql_upserts() {
    let pg = SqlExternalIdentityStore::render_sql(Dialect::Postgres);
    let my = SqlExternalIdentityStore::render_sql(Dialect::Mysql);
    let lite = SqlExternalIdentityStore::render_sql(Dialect::Sqlite);

    let columns = "id, provider, provider_user_id, user_type, user_id, email, email_verified, \
                   name, avatar, raw_profile, provider_tokens, last_resolved_at, created_at, updated_at";
    assert_eq!(
        pg.insert,
        format!(
            "INSERT INTO sp_jwt_external_identities ({columns}) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (provider, provider_user_id) DO NOTHING"
        )
    );
    assert_eq!(
        lite.insert,
        format!(
            "INSERT INTO sp_jwt_external_identities ({columns}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT (provider, provider_user_id) DO NOTHING"
        )
    );
    assert_eq!(
        my.insert,
        format!(
            "INSERT INTO sp_jwt_external_identities ({columns}) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON DUPLICATE KEY UPDATE id = id"
        )
    );
    let set = "email = {1}, email_verified = {2}, name = {3}, avatar = {4}, raw_profile = {5}, \
               provider_tokens = {6}, last_resolved_at = {7}, updated_at = {8}";
    let fill = |template: &str, ph: &dyn Fn(usize) -> String| {
        let mut out = template.to_owned();
        for n in (1..=14).rev() {
            out = out.replace(&format!("{{{n}}}"), &ph(n));
        }
        out
    };
    let pg_ph = |n: usize| format!("${n}");
    let q = |_n: usize| "?".to_owned();
    let bin = |_n: usize| "BINARY ?".to_owned();
    assert_eq!(
        pg.update_keep,
        fill(
            &format!(
                "UPDATE sp_jwt_external_identities SET {set} WHERE provider = {{9}} AND provider_user_id = {{10}}"
            ),
            &pg_ph
        )
    );
    assert_eq!(
        lite.update_keep,
        fill(
            &format!(
                "UPDATE sp_jwt_external_identities SET {set} WHERE provider = {{9}} AND provider_user_id = {{10}}"
            ),
            &q
        )
    );
    assert_eq!(
        my.update_keep,
        fill(
            &format!(
                "UPDATE sp_jwt_external_identities SET {set} WHERE provider = {{9}} AND provider_user_id = {{10}}"
            ),
            &|n| if n >= 9 { bin(n) } else { q(n) }
        )
    );
    let link_tail = "WHERE provider = {11} AND provider_user_id = {12} \
                     AND (user_id IS NULL OR (user_type = {13} AND user_id = {14}))";
    let link_set = format!("{set}, user_type = {{9}}, user_id = {{10}}");
    assert_eq!(
        pg.update_link,
        fill(
            &format!("UPDATE sp_jwt_external_identities SET {link_set} {link_tail}"),
            &pg_ph
        )
    );
    assert_eq!(
        lite.update_link,
        fill(
            &format!("UPDATE sp_jwt_external_identities SET {link_set} {link_tail}"),
            &q
        )
    );
    assert_eq!(
        my.update_link,
        fill(
            &format!("UPDATE sp_jwt_external_identities SET {link_set} {link_tail}"),
            &|n| if n >= 11 { bin(n) } else { q(n) }
        )
    );
    let select_cols = "id, provider, provider_user_id, user_type, user_id, email, email_verified, \
                       name, avatar, raw_profile, provider_tokens, last_resolved_at, created_at";
    assert_eq!(
        pg.select,
        format!(
            "SELECT {select_cols} FROM sp_jwt_external_identities WHERE provider = $1 AND provider_user_id = $2"
        )
    );
    assert_eq!(
        my.select,
        format!(
            "SELECT {select_cols} FROM sp_jwt_external_identities WHERE provider = BINARY ? AND provider_user_id = BINARY ?"
        )
    );
    assert_eq!(
        lite.select,
        format!(
            "SELECT {select_cols} FROM sp_jwt_external_identities WHERE provider = ? AND provider_user_id = ?"
        )
    );
    assert_eq!(
        pg.unlink,
        "UPDATE sp_jwt_external_identities SET user_type = NULL, user_id = NULL \
         WHERE provider = $1 AND provider_user_id = $2"
    );
    assert_eq!(
        my.unlink,
        "UPDATE sp_jwt_external_identities SET user_type = NULL, user_id = NULL \
         WHERE provider = BINARY ? AND provider_user_id = BINARY ?"
    );
    // no statement ever carries a value
    for text in [&pg, &my, &lite] {
        for sql in [
            &text.insert,
            &text.update_keep,
            &text.update_link,
            &text.select,
            &text.unlink,
        ] {
            assert!(
                !sql.contains('\'') && !sql.contains("provider-secret"),
                "{sql}"
            );
        }
    }
}

// ---- live databases ---------------------------------------------------------------------

async fn clean() {
    exec(&format!("DELETE FROM {TABLE}")).await;
}

/// Puts the Rust migration's byte-compared columns back (the case-insensitive test alters them).
async fn restore_binary_collation() {
    for ddl in [
        "ALTER TABLE sp_jwt_external_identities MODIFY provider varchar(80) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_jwt_external_identities MODIFY provider_user_id varchar(191) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_jwt_external_identities MODIFY user_type varchar(255) COLLATE utf8mb4_bin NULL",
        "ALTER TABLE sp_jwt_external_identities MODIFY user_id varchar(64) COLLATE utf8mb4_bin NULL",
    ] {
        exec(ddl).await;
    }
}

async fn live_suite() {
    clean().await;
    run_store_suite(store()).await;
    clean().await;
    // the service over the live store, tokens encrypted at rest
    let r = rig_with(&cfg(true, true), store(), Some(aes_gcm_cipher()));
    r.service
        .store(identity("github", "gh-live"), Some(&TestSubject::new("1")))
        .await
        .unwrap();
    let raw = raw_text("provider_tokens", "github", "gh-live")
        .await
        .unwrap();
    assert!(
        raw.contains("enc") && !raw.contains("provider-secret"),
        "{raw}"
    );
    assert_eq!(
        r.service
            .store(identity("github", "gh-live"), Some(&TestSubject::new("2")))
            .await
            .unwrap_err(),
        SpJwtError::Forbidden
    );
    clean().await;
}

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn postgres_suite(app: Application) {
    migrated(&app).await;
    live_suite().await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_suite(app: Application) {
    migrated(&app).await;
    restore_binary_collation().await;
    live_suite().await;
}

/// A PHP-created MySQL table has the default, case-insensitive collation (and a case-insensitive
/// unique key): lookups and link guards must still be exact, and a pair that collides with a
/// differently-cased row under the unique key must fail closed, changing nothing.
#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_case_insensitive_columns_still_give_exact_lookups(app: Application) {
    migrated(&app).await;
    restore_binary_collation().await;
    clean().await;
    for column in [
        "provider varchar(80) COLLATE utf8mb4_general_ci NOT NULL",
        "provider_user_id varchar(191) COLLATE utf8mb4_general_ci NOT NULL",
        "user_type varchar(255) COLLATE utf8mb4_general_ci NULL",
        "user_id varchar(64) COLLATE utf8mb4_general_ci NULL",
    ] {
        exec(&format!("ALTER TABLE {TABLE} MODIFY {column}")).await;
    }
    let s = store();
    s.upsert(
        record("ci", "Abc"),
        LinkMode::LinkTo("user".into(), "Owner".into()),
    )
    .await
    .unwrap();
    // exact finds
    assert!(s.find("ci", "Abc").await.unwrap().is_some());
    assert!(s.find("ci", "abc").await.unwrap().is_none());
    assert!(s.find("ci", "Abc ").await.unwrap().is_none());
    // another user's link guard is exact on the user id
    let out = s
        .upsert(
            record("ci", "Abc"),
            LinkMode::LinkTo("user".into(), "owner".into()),
        )
        .await
        .unwrap();
    assert!(matches!(out, UpsertOutcome::ForbiddenAlreadyLinked));
    // a differently-cased subject collides with the unique key: refused, the other row untouched
    let mut hostile = record("ci", "abc");
    hostile.email = Some("attacker@example.com".into());
    let err = s
        .upsert(hostile, LinkMode::LinkTo("user".into(), "Mallory".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)), "{err:?}");
    let kept = s.find("ci", "Abc").await.unwrap().unwrap();
    assert_eq!(kept.user_id.as_deref(), Some("Owner"));
    assert_eq!(kept.email.as_deref(), Some("a@example.com"));
    assert_eq!(count("provider = 'ci'").await, 1);
    // unlink is exact
    assert!(!s.unlink("ci", "aBC").await.unwrap());
    assert!(
        s.find("ci", "Abc")
            .await
            .unwrap()
            .unwrap()
            .user_id
            .is_some()
    );
    restore_binary_collation().await;
    clean().await;
}
