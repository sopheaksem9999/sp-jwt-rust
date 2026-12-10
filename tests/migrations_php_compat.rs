//! SPAPI-113: package migrations against both an empty database and a database whose
//! `sp_jwt_*` / `sp_oauth_*` tables were already created by the PHP `sp-jwt-auth` package.

use laravel::db::sqlx::AssertSqlSafe;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::testing::test_builder;

fn app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", "sqlite::memory:")
        .create()
}

const ALL_TABLES: &[&str] = &[
    "sp_jwt_access_tokens",
    "sp_jwt_refresh_tokens",
    "sp_jwt_mfa_challenges",
    "sp_jwt_mfa_otp_codes",
    "sp_jwt_totp_factors",
    "sp_jwt_totp_recovery_codes",
    "sp_jwt_first_factor_otp_codes",
    "sp_jwt_email_verification_tokens",
    "sp_jwt_password_reset_tokens",
    "sp_jwt_api_keys",
    "sp_jwt_devices",
    "sp_jwt_device_users",
    "sp_oauth_clients",
    "sp_oauth_consents",
    "sp_oauth_auth_codes",
    "sp_oauth_access_tokens",
    "sp_oauth_refresh_tokens",
    "sp_oauth_device_codes",
    "sp_jwt_external_identities",
];

#[laravel::test(app = app)]
async fn migrate_on_empty_database_creates_all_package_tables(app: Application) {
    app.command("migrate").await.assert_successful();

    let conn = laravel::db::default_connection().unwrap();
    for table in ALL_TABLES {
        let row = conn
            .query(AssertSqlSafe(format!(
                "SELECT 1 AS present FROM sqlite_master WHERE type = 'table' AND name = '{table}'"
            )))
            .select_one()
            .await
            .unwrap();
        assert!(row.is_some(), "expected table `{table}` to be created");
    }
}

#[laravel::test(app = app)]
async fn migrate_on_php_database_is_idempotent_and_preserves_existing_rows(app: Application) {
    let conn = laravel::db::default_connection().unwrap();

    // Simulate a database already migrated by PHP `sp-jwt-auth` (2026_06_11_* names in
    // `migrations`, none of the Rust `2026_12_03_*` names).
    conn.query(AssertSqlSafe(
        "CREATE TABLE migrations (id INTEGER PRIMARY KEY AUTOINCREMENT, migration TEXT NOT NULL, batch INTEGER NOT NULL)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();
    conn.query(AssertSqlSafe(
        "INSERT INTO migrations (migration, batch) VALUES ('2026_06_11_000001_create_sp_jwt_access_tokens_table', 1)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();

    // Pre-create all 19 tables with a minimal PHP-compatible structure (including Rust-added
    // columns/indexes on OAuth tables so `000051` and `000052` also no-op cleanly).
    for table in ALL_TABLES {
        let ddl = match *table {
            "sp_jwt_access_tokens" => {
                "CREATE TABLE sp_jwt_access_tokens (id TEXT PRIMARY KEY, user_type TEXT NOT NULL, user_id TEXT NOT NULL, session_id TEXT NOT NULL)"
            }
            "sp_oauth_clients" => {
                "CREATE TABLE sp_oauth_clients (id TEXT PRIMARY KEY, exchange_subject_clients TEXT NULL)"
            }
            "sp_oauth_auth_codes" => {
                "CREATE TABLE sp_oauth_auth_codes (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, revoked_at TEXT NULL, expires_at TEXT NOT NULL, family_id TEXT NULL)"
            }
            "sp_oauth_access_tokens" => {
                "CREATE TABLE sp_oauth_access_tokens (id TEXT PRIMARY KEY, family_id TEXT NULL)"
            }
            "sp_oauth_refresh_tokens" => {
                "CREATE TABLE sp_oauth_refresh_tokens (id TEXT PRIMARY KEY, family_id TEXT NULL, replaced_by_id TEXT NULL)"
            }
            "sp_oauth_device_codes" => {
                "CREATE TABLE sp_oauth_device_codes (id TEXT PRIMARY KEY, client_id TEXT NOT NULL, status TEXT NOT NULL, expires_at TEXT NOT NULL)"
            }
            other => &format!("CREATE TABLE {other} (id TEXT PRIMARY KEY)"),
        };
        conn.query(AssertSqlSafe(ddl.to_owned()))
            .statement()
            .await
            .unwrap();
    }
    conn.query(AssertSqlSafe(
        "CREATE INDEX sp_oauth_auth_codes_active_index ON sp_oauth_auth_codes (client_id, revoked_at, expires_at)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();
    conn.query(AssertSqlSafe(
        "CREATE INDEX sp_oauth_device_codes_pending_index ON sp_oauth_device_codes (client_id, status, expires_at)".to_owned(),
    ))
    .statement()
    .await
    .unwrap();

    // Insert a marker row into a PHP-created table.
    conn.query(AssertSqlSafe(
        "INSERT INTO sp_jwt_access_tokens (id, user_type, user_id, session_id) VALUES ('tok-1', 'user', 'usr-1', 'sess-1')".to_owned(),
    ))
    .statement()
    .await
    .unwrap();

    // Running `migrate` must succeed without error and leave the existing row untouched.
    app.command("migrate").await.assert_successful();

    let row = conn
        .query(AssertSqlSafe(
            "SELECT user_id FROM sp_jwt_access_tokens WHERE id = 'tok-1'".to_owned(),
        ))
        .select_one()
        .await
        .unwrap()
        .expect("existing row must be preserved");
    let user_id: String = row.try_get("user_id").unwrap();
    assert_eq!(user_id, "usr-1");
}
