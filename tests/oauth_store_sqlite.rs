//! SPAPI-47a Task 9: the SQL OAuth store against a real SQLite database (file-backed with WAL,
//! and in-memory on one connection), rendered SQL per dialect, the migrations, the service over
//! SQL, and ignored live PostgreSQL / MySQL runs (`SP_JWT_TEST_POSTGRES_URL` /
//! `SP_JWT_TEST_MYSQL_URL`, a throwaway database; run with `-- --ignored --test-threads=1`;
//! the URLs are never printed).
//!
//! File-backed on purpose for the races: `sqlite::memory:` is one database per connection.

mod oauth_common;

use std::cell::RefCell;
use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use oauth_common::contract::{self, Stores};
use oauth_common::rig::{Rig, data as rig_data};
use serde_json::Value;
use sp_jwt_rust::modules::oauth::{
    AuthorizeParams, ClientCredentials, OAuthConsentContext, OAuthRequest, OAuthServerService,
    SqlOAuthStore,
};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{Dialect, JwtSubject, Secret, SpJwtRustServiceProvider};

const FORM: &str = "application/x-www-form-urlencoded";
const CB: &str = "https://app.example.test/cb";

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn file_app() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("oauth.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

fn memory_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("DB_MAX_CONNECTIONS", "1")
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

async fn rows(sql: &str) -> Vec<laravel::db::Row> {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap()
}

async fn exec(sql: &str) {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::AssertSqlSafe(sql.to_owned()))
        .update()
        .await
        .unwrap();
}

async fn names(sql: &str) -> Vec<String> {
    rows(sql)
        .await
        .iter()
        .map(|r| r.try_get::<String>("name").unwrap())
        .collect()
}

fn sql_stores() -> Stores {
    let store = Arc::new(SqlOAuthStore::new(None));
    Stores {
        clients: store.clone(),
        tokens: store.clone(),
        grants: store,
    }
}

async fn clean() {
    for table in [
        "sp_oauth_clients",
        "sp_oauth_consents",
        "sp_oauth_auth_codes",
        "sp_oauth_access_tokens",
        "sp_oauth_refresh_tokens",
        "sp_oauth_device_codes",
    ] {
        exec(&format!("DELETE FROM {table}")).await;
    }
}

macro_rules! contract_on {
    ($app:ident, $($name:ident),* $(,)?) => {$(
        #[laravel::test(app = $app)]
        async fn $name(app: Application) {
            migrated(&app).await;
            contract::$name(sql_stores()).await;
        }
    )*};
}

mod file {
    use super::*;
    contract_on!(
        file_app,
        client_insert_find_revoke_and_debug_hides_secret_hash,
        access_and_refresh_public_id_is_unique,
        lookups_are_exact_case,
        rotate_refresh_one_winner_among_fifty_concurrent_and_revokes_old_access,
        rotate_refresh_loser_inserts_nothing,
        revoke_family_revokes_every_access_and_refresh_row_of_the_family_only,
        consume_code_one_winner_among_fifty_concurrent_and_sets_family_id,
        burn_code_prevents_consumption,
        consent_upsert_is_unique_per_client_user_and_revoke_reports_first_time,
        prune_deletes_refresh_before_access_in_chunks_and_dry_run_counts_only,
        device_insert_find_public_id_unique_exact_and_debug_hides_hashes,
        device_find_pending_by_user_code_hash_is_pending_unexpired_unconsumed_and_unambiguous,
        device_count_pending_for_client_counts_only_live_pending_rows_of_that_client,
        device_cas_changes_only_the_patched_fields_for_exactly_one_caller,
        device_prune_deletes_expired_codes_and_dry_run_counts_only,
        device_cas_one_winner_among_fifty_concurrent_callers,
    );
}

mod memory {
    use super::*;
    contract_on!(
        memory_app,
        client_insert_find_revoke_and_debug_hides_secret_hash,
        access_and_refresh_public_id_is_unique,
        lookups_are_exact_case,
        rotate_refresh_loser_inserts_nothing,
        revoke_family_revokes_every_access_and_refresh_row_of_the_family_only,
        burn_code_prevents_consumption,
        consent_upsert_is_unique_per_client_user_and_revoke_reports_first_time,
        prune_deletes_refresh_before_access_in_chunks_and_dry_run_counts_only,
        device_insert_find_public_id_unique_exact_and_debug_hides_hashes,
        device_find_pending_by_user_code_hash_is_pending_unexpired_unconsumed_and_unambiguous,
        device_count_pending_for_client_counts_only_live_pending_rows_of_that_client,
        device_cas_changes_only_the_patched_fields_for_exactly_one_caller,
        device_prune_deletes_expired_codes_and_dry_run_counts_only,
    );
}

// ---- migrations -----------------------------------------------------------------------

const TABLES: [(&str, &[&str]); 6] = [
    (
        "sp_oauth_clients",
        &[
            "id",
            "owner_type",
            "owner_id",
            "name",
            "confidential",
            "first_party",
            "redirect_uris",
            "allowed_grants",
            "allowed_scopes",
            "exchange_subject_clients",
            "secret_hash",
            "hash_key_id",
            "secret_preview",
            "revoked_at",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "sp_oauth_consents",
        &[
            "id",
            "client_id",
            "user_type",
            "user_id",
            "scopes",
            "revoked_at",
            "created_at",
            "updated_at",
        ],
    ),
    (
        "sp_oauth_auth_codes",
        &[
            "id",
            "client_id",
            "user_type",
            "user_id",
            "code_hash",
            "hash_key_id",
            "redirect_uri",
            "scopes",
            "claims",
            "code_challenge",
            "code_challenge_method",
            "revoked_at",
            "expires_at",
            "created_at",
            "updated_at",
            "family_id",
            "resource",
        ],
    ),
    (
        "sp_oauth_access_tokens",
        &[
            "id",
            "client_id",
            "user_type",
            "user_id",
            "grant_type",
            "public_id",
            "secret_hash",
            "hash_key_id",
            "scopes",
            "claims",
            "last_used_at",
            "revoked_at",
            "expires_at",
            "created_at",
            "updated_at",
            "family_id",
            "resource",
        ],
    ),
    (
        "sp_oauth_refresh_tokens",
        &[
            "id",
            "access_token_id",
            "client_id",
            "user_type",
            "user_id",
            "public_id",
            "secret_hash",
            "hash_key_id",
            "scopes",
            "claims",
            "revoked_at",
            "expires_at",
            "created_at",
            "updated_at",
            "family_id",
            "replaced_by_id",
            "resource",
        ],
    ),
    (
        "sp_oauth_device_codes",
        &[
            "id",
            "client_id",
            "device_public_id",
            "device_secret_hash",
            "user_code_hash",
            "hash_key_id",
            "scopes",
            "status",
            "user_type",
            "user_id",
            "interval_seconds",
            "last_polled_at",
            "consumed_at",
            "expires_at",
            "created_at",
            "updated_at",
        ],
    ),
];

const INDEXES: [(&str, &[&str]); 6] = [
    (
        "sp_oauth_clients",
        &[
            "sp_oauth_clients_hash_key_index",
            "sp_oauth_clients_revoked_index",
            "sp_oauth_clients_owner_index",
        ],
    ),
    (
        "sp_oauth_consents",
        &[
            "sp_oauth_consents_revoked_index",
            "sp_oauth_consents_subject_unique",
        ],
    ),
    (
        "sp_oauth_auth_codes",
        &[
            "sp_oauth_auth_codes_client_index",
            "sp_oauth_auth_codes_hash_key_index",
            "sp_oauth_auth_codes_revoked_index",
            "sp_oauth_auth_codes_expiry_index",
            "sp_oauth_auth_codes_active_index",
            "sp_oauth_auth_codes_family_index",
        ],
    ),
    (
        "sp_oauth_access_tokens",
        &[
            "sp_oauth_access_tokens_client_index",
            "sp_oauth_access_tokens_public_unique",
            "sp_oauth_access_tokens_hash_key_index",
            "sp_oauth_access_tokens_last_used_index",
            "sp_oauth_access_tokens_revoked_index",
            "sp_oauth_access_tokens_expiry_index",
            "sp_oauth_access_tokens_user_index",
            "sp_oauth_access_tokens_family_index",
        ],
    ),
    (
        "sp_oauth_refresh_tokens",
        &[
            "sp_oauth_refresh_tokens_access_index",
            "sp_oauth_refresh_tokens_client_index",
            "sp_oauth_refresh_tokens_public_unique",
            "sp_oauth_refresh_tokens_hash_key_index",
            "sp_oauth_refresh_tokens_revoked_index",
            "sp_oauth_refresh_tokens_expiry_index",
            "sp_oauth_refresh_tokens_user_index",
            "sp_oauth_refresh_tokens_family_index",
            "sp_oauth_refresh_tokens_replaced_index",
        ],
    ),
    (
        "sp_oauth_device_codes",
        &[
            "sp_oauth_device_codes_client_index",
            "sp_oauth_device_codes_public_unique",
            "sp_oauth_device_codes_user_code_index",
            "sp_oauth_device_codes_status_index",
            "sp_oauth_device_codes_expiry_index",
            "sp_oauth_device_codes_pending_index",
        ],
    ),
];

async fn assert_schema(all_indexes: bool) {
    for (table, expected) in TABLES {
        let mut have = names(&format!("PRAGMA table_info({table})")).await;
        have.sort();
        let mut want: Vec<String> = expected.iter().map(|c| (*c).to_owned()).collect();
        want.sort();
        assert_eq!(have, want, "columns of {table}");
    }
    for (table, expected) in INDEXES {
        let have = names(&format!("PRAGMA index_list({table})")).await;
        for index in expected {
            // the raw PHP-shaped tables of the upgrade test carry none of the PHP indexes
            if !all_indexes
                && !index.contains("family")
                && !index.contains("replaced")
                && !index.contains("active")
                && !index.contains("pending")
            {
                continue;
            }
            assert!(
                have.iter().any(|h| h == index),
                "{table} lacks index {index}, has {have:?}"
            );
        }
    }
    if !all_indexes {
        return;
    }
    // unique public ids: a second row with the same public id is refused
    for (table, column) in [
        ("sp_oauth_access_tokens", "public_id"),
        ("sp_oauth_refresh_tokens", "public_id"),
        ("sp_oauth_device_codes", "device_public_id"),
    ] {
        let unique = rows(&format!("PRAGMA index_list({table})"))
            .await
            .iter()
            .filter(|r| r.try_get::<i64>("unique").unwrap() == 1)
            .map(|r| r.try_get::<String>("name").unwrap())
            .collect::<Vec<_>>();
        let mut covers = false;
        for name in unique {
            let cols = names(&format!("PRAGMA index_info({name})")).await;
            covers |= cols == [column];
        }
        assert!(covers, "{table}.{column} has a unique index");
    }
}

#[laravel::test(app = file_app)]
async fn migrations_create_all_tables_columns_unique_public_ids_and_active_index(app: Application) {
    migrated(&app).await;
    assert_schema(true).await;
}

#[laravel::test(app = file_app)]
async fn family_migration_is_idempotent_and_upgrades_a_php_shaped_database(app: Application) {
    // the PHP package's tables, as it created them (no family columns, no exchange column)
    for ddl in [
        "CREATE TABLE sp_oauth_clients (id varchar not null primary key, owner_type varchar, \
         owner_id varchar(64), name varchar not null, confidential tinyint(1) not null default 1, \
         first_party tinyint(1) not null default 0, redirect_uris text not null, \
         allowed_grants text not null, allowed_scopes text not null, secret_hash varchar(128), \
         hash_key_id varchar(100), secret_preview varchar(30), revoked_at datetime, \
         created_at datetime, updated_at datetime)",
        "CREATE TABLE sp_oauth_consents (id varchar not null primary key, client_id varchar not null, \
         user_type varchar not null, user_id varchar(64) not null, scopes text not null, \
         revoked_at datetime, created_at datetime, updated_at datetime)",
        "CREATE TABLE sp_oauth_auth_codes (id varchar not null primary key, client_id varchar not null, \
         user_type varchar not null, user_id varchar(64) not null, code_hash varchar(128) not null, \
         hash_key_id varchar(100), redirect_uri varchar(2048) not null, scopes text not null, \
         claims text not null, code_challenge varchar, code_challenge_method varchar(20), \
         revoked_at datetime, expires_at datetime not null, created_at datetime, updated_at datetime)",
        "CREATE TABLE sp_oauth_access_tokens (id varchar not null primary key, client_id varchar not null, \
         user_type varchar, user_id varchar(64), grant_type varchar(80) not null, \
         public_id varchar(80) not null, secret_hash varchar(128) not null, hash_key_id varchar(100), \
         scopes text not null, claims text not null, last_used_at datetime, revoked_at datetime, \
         expires_at datetime not null, created_at datetime, updated_at datetime)",
        "CREATE TABLE sp_oauth_refresh_tokens (id varchar not null primary key, \
         access_token_id varchar not null, client_id varchar not null, user_type varchar, \
         user_id varchar(64), public_id varchar(80) not null, secret_hash varchar(128) not null, \
         hash_key_id varchar(100), scopes text not null, claims text not null, revoked_at datetime, \
         expires_at datetime not null, created_at datetime, updated_at datetime)",
        "CREATE TABLE sp_oauth_device_codes (id varchar not null primary key, client_id varchar not null, \
         device_public_id varchar(80) not null, device_secret_hash varchar(128) not null, \
         user_code_hash varchar(128) not null, hash_key_id varchar(100), scopes text not null, \
         status varchar(20) not null default 'pending', user_type varchar, user_id varchar(64), \
         interval_seconds integer not null default 5, last_polled_at datetime, consumed_at datetime, \
         expires_at datetime not null, created_at datetime, updated_at datetime)",
    ] {
        exec(ddl).await;
    }
    exec(
        "INSERT INTO sp_oauth_refresh_tokens (id, access_token_id, client_id, public_id, secret_hash, \
         scopes, claims, expires_at) VALUES ('00000000-0000-0000-0000-000000000001', \
         '00000000-0000-0000-0000-000000000002', '00000000-0000-0000-0000-000000000003', 'sport_php', \
         'h', '[]', '{}', '2030-01-01 00:00:00')",
    )
    .await;
    migrated(&app).await;
    assert_schema(false).await;
    let kept = names("SELECT public_id AS name FROM sp_oauth_refresh_tokens").await;
    assert_eq!(kept, ["sport_php"], "the PHP row survives the upgrade");
    // the legacy row (no family) is readable through the store
    let store = SqlOAuthStore::new(None);
    let legacy = sp_jwt_rust::modules::oauth::OAuthTokenStore::find_refresh_by_public_id(
        &store,
        "sport_php",
    )
    .await
    .unwrap()
    .unwrap();
    assert!(legacy.family_id.is_none() && legacy.replaced_by_id.is_none());
    // running every migration again changes nothing and does not fail
    app.command("migrate").await.assert_successful();
    app.command("migrate").await.assert_successful();
    assert_schema(false).await;
}

// ---- device grant over SQL ------------------------------------------------------------

fn device_data(name: &str) -> sp_jwt_rust::modules::oauth::OAuthClientData {
    sp_jwt_rust::modules::oauth::OAuthClientData {
        name: name.into(),
        allowed_grants: vec![
            sp_jwt_rust::modules::oauth::GRANT_DEVICE_CODE.into(),
            "refresh_token".into(),
        ],
        allowed_scopes: vec!["orders:read".into(), "orders:write".into()],
        ..Default::default()
    }
}

fn device_request(code: &str) -> OAuthRequest {
    token_request(&format!(
        "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code={code}"
    ))
}

/// The whole flow against the database: hashes only at rest, pending / slow_down / approval /
/// one redemption, throttling and the 50-way poll race.
async fn device_flow_over_sql() {
    let rig = Rig::new();
    let svc = sql_service(&rig);
    let made = svc
        .clients()
        .create_client(device_data("tv"))
        .await
        .unwrap();
    let creds = ClientCredentials {
        client_id: made.client.id.to_string(),
        client_secret: made.secret.clone(),
    };
    let scope = token_request("scope=orders%3Aread");
    let auth = svc
        .request_device_authorization(&scope, &creds)
        .await
        .unwrap();
    let device_code = auth.device_code.expose().to_owned();
    let letters = auth.user_code.replace('-', "");
    // hashes only at rest
    let stored = rows("SELECT device_secret_hash, user_code_hash, status, interval_seconds, scopes FROM sp_oauth_device_codes").await;
    assert_eq!(stored.len(), 1);
    let secret_hash: String = stored[0].try_get("device_secret_hash").unwrap();
    let user_hash: String = stored[0].try_get("user_code_hash").unwrap();
    assert!(!device_code.contains(&secret_hash) && secret_hash.len() == 64);
    assert!(!user_hash.contains(&letters) && user_hash.len() == 64);
    assert_eq!(stored[0].try_get::<String>("status").unwrap(), "pending");
    // pending, then too fast
    let pending = svc.issue_token(&device_request(&device_code), &creds).await;
    assert_eq!(
        pending.unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::AuthorizationPending
    );
    let slow = svc.issue_token(&device_request(&device_code), &creds).await;
    assert_eq!(
        slow.unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::SlowDown
    );
    let interval = rows("SELECT interval_seconds FROM sp_oauth_device_codes").await;
    assert_eq!(interval[0].try_get::<i64>("interval_seconds").unwrap(), 10);
    // approve (typed sloppily), poll after the interval
    svc.approve_device_code(&auth.user_code.to_lowercase(), &User, None, "k")
        .await
        .unwrap();
    rig.clock.advance(10);
    // 50 concurrent polls: one token set
    let svc = Arc::new(svc);
    let wins = contract::fifty(|_| {
        let (svc, creds, code) = (svc.clone(), creds.clone(), device_code.clone());
        async move {
            svc.issue_token(&device_request(&code), &creds)
                .await
                .is_ok()
        }
    })
    .await;
    assert_eq!(wins.iter().filter(|w| **w).count(), 1);
    let access = rows("SELECT id FROM sp_oauth_access_tokens WHERE grant_type = 'urn:ietf:params:oauth:grant-type:device_code'").await;
    assert_eq!(access.len(), 1);
    assert_eq!(
        rows("SELECT id FROM sp_oauth_refresh_tokens").await.len(),
        1
    );
    rig.clock.advance(10);
    assert_eq!(
        svc.issue_token(&device_request(&device_code), &creds)
            .await
            .unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::InvalidGrant
    );
    // a denied code, an expired one
    let denied = svc
        .request_device_authorization(&scope, &creds)
        .await
        .unwrap();
    svc.deny_device_code(&denied.user_code, Some(&User), "k2")
        .await
        .unwrap();
    assert_eq!(
        svc.issue_token(&device_request(denied.device_code.expose()), &creds)
            .await
            .unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::AccessDenied
    );
    let old = svc
        .request_device_authorization(&scope, &creds)
        .await
        .unwrap();
    rig.clock.advance(901);
    assert_eq!(
        svc.issue_token(&device_request(old.device_code.expose()), &creds)
            .await
            .unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::ExpiredToken
    );
    assert_eq!(
        svc.approve_device_code(&old.user_code, &User, None, "k3")
            .await
            .unwrap_err(),
        sp_jwt_rust::modules::oauth::OAuthError::InvalidGrant
    );
    // the pending cap counts live rows only: the expired ones are free again
    let n = svc.request_device_authorization(&scope, &creds).await;
    assert!(n.is_ok());
}

#[laravel::test(app = file_app)]
async fn device_flow_over_sqlite_is_hash_only_single_redemption_and_race_safe(app: Application) {
    migrated(&app).await;
    device_flow_over_sql().await;
}

#[laravel::test(app = file_app)]
async fn device_prune_leaves_live_codes_and_removes_expired_ones_over_sqlite(app: Application) {
    migrated(&app).await;
    let rig = Rig::new();
    let svc = sql_service(&rig);
    let made = svc
        .clients()
        .create_client(device_data("tv"))
        .await
        .unwrap();
    let creds = ClientCredentials {
        client_id: made.client.id.to_string(),
        client_secret: made.secret.clone(),
    };
    let none = token_request("");
    svc.request_device_authorization(&none, &creds)
        .await
        .unwrap();
    rig.clock.advance(2000);
    svc.request_device_authorization(&none, &creds)
        .await
        .unwrap();
    let store = SqlOAuthStore::new(None);
    let counts = sp_jwt_rust::modules::oauth::OAuthGrantStore::prune(
        &store,
        rig.clock_now() - 500,
        10,
        false,
    )
    .await
    .unwrap();
    assert_eq!(counts.device_codes, 1);
    assert_eq!(rows("SELECT id FROM sp_oauth_device_codes").await.len(), 1);
}

// ---- rendered SQL ---------------------------------------------------------------------

#[test]
fn rendered_device_sql_snapshots_conditional_cas_and_exact_lookups() {
    use sp_jwt_rust::modules::oauth::{DeviceCodePatch, DeviceStatus};
    let approve = DeviceCodePatch {
        status: Some(DeviceStatus::Approved),
        user: Some(("user".into(), "1".into())),
        scopes: Some(vec!["a".into()]),
        ..DeviceCodePatch::default()
    };
    assert_eq!(
        SqlOAuthStore::render_device_cas(Dialect::Postgres, &approve, false),
        "UPDATE sp_oauth_device_codes SET status = $1, user_type = $2, user_id = $3, scopes = $4, updated_at = $5 WHERE id = $6 AND status = $7 AND interval_seconds = $8 AND last_polled_at IS NULL AND consumed_at IS NULL"
    );
    let poll = DeviceCodePatch {
        interval_seconds: Some(10),
        last_polled_at: Some(1),
        consumed_at: Some(1),
        ..DeviceCodePatch::default()
    };
    assert_eq!(
        SqlOAuthStore::render_device_cas(Dialect::Mysql, &poll, true),
        "UPDATE sp_oauth_device_codes SET interval_seconds = ?, last_polled_at = ?, consumed_at = ?, updated_at = ? WHERE id = ? AND status = ? AND interval_seconds = ? AND last_polled_at = ? AND consumed_at IS NULL"
    );
    let pg = SqlOAuthStore::render_sql(Dialect::Postgres);
    let my = SqlOAuthStore::render_sql(Dialect::Mysql);
    assert!(
        my.select_device_by_public_id
            .ends_with("device_public_id = BINARY ?")
    );
    assert!(
        pg.select_device_by_public_id
            .ends_with("device_public_id = $1")
    );
    assert!(
        my.select_pending_by_user_code_hash
            .contains("user_code_hash = BINARY ?")
    );
    for s in [&pg, &my] {
        let q = &s.select_pending_by_user_code_hash;
        assert!(
            q.contains("status = 'pending'")
                && q.contains("consumed_at IS NULL")
                && q.contains("expires_at >")
                && q.ends_with("LIMIT 2"),
            "{q}"
        );
        assert!(s.count_pending_devices.contains("status = 'pending'"));
        assert!(s.count_pending_devices.contains("consumed_at IS NULL"));
    }
}

#[test]
fn rendered_sql_snapshots_for_postgres_and_mysql_conditional_updates_and_for_update() {
    let pg = SqlOAuthStore::render_sql(Dialect::Postgres);
    let my = SqlOAuthStore::render_sql(Dialect::Mysql);
    let lite = SqlOAuthStore::render_sql(Dialect::Sqlite);

    assert_eq!(
        pg.rotate_consume,
        "UPDATE sp_oauth_refresh_tokens SET revoked_at = $1, replaced_by_id = $2, updated_at = $3 WHERE id = $4 AND revoked_at IS NULL"
    );
    assert_eq!(
        my.rotate_consume,
        "UPDATE sp_oauth_refresh_tokens SET revoked_at = ?, replaced_by_id = ?, updated_at = ? WHERE id = ? AND revoked_at IS NULL"
    );
    assert_eq!(
        pg.rotate_lock
            .as_deref()
            .map(|s| s.ends_with("WHERE id = $1 FOR UPDATE")),
        Some(true)
    );
    assert_eq!(
        my.rotate_lock
            .as_deref()
            .map(|s| s.ends_with("WHERE id = ? FOR UPDATE")),
        Some(true)
    );
    assert!(lite.rotate_lock.is_none() && lite.family_lock.is_none());
    assert_eq!(
        pg.family_lock.as_deref(),
        Some(
            "SELECT id FROM sp_oauth_refresh_tokens WHERE family_id = $1 AND revoked_at IS NULL FOR UPDATE"
        )
    );
    assert_eq!(
        my.family_lock.as_deref(),
        Some(
            "SELECT id FROM sp_oauth_refresh_tokens WHERE family_id = ? AND revoked_at IS NULL FOR UPDATE"
        )
    );
    for s in [&pg, &my, &lite] {
        // every winner is a conditional update
        for text in [
            &s.consume_code,
            &s.burn_code,
            &s.revoke_access,
            &s.revoke_refresh,
            &s.revoke_client,
            &s.revoke_consent,
            &s.revoke_family_access,
            &s.revoke_family_refresh,
            &s.rotate_consume,
        ] {
            assert!(text.contains("revoked_at IS NULL"), "{text}");
            assert!(text.starts_with("UPDATE "), "{text}");
        }
        assert!(
            s.taint_code.contains("revoked_at IS NOT NULL")
                && s.taint_code.contains("family_id IS NOT NULL")
        );
        assert!(s.rotate_revoke_old_access.contains("revoked_at IS NULL"));
    }
    // MySQL compares text case-insensitively: identifiers go through BINARY, PostgreSQL does not
    assert!(
        my.select_access_by_public_id
            .ends_with("public_id = BINARY ?")
    );
    assert!(
        my.select_refresh_by_public_id
            .ends_with("public_id = BINARY ?")
    );
    assert!(my.access_public_id_exists.ends_with("public_id = BINARY ?"));
    assert!(
        my.select_consent
            .contains("user_type = BINARY ? AND user_id = BINARY ?")
    );
    assert!(
        my.revoke_consent
            .contains("user_type = BINARY ? AND user_id = BINARY ?")
    );
    assert!(
        my.select_consent_id
            .contains("user_type = BINARY ? AND user_id = BINARY ?")
    );
    assert!(pg.select_access_by_public_id.ends_with("public_id = $1"));
    assert!(lite.select_access_by_public_id.ends_with("public_id = ?"));
    assert!(!pg.select_access_by_public_id.contains("BINARY"));
    // no value is ever spliced in: only the constant chunk limit appears
    for text in [&pg.select_stale_refresh_ids, &my.select_stale_access_ids] {
        assert!(text.ends_with("ORDER BY id LIMIT 1000"), "{text}");
    }
    // the lock statements are their own statements, never part of an UPDATE
    for s in [&pg, &my] {
        assert!(!s.rotate_consume.contains("FOR UPDATE"));
        assert!(!s.revoke_family_refresh.contains("FOR UPDATE"));
    }
}

fn forced(dialect: Dialect) -> SqlOAuthStore {
    SqlOAuthStore::new(None).with_dialect_for_tests(dialect)
}

#[laravel::test(app = file_app)]
async fn the_row_lock_call_sites_run_on_postgres_and_mysql_but_not_sqlite(app: Application) {
    use oauth_common::{NOW, access_row, id, refresh_row};
    use sp_jwt_rust::modules::oauth::OAuthTokenStore;
    migrated(&app).await;
    let plain = SqlOAuthStore::new(None);
    let a = access_row(1, 1, "spoat_lock0000000000000000", Some(9));
    let r = refresh_row(1, 1, 1, "sport_lock0000000000000000", Some(9));
    assert!(plain.insert_pair(a, r).await.unwrap());
    // SQLite rejects `FOR UPDATE`, so a store rendering for MySQL fails exactly where the lock
    // statement runs: proof both call sites execute it.
    assert!(
        forced(Dialect::Mysql)
            .revoke_family(id(9), NOW)
            .await
            .is_err()
    );
    let next_a = access_row(2, 1, "spoat_lock0000000000000001", Some(9));
    let next_r = refresh_row(2, 2, 1, "sport_lock0000000000000001", Some(9));
    assert!(
        forced(Dialect::Mysql)
            .rotate_refresh(id(1), NOW, next_a.clone(), next_r.clone())
            .await
            .is_err()
    );
    // the failed attempts changed nothing
    assert!(
        plain
            .find_refresh_by_public_id("sport_lock0000000000000001")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        forced(Dialect::Sqlite)
            .revoke_family(id(9), NOW)
            .await
            .is_ok()
    );
    assert!(
        plain
            .rotate_refresh(id(1), NOW, next_a, next_r)
            .await
            .is_ok()
    );
}

// ---- the service over SQL -------------------------------------------------------------

struct User;
impl JwtSubject for User {
    fn jwt_subject_id(&self) -> String {
        "42".into()
    }
}

fn sql_service(rig: &Rig) -> Arc<OAuthServerService> {
    let store = Arc::new(SqlOAuthStore::new(None));
    let mut cfg = rig.cfg.oauth_server.clone();
    cfg.enabled = true;
    cfg.device.enabled = true;
    cfg.device.verification_uri = Some("https://verify.example.test/device".into());
    Arc::new(OAuthServerService::new(
        store.clone(),
        store.clone(),
        store,
        rig.hasher.clone(),
        Arc::new(sp_jwt_rust::security::MemoryRateLimitStore::default()),
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
        5,
    ))
}

async fn authorize(svc: &OAuthServerService, client: &str) -> String {
    let p = AuthorizeParams {
        response_type: Some("code".into()),
        client_id: Some(client.into()),
        redirect_uri: Some(CB.into()),
        scope: Some("orders:read orders:write".into()),
        ..Default::default()
    };
    let r = svc.validate_authorization_request(&p).await.unwrap();
    let mut ctx = OAuthConsentContext::default();
    ctx.claims.insert("tenant".into(), Value::from(7));
    svc.approve_authorization_request(&r, &User, ctx)
        .await
        .unwrap()
        .code
        .expose()
        .to_owned()
}

fn token_request(body: &str) -> OAuthRequest {
    OAuthRequest::parse(Some(FORM), body.as_bytes()).unwrap()
}

#[laravel::test(app = file_app)]
async fn service_over_sql_flows_end_to_end_and_stores_only_hashes(app: Application) {
    migrated(&app).await;
    let rig = Rig::new();
    let svc = sql_service(&rig);
    let made = svc.clients().create_client(rig_data("sql")).await.unwrap();
    let creds = ClientCredentials {
        client_id: made.client.id.to_string(),
        client_secret: made.secret.clone(),
    };
    let code = authorize(&svc, &creds.client_id).await;
    let body = format!("grant_type=authorization_code&code={code}&redirect_uri={CB}");
    let out = svc
        .issue_token(&token_request(&body), &creds)
        .await
        .unwrap();
    let access = out.access_token.expose().to_owned();
    let refresh = out.refresh_token.as_ref().unwrap().expose().to_owned();
    let principal = svc.validate_resource_token(&access).await.unwrap();
    assert_eq!(principal.claims.get("tenant"), Some(&Value::from(7)));
    // replay of the code revokes what it issued
    assert!(
        svc.issue_token(&token_request(&body), &creds)
            .await
            .is_err()
    );
    assert!(svc.validate_resource_token(&access).await.is_err());
    // refresh of the revoked family fails, a fresh pair rotates
    let fresh = authorize(&svc, &creds.client_id).await;
    let body = format!("grant_type=authorization_code&code={fresh}&redirect_uri={CB}");
    let out = svc
        .issue_token(&token_request(&body), &creds)
        .await
        .unwrap();
    let r2 = out.refresh_token.as_ref().unwrap().expose().to_owned();
    let rotated = svc
        .issue_token(
            &token_request(&format!("grant_type=refresh_token&refresh_token={r2}")),
            &creds,
        )
        .await
        .unwrap();
    assert!(
        svc.validate_resource_token(out.access_token.expose())
            .await
            .is_err()
    );
    assert!(
        svc.validate_resource_token(rotated.access_token.expose())
            .await
            .is_ok()
    );
    // nothing secret is at rest: no plaintext token secret, code secret or client secret
    let dump: String = rows(
        "SELECT secret_hash AS v FROM sp_oauth_access_tokens UNION ALL \
         SELECT secret_hash FROM sp_oauth_refresh_tokens UNION ALL \
         SELECT code_hash FROM sp_oauth_auth_codes UNION ALL \
         SELECT secret_hash FROM sp_oauth_clients",
    )
    .await
    .iter()
    .map(|r| r.try_get::<String>("v").unwrap())
    .collect();
    let secrets = [
        access.split_once('.').unwrap().1.to_owned(),
        refresh.split_once('.').unwrap().1.to_owned(),
        code.split_once('.').unwrap().1.to_owned(),
        made.secret.as_ref().unwrap().expose().to_owned(),
    ];
    for secret in secrets {
        assert!(!dump.contains(&secret));
    }
}

#[laravel::test(app = file_app)]
async fn fifty_concurrent_code_exchanges_and_refreshes_over_sql(app: Application) {
    migrated(&app).await;
    let rig = Rig::new();
    let svc = sql_service(&rig);
    let made = svc.clients().create_client(rig_data("race")).await.unwrap();
    let secret = made.secret.as_ref().unwrap().expose().to_owned();
    let creds = Arc::new((made.client.id.to_string(), secret));
    // 50 exchanges of one code
    let code = authorize(&svc, &creds.0).await;
    let wins = contract::fifty(|_| {
        let (svc, creds, code) = (svc.clone(), creds.clone(), code.clone());
        async move {
            let body = format!("grant_type=authorization_code&code={code}&redirect_uri={CB}");
            let c = ClientCredentials {
                client_id: creds.0.clone(),
                client_secret: Some(Secret::new(creds.1.clone())),
            };
            svc.issue_token(&token_request(&body), &c).await.is_ok()
        }
    })
    .await;
    assert!(wins.iter().filter(|w| **w).count() <= 1);
    // 50 refreshes of one token: exactly one winner
    let code = authorize(&svc, &creds.0).await;
    let body = format!("grant_type=authorization_code&code={code}&redirect_uri={CB}");
    let c = ClientCredentials {
        client_id: creds.0.clone(),
        client_secret: Some(Secret::new(creds.1.clone())),
    };
    let first = svc.issue_token(&token_request(&body), &c).await.unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let wins = contract::fifty(|_| {
        let (svc, creds, refresh) = (svc.clone(), creds.clone(), refresh.clone());
        async move {
            let body = format!("grant_type=refresh_token&refresh_token={refresh}");
            let c = ClientCredentials {
                client_id: creds.0.clone(),
                client_secret: Some(Secret::new(creds.1.clone())),
            };
            svc.issue_token(&token_request(&body), &c).await.is_ok()
        }
    })
    .await;
    assert_eq!(wins.iter().filter(|w| **w).count(), 1);
}

// ---- provider wiring ------------------------------------------------------------------

fn db_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_OAUTH_SERVER_ENABLED", "true")
        .with_env("SP_JWT_STORE", "database")
        .with_env("DATABASE_URL", "sqlite::memory:")
        .with_env("DB_MAX_CONNECTIONS", "1")
        .create()
}

#[laravel::test(app = db_app)]
async fn database_store_kind_binds_the_sql_oauth_store(app: Application) {
    migrated(&app).await;
    let svc = app.resolve::<OAuthServerService>().await;
    let made = svc
        .clients()
        .create_client(rig_data("bound"))
        .await
        .unwrap();
    let n = rows("SELECT id FROM sp_oauth_clients").await.len();
    assert_eq!(n, 1, "the client is in the database: {}", made.client.id);
}

#[test]
fn memory_store_refused_in_production_without_ack() {
    use sp_jwt_rust::console::validate::{ValidationContext, validation_report};
    use sp_jwt_rust::{AppEnv, BoundServices, SpJwtConfig, StoreKind};
    let mut cfg = SpJwtConfig::default();
    cfg.oauth_server.enabled = true;
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    let refused = |env: &AppEnv| {
        let ctx = ValidationContext {
            cfg: &cfg,
            env,
            store_kind: StoreKind::Memory,
            bound: &bound,
        };
        validation_report(&ctx)
            .errors
            .iter()
            .any(|e| e.key == "store")
    };
    assert!(refused(&AppEnv::new("production", false)));
    assert!(!refused(&AppEnv::new("production", true)));
    assert!(!refused(&AppEnv::new("local", false)));
}

// ---- live PostgreSQL / MySQL (ignored) ------------------------------------------------

macro_rules! live_contract {
    ($($name:ident),* $(,)?) => {
        async fn live_contract() {
            $(
                clean().await;
                contract::$name(sql_stores()).await;
            )*
            clean().await;
        }
    };
}

live_contract!(
    client_insert_find_revoke_and_debug_hides_secret_hash,
    access_and_refresh_public_id_is_unique,
    lookups_are_exact_case,
    rotate_refresh_one_winner_among_fifty_concurrent_and_revokes_old_access,
    rotate_refresh_loser_inserts_nothing,
    revoke_family_revokes_every_access_and_refresh_row_of_the_family_only,
    consume_code_one_winner_among_fifty_concurrent_and_sets_family_id,
    burn_code_prevents_consumption,
    consent_upsert_is_unique_per_client_user_and_revoke_reports_first_time,
    prune_deletes_refresh_before_access_in_chunks_and_dry_run_counts_only,
    device_insert_find_public_id_unique_exact_and_debug_hides_hashes,
    device_find_pending_by_user_code_hash_is_pending_unexpired_unconsumed_and_unambiguous,
    device_count_pending_for_client_counts_only_live_pending_rows_of_that_client,
    device_cas_changes_only_the_patched_fields_for_exactly_one_caller,
    device_prune_deletes_expired_codes_and_dry_run_counts_only,
    device_cas_one_winner_among_fifty_concurrent_callers,
);

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn postgres_contract_suite(app: Application) {
    migrated(&app).await;
    live_contract().await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_contract_suite(app: Application) {
    migrated(&app).await;
    restore_binary_collation().await;
    live_contract().await;
}

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn postgres_service_races(app: Application) {
    migrated(&app).await;
    clean().await;
    fifty_service_races().await;
    clean().await;
    device_flow_over_sql().await;
    clean().await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_service_races(app: Application) {
    migrated(&app).await;
    restore_binary_collation().await;
    clean().await;
    fifty_service_races().await;
    clean().await;
    device_flow_over_sql().await;
    clean().await;
}

async fn fifty_service_races() {
    let rig = Rig::new();
    let svc = sql_service(&rig);
    let made = svc.clients().create_client(rig_data("live")).await.unwrap();
    let creds = Arc::new((
        made.client.id.to_string(),
        made.secret.as_ref().unwrap().expose().to_owned(),
    ));
    let code = authorize(&svc, &creds.0).await;
    let wins = contract::fifty(|_| {
        let (svc, creds, code) = (svc.clone(), creds.clone(), code.clone());
        async move {
            let body = format!("grant_type=authorization_code&code={code}&redirect_uri={CB}");
            let c = ClientCredentials {
                client_id: creds.0.clone(),
                client_secret: Some(Secret::new(creds.1.clone())),
            };
            svc.issue_token(&token_request(&body), &c).await.is_ok()
        }
    })
    .await;
    assert!(wins.iter().filter(|w| **w).count() <= 1);
    let code = authorize(&svc, &creds.0).await;
    let body = format!("grant_type=authorization_code&code={code}&redirect_uri={CB}");
    let c = ClientCredentials {
        client_id: creds.0.clone(),
        client_secret: Some(Secret::new(creds.1.clone())),
    };
    let first = svc.issue_token(&token_request(&body), &c).await.unwrap();
    let refresh = first.refresh_token.as_ref().unwrap().expose().to_owned();
    let wins = contract::fifty(|_| {
        let (svc, creds, refresh) = (svc.clone(), creds.clone(), refresh.clone());
        async move {
            let body = format!("grant_type=refresh_token&refresh_token={refresh}");
            let c = ClientCredentials {
                client_id: creds.0.clone(),
                client_secret: Some(Secret::new(creds.1.clone())),
            };
            svc.issue_token(&token_request(&body), &c).await.is_ok()
        }
    })
    .await;
    assert_eq!(wins.iter().filter(|w| **w).count(), 1);
}

/// Puts the byte-compared columns of the Rust migration back (the case-insensitive test below
/// alters them). Every MySQL test starts with it, so a failed run cannot poison the next one.
async fn restore_binary_collation() {
    for ddl in [
        "ALTER TABLE sp_oauth_access_tokens MODIFY public_id varchar(80) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_oauth_refresh_tokens MODIFY public_id varchar(80) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_oauth_consents MODIFY user_id varchar(64) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_oauth_device_codes MODIFY device_public_id varchar(80) COLLATE utf8mb4_bin NOT NULL",
        "ALTER TABLE sp_oauth_device_codes MODIFY user_code_hash varchar(128) COLLATE utf8mb4_general_ci NOT NULL",
    ] {
        exec(ddl).await;
    }
}

/// A PHP-created MySQL table has the default, case-insensitive collation: lookups must still be
/// exact (`BINARY ?`), whatever the column says.
#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_case_insensitive_columns_still_give_exact_lookups(app: Application) {
    use oauth_common::{access_row, client_row, consent_row, refresh_row};
    use sp_jwt_rust::modules::oauth::{OAuthClientStore, OAuthGrantStore, OAuthTokenStore};
    migrated(&app).await;
    restore_binary_collation().await;
    clean().await;
    exec("ALTER TABLE sp_oauth_access_tokens MODIFY public_id varchar(80) COLLATE utf8mb4_general_ci NOT NULL").await;
    exec("ALTER TABLE sp_oauth_refresh_tokens MODIFY public_id varchar(80) COLLATE utf8mb4_general_ci NOT NULL").await;
    exec("ALTER TABLE sp_oauth_consents MODIFY user_id varchar(64) COLLATE utf8mb4_general_ci NOT NULL").await;
    exec("ALTER TABLE sp_oauth_device_codes MODIFY device_public_id varchar(80) COLLATE utf8mb4_general_ci NOT NULL").await;
    let store = SqlOAuthStore::new(None);
    {
        use oauth_common::device_row;
        use sp_jwt_rust::modules::oauth::OAuthGrantStore as _;
        let hash = "ab".repeat(32);
        store
            .insert_device_code(device_row(1, 1, "spdc_abcdefabcdefabcdefabcdef", &hash))
            .await
            .unwrap();
        assert!(
            store
                .find_device_by_public_id("SPDC_ABCDEFABCDEFABCDEFABCDEF")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .find_pending_by_user_code_hash(&hash.to_uppercase(), oauth_common::NOW)
                .await
                .unwrap()
                .is_none(),
            "the user-code hash is compared exactly too"
        );
        assert!(
            store
                .find_pending_by_user_code_hash(&hash, oauth_common::NOW)
                .await
                .unwrap()
                .is_some()
        );
    }
    store.insert(client_row(1)).await.unwrap();
    assert!(
        store
            .insert_pair(
                access_row(1, 1, "spoat_abcdefabcdefabcdefabcdef", None),
                refresh_row(1, 1, 1, "sport_abcdefabcdefabcdefabcdef", None)
            )
            .await
            .unwrap()
    );
    assert!(
        store
            .find_access_by_public_id("spoat_abcdefabcdefabcdefabcdef")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .find_access_by_public_id("SPOAT_ABCDEFABCDEFABCDEFABCDEF")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .find_refresh_by_public_id("SPORT_ABCDEFABCDEFABCDEFABCDEF")
            .await
            .unwrap()
            .is_none()
    );
    store
        .upsert_consent(consent_row(1, 1, "abc"))
        .await
        .unwrap();
    assert!(
        store
            .find_consent(oauth_common::id(1), "user", "ABC")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        !store
            .revoke_consent(oauth_common::id(1), "user", "ABC", oauth_common::NOW)
            .await
            .unwrap()
    );
    assert!(
        store
            .revoke_consent(oauth_common::id(1), "user", "abc", oauth_common::NOW)
            .await
            .unwrap()
    );
    clean().await;
    restore_binary_collation().await;
}
