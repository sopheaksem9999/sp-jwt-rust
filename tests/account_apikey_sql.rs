//! SPAPI-45 Task 7: the SQL account-token and API key stores against a real, file-backed SQLite
//! database (WAL, busy timeout), dialect snapshots, and ignored live PostgreSQL / MySQL variants
//! (`SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL`, a throwaway database; run with
//! `-- --ignored --test-threads=1`; the URLs are never printed).
//!
//! File-backed on purpose: `sqlite::memory:` is one database per connection, which cannot show
//! real concurrency.

mod account_common;
mod api_key_common;

use std::cell::RefCell;
use std::sync::Arc;

use account_common::{CaptureSender, EMAIL, Rig as AccountRig, email_row, id, reset_row};
use api_key_common::{NOW, Rig as KeyRig, ctx};
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::{Map, Value, json};
use sp_jwt_rust::modules::account::{
    AccountTokenStore, EmailVerificationBroker, ParsedToken, PasswordResetBroker,
    SqlAccountTokenStore,
};
use sp_jwt_rust::modules::api_keys::{
    ApiKeyInsertOutcome, ApiKeyRecord, ApiKeyRotateOutcome, ApiKeyStore, SqlApiKeyStore,
};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{Dialect, SpJwtError, SpJwtRustServiceProvider};
use uuid::Uuid;

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("account.db").display()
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

async fn rows(sql: &str) -> Vec<laravel::db::AnyRow> {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap()
}

async fn exec(sql: &str) {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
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

fn key_row(n: u128, owner: &str, public_id: &str) -> ApiKeyRecord {
    ApiKeyRecord {
        id: id(n),
        owner_type: "tenant".into(),
        owner_id: owner.into(),
        created_by_type: Some("user".into()),
        created_by_id: Some("admin-1".into()),
        name: "ERP sync".into(),
        prefix: "spak".into(),
        environment: "live".into(),
        public_id: public_id.into(),
        secret_hash: "h".repeat(64),
        hash_key_id: Some("default".into()),
        key_preview: "spak_live_abcdef012...beef".into(),
        scopes: vec!["invoices.write".into(), "orders:read".into()],
        claims: {
            let mut m = Map::new();
            m.insert("company_id".into(), json!(7));
            m
        },
        allowed_ips: Some(vec!["203.0.113.0/24".into()]),
        last_used_at: None,
        revoked_at: None,
        expires_at: None,
        created_at: NOW,
    }
}

// ---- migrations ---------------------------------------------------------------------------

#[laravel::test(app = create)]
async fn migrations_create_tables_with_php_columns_indexes_and_unique_public_id(app: Application) {
    migrated(&app).await;
    assert_eq!(
        names("PRAGMA table_info(sp_jwt_email_verification_tokens)").await,
        [
            "id",
            "user_type",
            "user_id",
            "email_hash",
            "email_masked",
            "token_hash",
            "hash_key_id",
            "metadata",
            "sent_at",
            "verified_at",
            "expires_at",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        names("PRAGMA table_info(sp_jwt_password_reset_tokens)").await,
        [
            "id",
            "user_type",
            "user_id",
            "email_hash",
            "email_masked",
            "token_hash",
            "hash_key_id",
            "attempts",
            "max_attempts",
            "metadata",
            "sent_at",
            "used_at",
            "expires_at",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        names("PRAGMA table_info(sp_jwt_api_keys)").await,
        [
            "id",
            "owner_type",
            "owner_id",
            "created_by_type",
            "created_by_id",
            "name",
            "prefix",
            "environment",
            "public_id",
            "secret_hash",
            "hash_key_id",
            "key_preview",
            "scopes",
            "claims",
            "allowed_ips",
            "last_used_at",
            "revoked_at",
            "expires_at",
            "created_at",
            "updated_at"
        ]
    );
    let indexes = names("SELECT name FROM sqlite_master WHERE type = 'index'").await;
    for expected in [
        "sp_jwt_email_verification_tokens_email_index",
        "sp_jwt_email_verification_tokens_hash_key_index",
        "sp_jwt_email_verification_tokens_sent_index",
        "sp_jwt_email_verification_tokens_verified_index",
        "sp_jwt_email_verification_tokens_expiry_index",
        "sp_jwt_email_verification_tokens_user_index",
        "sp_jwt_password_reset_tokens_email_index",
        "sp_jwt_password_reset_tokens_hash_key_index",
        "sp_jwt_password_reset_tokens_sent_index",
        "sp_jwt_password_reset_tokens_used_index",
        "sp_jwt_password_reset_tokens_expiry_index",
        "sp_jwt_password_reset_tokens_user_index",
        "sp_jwt_api_keys_prefix_index",
        "sp_jwt_api_keys_public_id_unique",
        "sp_jwt_api_keys_hash_key_index",
        "sp_jwt_api_keys_last_used_index",
        "sp_jwt_api_keys_revoked_index",
        "sp_jwt_api_keys_expiry_index",
        "sp_jwt_api_keys_owner_index",
        "sp_jwt_api_keys_creator_index",
    ] {
        assert!(indexes.iter().any(|i| i == expected), "missing {expected}");
    }
    let unique = rows(
        "SELECT \"unique\" AS u FROM pragma_index_list('sp_jwt_api_keys') \
         WHERE name = 'sp_jwt_api_keys_public_id_unique'",
    )
    .await;
    assert_eq!(unique[0].try_get::<i64>("u").unwrap(), 1);
}

// ---- account token store ---------------------------------------------------------------

async fn account_scenarios(store: &SqlAccountTokenStore) {
    account_common::account_store_contract(store).await;
}

#[laravel::test(app = create)]
async fn sql_account_store_satisfies_the_store_contract(app: Application) {
    migrated(&app).await;
    account_scenarios(&SqlAccountTokenStore::new(None)).await;
}

#[laravel::test(app = create)]
async fn stored_rows_hold_hashes_and_round_trip_metadata_and_null_sent_at(app: Application) {
    migrated(&app).await;
    let store = SqlAccountTokenStore::new(None);
    let mut e = email_row(1, "u1", NOW, NOW + 3600);
    e.metadata = json!({"redirect": "/home", "n": 3});
    e.sent_at = None;
    e.hash_key_id = None;
    store.insert_email(e.clone()).await.unwrap();
    assert_eq!(store.find_email(id(1)).await.unwrap().unwrap(), e);
    let mut r = reset_row(2, "u1", NOW, NOW + 3600);
    r.metadata = Value::Null;
    r.sent_at = None;
    store.insert_reset(r.clone()).await.unwrap();
    assert_eq!(store.find_reset(id(2)).await.unwrap().unwrap(), r);
    let dump: String = rows("SELECT * FROM sp_jwt_password_reset_tokens")
        .await
        .iter()
        .map(|row| row.try_get::<String>("token_hash").unwrap())
        .collect();
    assert!(!dump.contains('.'), "no plaintext token form is stored");
}

#[laravel::test(app = create)]
async fn fifty_concurrent_consume_email_and_consume_reset_have_one_winner(app: Application) {
    migrated(&app).await;
    let store = Arc::new(SqlAccountTokenStore::new(None));
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    let wins = fifty(|_| {
        let store = store.clone();
        async move { store.consume_email(id(1), NOW + 5).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 1);

    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    let wins = fifty(|_| {
        let store = store.clone();
        async move { store.consume_reset(id(10), NOW + 5).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 1);
}

#[laravel::test(app = create)]
async fn reserve_reset_attempt_is_atomic_across_fifty_tasks_exactly_max_succeed(app: Application) {
    migrated(&app).await;
    let store = Arc::new(SqlAccountTokenStore::new(None));
    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    let results = fifty(|_| {
        let store = store.clone();
        async move { store.reserve_reset_attempt(id(10), NOW + 1).await.unwrap() }
    })
    .await;
    assert_eq!(results.into_iter().filter(|w| *w).count(), 5);
    assert_eq!(store.find_reset(id(10)).await.unwrap().unwrap().attempts, 5);
    // an expired or used row reserves nothing
    store
        .insert_reset(reset_row(11, "u2", NOW, NOW + 10))
        .await
        .unwrap();
    assert!(!store.reserve_reset_attempt(id(11), NOW + 10).await.unwrap());
    assert!(store.consume_reset(id(11), NOW + 1).await.unwrap());
    assert!(!store.reserve_reset_attempt(id(11), NOW + 2).await.unwrap());
}

#[laravel::test(app = create)]
async fn insert_reset_and_consume_reset_update_subject_rows_in_one_transaction(app: Application) {
    migrated(&app).await;
    let store = SqlAccountTokenStore::new(None);
    store
        .insert_reset(reset_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_reset(reset_row(5, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    // A failing insert (duplicate id) must leave the subject's pending row alone: the kill of
    // the older rows and the insert are one transaction.
    assert!(
        store
            .insert_reset(reset_row(1, "u1", NOW + 1, NOW + 3600))
            .await
            .is_err()
    );
    assert!(
        store
            .find_reset(id(1))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    // a successful insert kills the subject's pending rows (not another subject's)
    store
        .insert_reset(reset_row(2, "u1", NOW + 2, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        store.find_reset(id(1)).await.unwrap().unwrap().used_at,
        Some(NOW + 2)
    );
    assert!(
        store
            .find_reset(id(5))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    // two live rows of one subject (what two racing creates leave): the winner's consume kills
    // the other in the same step
    exec("UPDATE sp_jwt_password_reset_tokens SET used_at = NULL WHERE user_id = 'u1'").await;
    assert!(store.consume_reset(id(2), NOW + 9).await.unwrap());
    for n in [1, 2] {
        assert_eq!(
            store.find_reset(id(n)).await.unwrap().unwrap().used_at,
            Some(NOW + 9)
        );
    }
    assert!(
        store
            .find_reset(id(5))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
}

#[laravel::test(app = create)]
async fn revoke_for_subject_and_delete_are_scoped_and_idempotent(app: Application) {
    migrated(&app).await;
    let store = SqlAccountTokenStore::new(None);
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_email(email_row(2, "u1", NOW + 1, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_email(email_row(3, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_email_for_subject("user", "u1", NOW + 5)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .revoke_email_for_subject("user", "u1", NOW + 6)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .revoke_email_for_subject("other", "u2", NOW + 6)
            .await
            .unwrap(),
        0
    );
    assert!(!store.consume_email(id(1), NOW + 7).await.unwrap());
    assert!(store.consume_email(id(3), NOW + 7).await.unwrap());

    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_reset_for_subject("user", "u1", NOW + 5)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .revoke_reset_for_subject("user", "u1", NOW + 5)
            .await
            .unwrap(),
        0
    );
    store.delete_email(id(1)).await.unwrap();
    store.delete_email(id(1)).await.unwrap();
    store.delete_reset(id(10)).await.unwrap();
    store.delete_reset(id(10)).await.unwrap();
    assert!(store.find_email(id(1)).await.unwrap().is_none());
    assert!(store.find_reset(id(10)).await.unwrap().is_none());
}

#[laravel::test(app = create)]
async fn store_errors_never_carry_sql_or_driver_text(app: Application) {
    // no migration: every query fails
    let _ = &app;
    let store = SqlAccountTokenStore::new(None);
    let error = store.find_email(id(1)).await.unwrap_err();
    let SpJwtError::Store(text) = &error else {
        panic!("{error:?}");
    };
    assert!(!text.to_lowercase().contains("select") && !text.contains("sp_jwt"));
    let keys = SqlApiKeyStore::new(None);
    let error = keys.find(id(1)).await.unwrap_err();
    let SpJwtError::Store(text) = &error else {
        panic!("{error:?}");
    };
    assert!(!text.to_lowercase().contains("select") && !text.contains("sp_jwt"));
}

// ---- brokers over SQL --------------------------------------------------------------------

#[laravel::test(app = create)]
async fn email_and_reset_brokers_round_trip_through_sql(app: Application) {
    migrated(&app).await;
    let store = Arc::new(SqlAccountTokenStore::new(None));
    let rig = AccountRig::new();
    let sender = Arc::new(CaptureSender::default());
    let email = EmailVerificationBroker::new(
        store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        rig.cfg.email_verification.clone(),
    )
    .with_sender(sender.clone());
    let d = email
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let token = d.token.expose().to_owned();
    let verified = email.verify_email_token(&token).await.unwrap();
    assert!(verified.email_matches(&rig.hasher, EMAIL));
    assert!(
        email.verify_email_token(&token).await.is_err(),
        "single use"
    );

    let reset = PasswordResetBroker::new(
        store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        rig.cfg.password_reset.clone(),
    );
    let first = reset
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let second = reset
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert!(
        reset
            .verify_reset_token(first.token.expose())
            .await
            .is_err(),
        "a newer reset kills the older"
    );
    // five wrong guesses lock the row, even for the right secret afterwards
    let wrong = format!("{}.{}", second.token_id, "0".repeat(64));
    for _ in 0..5 {
        assert!(reset.verify_reset_token(&wrong).await.is_err());
    }
    assert!(
        reset
            .consume_reset_token(second.token.expose())
            .await
            .is_err()
    );
    let third = reset
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let parsed = ParsedToken::parse(third.token.expose()).unwrap();
    assert!(!parsed.secret.expose().is_empty());
    let consumed = reset
        .consume_reset_token(third.token.expose())
        .await
        .unwrap();
    assert!(consumed.email_matches(&rig.hasher, EMAIL));
    assert!(
        reset
            .consume_reset_token(third.token.expose())
            .await
            .is_err()
    );
}

// ---- API key store -----------------------------------------------------------------------

async fn key_store_scenarios(store: &SqlApiKeyStore) {
    let row = key_row(1, "7", "abcdefghij012345");
    assert_eq!(
        store.insert(row.clone()).await.unwrap(),
        ApiKeyInsertOutcome::Inserted
    );
    assert_eq!(store.find(id(1)).await.unwrap().unwrap(), row);
    assert_eq!(
        store
            .find_by_public_id("abcdefghij012345")
            .await
            .unwrap()
            .unwrap(),
        row
    );
    assert!(
        store
            .find_by_public_id("ABCDEFGHIJ012345")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.find(id(99)).await.unwrap().is_none());
    // null optional fields round trip
    let mut bare = key_row(2, "7", "bbbbbbbbbb000001");
    bare.allowed_ips = None;
    bare.created_by_type = None;
    bare.created_by_id = None;
    bare.hash_key_id = None;
    bare.expires_at = Some(NOW + 100);
    bare.scopes = Vec::new();
    bare.claims = Map::new();
    store.insert(bare.clone()).await.unwrap();
    assert_eq!(store.find(id(2)).await.unwrap().unwrap(), bare);
    let mut empty_list = key_row(3, "7", "cccccccccc000002");
    empty_list.allowed_ips = Some(Vec::new());
    store.insert(empty_list.clone()).await.unwrap();
    assert_eq!(
        store.find(id(3)).await.unwrap().unwrap().allowed_ips,
        Some(Vec::new()),
        "an empty list stays distinct from none"
    );

    // touch
    store.touch_last_used(id(1), NOW + 9).await.unwrap();
    store.touch_last_used(id(99), NOW + 9).await.unwrap();
    assert_eq!(
        store.find(id(1)).await.unwrap().unwrap().last_used_at,
        Some(NOW + 9)
    );

    // owner predicates are part of the statement
    assert!(
        !store
            .revoke(id(1), Some(("tenant", "8")), NOW + 10)
            .await
            .unwrap()
    );
    assert!(
        !store
            .revoke(id(1), Some(("other", "7")), NOW + 10)
            .await
            .unwrap()
    );
    assert!(
        store
            .find(id(1))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert!(
        store
            .revoke(id(1), Some(("tenant", "7")), NOW + 10)
            .await
            .unwrap()
    );
    assert!(!store.revoke(id(1), None, NOW + 11).await.unwrap());
    assert_eq!(
        store.find(id(1)).await.unwrap().unwrap().revoked_at,
        Some(NOW + 10)
    );

    // revoke_for_owner: only that owner's live rows
    store
        .insert(key_row(4, "9", "dddddddddd000003"))
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_for_owner("tenant", "7", NOW + 12)
            .await
            .unwrap(),
        2
    );
    assert_eq!(
        store
            .revoke_for_owner("tenant", "7", NOW + 13)
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .find(id(4))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
}

#[laravel::test(app = create)]
async fn sql_api_key_store_round_trips_and_scopes_revocation(app: Application) {
    migrated(&app).await;
    key_store_scenarios(&SqlApiKeyStore::new(None)).await;
}

#[laravel::test(app = create)]
async fn duplicate_public_id_maps_to_duplicate_outcome_not_a_store_error(app: Application) {
    migrated(&app).await;
    let store = SqlApiKeyStore::new(None);
    store
        .insert(key_row(1, "7", "abcdefghij012345"))
        .await
        .unwrap();
    assert_eq!(
        store
            .insert(key_row(2, "7", "abcdefghij012345"))
            .await
            .unwrap(),
        ApiKeyInsertOutcome::DuplicatePublicId
    );
    assert!(store.find(id(2)).await.unwrap().is_none());
    // a duplicate primary key is a store error, not a duplicate public id
    assert!(
        store
            .insert(key_row(1, "7", "zzzzzzzzzz000009"))
            .await
            .is_err()
    );
    // rotate onto a taken public id changes nothing, the old key stays live
    store
        .insert(key_row(3, "7", "eeeeeeeeee000004"))
        .await
        .unwrap();
    let outcome = store
        .rotate(id(3), None, NOW + 1, key_row(4, "7", "abcdefghij012345"))
        .await
        .unwrap();
    assert_eq!(outcome, ApiKeyRotateOutcome::DuplicatePublicId);
    assert!(
        store
            .find(id(3))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert!(store.find(id(4)).await.unwrap().is_none());
}

#[laravel::test(app = create)]
async fn api_key_rotate_is_one_transaction_and_concurrent_rotations_yield_one_new_row(
    app: Application,
) {
    migrated(&app).await;
    let store = Arc::new(SqlApiKeyStore::new(None));
    store
        .insert(key_row(1, "7", "abcdefghij012345"))
        .await
        .unwrap();
    // unknown, wrong owner, revoked and expired keys: nothing changes
    for (old, owner) in [(id(99), None), (id(1), Some(("tenant", "8")))] {
        let out = store
            .rotate(old, owner, NOW + 1, key_row(50, "7", "ffffffffff000050"))
            .await
            .unwrap();
        assert_eq!(out, ApiKeyRotateOutcome::Unavailable);
    }
    assert!(store.find(id(50)).await.unwrap().is_none());
    let mut expiring = key_row(2, "7", "gggggggggg000005");
    expiring.expires_at = Some(NOW + 10);
    store.insert(expiring).await.unwrap();
    assert_eq!(
        store
            .rotate(id(2), None, NOW + 10, key_row(51, "7", "ffffffffff000051"))
            .await
            .unwrap(),
        ApiKeyRotateOutcome::Unavailable,
        "the expiry second is expired"
    );

    let outcomes = fifty(|n| {
        let store = store.clone();
        async move {
            let new_id = 100 + n as u128;
            let public = format!("rot{n:013}");
            store
                .rotate(
                    id(1),
                    Some(("tenant", "7")),
                    NOW + 1,
                    key_row(new_id, "7", &public),
                )
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == ApiKeyRotateOutcome::Rotated)
            .count(),
        1
    );
    let created = rows("SELECT id FROM sp_jwt_api_keys WHERE public_id LIKE 'rot%'").await;
    assert_eq!(created.len(), 1);
    assert_eq!(
        store.find(id(1)).await.unwrap().unwrap().revoked_at,
        Some(NOW + 1)
    );
}

#[laravel::test(app = create)]
async fn revoke_for_owner_racing_rotations_leaves_no_live_key(app: Application) {
    migrated(&app).await;
    revoke_race(Arc::new(SqlApiKeyStore::new(None)), "race").await;
}

/// Rotations of a key race `revoke_for_owner`: whichever interleaving wins, no live key of the
/// owner may remain once both returned.
async fn revoke_race(store: Arc<SqlApiKeyStore>, owner: &'static str) {
    for round in 0..8u128 {
        let old = 1_000 + round * 10;
        store
            .insert(key_row(old, owner, &format!("{owner}{round:08}")))
            .await
            .unwrap();
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let rotate = {
            let (store, barrier) = (store.clone(), barrier.clone());
            laravel::task::spawn(async move {
                barrier.wait().await;
                store
                    .rotate(
                        id(old),
                        None,
                        NOW + 1,
                        key_row(old + 1, owner, &format!("next{round:012}")),
                    )
                    .await
                    .ok()
            })
        };
        let revoke = {
            let (store, barrier) = (store.clone(), barrier.clone());
            laravel::task::spawn(async move {
                barrier.wait().await;
                store
                    .revoke_for_owner("tenant", owner, NOW + 2)
                    .await
                    .unwrap()
            })
        };
        let _ = rotate.await.unwrap();
        let _ = revoke.await.unwrap();
        let live = rows(&format!(
            "SELECT id FROM sp_jwt_api_keys WHERE owner_id = '{owner}' AND revoked_at IS NULL"
        ))
        .await;
        assert!(live.is_empty(), "round {round}: a rotated key survived");
    }
}

#[laravel::test(app = create)]
async fn revoke_for_owner_runs_the_owner_row_lock_on_postgres_and_mysql_dialects(app: Application) {
    migrated(&app).await;
    store_with(&app, Dialect::Sqlite)
        .insert(key_row(1, "7", "abcdefghij012345"))
        .await
        .unwrap();
    // SQLite rejects `FOR UPDATE`, so a statement rendered for MySQL fails exactly when the lock
    // statement is executed before the UPDATE.
    let mysql = store_with(&app, Dialect::Mysql);
    assert!(
        mysql
            .revoke_for_owner("tenant", "7", NOW + 1)
            .await
            .is_err()
    );
    assert!(
        store_with(&app, Dialect::Sqlite)
            .find(id(1))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none(),
        "the failed lock left the key live"
    );
    assert_eq!(
        store_with(&app, Dialect::Sqlite)
            .revoke_for_owner("tenant", "7", NOW + 1)
            .await
            .unwrap(),
        1
    );
}

fn store_with(_app: &Application, dialect: Dialect) -> SqlApiKeyStore {
    SqlApiKeyStore::new(None).with_dialect_for_tests(dialect)
}

#[laravel::test(app = create)]
async fn api_key_service_round_trips_through_sql(app: Application) {
    migrated(&app).await;
    let rig = KeyRig::new();
    let svc = rig.service_over(Arc::new(SqlApiKeyStore::new(None)));
    let made = svc.create_api_key(ctx("42")).await.unwrap();
    let key = made.plaintext_key.expose().to_owned();
    let principal = svc.validate_api_key(&key, None).await.unwrap();
    assert_eq!(principal.owner_id, "42");
    let rotated = svc.rotate_api_key(made.api_key.id).await.unwrap();
    assert!(svc.validate_api_key(&key, None).await.is_err());
    assert!(
        svc.validate_api_key(rotated.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    svc.revoke_api_key(rotated.api_key.id).await.unwrap();
    assert!(
        svc.validate_api_key(rotated.plaintext_key.expose(), None)
            .await
            .is_err()
    );
    let dump: String = rows("SELECT secret_hash, key_preview FROM sp_jwt_api_keys")
        .await
        .iter()
        .map(|r| r.try_get::<String>("secret_hash").unwrap())
        .collect();
    assert!(!dump.contains(key.split_once('.').unwrap().1));
    let _ = Uuid::nil();
}

// ---- dialect snapshots ---------------------------------------------------------------------

#[test]
fn account_statements_render_per_dialect_with_bound_placeholders() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let s = SqlAccountTokenStore::render_sql(d);
        let ph = |n: usize| match d {
            Dialect::Postgres => format!("${n}"),
            _ => "?".to_owned(),
        };
        let ex = |n: usize| match d {
            Dialect::Mysql => "BINARY ?".to_owned(),
            _ => ph(n),
        };
        assert_eq!(
            s.consume_email,
            format!(
                "UPDATE sp_jwt_email_verification_tokens SET verified_at = {}, updated_at = {} \
                 WHERE id = {} AND verified_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            )
        );
        assert_eq!(
            s.reserve_reset,
            format!(
                "UPDATE sp_jwt_password_reset_tokens SET attempts = attempts + 1, updated_at = {} \
                 WHERE id = {} AND used_at IS NULL AND expires_at > {} AND attempts < max_attempts",
                ph(1),
                ph(2),
                ph(3)
            )
        );
        assert_eq!(
            s.consume_reset,
            format!(
                "UPDATE sp_jwt_password_reset_tokens SET used_at = {}, updated_at = {} \
                 WHERE id = {} AND used_at IS NULL AND expires_at > {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            )
        );
        assert_eq!(
            s.mark_subject_reset_used,
            format!(
                "UPDATE sp_jwt_password_reset_tokens SET used_at = {}, updated_at = {} \
                 WHERE user_type = {} AND user_id = {} AND used_at IS NULL",
                ph(1),
                ph(2),
                ex(3),
                ex(4)
            )
        );
        assert_eq!(
            s.release_reset,
            format!(
                "UPDATE sp_jwt_password_reset_tokens SET attempts = attempts - 1 \
                 WHERE id = {} AND attempts > 0",
                ph(1)
            )
        );
        assert!(
            s.insert_reset
                .starts_with("INSERT INTO sp_jwt_password_reset_tokens (")
        );
        assert!(!s.consume_reset.contains("FOR UPDATE"));
    }
}

#[test]
fn api_key_revoke_and_rotate_statements_carry_owner_predicates_when_owner_given() {
    for d in [Dialect::Postgres, Dialect::Mysql, Dialect::Sqlite] {
        let s = SqlApiKeyStore::render_sql(d);
        let ph = |n: usize| match d {
            Dialect::Postgres => format!("${n}"),
            _ => "?".to_owned(),
        };
        let ex = |n: usize| match d {
            Dialect::Mysql => "BINARY ?".to_owned(),
            _ => ph(n),
        };
        assert_eq!(
            s.revoke,
            format!(
                "UPDATE sp_jwt_api_keys SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ph(3)
            )
        );
        assert_eq!(
            s.revoke_owned,
            format!(
                "UPDATE sp_jwt_api_keys SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL AND owner_type = {} AND owner_id = {}",
                ph(1),
                ph(2),
                ph(3),
                ex(4),
                ex(5)
            )
        );
        assert_eq!(
            s.rotate_revoke,
            format!(
                "UPDATE sp_jwt_api_keys SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > {})",
                ph(1),
                ph(2),
                ph(3),
                ph(4)
            )
        );
        assert_eq!(
            s.rotate_revoke_owned,
            format!(
                "UPDATE sp_jwt_api_keys SET revoked_at = {}, updated_at = {} \
                 WHERE id = {} AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > {}) \
                 AND owner_type = {} AND owner_id = {}",
                ph(1),
                ph(2),
                ph(3),
                ph(4),
                ex(5),
                ex(6)
            )
        );
        assert_eq!(
            s.revoke_for_owner,
            format!(
                "UPDATE sp_jwt_api_keys SET revoked_at = {}, updated_at = {} \
                 WHERE owner_type = {} AND owner_id = {} AND revoked_at IS NULL",
                ph(1),
                ph(2),
                ex(3),
                ex(4)
            )
        );
        // the row-lock a revoke-by-owner starts with exists on PostgreSQL and MySQL only
        match d {
            Dialect::Sqlite => assert!(s.lock_owner.is_none()),
            _ => assert_eq!(
                s.lock_owner.as_deref(),
                Some(
                    format!(
                        "SELECT id FROM sp_jwt_api_keys WHERE owner_type = {} AND owner_id = {} \
                         AND revoked_at IS NULL FOR UPDATE",
                        ex(1),
                        ex(2)
                    )
                    .as_str()
                )
            ),
        }
    }
}

/// Review item: MySQL/MariaDB compare text case-insensitively by default, so every owner,
/// subject and public-id predicate is a `BINARY` comparison there (exact match everywhere).
#[test]
fn mysql_owner_subject_and_public_id_predicates_compare_binary() {
    let k = SqlApiKeyStore::render_sql(Dialect::Mysql);
    for stmt in [&k.revoke_owned, &k.rotate_revoke_owned, &k.revoke_for_owner] {
        assert!(stmt.contains("owner_type = BINARY ?"), "{stmt}");
        assert!(stmt.contains("owner_id = BINARY ?"), "{stmt}");
    }
    let lock = k.lock_owner.as_deref().unwrap();
    assert!(lock.contains("owner_type = BINARY ?") && lock.contains("owner_id = BINARY ?"));
    assert!(k.select_by_public_id.contains("public_id = BINARY ?"));
    assert!(k.public_id_exists.contains("public_id = BINARY ?"));
    let a = SqlAccountTokenStore::render_sql(Dialect::Mysql);
    for stmt in [&a.revoke_email_subject, &a.mark_subject_reset_used] {
        assert!(stmt.contains("user_type = BINARY ?"), "{stmt}");
        assert!(stmt.contains("user_id = BINARY ?"), "{stmt}");
    }
    // the other dialects compare exactly already and stay unchanged
    for d in [Dialect::Postgres, Dialect::Sqlite] {
        assert!(
            !SqlApiKeyStore::render_sql(d)
                .revoke_owned
                .contains("BINARY")
        );
        assert!(
            !SqlAccountTokenStore::render_sql(d)
                .mark_subject_reset_used
                .contains("BINARY")
        );
    }
}

/// Owner/subject matching is exact: "Acme" and "ACME" are not "acme" (live, any database).
async fn exact_owner_scenarios() {
    let store = SqlApiKeyStore::new(None);
    store
        .insert(key_row(2_000, "acme", "exactownerlow001"))
        .await
        .unwrap();
    assert!(
        !store
            .revoke(id(2_000), Some(("tenant", "Acme")), NOW + 1)
            .await
            .unwrap()
    );
    assert!(
        store
            .find(id(2_000))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_eq!(
        store
            .rotate(
                id(2_000),
                Some(("tenant", "ACME")),
                NOW + 1,
                key_row(2_001, "ACME", "exactownerlow002")
            )
            .await
            .unwrap(),
        ApiKeyRotateOutcome::Unavailable
    );
    assert_eq!(
        store
            .revoke_for_owner("tenant", "ACME", NOW + 1)
            .await
            .unwrap(),
        0
    );
    assert!(
        store
            .find(id(2_000))
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_eq!(
        store
            .revoke_for_owner("tenant", "acme", NOW + 1)
            .await
            .unwrap(),
        1
    );

    let accounts = SqlAccountTokenStore::new(None);
    accounts
        .insert_email(email_row(2_100, "acme", NOW, NOW + 3600))
        .await
        .unwrap();
    accounts
        .insert_reset(reset_row(2_101, "acme", NOW, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        accounts
            .revoke_email_for_subject("user", "ACME", NOW + 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        accounts
            .revoke_reset_for_subject("user", "ACME", NOW + 1)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        accounts
            .revoke_reset_for_subject("user", "acme", NOW + 1)
            .await
            .unwrap(),
        1
    );
}

/// Review item: many rotations of different keys that all propose the same successor public id.
/// One wins, every other answers `DuplicatePublicId` (the service retries with a new id), never
/// a store error, and every loser's old key is still live.
async fn same_successor_id_race() {
    let store = Arc::new(SqlApiKeyStore::new(None));
    for n in 0..50u128 {
        store
            .insert(key_row(3_000 + n, "dup", &format!("dupold{n:010}")))
            .await
            .unwrap();
    }
    let outcomes = fifty(|n| {
        let store = store.clone();
        async move {
            store
                .rotate(
                    id(3_000 + n as u128),
                    None,
                    NOW + 1,
                    key_row(3_100 + n as u128, "dup", "dupsamesuccessor"),
                )
                .await
        }
    })
    .await;
    let rotated = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(ApiKeyRotateOutcome::Rotated)))
        .count();
    let duplicate = outcomes
        .iter()
        .filter(|o| matches!(o, Ok(ApiKeyRotateOutcome::DuplicatePublicId)))
        .count();
    assert_eq!((rotated, duplicate), (1, 49), "{outcomes:?}");
    let live = store
        .revoke_for_owner("tenant", "dup", NOW + 2)
        .await
        .unwrap();
    assert_eq!(live, 50, "49 untouched old keys plus the one successor");
}

// ---- live PostgreSQL / MySQL (ignored) ---------------------------------------------------

async fn live_scenarios() {
    exact_owner_scenarios().await;
    same_successor_id_race().await;
    account_scenarios(&SqlAccountTokenStore::new(None)).await;
    key_store_scenarios(&SqlApiKeyStore::new(None)).await;
    let store = Arc::new(SqlApiKeyStore::new(None));
    store
        .insert(key_row(500, "live", "livelivelive0001"))
        .await
        .unwrap();
    let outcomes = fifty(|n| {
        let store = store.clone();
        async move {
            store
                .rotate(
                    id(500),
                    None,
                    NOW + 1,
                    key_row(600 + n as u128, "live", &format!("liverot{n:09}")),
                )
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(
        outcomes
            .iter()
            .filter(|o| **o == ApiKeyRotateOutcome::Rotated)
            .count(),
        1
    );
    assert_eq!(
        store
            .insert(key_row(700, "live", "livelivelive0001"))
            .await
            .unwrap(),
        ApiKeyInsertOutcome::DuplicatePublicId
    );
    revoke_race(Arc::new(SqlApiKeyStore::new(None)), "liverace").await;
    let racing = Arc::new(SqlAccountTokenStore::new(None));
    racing
        .insert_reset(reset_row(800, "live", NOW, NOW + 3600))
        .await
        .unwrap();
    let wins = fifty(|_| {
        let racing = racing.clone();
        async move { racing.consume_reset(id(800), NOW + 5).await.unwrap() }
    })
    .await;
    assert_eq!(wins.into_iter().filter(|w| *w).count(), 1);
    racing
        .insert_reset(reset_row(801, "live2", NOW, NOW + 3600))
        .await
        .unwrap();
    let results = fifty(|_| {
        let racing = racing.clone();
        async move {
            racing
                .reserve_reset_attempt(id(801), NOW + 1)
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(results.into_iter().filter(|w| *w).count(), 5);
}

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn postgres_account_and_api_key_stores(app: Application) {
    migrated(&app).await;
    live_scenarios().await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn mysql_account_and_api_key_stores(app: Application) {
    migrated(&app).await;
    live_scenarios().await;
}
