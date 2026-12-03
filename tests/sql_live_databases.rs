//! SPAPI-40 Task 6: the same single-flight rotation against live PostgreSQL / MySQL. Ignored by
//! default; set `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` (a throwaway database the
//! test may create tables in) and run `cargo test --all-features -- --ignored`. The URLs are
//! never printed.

use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::Map;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    AccessTokenRecord, IssuedRows, RefreshTokenRecord, RotateOutcome, SpJwtRustServiceProvider,
    SqlTokenStore, TokenStore,
};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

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

fn pair(old_session: Uuid, user: &str) -> IssuedRows {
    let (access_id, refresh_id) = (Uuid::new_v4(), Uuid::new_v4());
    IssuedRows {
        access: AccessTokenRecord {
            id: access_id,
            user_type: "user".into(),
            user_id: user.into(),
            session_id: old_session,
            device_id: None,
            device_name: None,
            subject_type: None,
            subject_id: None,
            scopes: vec!["a".into()],
            claims: Map::new(),
            issuer: "https://issuer.test".into(),
            audience: None,
            key_id: None,
            ip_address: None,
            user_agent: None,
            last_used_at: None,
            revoked_at: None,
            expires_at: NOW + 900,
            created_at: NOW,
        },
        refresh: RefreshTokenRecord {
            id: refresh_id,
            access_token_id: access_id,
            user_type: "user".into(),
            user_id: user.into(),
            session_id: old_session,
            secret_hash: "ab".repeat(32),
            hash_key_id: Some("default".into()),
            scopes: vec!["a".into()],
            claims: Map::new(),
            replaced_by_id: None,
            revoked_at: None,
            expires_at: NOW + 86_400,
            created_at: NOW,
        },
    }
}

async fn fifty_way_rotation() {
    let store = Arc::new(SqlTokenStore::new(None));
    let session = Uuid::new_v4();
    let first = pair(session, "1");
    store.insert_pair(first.clone()).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (store, barrier, old) = (store.clone(), barrier.clone(), first.refresh.id);
        handles.push(laravel::task::spawn(async move {
            let next = pair(session, "1");
            barrier.wait().await;
            store.rotate(old, NOW + 5, next).await
        }));
    }
    let (mut winners, mut losers) = (0, 0);
    for handle in handles {
        match handle.await.unwrap().unwrap() {
            RotateOutcome::Rotated { .. } => winners += 1,
            RotateOutcome::Reused { .. } => losers += 1,
            RotateOutcome::Missing => panic!("the row exists"),
        }
    }
    assert_eq!((winners, losers), (1, 49));
}

#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
#[laravel::test(app = postgres)]
async fn postgres_fifty_concurrent_rotates_one_winner(app: Application) {
    app.command("migrate").await.assert_successful();
    fifty_way_rotation().await;
}

#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
#[laravel::test(app = mysql)]
async fn mysql_fifty_concurrent_rotates_one_winner(app: Application) {
    app.command("migrate").await.assert_successful();
    fifty_way_rotation().await;
}
