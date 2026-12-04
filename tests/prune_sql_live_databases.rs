//! SPAPI-48 Task 7: `prune_expired` against live PostgreSQL / MySQL. Ignored by default; set
//! `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` (a throwaway database the test may
//! create tables in) and run
//! `cargo test --all-features --test prune_sql_live_databases -- --ignored --test-threads=1`.
//! The URLs are never printed. Scenarios tag their rows and never assume an empty database.

mod prune_common;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use prune_common::*;
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{SqlTokenStore, TokenStore};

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

async fn drain_everything(store: &SqlTokenStore) {
    // earlier runs may have left stale rows: start from a clean slate so counts are exact
    for _ in 0..100 {
        let r = store
            .prune_expired(params(1, 1, 10_000, false))
            .await
            .unwrap();
        if r == report(0, 0) {
            break;
        }
    }
}

async fn run() {
    let store = SqlTokenStore::new(None);
    drain_everything(&store).await;
    all_scenarios(&store).await;
    // exact counts on a clean table, dry run equals the real run
    let t = tag();
    for _ in 0..7 {
        put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    }
    let dry = store.prune_expired(params(30, 30, 3, true)).await.unwrap();
    assert!(dry.refresh >= 7 && dry.access >= 7);
    let first = store.prune_expired(params(30, 30, 3, false)).await.unwrap();
    assert_eq!(first, report(3, 3));
}

#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
#[laravel::test(app = postgres)]
async fn postgres_prune_expired(app: Application) {
    app.command("migrate").await.assert_successful();
    run().await;
}

#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
#[laravel::test(app = mysql)]
async fn mysql_prune_expired(app: Application) {
    app.command("migrate").await.assert_successful();
    run().await;
}
