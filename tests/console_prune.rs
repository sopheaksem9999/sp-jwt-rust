//! SPAPI-48 Task 7: `TokenStore::prune_expired` (memory and SQLite), the bounded batch runner
//! and the `sp-jwt:prune` command.

mod console_common;
mod prune_common;

use std::sync::Arc;

use console_common::Rig;
use laravel::foundation::Application;
use laravel::testing::prelude::*;
use prune_common::*;
use sp_jwt_rust::console::batch::{MAX_BATCHES, prune_tokens, prune_tokens_bounded};
use sp_jwt_rust::testing::test_builder;
use sp_jwt_rust::{
    FixedClock, MemoryTokenStore, SpJwtError, SpJwtRustServiceProvider, SqlTokenStore, TokenStore,
};

// ---- the store contract --------------------------------------------------------------------

#[tokio::test]
async fn memory_store_prunes_by_the_retention_rules() {
    all_scenarios(&MemoryTokenStore::default()).await;
}

#[tokio::test]
async fn memory_store_indexes_stay_consistent_after_prune() {
    // a pruned session must not keep revoke/delete paths alive or break later inserts
    let store = MemoryTokenStore::default();
    let t = tag();
    let gone = put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert_eq!(
        store
            .revoke_session(gone.access.session_id, NOW)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .delete_for_subjects("user", std::slice::from_ref(&t))
            .await
            .unwrap(),
        0
    );
    let again = put(&store, &Pair::new(&t)).await;
    assert!(has_access(&store, &again).await);
}

thread_local! {
    static DIR: std::cell::RefCell<Option<tempfile::TempDir>> = const { std::cell::RefCell::new(None) };
}

fn sqlite_app() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("prune.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new().with_clock(Arc::new(FixedClock::new(NOW))))
        .with_env("SP_JWT_STORE", "database")
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_store_prunes_by_the_retention_rules(app: Application) {
    app.command("migrate").await.assert_successful();
    all_scenarios(&SqlTokenStore::new(None)).await;
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_prune_is_one_transaction_per_batch_and_survives_a_second_run(app: Application) {
    app.command("migrate").await.assert_successful();
    let store = SqlTokenStore::new(None);
    let t = tag();
    for _ in 0..5 {
        put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    }
    let first = store
        .prune_expired(params(30, 30, 100, false))
        .await
        .unwrap();
    assert_eq!(first, report(5, 5));
    assert_eq!(
        store
            .prune_expired(params(30, 30, 100, false))
            .await
            .unwrap(),
        report(0, 0)
    );
}

// ---- the batch runner ------------------------------------------------------------------------

#[tokio::test]
async fn runner_drains_a_large_backlog_in_batches() {
    let store = MemoryTokenStore::default();
    let t = tag();
    for _ in 0..35 {
        put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    }
    let out = prune_tokens(&store, params(30, 30, 10, false))
        .await
        .unwrap();
    assert!(out.complete);
    assert_eq!(out.report, report(35, 35));
    // idempotent
    let out = prune_tokens(&store, params(30, 30, 10, false))
        .await
        .unwrap();
    assert_eq!(out.report, report(0, 0));
}

#[tokio::test]
async fn runner_dry_run_makes_one_counting_call_and_deletes_nothing() {
    let store = MemoryTokenStore::default();
    let t = tag();
    let rows = put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    let out = prune_tokens(&store, params(30, 30, 1, true)).await.unwrap();
    assert_eq!(out.report, report(1, 1));
    assert!(has_refresh(&store, &rows).await);
}

#[tokio::test]
async fn runner_stops_at_the_ceiling_and_says_it_is_incomplete() {
    let store = MemoryTokenStore::default();
    let t = tag();
    for _ in 0..30 {
        put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    }
    // 30 pairs, chunk 5: needs 6+ batches; a ceiling of 3 stops after 15 of them
    let out = prune_tokens_bounded(&store, params(30, 30, 5, false), 3)
        .await
        .unwrap();
    assert!(!out.complete);
    assert_eq!(out.report, report(15, 15));
    const { assert!(MAX_BATCHES >= 1000 && MAX_BATCHES <= 1_000_000) };
}

#[tokio::test]
async fn runner_propagates_store_errors_and_an_unsupported_store_is_an_error() {
    let store = NoPrune(MemoryTokenStore::default());
    let err = prune_tokens(&store, params(30, 30, 10, false))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)), "{err:?}");
    let err = prune_tokens(&store, params(30, 30, 10, true))
        .await
        .unwrap_err();
    assert!(
        matches!(err, SpJwtError::Store(_)),
        "dry run on an unsupported store must not report 0"
    );
}

// ---- the command ------------------------------------------------------------------------------

fn rig_with_store(store: Arc<dyn TokenStore>) -> Rig {
    Rig::with_provider(
        SpJwtRustServiceProvider::new()
            .with_token_store(store)
            .with_clock(Arc::new(FixedClock::new(NOW))),
        |b| b,
    )
}

fn out_all(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

#[laravel::test]
async fn refuses_without_dry_run_or_force_exit_1() {
    let store = Arc::new(MemoryTokenStore::default());
    let t = tag();
    let rows = put(&*store, &Pair::new(&t).expired_days_ago(40)).await;
    let rig = rig_with_store(store.clone());
    let cmd = rig.app.command("sp-jwt:prune").await;
    cmd.assert_failed();
    assert!(
        cmd.error_output().contains("--dry-run"),
        "{}",
        cmd.error_output()
    );
    assert!(
        has_refresh(&*store, &rows).await,
        "refused run deleted rows"
    );
}

#[laravel::test]
async fn dry_run_counts_and_deletes_nothing_and_force_deletes() {
    let store = Arc::new(MemoryTokenStore::default());
    let t = tag();
    let stale = put(&*store, &Pair::new(&t).expired_days_ago(40)).await;
    let live = put(&*store, &Pair::new(&t)).await;
    let rig = rig_with_store(store.clone());
    let dry = rig.app.command("sp-jwt:prune --dry-run").await;
    dry.assert_successful();
    dry.assert_output_contains("Would prune 2 token records.");
    assert!(has_refresh(&*store, &stale).await);
    // both flags: the dry run wins
    rig.app
        .command("sp-jwt:prune --dry-run --force")
        .await
        .assert_successful();
    assert!(
        has_refresh(&*store, &stale).await,
        "--dry-run with --force deleted rows"
    );
    let real = rig.app.command("sp-jwt:prune --force").await;
    real.assert_successful();
    real.assert_output_contains("Pruned 2 token records.");
    assert!(!has_refresh(&*store, &stale).await);
    assert!(has_refresh(&*store, &live).await && has_access(&*store, &live).await);
}

#[laravel::test]
async fn day_and_chunk_options_are_honoured() {
    let store = Arc::new(MemoryTokenStore::default());
    let t = tag();
    let ten = put(&*store, &Pair::new(&t).expired_days_ago(10)).await;
    let rig = rig_with_store(store.clone());
    rig.app
        .command("sp-jwt:prune --force")
        .await
        .assert_successful();
    assert!(
        has_refresh(&*store, &ten).await,
        "default 30 days keeps a 10 day old row"
    );
    rig.app
        .command("sp-jwt:prune --force --expired-days=5 --chunk=1")
        .await
        .assert_successful()
        .assert_output_contains("Pruned 2 token records.");
    assert!(!has_refresh(&*store, &ten).await);
}

#[laravel::test]
async fn chunk_zero_or_over_10000_and_days_zero_are_refused() {
    let store = Arc::new(MemoryTokenStore::default());
    let t = tag();
    let rows = put(&*store, &Pair::new(&t).expired_days_ago(400)).await;
    let rig = rig_with_store(store.clone());
    for args in [
        "--chunk=0",
        "--chunk=10001",
        "--chunk=-1",
        "--expired-days=0",
        "--revoked-days=0",
        "--expired-days=-3",
        "--expired-days=100000000",
    ] {
        let cmd = rig
            .app
            .command(&format!("sp-jwt:prune --force {args}"))
            .await;
        cmd.assert_failed();
        assert!(has_refresh(&*store, &rows).await, "{args} deleted rows");
    }
    // the boundary values are accepted
    rig.app
        .command("sp-jwt:prune --dry-run --chunk=10000 --expired-days=1 --revoked-days=1")
        .await
        .assert_successful();
    rig.app
        .command("sp-jwt:prune --dry-run --chunk=1")
        .await
        .assert_successful();
}

#[laravel::test]
async fn store_without_prune_support_exits_1_with_a_refusal_not_zero_pruned() {
    let rig = rig_with_store(Arc::new(NoPrune(MemoryTokenStore::default())));
    for args in ["--force", "--dry-run"] {
        let cmd = rig.app.command(&format!("sp-jwt:prune {args}")).await;
        cmd.assert_failed();
        let out = out_all(&cmd);
        assert!(out.contains("cannot prune"), "{out}");
        assert!(
            !out.contains("Pruned 0") && !out.contains("Would prune 0"),
            "{out}"
        );
    }
}

#[laravel::test]
async fn commands_print_counts_only_no_ids_hashes_or_secrets() {
    let store = Arc::new(MemoryTokenStore::default());
    let t = format!("user-{}", tag());
    let rows = put(&*store, &Pair::new(&t).expired_days_ago(40)).await;
    let rig = rig_with_store(store.clone());
    let cmd = rig.app.command("sp-jwt:prune --force").await;
    let out = out_all(&cmd);
    for secret in [
        "HASHED-SECRET-VALUE".to_owned(),
        t,
        rows.access.id.to_string(),
        rows.refresh.id.to_string(),
        rows.access.session_id.to_string(),
    ] {
        assert!(!out.contains(&secret), "{secret} printed");
    }
}

#[laravel::test(app = sqlite_app)]
async fn sqlite_command_end_to_end_with_force(app: Application) {
    app.command("migrate").await.assert_successful();
    let store = SqlTokenStore::new(None);
    let t = tag();
    let stale = put(&store, &Pair::new(&t).expired_days_ago(40)).await;
    let live = put(&store, &Pair::new(&t)).await;
    let dry = app.command("sp-jwt:prune --dry-run").await;
    dry.assert_successful();
    dry.assert_output_contains("Would prune 2 token records.");
    assert!(has_refresh(&store, &stale).await);
    let cmd = app.command("sp-jwt:prune --force").await;
    cmd.assert_successful();
    cmd.assert_output_contains("Pruned 2 token records.");
    assert!(!has_refresh(&store, &stale).await);
    assert!(has_refresh(&store, &live).await && has_access(&store, &live).await);
}

#[tokio::test]
async fn backlog_of_stale_refresh_rows_with_live_access_rows_drains_fully() {
    // 35 stale refresh rows, chunk 10: every batch reports refresh rows only; the runner must
    // keep going until a batch is short on BOTH counts.
    let store = MemoryTokenStore::default();
    let t = tag();
    for _ in 0..35 {
        put(&store, &Pair::new(&t).refresh_revoked_days_ago(40)).await;
    }
    let out = prune_tokens(&store, params(30, 30, 10, false))
        .await
        .unwrap();
    assert!(out.complete);
    assert_eq!(out.report, report(35, 0));
}

#[laravel::test]
async fn command_exits_1_and_says_so_when_the_batch_ceiling_is_hit() {
    let rig = rig_with_store(Arc::new(Endless(MemoryTokenStore::default())));
    let cmd = rig.app.command("sp-jwt:prune --force --chunk=10").await;
    cmd.assert_failed();
    assert!(
        cmd.error_output().contains("batch ceiling"),
        "{}",
        cmd.error_output()
    );
    // counts only, and the partial work is reported
    assert!(cmd.output().contains("Pruned "));
}
