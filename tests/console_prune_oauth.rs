//! SPAPI-48 Task 7: `sp-jwt:prune --oauth`.

mod console_common;
mod oauth_common;

use std::sync::Arc;

use console_common::Rig;
use laravel::testing::prelude::*;
use oauth_common::*;
use sp_jwt_rust::modules::oauth::{
    MemoryOAuthStore, OAuthClientStore, OAuthGrantStore, OAuthTokenStore,
};
use sp_jwt_rust::{FixedClock, SpJwtRustServiceProvider};

fn world() -> (Rig, Arc<MemoryOAuthStore>) {
    let store = Arc::new(MemoryOAuthStore::default());
    let rig = Rig::with_provider(
        SpJwtRustServiceProvider::new()
            .with_clock(Arc::new(FixedClock::new(NOW)))
            .with_oauth_store(store.clone()),
        |b| b.with_env("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
    );
    (rig, store)
}

#[laravel::test]
async fn oauth_flag_prunes_oauth_tables_and_reports_counts_when_module_enabled() {
    let (rig, store) = world();
    store.insert(client_row(1)).await.unwrap();
    let mut old = access_row(10, 1, "old-a", None);
    old.expires_at = NOW - 90 * 86_400;
    let mut old_refresh = refresh_row(11, 10, 1, "old-r", None);
    old_refresh.expires_at = NOW - 90 * 86_400;
    assert!(
        OAuthTokenStore::insert_pair(&*store, old, old_refresh)
            .await
            .unwrap()
    );
    store
        .insert_access(access_row(12, 1, "live-a", None))
        .await
        .unwrap();
    let mut code = code_row(13, 1);
    code.expires_at = NOW - 90 * 86_400;
    store.insert_code(code).await.unwrap();

    // without --oauth the OAuth rows are untouched
    rig.app
        .command("sp-jwt:prune --force")
        .await
        .assert_successful();
    assert!(
        store
            .find_access_by_public_id("old-a")
            .await
            .unwrap()
            .is_some()
    );

    let dry = rig.app.command("sp-jwt:prune --dry-run --oauth").await;
    dry.assert_successful();
    dry.assert_output_contains(
        "Would prune 3 OAuth records (access 1, refresh 1, codes 1, device codes 0).",
    );
    assert!(
        store
            .find_access_by_public_id("old-a")
            .await
            .unwrap()
            .is_some(),
        "dry run deleted"
    );

    let real = rig.app.command("sp-jwt:prune --force --oauth").await;
    real.assert_successful();
    real.assert_output_contains(
        "Pruned 3 OAuth records (access 1, refresh 1, codes 1, device codes 0).",
    );
    assert!(
        store
            .find_access_by_public_id("old-a")
            .await
            .unwrap()
            .is_none()
    );
    assert!(store.find_code(id(13)).await.unwrap().is_none());
    assert!(
        store
            .find_access_by_public_id("live-a")
            .await
            .unwrap()
            .is_some(),
        "live row deleted"
    );
    let out = format!("{}{}", real.output(), real.error_output());
    assert!(
        !out.contains("old-a") && !out.contains("old-r"),
        "public ids printed"
    );
}

#[laravel::test]
async fn oauth_flag_without_the_module_exits_1_before_anything_is_deleted() {
    let rig = Rig::new();
    let cmd = rig.app.command("sp-jwt:prune --force --oauth").await;
    cmd.assert_failed();
    assert!(cmd.error_output().contains("OAuth server module"));
    assert!(
        !cmd.output().contains("Pruned"),
        "token prune ran before the --oauth check"
    );
}
