//! SPAPI-47a Task 2: the in-memory OAuth store against the shared storage contract.

mod oauth_common;

use std::sync::Arc;

use oauth_common::contract::{self, Stores};
use oauth_common::{NOW, access_row, client_row, code_row, consent_row, refresh_row};
use sp_jwt_rust::modules::oauth::{
    MemoryOAuthStore, OAuthClientStore, OAuthGrantStore, OAuthTokenStore,
};

fn make() -> Stores {
    let store = Arc::new(MemoryOAuthStore::new(100_000));
    Stores {
        clients: store.clone(),
        tokens: store.clone(),
        grants: store,
    }
}

macro_rules! contract_tests {
    ($($name:ident),* $(,)?) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn $name() {
            contract::$name(make()).await;
        }
    )*};
}

contract_tests!(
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
    device_cas_one_winner_among_fifty_concurrent_callers,
    device_prune_deletes_expired_codes_and_dry_run_counts_only,
);

#[tokio::test]
async fn memory_store_refuses_rows_beyond_max() {
    let store = MemoryOAuthStore::new(2);
    store.insert(client_row(1)).await.unwrap();
    store.insert(client_row(2)).await.unwrap();
    assert!(store.insert(client_row(3)).await.is_err());
    assert!(
        store
            .insert_access(access_row(1, 1, "spoat_a", None))
            .await
            .unwrap()
    );
    assert!(
        store
            .insert_access(access_row(2, 1, "spoat_b", None))
            .await
            .unwrap()
    );
    assert!(
        store
            .insert_access(access_row(3, 1, "spoat_c", None))
            .await
            .is_err()
    );
    // a pair needs room in both tables; nothing is half inserted
    assert!(
        store
            .insert_pair(
                access_row(4, 1, "spoat_d", None),
                refresh_row(4, 4, 1, "sport_d", None)
            )
            .await
            .is_err()
    );
    assert_eq!(store.token_counts(), (2, 0));
    store.insert_code(code_row(1, 1)).await.unwrap();
    store.insert_code(code_row(2, 1)).await.unwrap();
    assert!(store.insert_code(code_row(3, 1)).await.is_err());
    store.upsert_consent(consent_row(1, 1, "a")).await.unwrap();
    store.upsert_consent(consent_row(2, 1, "b")).await.unwrap();
    assert!(store.upsert_consent(consent_row(3, 1, "c")).await.is_err());
    // an existing consent can still be updated at the limit
    assert!(store.upsert_consent(consent_row(4, 1, "a")).await.is_ok());
    let _ = NOW;
}

#[tokio::test]
async fn rotation_into_a_full_table_leaves_the_old_row_usable() {
    let store = MemoryOAuthStore::new(1);
    store
        .insert_pair(
            access_row(1, 1, "spoat_a", None),
            refresh_row(1, 1, 1, "sport_a", None),
        )
        .await
        .unwrap();
    assert!(
        store
            .rotate_refresh(
                oauth_common::id(1),
                NOW,
                access_row(2, 1, "spoat_b", None),
                refresh_row(2, 2, 1, "sport_b", None)
            )
            .await
            .is_err()
    );
    let old = store
        .find_refresh_by_public_id("sport_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.revoked_at, None);
    let access = store
        .find_access_by_public_id("spoat_a")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(access.revoked_at, None);
}
