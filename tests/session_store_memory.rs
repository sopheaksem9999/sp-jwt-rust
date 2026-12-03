//! SPAPI-44 Task 1: the `SessionStore` contract against `MemoryTokenStore`.

mod session_common;

use std::sync::Arc;

use session_common::*;
use sp_jwt_rust::store::session::SessionStore;
use sp_jwt_rust::{MemoryTokenStore, TokenStore};

fn store() -> MemoryTokenStore {
    memory()
}

#[tokio::test]
async fn active_sessions_lists_one_entry_per_session_with_usable_refresh_sorted_by_last_used_then_created()
 {
    let m = store();
    list_one_entry_per_session_sorted(&m, &m, "m").await;
}

#[tokio::test]
async fn revoked_or_expired_refresh_sessions_are_not_listed_but_idle_sessions_are() {
    let m = store();
    revoked_or_expired_not_listed_idle_listed(&m, &m, "m").await;
}

#[tokio::test]
async fn active_sessions_never_returns_another_subject_or_subject_type() {
    let m = store();
    list_never_other_subject_or_type(&m, &m, "m").await;
}

#[tokio::test]
async fn active_sessions_is_capped_at_limit_keeping_the_newest() {
    let m = store();
    list_capped_keeps_newest(&m, &m, "m").await;
}

#[tokio::test]
async fn revoke_owned_session_revokes_access_and_refresh_rows_and_returns_row_count() {
    let m = store();
    revoke_owned_revokes_both_row_kinds(&m, &m, "m").await;
}

#[tokio::test]
async fn revoke_owned_session_for_foreign_subject_changes_nothing_and_returns_zero() {
    let m = store();
    revoke_owned_foreign_changes_nothing(&m, &m, "m").await;
}

#[tokio::test]
async fn revoke_owned_session_same_user_id_different_subject_type_is_isolated() {
    let m = store();
    revoke_owned_same_id_other_type_is_isolated(&m, &m, "m").await;
}

#[tokio::test]
async fn revoke_device_sessions_returns_each_session_id_and_honours_except_session() {
    let m = store();
    revoke_device_returns_ids_and_honours_except(&m, &m, "m").await;
}

#[tokio::test]
async fn device_known_and_ip_ua_known_see_revoked_and_expired_rows_but_only_for_that_subject() {
    let m = store();
    history_sees_revoked_and_expired_rows_for_that_subject_only(&m, &m, "m").await;
}

#[tokio::test]
async fn ip_ua_known_requires_both_ip_and_user_agent_to_match_and_none_matches_none_only() {
    let m = store();
    ip_ua_requires_both_and_none_matches_none_only(&m, &m, "m").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_revoke_owned_session_returns_positive_for_first_only_and_rows_stay_consistent()
{
    let m = Arc::new(store());
    let session = sid();
    let rows = put(&*m, &Spec::new("u", session)).await;
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let m = m.clone();
        tasks.push(tokio::spawn(async move {
            m.revoke_owned_session("user", "u", session, NOW)
                .await
                .unwrap()
        }));
    }
    let mut results = Vec::new();
    for task in tasks {
        results.push(task.await.unwrap());
    }
    assert_eq!(results.iter().filter(|n| **n > 0).count(), 1);
    assert_eq!(results.iter().sum::<u64>(), 2);
    assert!(!live_access(&*m, &rows).await && !live_refresh(&*m, &rows).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_revoke_and_rotation_never_leave_a_usable_refresh_in_a_revoked_session() {
    // 50 rotations race 50 revokes of the same session; afterwards nothing of the session is live.
    for _ in 0..20 {
        let m = Arc::new(store());
        let session = sid();
        let first = put(&*m, &Spec::new("u", session)).await;
        let mut tasks = Vec::new();
        let mut current = first.refresh.id;
        for i in 0..50 {
            let rotator = m.clone();
            let old = current;
            let next = Spec::new("u", session).created(NOW + i).rows();
            current = next.refresh.id;
            tasks.push(tokio::spawn(async move {
                let _ = rotator.rotate(old, NOW + i, next).await;
            }));
            let revoker = m.clone();
            tasks.push(tokio::spawn(async move {
                let _ = revoker
                    .revoke_owned_session("user", "u", session, NOW + 100)
                    .await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        // one more revoke after the dust settled; whatever a rotation inserted last is revoked too
        let _ = m
            .revoke_owned_session("user", "u", session, NOW + 200)
            .await;
        let live = m.active_sessions("user", "u", NOW, 10).await.unwrap();
        assert!(live.is_empty(), "a revoked session stayed usable");
    }
}
