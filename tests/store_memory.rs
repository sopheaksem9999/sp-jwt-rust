//! SPAPI-38 Task 5: the `TokenStore` contract against `MemoryTokenStore`.

use std::sync::Arc;

use serde_json::Map;
use sp_jwt_rust::SpJwtError;
use sp_jwt_rust::store::{
    AccessTokenRecord, IssuedRows, MemoryTokenStore, RefreshTokenRecord, RotateOutcome, TokenStore,
};
use uuid::Uuid;

const NOW: i64 = 1_000;

fn rows_for(user_type: &str, user_id: &str, session: Uuid) -> IssuedRows {
    let access_id = Uuid::new_v4();
    IssuedRows {
        access: AccessTokenRecord {
            id: access_id,
            user_type: user_type.into(),
            user_id: user_id.into(),
            session_id: session,
            device_id: None,
            device_name: None,
            subject_type: None,
            subject_id: None,
            scopes: vec!["*".into()],
            claims: Map::new(),
            issuer: "https://issuer.test".into(),
            audience: None,
            key_id: Some("k1".into()),
            ip_address: None,
            user_agent: None,
            last_used_at: None,
            revoked_at: None,
            expires_at: NOW + 900,
            created_at: NOW,
        },
        refresh: RefreshTokenRecord {
            id: Uuid::new_v4(),
            access_token_id: access_id,
            user_type: user_type.into(),
            user_id: user_id.into(),
            session_id: session,
            secret_hash: "HASHED-SECRET-VALUE".into(),
            hash_key_id: Some("default".into()),
            scopes: vec!["*".into()],
            claims: Map::new(),
            replaced_by_id: None,
            revoked_at: None,
            expires_at: NOW + 86_400,
            created_at: NOW,
        },
    }
}

/// A next pair for the same session and subject as `old`.
fn next_of(old: &IssuedRows) -> IssuedRows {
    rows_for(
        &old.access.user_type,
        &old.access.user_id,
        old.access.session_id,
    )
}

fn fresh() -> IssuedRows {
    rows_for("user", "1", Uuid::new_v4())
}

#[tokio::test]
async fn insert_then_find_roundtrips_both_rows() {
    let store = MemoryTokenStore::default();
    let rows = fresh();
    store.insert_pair(rows.clone()).await.unwrap();
    assert_eq!(
        store.find_access(rows.access.id).await.unwrap(),
        Some(rows.access)
    );
    assert_eq!(
        store.find_refresh(rows.refresh.id).await.unwrap(),
        Some(rows.refresh)
    );
    assert_eq!(store.find_access(Uuid::new_v4()).await.unwrap(), None);
    assert_eq!(store.find_refresh(Uuid::new_v4()).await.unwrap(), None);
}

#[tokio::test]
async fn rotate_marks_old_revoked_links_replaced_by_and_inserts_new() {
    let store = MemoryTokenStore::default();
    let session = Uuid::new_v4();
    let old = rows_for("user", "1", session);
    let next = rows_for("user", "1", session);
    store.insert_pair(old.clone()).await.unwrap();

    let out = store
        .rotate(old.refresh.id, NOW + 10, next.clone())
        .await
        .unwrap();
    let RotateOutcome::Rotated { old_refresh } = out else {
        panic!("expected Rotated");
    };
    assert_eq!(old_refresh.id, old.refresh.id);

    let old_r = store.find_refresh(old.refresh.id).await.unwrap().unwrap();
    assert_eq!(old_r.revoked_at, Some(NOW + 10));
    assert_eq!(old_r.replaced_by_id, Some(next.refresh.id));
    let old_a = store.find_access(old.access.id).await.unwrap().unwrap();
    assert_eq!(old_a.revoked_at, Some(NOW + 10));
    assert_eq!(
        store.find_refresh(next.refresh.id).await.unwrap(),
        Some(next.refresh)
    );
    assert_eq!(
        store.find_access(next.access.id).await.unwrap(),
        Some(next.access)
    );
}

#[tokio::test]
async fn rotate_of_unknown_token_is_missing() {
    let store = MemoryTokenStore::default();
    let out = store.rotate(Uuid::new_v4(), NOW, fresh()).await.unwrap();
    assert!(matches!(out, RotateOutcome::Missing));
}

#[tokio::test]
async fn second_rotate_of_same_old_id_returns_reused() {
    let store = MemoryTokenStore::default();
    let old = fresh();
    store.insert_pair(old.clone()).await.unwrap();
    let first = store
        .rotate(old.refresh.id, NOW + 1, next_of(&old))
        .await
        .unwrap();
    assert!(matches!(first, RotateOutcome::Rotated { .. }));
    let second = store
        .rotate(old.refresh.id, NOW + 2, next_of(&old))
        .await
        .unwrap();
    let RotateOutcome::Reused { row } = second else {
        panic!("expected Reused");
    };
    assert_eq!(row.id, old.refresh.id);
    assert!(row.revoked_at.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_rotates_of_one_token_yield_exactly_one_rotated() {
    let store = Arc::new(MemoryTokenStore::default());
    let old = fresh();
    store.insert_pair(old.clone()).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (store, barrier, id) = (store.clone(), barrier.clone(), old.refresh.id);
        let next = next_of(&old);
        handles.push(tokio::spawn(async move {
            barrier.wait().await;
            store.rotate(id, NOW + 1, next).await
        }));
    }
    let (mut rotated, mut reused) = (0, 0);
    for h in handles {
        match h.await.unwrap().unwrap() {
            RotateOutcome::Rotated { .. } => rotated += 1,
            RotateOutcome::Reused { .. } => reused += 1,
            RotateOutcome::Missing => panic!("token vanished"),
        }
    }
    assert_eq!((rotated, reused), (1, 49));
}

#[tokio::test]
async fn revoke_session_does_not_touch_other_sessions_or_subjects() {
    let store = MemoryTokenStore::default();
    let s1 = Uuid::new_v4();
    let a = rows_for("user", "1", s1);
    let a2 = rows_for("user", "1", s1);
    let other_session = rows_for("user", "1", Uuid::new_v4());
    let other_subject = rows_for("user", "2", Uuid::new_v4());
    for r in [&a, &a2, &other_session, &other_subject] {
        store.insert_pair((*r).clone()).await.unwrap();
    }
    // 2 pairs = 4 rows
    assert_eq!(store.revoke_session(s1, NOW + 5).await.unwrap(), 4);
    for r in [&a, &a2] {
        assert_eq!(
            store
                .find_access(r.access.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            Some(NOW + 5)
        );
        assert_eq!(
            store
                .find_refresh(r.refresh.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            Some(NOW + 5)
        );
    }
    for r in [&other_session, &other_subject] {
        assert_eq!(
            store
                .find_access(r.access.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            None
        );
        assert_eq!(
            store
                .find_refresh(r.refresh.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            None
        );
    }
    // idempotent: nothing left to revoke
    assert_eq!(store.revoke_session(s1, NOW + 6).await.unwrap(), 0);
}

#[tokio::test]
async fn revoke_subject_except_session_keeps_that_session_and_isolates_subject_types() {
    let store = MemoryTokenStore::default();
    let keep = Uuid::new_v4();
    let kept = rows_for("user", "1", keep);
    let dropped = rows_for("user", "1", Uuid::new_v4());
    let same_id_other_type = rows_for("device", "1", Uuid::new_v4());
    let other_user = rows_for("user", "2", Uuid::new_v4());
    for r in [&kept, &dropped, &same_id_other_type, &other_user] {
        store.insert_pair((*r).clone()).await.unwrap();
    }
    let n = store
        .revoke_subject("user", "1", Some(keep), NOW + 5)
        .await
        .unwrap();
    assert_eq!(n, 2);
    let live = |r: &IssuedRows| {
        let store = &store;
        let id = r.access.id;
        async move {
            store
                .find_access(id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at
                .is_none()
        }
    };
    assert!(live(&kept).await);
    assert!(!live(&dropped).await);
    assert!(live(&same_id_other_type).await);
    assert!(live(&other_user).await);

    // without an exception the kept session goes too
    assert_eq!(
        store
            .revoke_subject("user", "1", None, NOW + 6)
            .await
            .unwrap(),
        2
    );
    assert!(!live(&kept).await);
}

#[tokio::test]
async fn revoke_access_revokes_its_refresh_and_touch_last_used_writes() {
    let store = MemoryTokenStore::default();
    let r = fresh();
    store.insert_pair(r.clone()).await.unwrap();
    store.touch_last_used(r.access.id, NOW + 3).await.unwrap();
    assert_eq!(
        store
            .find_access(r.access.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(NOW + 3)
    );
    store.revoke_access(r.access.id, NOW + 4).await.unwrap();
    assert_eq!(
        store
            .find_access(r.access.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 4)
    );
    assert_eq!(
        store
            .find_refresh(r.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 4)
    );
    // unknown ids are a no-op, not an error
    store.touch_last_used(Uuid::new_v4(), NOW).await.unwrap();
    store.revoke_access(Uuid::new_v4(), NOW).await.unwrap();
}

#[tokio::test]
async fn store_refuses_inserts_beyond_max_rows_with_store_error() {
    let store = MemoryTokenStore::new(4); // 2 pairs
    store.insert_pair(fresh()).await.unwrap();
    store.insert_pair(fresh()).await.unwrap();
    let err = store.insert_pair(fresh()).await.unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    // a rotate that would grow the store past the bound is refused and changes nothing
    let old = fresh();
    let tiny = MemoryTokenStore::new(2);
    tiny.insert_pair(old.clone()).await.unwrap();
    let err = tiny
        .rotate(old.refresh.id, NOW, next_of(&old))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    assert_eq!(
        tiny.find_refresh(old.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
}

#[tokio::test]
async fn duplicate_and_inconsistent_rows_are_refused() {
    let store = MemoryTokenStore::default();
    let r = fresh();
    store.insert_pair(r.clone()).await.unwrap();
    assert!(store.insert_pair(r).await.is_err());
    let mut bad = fresh();
    bad.refresh.access_token_id = Uuid::new_v4();
    assert!(store.insert_pair(bad).await.is_err());
}

#[test]
fn refresh_record_debug_hides_secret_hash() {
    let r = fresh().refresh;
    let dump = format!("{r:?}");
    assert!(!dump.contains("HASHED-SECRET-VALUE"));
    assert!(dump.contains("[redacted]"));
}

#[tokio::test]
async fn store_is_object_safe() {
    let store: Arc<dyn TokenStore> = Arc::new(MemoryTokenStore::default());
    store.insert_pair(fresh()).await.unwrap();
}

#[tokio::test]
async fn rotate_refuses_a_next_pair_for_another_session_or_subject() {
    let store = MemoryTokenStore::default();
    let session = Uuid::new_v4();
    let old = rows_for("user", "1", session);
    store.insert_pair(old.clone()).await.unwrap();
    for bad in [
        rows_for("user", "1", Uuid::new_v4()), // other session
        rows_for("user", "2", session),        // other user id
        rows_for("device", "1", session),      // other subject type
    ] {
        let err = store
            .rotate(old.refresh.id, NOW, bad.clone())
            .await
            .unwrap_err();
        assert!(matches!(err, SpJwtError::Store(_)));
        assert_eq!(
            store
                .find_refresh(old.refresh.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            None
        );
        assert_eq!(
            store
                .find_access(old.access.id)
                .await
                .unwrap()
                .unwrap()
                .revoked_at,
            None
        );
        assert_eq!(store.find_refresh(bad.refresh.id).await.unwrap(), None);
    }
    // the matching pair still rotates
    let good = rows_for("user", "1", session);
    assert!(matches!(
        store.rotate(old.refresh.id, NOW, good).await.unwrap(),
        RotateOutcome::Rotated { .. }
    ));
}
