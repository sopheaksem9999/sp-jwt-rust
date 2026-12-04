//! Storage contract bodies, shared by every OAuth store implementation. A body takes the three
//! trait objects of one fresh, empty store.
#![allow(dead_code)]

use std::future::Future;
use std::sync::Arc;

use sp_jwt_rust::modules::oauth::{OAuthClientStore, OAuthGrantStore, OAuthTokenStore};
use uuid::Uuid;

use super::{NOW, access_row, client_row, code_row, consent_row, id, refresh_row};

#[derive(Clone)]
pub struct Stores {
    pub clients: Arc<dyn OAuthClientStore>,
    pub tokens: Arc<dyn OAuthTokenStore>,
    pub grants: Arc<dyn OAuthGrantStore>,
}

/// Spawns inside the application when there is one (SQL stores need its context), else on tokio.
pub fn spawn<T, F>(future: F) -> tokio::task::JoinHandle<T>
where
    F: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if laravel::context::Context::current().is_some() {
        laravel::task::spawn(future)
    } else {
        tokio::spawn(future)
    }
}

pub async fn fifty<T, F, Fut>(f: F) -> Vec<T>
where
    T: Send + 'static,
    F: Fn(usize) -> Fut,
    Fut: Future<Output = T> + Send + 'static,
{
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for n in 0..50 {
        let (barrier, fut) = (barrier.clone(), f(n));
        handles.push(spawn(async move {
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

pub async fn client_insert_find_revoke_and_debug_hides_secret_hash(s: Stores) {
    let row = client_row(1);
    s.clients.insert(row.clone()).await.unwrap();
    let found = s.clients.find(id(1)).await.unwrap().unwrap();
    assert_eq!(found, row);
    assert!(s.clients.find(id(2)).await.unwrap().is_none());
    let dbg = format!("{found:?}");
    assert!(!dbg.contains(&"a".repeat(64)) && !dbg.contains("ab12") && !dbg.contains("default"));
    // the secret changes only on an active client, and makes it confidential
    assert!(
        s.clients
            .update_secret(id(1), "e".repeat(64), "k2".into(), "ef56...".into())
            .await
            .unwrap()
    );
    let updated = s.clients.find(id(1)).await.unwrap().unwrap();
    assert_eq!(
        updated.secret_hash.as_deref(),
        Some("e".repeat(64).as_str())
    );
    assert_eq!(updated.hash_key_id.as_deref(), Some("k2"));
    assert_eq!(updated.secret_preview.as_deref(), Some("ef56..."));
    assert!(updated.confidential);
    // revoke: exactly once, and then the secret is frozen
    assert!(s.clients.revoke(id(1), NOW + 5).await.unwrap());
    assert!(!s.clients.revoke(id(1), NOW + 6).await.unwrap());
    assert!(!s.clients.revoke(id(404), NOW).await.unwrap());
    let revoked = s.clients.find(id(1)).await.unwrap().unwrap();
    assert_eq!(revoked.revoked_at, Some(NOW + 5));
    assert!(
        !s.clients
            .update_secret(id(1), "f".repeat(64), "k3".into(), "x".into())
            .await
            .unwrap()
    );
    assert_eq!(
        s.clients.find(id(1)).await.unwrap().unwrap().secret_hash,
        updated.secret_hash
    );
}

pub async fn access_and_refresh_public_id_is_unique(s: Stores) {
    assert!(
        s.tokens
            .insert_access(access_row(1, 1, "spoat_aaaaaaaaaaaaaaaaaaaaaaaa", None))
            .await
            .unwrap()
    );
    assert!(
        !s.tokens
            .insert_access(access_row(2, 1, "spoat_aaaaaaaaaaaaaaaaaaaaaaaa", None))
            .await
            .unwrap()
    );
    assert!(
        s.tokens
            .find_access_by_public_id("spoat_aaaaaaaaaaaaaaaaaaaaaaaa")
            .await
            .unwrap()
            .is_some()
    );
    // the failed insert stored nothing under its id
    assert!(
        s.tokens
            .insert_access(access_row(2, 1, "spoat_bbbbbbbbbbbbbbbbbbbbbbbb", None))
            .await
            .unwrap()
    );
    // a pair is both rows or neither
    assert!(
        s.tokens
            .insert_pair(
                access_row(3, 1, "spoat_cccccccccccccccccccccccc", None),
                refresh_row(3, 3, 1, "sport_cccccccccccccccccccccccc", None)
            )
            .await
            .unwrap()
    );
    assert!(
        !s.tokens
            .insert_pair(
                access_row(4, 1, "spoat_dddddddddddddddddddddddd", None),
                refresh_row(4, 4, 1, "sport_cccccccccccccccccccccccc", None)
            )
            .await
            .unwrap()
    );
    assert!(
        s.tokens
            .find_access_by_public_id("spoat_dddddddddddddddddddddddd")
            .await
            .unwrap()
            .is_none(),
        "a refused pair leaves no access row behind"
    );
}

pub async fn lookups_are_exact_case(s: Stores) {
    s.tokens
        .insert_pair(
            access_row(1, 1, "spoat_abcdefabcdefabcdefabcdef", None),
            refresh_row(1, 1, 1, "sport_abcdefabcdefabcdefabcdef", None),
        )
        .await
        .unwrap();
    for wrong in [
        "SPOAT_ABCDEFABCDEFABCDEFABCDEF",
        "spoat_abcdefabcdefabcdefabcdeF",
    ] {
        assert!(
            s.tokens
                .find_access_by_public_id(wrong)
                .await
                .unwrap()
                .is_none()
        );
    }
    for wrong in [
        "SPORT_ABCDEFABCDEFABCDEFABCDEF",
        "sport_abcdefabcdefabcdefabcdeF",
    ] {
        assert!(
            s.tokens
                .find_refresh_by_public_id(wrong)
                .await
                .unwrap()
                .is_none()
        );
    }
    // a differently cased public id is a different token, never a collision
    assert!(
        s.tokens
            .insert_access(access_row(2, 1, "SPOAT_ABCDEFABCDEFABCDEFABCDEF", None))
            .await
            .unwrap()
    );
}

pub async fn rotate_refresh_one_winner_among_fifty_concurrent_and_revokes_old_access(s: Stores) {
    s.tokens
        .insert_pair(
            access_row(1, 1, "spoat_old000000000000000000000", Some(500)),
            refresh_row(1, 1, 1, "sport_old000000000000000000000", Some(500)),
        )
        .await
        .unwrap();
    let results = fifty(|n| {
        let tokens = s.tokens.clone();
        async move {
            let k = 100 + n as u128;
            let mut next_access = access_row(k, 1, &format!("spoat_new{n:021}"), Some(500));
            next_access.grant_type = "refresh_token".into();
            let next_refresh = refresh_row(k, k, 1, &format!("sport_new{n:021}"), Some(500));
            tokens
                .rotate_refresh(id(1), NOW + 10, next_access, next_refresh)
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(
        results.iter().filter(|w| **w).count(),
        1,
        "exactly one winner"
    );
    let old = s
        .tokens
        .find_refresh_by_public_id("sport_old000000000000000000000")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old.revoked_at, Some(NOW + 10));
    let winner = old.replaced_by_id.expect("old row names its successor");
    let old_access = s
        .tokens
        .find_access_by_public_id("spoat_old000000000000000000000")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old_access.revoked_at, Some(NOW + 10));
    // only the winner's rows exist
    let mut live = 0;
    for n in 0..50 {
        let a = s
            .tokens
            .find_access_by_public_id(&format!("spoat_new{n:021}"))
            .await
            .unwrap();
        let r = s
            .tokens
            .find_refresh_by_public_id(&format!("sport_new{n:021}"))
            .await
            .unwrap();
        assert_eq!(a.is_some(), r.is_some(), "a pair is both rows or neither");
        if let Some(r) = r {
            assert_eq!(r.id, winner);
            live += 1;
        }
    }
    assert_eq!(live, 1);
}

pub async fn rotate_refresh_loser_inserts_nothing(s: Stores) {
    s.tokens
        .insert_pair(
            access_row(1, 1, "spoat_old000000000000000000000", None),
            refresh_row(1, 1, 1, "sport_old000000000000000000000", None),
        )
        .await
        .unwrap();
    assert!(s.tokens.revoke_refresh(id(1), NOW + 1).await.unwrap());
    // a revoked, an unknown row: both lose and insert nothing
    for old in [id(1), id(404)] {
        let won = s
            .tokens
            .rotate_refresh(
                old,
                NOW + 2,
                access_row(2, 1, "spoat_loser00000000000000000", None),
                refresh_row(2, 2, 1, "sport_loser00000000000000000", None),
            )
            .await
            .unwrap();
        assert!(!won);
    }
    assert!(
        s.tokens
            .find_access_by_public_id("spoat_loser00000000000000000")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.tokens
            .find_refresh_by_public_id("sport_loser00000000000000000")
            .await
            .unwrap()
            .is_none()
    );
    // the losing rotation did not touch the old access row either
    let old_access = s
        .tokens
        .find_access_by_public_id("spoat_old000000000000000000000")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(old_access.revoked_at, None);
}

pub async fn revoke_family_revokes_every_access_and_refresh_row_of_the_family_only(s: Stores) {
    let fam = Some(700);
    for (n, public, family) in [
        (1u128, "one", fam),
        (2, "two", fam),
        (3, "three", Some(701)),
        (4, "four", None),
    ] {
        s.tokens
            .insert_pair(
                access_row(n, 1, &format!("spoat_{public:0<24}"), family),
                refresh_row(n, n, 1, &format!("sport_{public:0<24}"), family),
            )
            .await
            .unwrap();
    }
    let changed = s.tokens.revoke_family(id(700), NOW + 3).await.unwrap();
    assert_eq!(changed, 4, "two access and two refresh rows");
    for (public, expect) in [
        ("one", true),
        ("two", true),
        ("three", false),
        ("four", false),
    ] {
        let a = s
            .tokens
            .find_access_by_public_id(&format!("spoat_{public:0<24}"))
            .await
            .unwrap()
            .unwrap();
        let r = s
            .tokens
            .find_refresh_by_public_id(&format!("sport_{public:0<24}"))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(a.revoked_at.is_some(), expect, "{public}");
        assert_eq!(r.revoked_at.is_some(), expect, "{public}");
    }
    // idempotent, and a family with no rows is zero
    assert_eq!(s.tokens.revoke_family(id(700), NOW + 4).await.unwrap(), 0);
    assert_eq!(s.tokens.revoke_family(id(9999), NOW + 4).await.unwrap(), 0);
    // single revokes report the first revoker only
    assert!(s.tokens.revoke_access(id(3), NOW + 5).await.unwrap());
    assert!(!s.tokens.revoke_access(id(3), NOW + 6).await.unwrap());
    assert!(s.tokens.revoke_refresh(id(3), NOW + 5).await.unwrap());
    assert!(!s.tokens.revoke_refresh(id(3), NOW + 6).await.unwrap());
}

pub async fn consume_code_one_winner_among_fifty_concurrent_and_sets_family_id(s: Stores) {
    s.grants.insert_code(code_row(1, 1)).await.unwrap();
    let results = fifty(|n| {
        let grants = s.grants.clone();
        async move {
            grants
                .consume_code(id(1), id(1000 + n as u128), NOW + 1)
                .await
                .unwrap()
        }
    })
    .await;
    assert_eq!(results.iter().filter(|w| **w).count(), 1);
    let code = s.grants.find_code(id(1)).await.unwrap().unwrap();
    assert_eq!(code.revoked_at, Some(NOW + 1));
    let family = code.family_id.expect("the winner's family is stored");
    assert!((1000..1050).any(|n| id(n) == family));
    // the replay marker clears the family of a consumed code, once
    assert!(s.grants.taint_code(id(1)).await.unwrap());
    assert!(!s.grants.taint_code(id(1)).await.unwrap());
    assert_eq!(
        s.grants.find_code(id(1)).await.unwrap().unwrap().family_id,
        None
    );
    // and the marker can be undone (once) after a failed revoke
    assert!(s.grants.untaint_code(id(1), family).await.unwrap());
    assert!(!s.grants.untaint_code(id(1), family).await.unwrap());
    assert_eq!(
        s.grants.find_code(id(1)).await.unwrap().unwrap().family_id,
        Some(family)
    );
    assert!(s.grants.taint_code(id(1)).await.unwrap());
    assert!(!s.grants.consume_code(id(1), id(5), NOW + 2).await.unwrap());
    assert!(!s.grants.consume_code(id(404), id(5), NOW).await.unwrap());
}

pub async fn burn_code_prevents_consumption(s: Stores) {
    s.grants.insert_code(code_row(1, 1)).await.unwrap();
    assert!(s.grants.burn_code(id(1), NOW + 1).await.unwrap());
    assert!(!s.grants.burn_code(id(1), NOW + 2).await.unwrap());
    assert!(!s.grants.consume_code(id(1), id(9), NOW + 3).await.unwrap());
    let code = s.grants.find_code(id(1)).await.unwrap().unwrap();
    assert_eq!(code.revoked_at, Some(NOW + 1));
    assert_eq!(code.family_id, None, "a burned code has no family");
    // burning a consumed code changes nothing, and tainting a burned one does nothing
    s.grants.insert_code(code_row(2, 1)).await.unwrap();
    assert!(s.grants.consume_code(id(2), id(9), NOW + 1).await.unwrap());
    assert!(!s.grants.burn_code(id(2), NOW + 2).await.unwrap());
    let code = s.grants.find_code(id(2)).await.unwrap().unwrap();
    assert_eq!(
        (code.revoked_at, code.family_id),
        (Some(NOW + 1), Some(id(9)))
    );
    assert!(!s.grants.taint_code(id(1)).await.unwrap());
    // the code id is exact: a fresh id never finds another row
    assert!(s.grants.find_code(id(3)).await.unwrap().is_none());
}

pub async fn consent_upsert_is_unique_per_client_user_and_revoke_reports_first_time(s: Stores) {
    let first = s
        .grants
        .upsert_consent(consent_row(1, 1, "42"))
        .await
        .unwrap();
    assert_eq!(first.id, id(1));
    let mut again = consent_row(2, 1, "42");
    again.scopes = vec!["orders:read".into(), "orders:write".into()];
    let second = s.grants.upsert_consent(again).await.unwrap();
    assert_eq!(second.id, id(1), "one row per client and user");
    assert_eq!(second.scopes.len(), 2);
    // another user, another client, another user type: separate rows
    assert_eq!(
        s.grants
            .upsert_consent(consent_row(3, 1, "43"))
            .await
            .unwrap()
            .id,
        id(3)
    );
    assert_eq!(
        s.grants
            .upsert_consent(consent_row(4, 2, "42"))
            .await
            .unwrap()
            .id,
        id(4)
    );
    // the user id compares exactly (MySQL's default collation would not)
    assert_eq!(
        s.grants
            .upsert_consent(consent_row(5, 1, "Ab"))
            .await
            .unwrap()
            .id,
        id(5)
    );
    assert_eq!(
        s.grants
            .upsert_consent(consent_row(6, 1, "aB"))
            .await
            .unwrap()
            .id,
        id(6)
    );
    assert!(
        s.grants
            .find_consent(id(1), "user", "42")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        s.grants
            .find_consent(id(1), "user", "AB")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.grants
            .find_consent(id(1), "other", "42")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        s.grants
            .revoke_consent(id(1), "user", "42", NOW + 1)
            .await
            .unwrap()
    );
    assert!(
        !s.grants
            .revoke_consent(id(1), "user", "42", NOW + 2)
            .await
            .unwrap()
    );
    assert!(
        !s.grants
            .revoke_consent(id(1), "user", "nobody", NOW + 2)
            .await
            .unwrap()
    );
    let revoked = s
        .grants
        .find_consent(id(1), "user", "42")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(revoked.revoked_at, Some(NOW + 1));
    // the other client's consent is untouched
    assert_eq!(
        s.grants
            .find_consent(id(2), "user", "42")
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );
    // consenting again clears the revocation
    let again = s
        .grants
        .upsert_consent(consent_row(7, 1, "42"))
        .await
        .unwrap();
    assert_eq!((again.id, again.revoked_at), (id(1), None));
}

pub async fn prune_deletes_refresh_before_access_in_chunks_and_dry_run_counts_only(s: Stores) {
    // 5 expired pairs, 2 revoked-long-ago pairs, 3 live pairs, 1 recently revoked pair
    for n in 1..=11u128 {
        let mut a = access_row(n, 1, &format!("spoat_p{n:023}"), None);
        let mut r = refresh_row(n, n, 1, &format!("sport_p{n:023}"), None);
        match n {
            1..=5 => {
                a.expires_at = NOW - 1000;
                r.expires_at = NOW - 1000;
            }
            6..=7 => {
                a.revoked_at = Some(NOW - 5000);
                r.revoked_at = Some(NOW - 5000);
            }
            11 => {
                a.revoked_at = Some(NOW - 10);
                r.revoked_at = Some(NOW - 10);
            }
            _ => {}
        }
        assert!(s.tokens.insert_pair(a, r).await.unwrap());
    }
    for n in 1..=4u128 {
        let mut c = code_row(n, 1);
        c.expires_at = if n <= 3 { NOW - 1000 } else { NOW + 600 };
        s.grants.insert_code(c).await.unwrap();
    }
    let dry = s.tokens.prune(NOW - 500, NOW - 500, 2, true).await.unwrap();
    assert_eq!((dry.access, dry.refresh), (7, 7));
    assert_eq!(s.grants.prune(NOW - 500, 2, true).await.unwrap().codes, 3);
    assert!(
        s.tokens
            .find_access_by_public_id(&format!("spoat_p{:023}", 1))
            .await
            .unwrap()
            .is_some(),
        "a dry run deletes nothing"
    );
    let done = s
        .tokens
        .prune(NOW - 500, NOW - 500, 2, false)
        .await
        .unwrap();
    assert_eq!((done.access, done.refresh), (7, 7));
    for n in 1..=7u128 {
        assert!(
            s.tokens
                .find_access_by_public_id(&format!("spoat_p{n:023}"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            s.tokens
                .find_refresh_by_public_id(&format!("sport_p{n:023}"))
                .await
                .unwrap()
                .is_none()
        );
    }
    for n in 8..=11u128 {
        assert!(
            s.tokens
                .find_access_by_public_id(&format!("spoat_p{n:023}"))
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            s.tokens
                .find_refresh_by_public_id(&format!("sport_p{n:023}"))
                .await
                .unwrap()
                .is_some()
        );
    }
    assert_eq!(s.grants.prune(NOW - 500, 2, false).await.unwrap().codes, 3);
    assert!(s.grants.find_code(id(4)).await.unwrap().is_some());
    assert!(s.grants.find_code(id(1)).await.unwrap().is_none());
    // a second run finds nothing
    let again = s
        .tokens
        .prune(NOW - 500, NOW - 500, 2, false)
        .await
        .unwrap();
    assert_eq!((again.access, again.refresh), (0, 0));
    let _: Uuid = id(0);
}
