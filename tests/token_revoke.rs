//! SPAPI-40 Task 5: session, subject and access-token revocation.

mod common;

use common::{NOW, Rig, rig};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::token::TokenPair;
use sp_jwt_rust::{SpJwtError, SpJwtEvent, TokenContext, TokenStore};
use uuid::Uuid;

async fn issue_for(r: &Rig, user: &str, session: u128) -> TokenPair {
    r.service
        .issue_token_pair(
            &TestSubject::new(user),
            TokenContext::new()
                .unwrap()
                .with_session_id(Uuid::from_u128(session)),
        )
        .await
        .unwrap()
}

async fn alive(r: &Rig, p: &TokenPair) -> bool {
    let access = r
        .service
        .validate_access_token(p.access_token.expose())
        .await
        .is_ok();
    let refresh = r
        .store
        .find_refresh(p.refresh_id)
        .await
        .unwrap()
        .unwrap()
        .revoked_at
        .is_none();
    assert_eq!(access, refresh, "access and refresh rows must agree");
    access
}

fn events_of(r: &Rig, pred: impl Fn(&SpJwtEvent) -> bool) -> usize {
    r.events.events().iter().filter(|e| pred(e)).count()
}

#[tokio::test]
async fn revoke_session_revokes_access_and_refresh_rows_and_validation_then_fails() {
    let r = rig();
    let s1 = issue_for(&r, "1", 1).await;
    let s1b = issue_for(&r, "1", 1).await; // a second pair in the same session
    let s2 = issue_for(&r, "1", 2).await;
    r.events.clear();
    r.service.revoke_session(Uuid::from_u128(1)).await.unwrap();
    assert!(!alive(&r, &s1).await);
    assert!(!alive(&r, &s1b).await);
    assert_eq!(
        r.service
            .validate_access_token(s1.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
    // session isolation: S2 of the same user is untouched
    assert!(alive(&r, &s2).await);
    assert_eq!(
        r.events.events(),
        vec![SpJwtEvent::SessionRevoked {
            session_id: Uuid::from_u128(1)
        }]
    );
}

#[tokio::test]
async fn revoke_by_refresh_token_true_for_valid_revoked_and_expired_rows_false_for_wrong_secret() {
    let r = rig();
    let pair = issue_for(&r, "1", 1).await;
    let token = pair.refresh_token.expose().to_owned();

    // wrong secret / malformed / unknown id: false and nothing is revoked
    let mut wrong = token.clone();
    wrong.pop();
    wrong.push(if token.ends_with('0') { '1' } else { '0' });
    assert!(
        !r.service
            .revoke_session_by_refresh_token(&wrong)
            .await
            .unwrap()
    );
    assert!(
        !r.service
            .revoke_session_by_refresh_token("garbage")
            .await
            .unwrap()
    );
    let unknown = format!("{}.{}", Uuid::new_v4(), "a".repeat(64));
    let dummies = r.service.dummy_verify_count();
    assert!(
        !r.service
            .revoke_session_by_refresh_token(&unknown)
            .await
            .unwrap()
    );
    assert_eq!(r.service.dummy_verify_count(), dummies + 1);
    assert!(alive(&r, &pair).await);
    assert!(
        r.events
            .events()
            .iter()
            .all(|e| !matches!(e, SpJwtEvent::SessionRevoked { .. }))
    );

    // valid token: true and the whole session is revoked
    assert!(
        r.service
            .revoke_session_by_refresh_token(&token)
            .await
            .unwrap()
    );
    assert!(!alive(&r, &pair).await);
    // already revoked: still true (logout is idempotent)
    assert!(
        r.service
            .revoke_session_by_refresh_token(&token)
            .await
            .unwrap()
    );

    // expired row: still true, and revokes the session's other live rows
    let r = rig();
    let old = issue_for(&r, "1", 1).await;
    let newer = issue_for(&r, "1", 1).await;
    r.clock.set(old.refresh_expires_at + 1);
    assert!(
        r.service
            .revoke_session_by_refresh_token(old.refresh_token.expose())
            .await
            .unwrap()
    );
    assert!(
        r.store
            .find_refresh(newer.refresh_id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    );
}

#[tokio::test]
async fn logout_with_a_rotated_token_revokes_the_whole_session_and_counts_as_consumption() {
    let r = rig();
    let old = issue_for(&r, "1", 1).await;
    let new = r
        .service
        .rotate_refresh_token(old.refresh_token.expose(), None)
        .await
        .unwrap();
    // the client logs out with its (already rotated) old token: the new pair goes too
    assert!(
        r.service
            .revoke_session_by_refresh_token(old.refresh_token.expose())
            .await
            .unwrap()
    );
    assert!(!alive(&r, &new).await);
    // a logged-out token presented again is a replay (PHP parity; documented)
    r.events.clear();
    assert_eq!(
        r.service
            .rotate_refresh_token(new.refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert_eq!(
        events_of(&r, |e| matches!(
            e,
            SpJwtEvent::RefreshTokenReuseDetected { .. }
        )),
        1
    );
}

#[tokio::test]
async fn revoke_all_except_session_keeps_current_session_alive() {
    let r = rig();
    let keep = issue_for(&r, "1", 1).await;
    let other = issue_for(&r, "1", 2).await;
    let third = issue_for(&r, "1", 3).await;
    r.events.clear();
    r.service
        .revoke_all_for_subject("user", "1", Some(Uuid::from_u128(1)))
        .await
        .unwrap();
    assert!(alive(&r, &keep).await);
    assert!(!alive(&r, &other).await);
    assert!(!alive(&r, &third).await);
    assert_eq!(
        r.events.events(),
        vec![SpJwtEvent::AllUserTokensRevoked {
            subject_type: "user".into(),
            subject_id: "1".into(),
            except_session: Some(Uuid::from_u128(1)),
        }]
    );
    // without an exception everything of the subject goes
    r.service
        .revoke_all_for_subject("user", "1", None)
        .await
        .unwrap();
    assert!(!alive(&r, &keep).await);
}

#[tokio::test]
async fn revoke_is_idempotent_and_emits_event_once_per_call() {
    let r = rig();
    let pair = issue_for(&r, "1", 1).await;
    r.events.clear();
    r.service.revoke_session(Uuid::from_u128(1)).await.unwrap();
    let after_first = r.store.find_access(pair.access_id).await.unwrap().unwrap();
    r.clock.advance(100);
    r.service.revoke_session(Uuid::from_u128(1)).await.unwrap();
    let after_second = r.store.find_access(pair.access_id).await.unwrap().unwrap();
    assert_eq!(
        after_first.revoked_at, after_second.revoked_at,
        "revoked_at is not rewritten"
    );
    assert_eq!(after_first.revoked_at, Some(NOW));
    assert_eq!(
        events_of(&r, |e| matches!(e, SpJwtEvent::SessionRevoked { .. })),
        2
    );
    // revoking an unknown session or access token is not an error
    r.service.revoke_session(Uuid::new_v4()).await.unwrap();
    r.service.revoke_access_token(Uuid::new_v4()).await.unwrap();
    r.service
        .revoke_all_for_subject("user", "nobody", None)
        .await
        .unwrap();
}

#[tokio::test]
async fn revoke_other_subject_untouched() {
    let r = rig();
    let a = issue_for(&r, "1", 1).await;
    let b = issue_for(&r, "2", 2).await;
    r.service
        .revoke_all_for_subject("user", "1", None)
        .await
        .unwrap();
    assert!(!alive(&r, &a).await);
    assert!(alive(&r, &b).await);
    // same id under another subject type is another subject
    let mut tenant = TestSubject::new("1");
    tenant.subject_type = "tenant".into();
    let t = r
        .service
        .issue_token_pair(&tenant, TokenContext::new().unwrap())
        .await
        .unwrap();
    r.service
        .revoke_all_for_subject("user", "1", None)
        .await
        .unwrap();
    assert!(alive(&r, &t).await);
}

#[tokio::test]
async fn revoke_access_token_also_revokes_the_linked_refresh_row_and_emits_token_revoked() {
    let r = rig();
    let a = issue_for(&r, "1", 1).await;
    let b = issue_for(&r, "1", 1).await; // same session, different pair
    r.events.clear();
    r.service.revoke_access_token(a.access_id).await.unwrap();
    assert!(!alive(&r, &a).await);
    assert!(alive(&r, &b).await);
    assert_eq!(
        r.events.events(),
        vec![SpJwtEvent::TokenRevoked {
            access_token_id: a.access_id
        }]
    );
}
