//! SPAPI-44 Task 2: `SessionService` (ownership-scoped revocation, events, input bounds).

mod session_common;

use session_common::*;
use sp_jwt_rust::SpJwtEvent;

fn revoked_events(r: &Rig) -> Vec<uuid::Uuid> {
    r.events
        .events()
        .into_iter()
        .filter_map(|e| match e {
            SpJwtEvent::SessionRevoked { session_id } => Some(session_id),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn list_marks_current_by_principal_session_id() {
    let r = rig();
    let a = r.login("1", Some("phone")).await;
    let b = r.login("1", Some("laptop")).await;
    r.login("2", None).await;
    let p = r.principal(&b).await;
    let list = r.svc.list(&p).await.unwrap();
    assert_eq!(list.len(), 2);
    let current: Vec<_> = list.iter().filter(|s| s.current).collect();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].id, b.session_id);
    assert!(list.iter().any(|s| s.id == a.session_id && !s.current));
    assert_eq!(current[0].device_id.as_deref(), Some("laptop"));
}

#[tokio::test]
async fn revoke_others_keeps_current_session_and_never_touches_another_user() {
    let r = rig();
    let a = r.login("1", None).await;
    let b = r.login("1", None).await;
    let other = r.login("2", None).await;
    r.svc.revoke_others(&r.principal(&b).await).await.unwrap();
    assert!(!r.access_works(&a).await && r.access_works(&b).await && r.access_works(&other).await);
    assert!(r.refresh_works(&b).await && r.refresh_works(&other).await);
    assert!(r.events.events().iter().any(|e| matches!(e,
        SpJwtEvent::AllUserTokensRevoked { subject_id, except_session, .. }
            if subject_id == "1" && *except_session == Some(b.session_id))));
}

#[tokio::test]
async fn revoke_session_of_owner_true_event_emitted_and_later_validate_and_refresh_both_fail() {
    let r = rig();
    let me = r.login("1", None).await;
    let target = r.login("1", None).await;
    let keep = r.login("1", None).await;
    let p = r.principal(&me).await;
    assert!(
        r.svc
            .revoke_session(&p, &target.session_id.to_string())
            .await
            .unwrap()
    );
    // (a refresh with a revoked token is a reuse and emits its own events: read ours first)
    assert_eq!(revoked_events(&r), vec![target.session_id]);
    assert!(!r.access_works(&target).await);
    assert!(!r.refresh_works(&target).await);
    assert!(r.access_works(&keep).await && r.access_works(&me).await);
}

#[tokio::test]
async fn revoke_session_foreign_or_unknown_or_malformed_id_is_false_with_no_event_and_no_store_call_for_malformed()
 {
    let r = rig();
    let mine = r.login("1", None).await;
    let theirs = r.login("2", None).await;
    let p = r.principal(&mine).await;
    assert!(
        !r.svc
            .revoke_session(&p, &theirs.session_id.to_string())
            .await
            .unwrap()
    );
    assert!(
        !r.svc
            .revoke_session(&p, &uuid::Uuid::new_v4().to_string())
            .await
            .unwrap()
    );
    assert!(r.access_works(&theirs).await && r.refresh_works(&theirs).await);
    assert!(revoked_events(&r).is_empty());
    let before = r.spy.count("revoke_owned_session");
    for bad in [
        "",
        "..",
        "../x",
        "not-a-uuid",
        "%2e%2e",
        &"a".repeat(10_000),
        "\0",
        "00000000-0000-0000-0000-00000000000g",
    ] {
        assert!(!r.svc.revoke_session(&p, bad).await.unwrap(), "{bad:?}");
    }
    assert_eq!(
        r.spy.count("revoke_owned_session"),
        before,
        "malformed ids never reach the store"
    );
    assert!(revoked_events(&r).is_empty());
}

#[tokio::test]
async fn revoke_current_session_is_allowed() {
    let r = rig();
    let me = r.login("1", None).await;
    let p = r.principal(&me).await;
    assert!(
        r.svc
            .revoke_session(&p, &me.session_id.to_string())
            .await
            .unwrap()
    );
    assert!(!r.access_works(&me).await && !r.refresh_works(&me).await);
}

#[tokio::test]
async fn revoke_device_revokes_all_its_sessions_including_current_when_on_that_device() {
    let r = rig();
    let a = r.login("1", Some("phone")).await;
    let b = r.login("1", Some("phone")).await;
    let c = r.login("1", Some("tablet")).await;
    let other = r.login("2", Some("phone")).await;
    let p = r.principal(&a).await;
    assert!(r.svc.revoke_device(&p, "phone").await.unwrap());
    let mut events = revoked_events(&r);
    events.sort();
    let mut expected = vec![a.session_id, b.session_id];
    expected.sort();
    assert_eq!(events, expected, "one SessionRevoked per revoked session");
    assert!(!r.access_works(&a).await && !r.access_works(&b).await);
    assert!(!r.refresh_works(&a).await && !r.refresh_works(&b).await);
    assert!(r.access_works(&c).await && r.access_works(&other).await);
}

#[tokio::test]
async fn revoke_device_unknown_or_foreign_device_is_false() {
    let r = rig();
    let me = r.login("1", Some("phone")).await;
    let theirs = r.login("2", Some("secret-device")).await;
    let p = r.principal(&me).await;
    assert!(!r.svc.revoke_device(&p, "tablet").await.unwrap());
    assert!(!r.svc.revoke_device(&p, "secret-device").await.unwrap());
    assert!(r.access_works(&theirs).await && r.access_works(&me).await);
    assert!(revoked_events(&r).is_empty());
}

#[tokio::test]
async fn revoke_device_already_revoked_sessions_is_true_with_no_events() {
    let r = rig();
    let me = r.login("1", None).await;
    let old = r.login("1", Some("phone")).await;
    let p = r.principal(&me).await;
    assert!(r.svc.revoke_device(&p, "phone").await.unwrap());
    r.events.clear();
    assert!(
        r.svc.revoke_device(&p, "phone").await.unwrap(),
        "the device is still known: 200, not 404"
    );
    assert!(revoked_events(&r).is_empty());
    assert!(!r.access_works(&old).await);
}

#[tokio::test]
async fn oversized_or_control_char_device_id_is_false_without_store_call() {
    let r = rig();
    let me = r.login("1", Some("phone")).await;
    let p = r.principal(&me).await;
    for bad in [
        "".to_owned(),
        "a".repeat(129),
        "a".repeat(10_240),
        "pho\0ne".to_owned(),
        "pho\nne".to_owned(),
        "pho\u{7f}ne".to_owned(),
    ] {
        assert!(!r.svc.revoke_device(&p, &bad).await.unwrap(), "{bad:?}");
    }
    assert_eq!(
        r.spy.total(),
        0,
        "invalid input never reaches the session store"
    );
    // 128 bytes is allowed
    assert!(!r.svc.revoke_device(&p, &"a".repeat(128)).await.unwrap());
    assert!(r.spy.total() > 0);
}

#[tokio::test]
async fn events_carry_session_ids_only() {
    let r = rig();
    let me = r.login("1", Some("phone")).await;
    let other = r.login("1", Some("tablet")).await;
    let p = r.principal(&me).await;
    r.events.clear();
    r.svc
        .revoke_session(&p, &other.session_id.to_string())
        .await
        .unwrap();
    r.svc.revoke_others(&p).await.unwrap();
    let text = format!("{:?}", r.events.events());
    for secret in [
        me.access_token.expose(),
        me.refresh_token.expose(),
        other.refresh_token.expose(),
        "phone",
        "tablet",
    ] {
        assert!(
            !text.contains(secret),
            "event payloads must not carry {secret}"
        );
    }
}

#[tokio::test]
async fn list_is_capped_at_500() {
    let r = rig();
    for _ in 0..3 {
        r.login("1", None).await;
    }
    let p = r.principal(&r.login("1", None).await).await;
    assert_eq!(r.svc.list(&p).await.unwrap().len(), 4);
    assert_eq!(sp_jwt_rust::modules::sessions::MAX_LISTED_SESSIONS, 500);
}
