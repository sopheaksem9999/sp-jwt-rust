//! SPAPI-45 Task 1: token format, sender dispatch types and the in-memory account token store.

mod account_common;

use std::sync::Arc;

use account_common::*;
use sp_jwt_rust::Secret;
use sp_jwt_rust::SpJwtError;
use sp_jwt_rust::modules::account::{
    AccountTokenStore, EmailVerificationDispatch, MemoryAccountTokenStore, ParsedToken,
    PasswordResetDispatch, mask_email,
};
use uuid::Uuid;

const GOOD_ID: &str = "123e4567-e89b-42d3-a456-426614174000";

fn good(secret: &str) -> String {
    format!("{GOOD_ID}.{secret}")
}

#[test]
fn parse_accepts_uuid_dot_64_lowercase_hex_and_rejects_everything_else() {
    let hex = "ab".repeat(32);
    let parsed = ParsedToken::parse(&good(&hex)).expect("valid token");
    assert_eq!(parsed.id, Uuid::parse_str(GOOD_ID).unwrap());
    assert_eq!(parsed.secret.expose(), hex);

    let bad = [
        String::new(),
        GOOD_ID.to_owned(),                               // no dot
        format!("{GOOD_ID}.{hex}.{hex}"),                 // two dots
        good(&hex.to_uppercase()),                        // uppercase hex
        good(&hex[..63]),                                 // 63 chars
        good(&format!("{hex}a")),                         // 65 chars
        format!("not-a-uuid.{hex}"),                      // not a uuid
        format!("{}.{hex}", GOOD_ID.replace('-', "")),    // simple uuid form
        format!("{{{GOOD_ID}}}.{hex}"),                   // braced
        format!("{GOOD_ID}\0.{hex}"),                     // NUL
        good(&format!("{}\u{e9}", &hex[..62])),           // unicode
        format!("{GOOD_ID}.{}", "a".repeat(1024 * 1024)), // 1 MiB
        format!(" {GOOD_ID}.{hex}"),                      // leading space
        format!("{GOOD_ID}.{hex}\n"),                     // trailing newline
        good(&format!("{}g", &hex[..63])),                // non-hex char
    ];
    for token in &bad {
        assert_eq!(
            ParsedToken::parse(token).err(),
            Some(SpJwtError::Unauthenticated),
            "must be refused: {:?}",
            &token[..token.len().min(20)]
        );
    }
}

#[test]
fn mask_email_matches_php_and_handles_missing_at_sign_and_empty_local_part() {
    assert_eq!(mask_email("Ann@Example.com"), "a***@example.com");
    assert_eq!(mask_email("  bob@x.io "), "b***@x.io");
    assert_eq!(mask_email("x"), "x***@");
    assert_eq!(mask_email(""), "****@");
    assert_eq!(mask_email("@d.test"), "****@d.test");
    // the domain keeps everything after the first '@'
    assert_eq!(mask_email("a@b@c"), "a***@b@c");
    // a multi-byte first character is not cut in half
    assert_eq!(mask_email("\u{e9}lan@x.io"), "\u{e9}***@x.io");
}

#[tokio::test]
async fn email_rows_roundtrip_and_consume_email_is_single_winner_and_respects_expiry() {
    let store = MemoryAccountTokenStore::new(100);
    account_store_contract(&store).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_consume_email_one_true() {
    let store = Arc::new(MemoryAccountTokenStore::new(100));
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.consume_email(id(1), NOW + 1).await.unwrap() })
        })
        .collect();
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap());
    }
    assert_eq!(winners, 1);
}

#[tokio::test]
async fn reserve_reset_attempt_allows_exactly_max_attempts_and_blocks_used_or_expired_rows() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_reset(reset_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    for _ in 0..5 {
        assert!(store.reserve_reset_attempt(id(1), NOW + 1).await.unwrap());
    }
    assert!(!store.reserve_reset_attempt(id(1), NOW + 1).await.unwrap());
    assert_eq!(store.find_reset(id(1)).await.unwrap().unwrap().attempts, 5);

    // an expired row (boundary second included) and a used row never reserve
    store
        .insert_reset(reset_row(2, "u2", NOW, NOW + 60))
        .await
        .unwrap();
    assert!(!store.reserve_reset_attempt(id(2), NOW + 60).await.unwrap());
    assert!(!store.reserve_reset_attempt(id(2), NOW + 61).await.unwrap());
    store
        .insert_reset(reset_row(3, "u3", NOW, NOW + 3600))
        .await
        .unwrap();
    assert!(store.consume_reset(id(3), NOW + 1).await.unwrap());
    assert!(!store.reserve_reset_attempt(id(3), NOW + 2).await.unwrap());
    // unknown id
    assert!(!store.reserve_reset_attempt(id(77), NOW).await.unwrap());
}

#[tokio::test]
async fn release_reset_attempt_floors_at_zero() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_reset(reset_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store.release_reset_attempt(id(1)).await.unwrap();
    store.release_reset_attempt(id(1)).await.unwrap();
    assert_eq!(store.find_reset(id(1)).await.unwrap().unwrap().attempts, 0);
    assert!(store.reserve_reset_attempt(id(1), NOW).await.unwrap());
    store.release_reset_attempt(id(1)).await.unwrap();
    store.release_reset_attempt(id(1)).await.unwrap();
    assert_eq!(store.find_reset(id(1)).await.unwrap().unwrap().attempts, 0);
    // unknown id is a no-op
    store.release_reset_attempt(id(9)).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_consume_reset_one_true_and_other_unused_rows_of_subject_are_marked_used()
{
    let store = Arc::new(MemoryAccountTokenStore::new(100));
    // Two live rows of one subject, the state two racing creates leave behind.
    store
        .insert_reset_keeping_others(reset_row(2, "u1", NOW + 1, NOW + 3600))
        .unwrap();
    store
        .insert_reset_keeping_others(reset_row(1, "u1", NOW, NOW + 3600))
        .unwrap();
    store
        .insert_reset_keeping_others(reset_row(3, "u2", NOW, NOW + 3600))
        .unwrap();
    assert!(
        store
            .find_reset(id(2))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    let tasks: Vec<_> = (0..50)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.consume_reset(id(1), NOW + 5).await.unwrap() })
        })
        .collect();
    let mut winners = 0;
    for task in tasks {
        winners += usize::from(task.await.unwrap());
    }
    assert_eq!(winners, 1);
    for n in [1, 2] {
        assert_eq!(
            store.find_reset(id(n)).await.unwrap().unwrap().used_at,
            Some(NOW + 5)
        );
    }
    // the other subject is untouched
    assert!(
        store
            .find_reset(id(3))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
}

#[tokio::test]
async fn insert_reset_marks_subjects_other_unused_rows_used_but_not_other_subjects() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_reset(reset_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_reset(reset_row(2, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    let mut other_type = reset_row(3, "u1", NOW, NOW + 3600);
    other_type.user_type = "company".into();
    store.insert_reset(other_type).await.unwrap();
    store
        .insert_reset(reset_row(4, "u1", NOW + 5, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        store.find_reset(id(1)).await.unwrap().unwrap().used_at,
        Some(NOW + 5)
    );
    assert!(
        store
            .find_reset(id(2))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    assert!(
        store
            .find_reset(id(3))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    assert!(
        store
            .find_reset(id(4))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    // whatever the clock says: a row with an earlier `created_at` inserted later still kills the
    // pending one (skewed instances cannot leave an old link alive)
    store
        .insert_reset(reset_row(5, "u1", NOW + 2, NOW + 3600))
        .await
        .unwrap();
    assert_eq!(
        store.find_reset(id(4)).await.unwrap().unwrap().used_at,
        Some(NOW + 2)
    );
    assert!(
        store
            .find_reset(id(5))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
}

#[tokio::test]
async fn insert_email_does_not_touch_older_pending_email_rows() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_email(email_row(2, "u1", NOW + 5, NOW + 3600))
        .await
        .unwrap();
    assert!(
        store
            .find_email(id(1))
            .await
            .unwrap()
            .unwrap()
            .verified_at
            .is_none()
    );
    assert!(store.consume_email(id(1), NOW + 6).await.unwrap());
    assert!(store.consume_email(id(2), NOW + 6).await.unwrap());
}

#[tokio::test]
async fn revoke_for_subject_only_affects_that_subject_and_type() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_email(email_row(2, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    let mut other_type = email_row(3, "u1", NOW, NOW + 3600);
    other_type.user_type = "company".into();
    store.insert_email(other_type).await.unwrap();
    assert_eq!(
        store
            .revoke_email_for_subject("user", "u1", NOW + 1)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store
            .revoke_email_for_subject("user", "u1", NOW + 1)
            .await
            .unwrap(),
        0
    );
    assert!(!store.consume_email(id(1), NOW + 2).await.unwrap());
    assert!(store.consume_email(id(2), NOW + 2).await.unwrap());
    assert!(store.consume_email(id(3), NOW + 2).await.unwrap());

    store
        .insert_reset(reset_row(10, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_reset(reset_row(11, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    let mut other = reset_row(12, "u1", NOW, NOW + 3600);
    other.user_type = "company".into();
    store.insert_reset(other).await.unwrap();
    assert_eq!(
        store
            .revoke_reset_for_subject("user", "u1", NOW + 1)
            .await
            .unwrap(),
        1
    );
    assert!(
        store
            .find_reset(id(10))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_some()
    );
    assert!(
        store
            .find_reset(id(11))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
    assert!(
        store
            .find_reset(id(12))
            .await
            .unwrap()
            .unwrap()
            .used_at
            .is_none()
    );
}

#[tokio::test]
async fn delete_removes_a_row_and_is_idempotent() {
    let store = MemoryAccountTokenStore::new(100);
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_reset(reset_row(2, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store.delete_email(id(1)).await.unwrap();
    store.delete_email(id(1)).await.unwrap();
    store.delete_reset(id(2)).await.unwrap();
    assert!(store.find_email(id(1)).await.unwrap().is_none());
    assert!(store.find_reset(id(2)).await.unwrap().is_none());
}

#[test]
fn records_and_dispatch_debug_redact_hashes_tokens_and_email() {
    let e = email_row(1, "u1", NOW, NOW + 3600);
    let r = reset_row(2, "u1", NOW, NOW + 3600);
    for text in [format!("{e:?}"), format!("{r:?}")] {
        assert!(!text.contains(&"e".repeat(64)), "email hash leaked: {text}");
        assert!(!text.contains(&"t".repeat(64)), "token hash leaked: {text}");
        assert!(text.contains("[redacted]"));
    }
    let token = Secret::new(format!("{GOOD_ID}.{}", "cd".repeat(32)));
    let ev = EmailVerificationDispatch {
        token_id: id(1),
        token: token.clone(),
        subject_type: "user".into(),
        subject_id: "u1".into(),
        email: "ann@example.com".into(),
        expires_at: NOW + 3600,
    };
    let pr = PasswordResetDispatch {
        token_id: id(1),
        token,
        subject_type: "user".into(),
        subject_id: "u1".into(),
        email: "ann@example.com".into(),
        expires_at: NOW + 3600,
    };
    for text in [format!("{ev:?}"), format!("{pr:?}")] {
        assert!(!text.contains("cdcdcd"), "token leaked: {text}");
        assert!(!text.contains("ann@example.com"), "email leaked: {text}");
    }
}

#[tokio::test]
async fn memory_store_refuses_inserts_beyond_max_rows() {
    let store = MemoryAccountTokenStore::new(2);
    store
        .insert_email(email_row(1, "u1", NOW, NOW + 3600))
        .await
        .unwrap();
    store
        .insert_email(email_row(2, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    assert!(
        store
            .insert_email(email_row(3, "u3", NOW, NOW + 3600))
            .await
            .is_err()
    );
    // an expired row makes room
    let store = MemoryAccountTokenStore::new(1);
    store
        .insert_reset(reset_row(1, "u1", NOW - 100, NOW - 50))
        .await
        .unwrap();
    store
        .insert_reset(reset_row(2, "u2", NOW, NOW + 3600))
        .await
        .unwrap();
    assert!(store.find_reset(id(1)).await.unwrap().is_none());
    assert!(
        store
            .insert_reset(reset_row(3, "u3", NOW, NOW + 3600))
            .await
            .is_err()
    );
}
