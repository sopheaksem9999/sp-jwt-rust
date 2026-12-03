//! SPAPI-45 Task 3: `PasswordResetBroker` (reserve-then-compare attempts, single use).

mod account_common;

use std::sync::Arc;

use account_common::*;
use serde_json::json;
use sp_jwt_rust::modules::account::{
    AccountTokenStore, ParsedToken, PasswordResetBroker, PasswordResetSender,
};
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

fn broker(rig: &Rig, sender: Option<Arc<CaptureSender>>) -> PasswordResetBroker {
    let broker = PasswordResetBroker::new(
        rig.store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        rig.cfg.password_reset.clone(),
    );
    match sender {
        Some(sender) => broker.with_sender(sender as Arc<dyn PasswordResetSender>),
        None => broker,
    }
}

async fn issue(broker: &PasswordResetBroker, rig: &Rig, user: &str) -> (uuid::Uuid, String) {
    let d = broker
        .create_reset_token(&rig.subject(user), EMAIL, json!({}))
        .await
        .unwrap();
    (d.token_id, d.token.expose().to_owned())
}

fn wrong(id: uuid::Uuid) -> String {
    format!("{id}.{}", "0".repeat(64))
}

#[tokio::test]
async fn create_sets_ttl_sixty_minutes_max_attempts_five_and_hashes_only() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_reset_token(&rig.subject("u1"), " Ann@Example.com ", json!({"k": 1}))
        .await
        .unwrap();
    assert_eq!(d.email, EMAIL);
    assert_eq!(d.expires_at, NOW + 3600);
    let row = rig.store.find_reset(d.token_id).await.unwrap().unwrap();
    assert_eq!((row.max_attempts, row.attempts), (5, 0));
    assert_eq!(row.expires_at, NOW + 3600);
    assert_eq!(row.email_masked, "a***@example.com");
    let secret = ParsedToken::parse(d.token.expose()).unwrap().secret;
    assert_eq!(row.token_hash, rig.hasher.hash(secret.expose()).hash);
    assert_eq!(row.email_hash, rig.hasher.hash(EMAIL).hash);
    let dump = format!("{row:?}");
    assert!(!dump.contains(secret.expose()) && !dump.contains(EMAIL));
    // configured values are honoured
    let mut cfg = rig.cfg.password_reset.clone();
    cfg.ttl_minutes = 15;
    cfg.max_attempts = 3;
    let custom = PasswordResetBroker::new(
        rig.store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        cfg,
    );
    let d = custom
        .create_reset_token(&rig.subject("u2"), EMAIL, json!({}))
        .await
        .unwrap();
    let row = rig.store.find_reset(d.token_id).await.unwrap().unwrap();
    assert_eq!((row.max_attempts, row.expires_at), (3, NOW + 900));
}

#[tokio::test]
async fn second_create_invalidates_the_first_token() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (_, first) = issue(&broker, &rig, "u1").await;
    let (_, second) = issue(&broker, &rig, "u1").await;
    assert_eq!(
        broker.consume_reset_token(&first).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    assert!(broker.consume_reset_token(&second).await.is_ok());
    // another subject's token is not touched by this subject's new token
    let (_, other) = issue(&broker, &rig, "u2").await;
    issue(&broker, &rig, "u1").await;
    assert!(broker.verify_reset_token(&other).await.is_ok());
}

#[tokio::test]
async fn consume_valid_token_returns_subject_and_second_consume_fails() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (id, token) = issue(&broker, &rig, "u1").await;
    rig.events.clear();
    rig.clock.advance(5);
    let result = broker.consume_reset_token(&token).await.unwrap();
    assert_eq!(result.subject.jwt_subject_id(), "u1");
    assert_eq!(result.email_masked, "a***@example.com");
    assert_eq!(
        rig.store.find_reset(id).await.unwrap().unwrap().used_at,
        Some(NOW + 5)
    );
    assert_eq!(
        broker.consume_reset_token(&token).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    assert_eq!(
        broker.verify_reset_token(&token).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    assert_eq!(
        rig.events.events(),
        [SpJwtEvent::PasswordResetTokenConsumed {
            token_id: id,
            subject_type: "user".into(),
            subject_id: "u1".into()
        }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_parallel_consumes_one_success_one_consumed_event() {
    let rig = Rig::new();
    let broker = Arc::new(broker(&rig, None));
    let (_, token) = issue(&broker, &rig, "u1").await;
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let (broker, token) = (broker.clone(), token.clone());
            tokio::spawn(async move { broker.consume_reset_token(&token).await.is_ok() })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    let consumed = rig
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::PasswordResetTokenConsumed { .. }))
        .count();
    assert_eq!(consumed, 1);
}

#[tokio::test]
async fn verify_does_not_consume_and_does_not_spend_an_attempt_on_success() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (id, token) = issue(&broker, &rig, "u1").await;
    for _ in 0..8 {
        assert!(broker.verify_reset_token(&token).await.is_ok());
    }
    assert_eq!(rig.store.find_reset(id).await.unwrap().unwrap().attempts, 0);
    assert!(broker.consume_reset_token(&token).await.is_ok());
}

#[tokio::test]
async fn five_wrong_secrets_lock_the_token_even_against_the_right_secret() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (id, token) = issue(&broker, &rig, "u1").await;
    for _ in 0..5 {
        assert_eq!(
            broker.consume_reset_token(&wrong(id)).await.err(),
            Some(SpJwtError::Unauthenticated)
        );
    }
    assert_eq!(rig.store.find_reset(id).await.unwrap().unwrap().attempts, 5);
    assert_eq!(
        broker.consume_reset_token(&token).await.err(),
        Some(SpJwtError::Unauthenticated),
        "locked: the right secret no longer works"
    );
    assert_eq!(
        broker.verify_reset_token(&token).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    // four wrong secrets leave it usable
    let (id, token) = issue(&broker, &rig, "u2").await;
    for _ in 0..4 {
        let _ = broker.verify_reset_token(&wrong(id)).await;
    }
    assert!(broker.consume_reset_token(&token).await.is_ok());
}

#[tokio::test]
async fn requesting_a_new_email_verification_token_does_not_reset_reset_attempts() {
    // wrong-secret attempts live on the reset row; no other module can lower them
    use sp_jwt_rust::modules::account::EmailVerificationBroker;
    let rig = Rig::new();
    let reset = broker(&rig, None);
    let verify = EmailVerificationBroker::new(
        rig.store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        rig.cfg.email_verification.clone(),
    );
    let (id, token) = issue(&reset, &rig, "u1").await;
    for _ in 0..5 {
        let _ = reset.verify_reset_token(&wrong(id)).await;
    }
    verify
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert_eq!(rig.store.find_reset(id).await.unwrap().unwrap().attempts, 5);
    assert!(reset.consume_reset_token(&token).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_hundred_parallel_wrong_secrets_make_at_most_five_comparisons() {
    let rig = Rig::new();
    let broker = Arc::new(broker(&rig, None));
    let (id, token) = issue(&broker, &rig, "u1").await;
    let before = rig.hasher.dummy_verify_count();
    let tasks: Vec<_> = (0..100)
        .map(|_| {
            let broker = broker.clone();
            tokio::spawn(async move { broker.verify_reset_token(&wrong(id)).await.is_err() })
        })
        .collect();
    for t in tasks {
        assert!(t.await.unwrap());
    }
    // a refused reservation runs the dummy compare instead of a real one
    let dummies = rig.hasher.dummy_verify_count() - before;
    let comparisons = 100 - dummies;
    assert!(comparisons <= 5, "{comparisons} real comparisons ran");
    assert_eq!(rig.store.find_reset(id).await.unwrap().unwrap().attempts, 5);
    assert!(broker.consume_reset_token(&token).await.is_err());
}

#[tokio::test]
async fn consume_invalidates_all_other_pending_tokens_of_the_subject() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    // two live rows of one subject: the state two racing creates leave behind
    let (id_a, token_a) = issue(&broker, &rig, "u1").await;
    let d = broker
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let mut revived = rig.store.find_reset(id_a).await.unwrap().unwrap();
    revived.used_at = None;
    rig.store.delete_reset(id_a).await.unwrap();
    rig.store.insert_reset_keeping_others(revived).unwrap();
    assert!(broker.verify_reset_token(&token_a).await.is_ok());
    assert!(broker.consume_reset_token(d.token.expose()).await.is_ok());
    assert!(
        broker.verify_reset_token(&token_a).await.is_err(),
        "consuming one token kills the subject's other pending token"
    );
}

#[tokio::test]
async fn expired_used_unknown_malformed_and_deleted_subject_are_one_unauthenticated_value() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (_, expired) = issue(&broker, &rig, "u1").await;
    rig.clock.advance(3600); // the exact ttl second is expired
    let (id_used, used) = issue(&broker, &rig, "u2").await;
    broker.consume_reset_token(&used).await.unwrap();
    rig.resolver
        .add(sp_jwt_rust::testing::TestSubject::new("u3"));
    let (id_gone, gone) = issue(&broker, &rig, "u3").await;
    rig.resolver.remove("user", "u3");
    let before = rig.hasher.dummy_verify_count();
    let cases = [
        expired,
        used,
        format!("{}.{}", uuid::Uuid::new_v4(), "0".repeat(64)),
        "garbage".to_owned(),
        format!("{id_used}.{}", "1".repeat(63)),
        gone,
        wrong(id_gone),
    ];
    for token in &cases {
        for consume in [false, true] {
            let err = if consume {
                broker.consume_reset_token(token).await.unwrap_err()
            } else {
                broker.verify_reset_token(token).await.unwrap_err()
            };
            assert_eq!(err, SpJwtError::Unauthenticated, "{token}");
            assert_eq!(err.to_string(), "Unauthenticated.");
        }
    }
    // expired / used / unknown / malformed paths ran the dummy compare each time
    assert!(rig.hasher.dummy_verify_count() >= before + 8);
}

#[tokio::test]
async fn email_matches_is_true_for_issuing_email_in_any_case_false_for_other_and_constant_time() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (_, token) = issue(&broker, &rig, "u1").await;
    let result = broker.verify_reset_token(&token).await.unwrap();
    assert!(result.email_matches(&rig.hasher, "ann@example.com"));
    assert!(result.email_matches(&rig.hasher, "  ANN@Example.COM "));
    assert!(!result.email_matches(&rig.hasher, "mallory@example.com"));
    assert!(!result.email_matches(&rig.hasher, ""));
    assert!(!result.email_matches(&rig.hasher, "ann@example.co"));
    assert!(!format!("{result:?}").contains(&rig.hasher.hash(EMAIL).hash));
}

#[tokio::test]
async fn sender_error_deletes_row_and_releases_nothing_else() {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = broker(&rig, Some(sender.clone()));
    let (_, first) = issue(&broker, &rig, "u1").await;
    sender.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    rig.events.clear();
    let err = broker
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::DeliveryFailed { .. }));
    let text = format!("{err} {err:?} {}", events_text(&rig.events));
    assert!(!text.contains("hunter2"), "{text}");
    assert!(rig.events.events().is_empty());
    assert_eq!(rig.store.len(), 1, "only the first row is left");
    // the failed attempt replaced nothing it should not: the earlier token was already
    // superseded by the create call (documented), and nothing else changed
    assert!(broker.verify_reset_token(&first).await.is_err());
}

#[tokio::test]
async fn no_sender_returns_dispatch_and_emits_created_only() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert!(d.token.expose().starts_with(&d.token_id.to_string()));
    assert_eq!(event_names(&rig.events), ["PasswordResetTokenCreated"]);

    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = self::broker(&rig, Some(sender.clone()));
    broker
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert_eq!(
        event_names(&rig.events),
        ["PasswordResetSent", "PasswordResetTokenCreated"]
    );
    assert_eq!(sender.count(), 1);
}

#[tokio::test]
async fn revoke_reset_tokens_only_for_that_subject() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (_, a) = issue(&broker, &rig, "u1").await;
    let (_, b) = issue(&broker, &rig, "u2").await;
    broker
        .revoke_reset_tokens(&rig.subject("u1"))
        .await
        .unwrap();
    assert!(broker.verify_reset_token(&a).await.is_err());
    assert!(broker.verify_reset_token(&b).await.is_ok());
}

#[tokio::test]
async fn invalid_inputs_are_invalid_input_and_create_nothing() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    for bad in ["", "nobody", "a\0@b.io"] {
        assert_eq!(
            broker
                .create_reset_token(&rig.subject("u1"), bad, json!({}))
                .await
                .err(),
            Some(SpJwtError::InvalidInput { field: "email" })
        );
    }
    assert!(rig.store.is_empty());
}

#[tokio::test]
async fn events_carry_ids_only() {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = broker(&rig, Some(sender));
    let d = broker
        .create_reset_token(&rig.subject("u1"), EMAIL, json!({"pii": "ann"}))
        .await
        .unwrap();
    broker.consume_reset_token(d.token.expose()).await.unwrap();
    let text = events_text(&rig.events);
    let secret = ParsedToken::parse(d.token.expose()).unwrap().secret;
    let row = rig.store.find_reset(d.token_id).await.unwrap().unwrap();
    for forbidden in [
        secret.expose(),
        EMAIL,
        "example.com",
        "pii",
        row.token_hash.as_str(),
        row.email_hash.as_str(),
    ] {
        assert!(!text.contains(forbidden), "{forbidden} leaked into {text}");
    }
    assert!(text.contains(&d.token_id.to_string()));
}

/// Review mutant M20: a correct secret whose subject no longer resolves answers Unauthenticated
/// and gives the reserved attempt back (it was not a guess).
#[tokio::test]
async fn correct_secret_for_a_vanished_subject_is_refused_and_releases_the_attempt() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let (id, token) = issue(&broker, &rig, "u1").await;
    rig.resolver.remove("user", "u1");
    assert_eq!(
        broker.consume_reset_token(&token).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    let row = rig.store.find_reset(id).await.unwrap().unwrap();
    assert_eq!(row.attempts, 0);
    assert!(row.used_at.is_none());
}
