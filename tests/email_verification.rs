//! SPAPI-45 Task 2: `EmailVerificationBroker`.

mod account_common;

use std::sync::Arc;

use account_common::*;
use serde_json::json;
use sp_jwt_rust::modules::account::{
    AccountTokenStore, EmailVerificationBroker, EmailVerificationSender, ParsedToken,
};
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

fn broker(rig: &Rig, sender: Option<Arc<CaptureSender>>) -> EmailVerificationBroker {
    let broker = EmailVerificationBroker::new(
        rig.store.clone(),
        rig.hasher.clone(),
        rig.resolver.clone(),
        rig.clock.clone(),
        rig.events.clone(),
        rig.cfg.email_verification.clone(),
    );
    match sender {
        Some(sender) => broker.with_sender(sender as Arc<dyn EmailVerificationSender>),
        None => broker,
    }
}

#[tokio::test]
async fn create_stores_hashes_only_expiry_sixty_minutes_masked_email_and_returns_dispatch_with_token()
 {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_verification_token(&rig.subject("u1"), "  Ann@Example.COM ", json!({"k": "v"}))
        .await
        .unwrap();
    assert_eq!(d.email, EMAIL);
    assert_eq!(d.subject_id, "u1");
    assert_eq!(d.subject_type, "user");
    assert_eq!(d.expires_at, NOW + 3600);
    let row = rig.store.find_email(d.token_id).await.unwrap().unwrap();
    assert_eq!(row.email_masked, "a***@example.com");
    assert_eq!(row.expires_at, NOW + 3600);
    assert_eq!(row.metadata, json!({"k": "v"}));
    assert_eq!(row.user_id, "u1");
    // hashes only: 64 hex of HMAC, neither the secret nor the email
    let secret = ParsedToken::parse(d.token.expose()).unwrap().secret;
    assert_eq!(row.token_hash.len(), 64);
    assert_ne!(row.token_hash, secret.expose());
    assert_eq!(row.token_hash, rig.hasher.hash(secret.expose()).hash);
    assert_eq!(row.email_hash, rig.hasher.hash(EMAIL).hash);
    let dump = format!("{row:?}{:?}", row.metadata);
    assert!(!dump.contains(secret.expose()) && !dump.contains(EMAIL));
}

#[tokio::test]
async fn dispatch_token_has_uuid_dot_64_hex_and_plaintext_is_only_in_dispatch_and_sender() {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = broker(&rig, Some(sender.clone()));
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let parsed = ParsedToken::parse(d.token.expose()).expect("wire format");
    assert_eq!(parsed.id, d.token_id);
    assert_eq!(sender.last_token().expose(), d.token.expose());
    // the stored row, the events and the Debug of the dispatch never contain the plaintext
    let row = rig.store.find_email(d.token_id).await.unwrap().unwrap();
    for text in [
        format!("{row:?}"),
        events_text(&rig.events),
        format!("{d:?}"),
    ] {
        assert!(!text.contains(parsed.secret.expose()), "{text}");
    }
    // two tokens differ
    let d2 = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert_ne!(d.token.expose(), d2.token.expose());
    assert_ne!(d.token_id, d2.token_id);
}

#[tokio::test]
async fn no_sender_registered_still_returns_dispatch_and_emits_created_but_not_sent() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert_eq!(event_names(&rig.events), ["EmailVerificationTokenCreated"]);
    assert_eq!(
        rig.store
            .find_email(d.token_id)
            .await
            .unwrap()
            .unwrap()
            .user_id,
        "u1"
    );

    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = self::broker(&rig, Some(sender));
    broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    assert_eq!(
        event_names(&rig.events),
        ["EmailVerificationSent", "EmailVerificationTokenCreated"]
    );
}

#[tokio::test]
async fn sender_error_deletes_row_returns_delivery_failed_and_message_text_is_not_in_error_or_events()
 {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    sender.fail.store(true, std::sync::atomic::Ordering::SeqCst);
    let broker = broker(&rig, Some(sender));
    let err = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::DeliveryFailed { .. }));
    let text = format!("{err} {err:?} {}", events_text(&rig.events));
    assert!(!text.contains("hunter2"), "{text}");
    assert!(rig.store.is_empty(), "the undelivered row is removed");
    assert!(
        rig.events.events().is_empty(),
        "no event for a token nobody got"
    );
}

#[tokio::test]
async fn verify_valid_token_returns_subject_and_marks_verified_and_emits_verified() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    rig.events.clear();
    rig.clock.advance(10);
    let result = broker.verify_email_token(d.token.expose()).await.unwrap();
    assert_eq!(result.subject.jwt_subject_id(), "u1");
    assert_eq!(result.email_masked, "a***@example.com");
    assert!(result.email_matches(&rig.hasher, " ANN@example.com "));
    assert!(!result.email_matches(&rig.hasher, "bob@example.com"));
    let row = rig.store.find_email(d.token_id).await.unwrap().unwrap();
    assert_eq!(row.verified_at, Some(NOW + 10));
    assert_eq!(
        rig.events.events(),
        [SpJwtEvent::EmailVerified {
            token_id: d.token_id,
            subject_type: "user".into(),
            subject_id: "u1".into()
        }]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verify_twice_second_fails_and_twenty_parallel_verifies_one_success() {
    let rig = Rig::new();
    let broker = Arc::new(broker(&rig, None));
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let broker = broker.clone();
            let token = d.token.clone();
            tokio::spawn(async move { broker.verify_email_token(token.expose()).await.is_ok() })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        ok += usize::from(t.await.unwrap());
    }
    assert_eq!(ok, 1);
    assert_eq!(
        broker.verify_email_token(d.token.expose()).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    let verified = rig
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::EmailVerified { .. }))
        .count();
    assert_eq!(verified, 1);
}

#[tokio::test]
async fn wrong_secret_expired_unknown_malformed_and_deleted_subject_are_one_unauthenticated_value()
{
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let make = |s: &'static str| {
        let b = &broker;
        let rig = &rig;
        async move {
            b.create_verification_token(&rig.subject(s), EMAIL, json!({}))
                .await
                .unwrap()
        }
    };
    let good = make("u1").await;
    let expired = make("u1").await;
    let gone = make("u2").await;
    rig.resolver.remove("user", "u2");

    let wrong = format!("{}.{}", good.token_id, "0".repeat(64));
    let unknown = format!("{}.{}", uuid::Uuid::new_v4(), "0".repeat(64));
    let malformed = "not-a-token".to_owned();
    let before = rig.hasher.dummy_verify_count();

    // expire one row
    rig.clock.advance(3600);
    let cases = [
        wrong,
        unknown,
        malformed,
        expired.token.expose().to_owned(),
        gone.token.expose().to_owned(),
    ];
    let mut errors = Vec::new();
    for token in &cases {
        errors.push(broker.verify_email_token(token).await.unwrap_err());
    }
    for e in &errors {
        assert_eq!(*e, SpJwtError::Unauthenticated);
        assert_eq!(e.to_string(), "Unauthenticated.");
    }
    // unknown id and malformed token ran the dummy compare
    assert!(rig.hasher.dummy_verify_count() >= before + 2);
    // the deleted-subject token was consumed (its row is spent) but yielded no subject
    // and nothing is emitted for any failure
    assert!(!event_names(&rig.events).contains(&"EmailVerified"));
}

#[tokio::test]
async fn expiry_boundary_exact_ttl_second_is_rejected() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let a = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let b = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    rig.clock.set(NOW + 3599);
    assert!(broker.verify_email_token(a.token.expose()).await.is_ok());
    rig.clock.set(NOW + 3600);
    assert!(broker.verify_email_token(b.token.expose()).await.is_err());
}

#[tokio::test]
async fn resend_with_matching_email_issues_new_token_and_old_token_still_verifies() {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = broker(&rig, Some(sender.clone()));
    let first = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({"origin": "signup"}))
        .await
        .unwrap();
    rig.clock.advance(30);
    let second = broker
        .resend_verification_token(&first.token_id.to_string(), " ANN@example.com")
        .await
        .unwrap();
    assert_ne!(first.token_id, second.token_id);
    assert_eq!(
        second.email, EMAIL,
        "the new link goes to the real address, not the masked one"
    );
    assert_eq!(second.expires_at, NOW + 30 + 3600);
    assert_eq!(sender.count(), 2);
    let row = rig
        .store
        .find_email(second.token_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.metadata, json!({"origin": "signup"}));
    // both links work (each independently single-use)
    assert!(
        broker
            .verify_email_token(first.token.expose())
            .await
            .is_ok()
    );
    assert!(
        broker
            .verify_email_token(second.token.expose())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn resend_with_other_email_or_unknown_id_is_unauthenticated_constant_time_compare() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let first = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let before = rig.hasher.dummy_verify_count();
    let wrong_email = broker
        .resend_verification_token(&first.token_id.to_string(), "mallory@example.com")
        .await
        .unwrap_err();
    let unknown = broker
        .resend_verification_token(&uuid::Uuid::new_v4().to_string(), EMAIL)
        .await
        .unwrap_err();
    let malformed = broker
        .resend_verification_token("nope", EMAIL)
        .await
        .unwrap_err();
    assert_eq!(wrong_email, SpJwtError::Unauthenticated);
    assert_eq!(unknown, wrong_email);
    assert_eq!(malformed, wrong_email);
    assert!(
        rig.hasher.dummy_verify_count() >= before + 2,
        "unknown ids run the dummy compare"
    );
    // nothing new was created
    assert_eq!(rig.store.len(), 1);
}

#[tokio::test]
async fn revoke_verification_tokens_kills_pending_tokens_of_that_subject_only() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let a = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let b = broker
        .create_verification_token(&rig.subject("u2"), "bob@example.com", json!({}))
        .await
        .unwrap();
    broker
        .revoke_verification_tokens(&rig.subject("u1"))
        .await
        .unwrap();
    assert!(broker.verify_email_token(a.token.expose()).await.is_err());
    assert!(broker.verify_email_token(b.token.expose()).await.is_ok());
}

#[tokio::test]
async fn invalid_email_inputs_are_invalid_input() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let long = format!("{}@x.io", "a".repeat(250));
    let ok_254 = format!("{}@x.io", "a".repeat(249));
    for bad in ["", "  ", "nobody", "a\0@b.io", "a\n@b.io", long.as_str()] {
        assert_eq!(
            broker
                .create_verification_token(&rig.subject("u1"), bad, json!({}))
                .await
                .err(),
            Some(SpJwtError::InvalidInput { field: "email" }),
            "{bad:?}"
        );
    }
    assert_eq!(ok_254.len(), 254);
    assert!(
        broker
            .create_verification_token(&rig.subject("u1"), &ok_254, json!({}))
            .await
            .is_ok()
    );
    rig.events.clear();
    // an oversized metadata value and over-long subject ids are refused too
    let big = json!({ "x": "a".repeat(10_000) });
    assert_eq!(
        broker
            .create_verification_token(&rig.subject("u1"), EMAIL, big)
            .await
            .err(),
        Some(SpJwtError::InvalidInput { field: "metadata" })
    );
    assert_eq!(
        broker
            .create_verification_token(&rig.subject(&"i".repeat(65)), EMAIL, json!({}))
            .await
            .err(),
        Some(SpJwtError::InvalidInput { field: "subject" })
    );
    assert!(rig.events.events().is_empty());
}

#[tokio::test]
async fn events_carry_ids_only() {
    let rig = Rig::new();
    let sender = Arc::new(CaptureSender::default());
    let broker = broker(&rig, Some(sender));
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({"pii": "ann"}))
        .await
        .unwrap();
    broker.verify_email_token(d.token.expose()).await.unwrap();
    let text = events_text(&rig.events);
    let secret = ParsedToken::parse(d.token.expose()).unwrap().secret;
    let row = rig.store.find_email(d.token_id).await.unwrap().unwrap();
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

/// Review mutant M7: a wrong secret against a LIVE (unused, unexpired) token is refused and the
/// row stays unverified, so skipping the secret compare in `verify_email_token` fails here.
#[tokio::test]
async fn wrong_secret_against_a_live_token_is_refused_and_leaves_it_unverified() {
    let rig = Rig::new();
    let broker = broker(&rig, None);
    let d = broker
        .create_verification_token(&rig.subject("u1"), EMAIL, json!({}))
        .await
        .unwrap();
    let wrong = format!("{}.{}", d.token_id, "0".repeat(64));
    assert_eq!(
        broker.verify_email_token(&wrong).await.err(),
        Some(SpJwtError::Unauthenticated)
    );
    let row = rig.store.find_email(d.token_id).await.unwrap().unwrap();
    assert!(row.verified_at.is_none(), "a wrong secret must not verify");
    // the real token still works afterwards
    assert!(broker.verify_email_token(d.token.expose()).await.is_ok());
}
