//! SPAPI-43 Task 3: `FirstFactorOtpBroker::{request, resend, resend_by_destination}`.

mod ffotp_common;

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ffotp_common::{EMAIL, FfRig, NOW, StubResolver, id, rig, rig_full, rig_with};
use sp_jwt_rust::modules::first_factor::{FirstFactorOtpStore, MemoryFirstFactorOtpStore};
use sp_jwt_rust::modules::otp::OtpDestination;
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

const IP: Option<&str> = Some("10.0.0.1");

fn event_names(r: &FfRig) -> Vec<&'static str> {
    r.events.events().iter().map(SpJwtEvent::name).collect()
}

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

fn retry(error: SpJwtError) -> u64 {
    match error {
        SpJwtError::RateLimited { retry_after_secs } => retry_after_secs,
        other => panic!("expected RateLimited, got {other:?}"),
    }
}

fn memory() -> Arc<MemoryFirstFactorOtpStore> {
    Arc::new(MemoryFirstFactorOtpStore::default())
}

#[tokio::test]
async fn request_creates_hashed_row_sends_code_and_returns_otp_id_masked_destination_and_expires_in_300()
 {
    let r = rig();
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(sent.expires_in, 300);
    assert_eq!(sent.destination_masked, "a***@example.com");
    let code = r.sender.last_code();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        row.code_hash,
        r.hasher.hash(&code).hash,
        "HMAC of the code under the active key"
    );
    assert_eq!(row.hash_key_id, "default");
    assert_eq!(
        (row.purpose.as_str(), row.channel.as_str()),
        ("login", "email")
    );
    assert_eq!((row.attempts, row.max_attempts), (0, 5));
    assert_eq!(row.expires_at, NOW + 300);
    assert_eq!(row.last_sent_at, NOW);
    assert_eq!(row.verified_at, None);
    // the sender got the plaintext destination and code, in that call only
    let (otp_id, sent_code, dest) = r.sender.sent.lock().unwrap()[0].clone();
    assert_eq!(
        (otp_id, sent_code, dest.as_str()),
        (sent.otp_id, code, EMAIL)
    );
}

#[tokio::test]
async fn plaintext_code_and_destination_are_never_stored() {
    let store = memory();
    let r = rig_full(store.clone(), "testing", StubResolver::default(), |_| {});
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let code = r.sender.last_code();
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(row.code_hash.len(), 64);
    assert_eq!(row.destination_hash.len(), 64);
    assert_eq!(row.destination_hash, r.dest_hash(&FfRig::dest()));
    assert_ne!(row.destination_hash, EMAIL);
    assert_eq!(row.destination_masked, "a***@example.com");
    let dump = format!(
        "{row:?} {sent:?} {:?}",
        store.rows_of(&row.destination_hash)
    );
    assert!(!dump.contains(&code) && !dump.contains(EMAIL), "{dump}");
}

#[tokio::test]
async fn request_with_active_code_inside_cooldown_is_rate_limited_with_remaining_seconds() {
    let r = rig();
    r.broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    r.clock.advance(1);
    let error = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 59);
    r.clock.advance(58);
    let error = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 1);
    assert_eq!(r.sender.count(), 1, "a refused request sends nothing");
    r.clock.advance(1);
    r.broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(r.sender.count(), 2);
}

#[tokio::test]
async fn request_after_cooldown_supersedes_previous_code_which_then_fails_to_verify() {
    let r = rig();
    let first = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    r.clock.advance(61);
    let second = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let old = r.store.find(first.otp_id).await.unwrap().unwrap();
    assert_eq!(
        old.expires_at,
        NOW + 61,
        "the earlier code ends when the new one is sent"
    );
    assert_eq!(
        r.store
            .reserve_attempt(first.otp_id, NOW + 61)
            .await
            .unwrap(),
        None
    );
    assert!(!r.store.consume(first.otp_id, NOW + 61).await.unwrap());
    assert!(
        r.store
            .reserve_attempt(second.otp_id, NOW + 61)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        r.events
            .events()
            .contains(&SpJwtEvent::FirstFactorOtpExpired {
                otp_id: first.otp_id
            })
    );
}

#[tokio::test]
async fn attempts_are_inherited_across_resend_and_locked_chain_refuses_new_code_until_expiry() {
    let r = rig();
    let first = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    for _ in 0..3 {
        r.store
            .reserve_attempt(first.otp_id, NOW)
            .await
            .unwrap()
            .unwrap();
    }
    r.clock.advance(61);
    let second = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let row = r.store.find(second.otp_id).await.unwrap().unwrap();
    assert_eq!(row.attempts, 3, "a resend never grants fresh guesses");
    for _ in 0..2 {
        r.store
            .reserve_attempt(second.otp_id, NOW + 61)
            .await
            .unwrap()
            .unwrap();
    }
    // five wrong guesses, then a resend: still locked, for the life of the row
    r.clock.advance(61);
    let error = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap_err();
    assert_eq!(
        retry(error),
        u64::try_from(NOW + 61 + 300 - (NOW + 122)).unwrap()
    );
    assert_eq!(r.sender.count(), 2, "no new code for a locked chain");
    // the resend routes are refused the same way
    let error = r
        .broker
        .resend(&second.otp_id.to_string(), FfRig::dest(), IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::RateLimited { .. }));
    let error = r
        .broker
        .resend_by_destination(FfRig::dest(), "login", IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::RateLimited { .. }));
    // after the locked row expired a fresh chain starts
    r.clock.set(NOW + 61 + 300);
    let third = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(
        r.store.find(third.otp_id).await.unwrap().unwrap().attempts,
        0
    );
}

/// Guesses reserved on the old code between the broker's read and the supersede are carried over
/// to the new code (the inherited count is not left stale).
#[tokio::test]
async fn guesses_racing_a_resend_are_not_lost() {
    use ffotp_common::HookedStore;
    let inner = memory();
    let hooked = Arc::new(HookedStore::new(inner.clone()));
    let r = rig_full(hooked.clone(), "testing", StubResolver::default(), |c| {
        c.resend_cooldown_seconds = 0
    });
    let first = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let old = first.otp_id;
    let store = inner.clone();
    hooked.after_latest_active(Box::new(move || {
        // two in-flight guesses land on the old code after the broker read it
        let store = store.clone();
        Box::pin(async move {
            store.reserve_attempt(old, NOW).await.unwrap();
            store.reserve_attempt(old, NOW).await.unwrap();
        })
    }));
    let second = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(
        r.store.find(second.otp_id).await.unwrap().unwrap().attempts,
        2
    );
}

#[tokio::test]
async fn purpose_allowlist_empty_allows_all_and_non_empty_rejects_unknown_with_invalid_input() {
    let r = rig();
    r.broker
        .request(FfRig::dest(), "anything-at-all", None, IP)
        .await
        .unwrap();
    let r = rig_with(|c| c.purposes = vec!["login".into(), "signup".into()]);
    r.broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let error = r
        .broker
        .request(FfRig::dest(), "other", None, IP)
        .await
        .unwrap_err();
    assert_eq!(error, invalid("purpose"));
    assert_eq!(r.sender.count(), 1);
    // empty and over-long purposes are refused whatever the allowlist
    for bad in ["", "   ", &"p".repeat(51)] {
        assert_eq!(
            rig()
                .broker
                .request(FfRig::dest(), bad, None, IP)
                .await
                .unwrap_err(),
            invalid("purpose")
        );
    }
}

#[tokio::test]
async fn requested_type_allowlist_same_rules() {
    let r = rig();
    r.broker
        .request(FfRig::dest(), "login", Some("whatever"), IP)
        .await
        .unwrap();
    let r = rig_with(|c| c.requested_types = vec!["customer".into()]);
    r.broker
        .request(FfRig::dest(), "login", Some("customer"), IP)
        .await
        .unwrap();
    r.clock.advance(61);
    r.broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    r.clock.advance(61);
    assert_eq!(
        r.broker
            .request(FfRig::dest(), "login", Some("admin"), IP)
            .await
            .unwrap_err(),
        invalid("requested_type")
    );
    assert_eq!(
        rig()
            .broker
            .request(FfRig::dest(), "login", Some(&"t".repeat(51)), IP)
            .await
            .unwrap_err(),
        invalid("requested_type")
    );
}

#[tokio::test]
async fn hostile_destinations_are_invalid_input_and_never_reach_the_sender() {
    let r = rig();
    let long_ok = format!("{}@e.co", "a".repeat(250)); // 255 chars
    let too_long = format!("{}@e.co", "a".repeat(251)); // 256 chars
    for bad in [
        "",
        "   ",
        "\t\n",
        "a@b.c\0evil",
        "a@b\u{7}.c",
        &too_long,
        &"a".repeat(1 << 20),
    ] {
        let error = r
            .broker
            .request(OtpDestination::email(bad), "login", None, IP)
            .await
            .unwrap_err();
        assert_eq!(
            error,
            invalid("destination"),
            "{:?}",
            bad.chars().take(12).collect::<String>()
        );
    }
    for bad in ["", "  ", "+855\x00123"] {
        let error = r
            .broker
            .request(OtpDestination::phone(bad, "sms"), "login", None, IP)
            .await
            .unwrap_err();
        assert_eq!(error, invalid("destination"));
    }
    // only the two channels exist
    let error = r
        .broker
        .request(
            OtpDestination::phone("+85512345678", "push"),
            "login",
            None,
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(error, invalid("destination"));
    assert_eq!(r.sender.count(), 0);
    // unicode and the 255 character limit are fine
    r.broker
        .request(OtpDestination::email("ünï@exämple.com"), "login", None, IP)
        .await
        .unwrap();
    r.broker
        .request(OtpDestination::email(&long_ok), "login", None, IP)
        .await
        .unwrap();
}

#[tokio::test]
async fn resend_with_matching_destination_after_cooldown_sends_new_code_and_emits_resent() {
    let r = rig();
    let first = r
        .broker
        .request(FfRig::dest(), "login", Some("customer"), IP)
        .await
        .unwrap();
    r.clock.advance(61);
    let second = r
        .broker
        .resend(&first.otp_id.to_string(), FfRig::dest(), IP)
        .await
        .unwrap();
    assert_ne!(first.otp_id, second.otp_id);
    assert_eq!(r.sender.count(), 2);
    let row = r.store.find(second.otp_id).await.unwrap().unwrap();
    assert_eq!(
        row.requested_type.as_deref(),
        Some("customer"),
        "the resend keeps the request's type"
    );
    assert!(r.events.events().contains(&SpJwtEvent::OtpCodeResent {
        otp_id: second.otp_id,
        challenge_id: None
    }));
    // the resend is refused inside the cooldown
    let error = r
        .broker
        .resend(&second.otp_id.to_string(), FfRig::dest(), IP)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 60);
    // the destination may be written differently: it is normalized
    r.clock.advance(60);
    r.broker
        .resend(
            &second.otp_id.to_string(),
            OtpDestination::email("  ANN@Example.COM "),
            IP,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn resend_unknown_otp_id_and_mismatched_destination_return_the_same_invalid_input_and_hit_ip_bucket()
 {
    let r = rig_with(|c| c.limits.request_per_ip = 4);
    let real = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    r.clock.advance(61);
    let before = r.hasher.dummy_verify_count();
    let unknown = r
        .broker
        .resend(&id(77).to_string(), FfRig::dest(), IP)
        .await
        .unwrap_err();
    assert!(
        r.hasher.dummy_verify_count() > before,
        "an unknown id costs the same hashing"
    );
    let garbage = r
        .broker
        .resend("not-a-uuid", FfRig::dest(), IP)
        .await
        .unwrap_err();
    let mismatch = r
        .broker
        .resend(
            &real.otp_id.to_string(),
            OtpDestination::email("other@example.com"),
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(unknown, invalid("challenge_destination"));
    assert_eq!(unknown, garbage);
    assert_eq!(unknown, mismatch);
    assert_eq!(r.sender.count(), 1);
    // 1 send + 3 failed lookups used the request_per_ip bucket of 4; the next probe is a 429
    let error = r
        .broker
        .resend(&id(78).to_string(), FfRig::dest(), IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::RateLimited { .. }), "{error:?}");
    // a channel mismatch is a mismatch too
    let r = rig();
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    r.clock.advance(61);
    let error = r
        .broker
        .resend(
            &sent.otp_id.to_string(),
            OtpDestination::phone(EMAIL, "sms"),
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(error, invalid("challenge_destination"));
}

#[tokio::test]
async fn resend_by_destination_without_active_challenge_is_invalid_input_and_inherits_purpose_and_requested_type_when_active()
 {
    let r = rig_with(|c| c.limits.request_per_ip = 4);
    let error = r
        .broker
        .resend_by_destination(FfRig::dest(), "login", IP)
        .await
        .unwrap_err();
    assert_eq!(error, invalid("challenge"));
    r.broker
        .request(FfRig::dest(), "login", Some("customer"), IP)
        .await
        .unwrap();
    // a different purpose has no active challenge
    let error = r
        .broker
        .resend_by_destination(FfRig::dest(), "signup", IP)
        .await
        .unwrap_err();
    assert_eq!(error, invalid("challenge"));
    r.clock.advance(61);
    let sent = r
        .broker
        .resend_by_destination(FfRig::dest(), "login", IP)
        .await
        .unwrap();
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        (row.purpose.as_str(), row.requested_type.as_deref()),
        ("login", Some("customer"))
    );
    // the failed lookups used the per-IP bucket: 2 failed + 2 sends = 4, so the next probe is refused
    let error = r
        .broker
        .resend_by_destination(FfRig::dest(), "other", IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::RateLimited { .. }), "{error:?}");
}

#[tokio::test]
async fn send_rate_limit_five_per_destination_then_429() {
    let r = rig_with(|c| c.resend_cooldown_seconds = 0);
    for _ in 0..5 {
        r.broker
            .request(FfRig::dest(), "login", None, IP)
            .await
            .unwrap();
    }
    let error = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap_err();
    assert_eq!(retry(error), 3_600);
    assert_eq!(r.sender.count(), 5);
    // another destination is unaffected
    r.broker
        .request(OtpDestination::email("bob@example.com"), "login", None, IP)
        .await
        .unwrap();
}

#[tokio::test]
async fn failed_delivery_deletes_row_releases_rate_reservation_and_does_not_arm_cooldown() {
    let store = memory();
    let r = rig_full(store.clone(), "testing", StubResolver::default(), |_| {});
    r.sender.fail.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        let error = r
            .broker
            .request(FfRig::dest(), "login", None, IP)
            .await
            .unwrap_err();
        assert!(
            matches!(error, SpJwtError::DeliveryFailed { .. }),
            "{error:?}"
        );
        assert!(!format!("{error:?}").contains("SECRET"), "{error:?}");
    }
    assert!(store.is_empty(), "no row left behind");
    r.sender.fail.store(false, Ordering::SeqCst);
    // neither the cooldown nor any of the five hits were consumed
    for n in 0..5 {
        if n > 0 {
            r.clock.advance(61);
        }
        r.broker
            .request(FfRig::dest(), "login", None, IP)
            .await
            .unwrap();
    }
    assert!(event_names(&r).contains(&"OtpDeliveryFailed"));
}

#[tokio::test]
async fn failed_resend_delivery_leaves_the_previous_valid_code_untouched() {
    let store = memory();
    let r = rig_full(store.clone(), "testing", StubResolver::default(), |_| {});
    let first = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let before = r.store.find(first.otp_id).await.unwrap().unwrap();
    r.clock.advance(61);
    r.sender.fail.store(true, Ordering::SeqCst);
    let error = r
        .broker
        .resend(&first.otp_id.to_string(), FfRig::dest(), IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::DeliveryFailed { .. }));
    assert_eq!(
        r.store.find(first.otp_id).await.unwrap().unwrap(),
        before,
        "the old code is exactly as it was"
    );
    assert_eq!(store.len(), 1);
    assert!(
        r.store
            .reserve_attempt(first.otp_id, NOW + 61)
            .await
            .unwrap()
            .is_some(),
        "and still usable"
    );
    assert!(
        !r.events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::FirstFactorOtpExpired { .. })),
        "nothing was expired"
    );
}

#[tokio::test]
async fn test_mode_uses_fixed_code_skips_sender_and_still_hashes_it() {
    let r = rig_with(|c| {
        c.test_mode = true;
        c.test_code = Some(sp_jwt_rust::Secret::new("123456"));
    });
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(r.sender.count(), 0, "no SMS or email in test mode");
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        row.code_hash,
        r.hasher.hash("123456").hash,
        "hashed at rest like any code"
    );
    assert_ne!(row.code_hash, "123456");
    assert_eq!(row.expires_at, NOW + 300);
    assert_eq!(
        row.max_attempts, 5,
        "still subject to attempts, ttl and single use"
    );
    assert!(!event_names(&r).contains(&"OtpCodeSent"));
    assert!(event_names(&r).contains(&"OtpCodeCreated"));
}

#[tokio::test]
async fn test_mode_per_destination_code_wins_over_test_code() {
    let r = rig_with(|c| {
        c.test_mode = true;
        c.test_code = Some(sp_jwt_rust::Secret::new("123456"));
        c.test_codes = Some(sp_jwt_rust::Secret::new("ann@example.com:654321"));
    });
    let a = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let b = r
        .broker
        .request(OtpDestination::email("bob@example.com"), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(
        r.store.find(a.otp_id).await.unwrap().unwrap().code_hash,
        r.hasher.hash("654321").hash
    );
    assert_eq!(
        r.store.find(b.otp_id).await.unwrap().unwrap().code_hash,
        r.hasher.hash("123456").hash
    );
}

#[tokio::test]
async fn test_mode_in_production_env_ignores_fixed_codes_and_sends_real_code() {
    let r = rig_full(memory(), "production", StubResolver::default(), |c| {
        c.test_mode = true;
        c.test_code = Some(sp_jwt_rust::Secret::new("123456"));
        c.test_codes = Some(sp_jwt_rust::Secret::new("ann@example.com:654321"));
    });
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(r.sender.count(), 1, "the real code goes through the sender");
    let code = r.sender.last_code();
    assert_ne!(code, "123456");
    assert_ne!(code, "654321");
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(row.code_hash, r.hasher.hash(&code).hash);
}

#[tokio::test]
async fn request_for_known_and_unknown_destination_do_identical_work() {
    let r = rig_full(
        memory(),
        "testing",
        StubResolver::default().with_user(EMAIL, "1"),
        |_| {},
    );
    let known = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let known_events: Vec<_> = event_names(&r);
    r.events.clear();
    let unknown = r
        .broker
        .request(
            OtpDestination::email("nobody@example.com"),
            "login",
            None,
            IP,
        )
        .await
        .unwrap();
    assert_eq!(known_events, event_names(&r), "same event sequence");
    assert_eq!(known.expires_in, unknown.expires_in);
    assert!(!known.destination_masked.is_empty() && !unknown.destination_masked.is_empty());
    assert_eq!(
        r.resolver.resolves.load(Ordering::SeqCst),
        0,
        "the resolver is never called before a code is proved"
    );
    assert_eq!(r.resolver.creates.load(Ordering::SeqCst), 0);
    assert_eq!(r.sender.count(), 2);
}

#[tokio::test]
async fn ttl_digits_and_max_attempts_follow_config() {
    let r = rig_with(|c| {
        c.digits = 8;
        c.ttl_minutes = 10;
        c.max_attempts = 3;
    });
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    assert_eq!(sent.expires_in, 600);
    assert_eq!(r.sender.last_code().len(), 8);
    let row = r.store.find(sent.otp_id).await.unwrap().unwrap();
    assert_eq!((row.max_attempts, row.expires_at), (3, NOW + 600));
}

#[tokio::test]
async fn events_carry_ids_only() {
    let r = rig();
    let sent = r
        .broker
        .request(FfRig::dest(), "login", Some("customer"), IP)
        .await
        .unwrap();
    r.clock.advance(61);
    r.broker
        .resend(&sent.otp_id.to_string(), FfRig::dest(), IP)
        .await
        .unwrap();
    let dump = format!("{:?}", r.events.events());
    let json = serde_json::to_string(&r.events.events()).unwrap();
    for text in [&dump, &json] {
        for secret in [EMAIL, "customer", "login", &r.sender.last_code(), "ann"] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
    }
    let names = event_names(&r);
    assert_eq!(
        names,
        vec![
            "OtpCodeSent",
            "OtpCodeCreated",
            "OtpCodeSent",
            "FirstFactorOtpExpired",
            "OtpCodeCreated",
            "OtpCodeResent"
        ]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn fifty_concurrent_requests_inside_the_cooldown_send_exactly_one_code() {
    for _ in 0..20 {
        let store = memory();
        let r = Arc::new(rig_full(
            store.clone(),
            "testing",
            StubResolver::default(),
            |_| {},
        ));
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let r = r.clone();
                tokio::spawn(
                    async move { r.broker.request(FfRig::dest(), "login", None, IP).await },
                )
            })
            .collect();
        let mut ok = 0;
        for t in tasks {
            match t.await.unwrap() {
                Ok(_) => ok += 1,
                Err(SpJwtError::RateLimited { .. }) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(ok, 1);
        assert_eq!(r.sender.count(), 1);
        assert_eq!(r.active_rows(&store, &FfRig::dest()), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn racing_resends_leave_exactly_one_open_code_and_never_zero() {
    for _ in 0..20 {
        let store = memory();
        let r = Arc::new(rig_full(
            store.clone(),
            "testing",
            StubResolver::default(),
            |c| {
                c.resend_cooldown_seconds = 0;
                c.limits.request_per_destination = 1_000;
                c.limits.request_per_ip = 1_000;
            },
        ));
        let tasks: Vec<_> = (0..50)
            .map(|_| {
                let r = r.clone();
                tokio::spawn(async move {
                    r.broker
                        .request(FfRig::dest(), "login", None, IP)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut ids = HashSet::new();
        for t in tasks {
            ids.insert(t.await.unwrap().otp_id);
        }
        assert_eq!(ids.len(), 50);
        assert_eq!(
            r.active_rows(&store, &FfRig::dest()),
            1,
            "exactly one open code"
        );
        let open = r
            .store
            .latest_active(&r.dest_hash(&FfRig::dest()), "login", NOW)
            .await
            .unwrap()
            .expect("one open code");
        // the open code is the newest by (created_at, id)
        let rows = store.rows_of(&open.destination_hash);
        assert_eq!(rows.last().map(|x| x.id), Some(open.id));
    }
}
