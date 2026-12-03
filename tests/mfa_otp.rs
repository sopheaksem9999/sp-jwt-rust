//! SPAPI-42 Task 3: `OtpChallengeBroker` (create, resend, verify, revoke).

mod mfa_common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use mfa_common::{NOW, OtpRig, mfa_store_contract, otp_rig, otp_rig_with, wrong_code};
use sp_jwt_rust::modules::mfa::{MfaChallengeBroker, MfaStore, OtpChallengeBroker};
use sp_jwt_rust::modules::otp::{OtpDestination, OtpSenders};
use sp_jwt_rust::{SpJwtError, SpJwtEvent, TokenContext};
use uuid::Uuid;

async fn created(r: &OtpRig) -> (String, String) {
    let id = r.challenge().await;
    r.otp.create_otp(&id, OtpRig::dest()).await.unwrap();
    let code = r.sender.last_code();
    (id, code)
}

fn uuid_of(id: &str) -> Uuid {
    Uuid::parse_str(id).unwrap()
}

#[tokio::test]
async fn code_is_hashed_at_rest_and_plaintext_reaches_only_the_sender() {
    let r = otp_rig();
    let id = r.challenge().await;
    let sent = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap();
    let code = r.sender.last_code();
    let row = r.store.find_otp(sent.otp_id).await.unwrap().unwrap();
    assert_ne!(row.code_hash, code);
    assert_eq!(row.code_hash.len(), 64);
    assert!(row.code_hash.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(
        row.code_hash,
        r.hasher.hash(&code).hash,
        "HMAC of the code under the active key"
    );
    assert_eq!(row.hash_key_id.as_deref(), Some("default"));
    // The destination is stored as a hash and a masked form only.
    assert_eq!(row.destination_hash.len(), 64);
    assert_ne!(row.destination_hash, "ann@example.com");
    assert_eq!(row.destination_masked, "a***@example.com");
    let dump = format!("{row:?} {sent:?}");
    assert!(
        !dump.contains(&code) && !dump.contains("ann@example.com"),
        "{dump}"
    );
    // The sender got the plaintext destination and code, in that call only.
    let (otp_id, sent_code, dest) = r.sender.sent.lock().unwrap()[0].clone();
    assert_eq!(
        (otp_id, sent_code.as_str(), dest.as_str()),
        (sent.otp_id, code.as_str(), "ann@example.com")
    );
    // Events never carry the code.
    assert!(!format!("{:?}", r.events.events()).contains(&code));
}

#[tokio::test]
async fn create_sets_ttl_five_minutes_max_attempts_five_and_digits_six() {
    let r = otp_rig();
    let id = r.challenge().await;
    let sent = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap();
    assert_eq!(sent.expires_in, 300);
    assert_eq!(sent.destination_masked, "a***@example.com");
    let row = r.store.find_otp(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        (
            row.expires_at,
            row.max_attempts,
            row.attempts,
            row.resend_count
        ),
        (NOW + 300, 5, 0, 0)
    );
    assert_eq!(
        (row.last_sent_at, row.verified_at, row.created_at),
        (Some(NOW), None, NOW)
    );
    assert_eq!(row.channel, "email");
    assert_eq!(row.challenge_id, uuid_of(&id));
    let code = r.sender.last_code();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
    // Config is honoured.
    let r = otp_rig_with(|c| {
        c.mfa.otp.digits = 8;
        c.mfa.otp.ttl_minutes = 2;
        c.mfa.otp.max_attempts = 3;
    });
    let id = r.challenge().await;
    let sent = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap();
    let row = r.store.find_otp(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        (row.expires_at, row.max_attempts, sent.expires_in),
        (NOW + 120, 3, 120)
    );
    assert_eq!(r.sender.last_code().len(), 8);
}

#[tokio::test]
async fn verify_correct_code_completes_challenge_and_returns_context() {
    let r = otp_rig();
    let ctx = TokenContext::new()
        .unwrap()
        .with_scopes(vec!["orders:read".into()]);
    let c = r
        .challenges
        .create(&r.subject(), ctx.clone())
        .await
        .unwrap();
    let id = c.id.to_string();
    r.otp.create_otp(&id, OtpRig::dest()).await.unwrap();
    let got = r.otp.verify_otp(&id, &r.sender.last_code()).await.unwrap();
    assert_eq!(got, ctx);
    assert!(
        r.store
            .find_challenge(c.id)
            .await
            .unwrap()
            .unwrap()
            .completed_at
            .is_some()
    );
    // Single use: the same code again, and a re-created challenge resolve, both fail.
    assert_eq!(
        r.otp.verify_otp(&id, &r.sender.last_code()).await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn verify_wrong_code_reserves_attempt_emits_failed_and_fifth_wrong_emits_locked() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    for n in 1..=5u32 {
        let err = r
            .otp
            .verify_otp(&id, &wrong_code(&code, n))
            .await
            .unwrap_err();
        assert_eq!(err, SpJwtError::Unauthenticated);
        // Persisted even though the call errored.
        assert_eq!(
            r.store.find_otp(otp.id).await.unwrap().unwrap().attempts,
            n as u16
        );
        assert_eq!(r.count_events("OtpCodeFailed"), n as usize);
        assert_eq!(r.count_events("OtpCodeLocked"), usize::from(n == 5));
    }
    assert!(r.events.events().contains(&SpJwtEvent::OtpCodeLocked {
        otp_id: otp.id,
        challenge_id: Some(uuid_of(&id))
    }));
}

#[tokio::test]
async fn sixth_attempt_after_lock_is_refused_even_with_correct_code() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    for n in 1..=5 {
        let _ = r.otp.verify_otp(&id, &wrong_code(&code, n)).await;
    }
    assert_eq!(
        r.otp.verify_otp(&id, &code).await,
        Err(SpJwtError::Unauthenticated)
    );
    // The counter is capped, the row is not consumed, and the lock is signalled again.
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    assert_eq!((otp.attempts, otp.verified_at), (5, None));
    assert!(r.count_events("OtpCodeLocked") >= 2);
    assert_eq!(r.count_events("OtpCodeVerified"), 0);
}

#[tokio::test]
async fn correct_code_on_fifth_attempt_still_succeeds() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    for n in 1..=4 {
        assert!(r.otp.verify_otp(&id, &wrong_code(&code, n)).await.is_err());
    }
    assert!(r.otp.verify_otp(&id, &code).await.is_ok());
    assert_eq!(r.count_events("OtpCodeLocked"), 0);
}

#[tokio::test]
async fn resend_before_cooldown_is_rate_limited_with_retry_after_remaining_seconds() {
    let r = otp_rig();
    let (id, _) = created(&r).await;
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(59);
    let err = r
        .otp
        .resend_otp(&id, &otp.id.to_string(), OtpRig::dest())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SpJwtError::RateLimited {
            retry_after_secs: 1
        }
    );
    assert_eq!(r.sender.count(), 1, "nothing was sent");
    r.clock.advance(1);
    let sent = r
        .otp
        .resend_otp(&id, &otp.id.to_string(), OtpRig::dest())
        .await
        .unwrap();
    assert_ne!(sent.otp_id, otp.id);
    assert_eq!(r.sender.count(), 2);
    assert_eq!(r.count_events("OtpCodeResent"), 1);
    // The cooldown re-arms from the new send.
    let err = r
        .otp
        .resend_otp(&id, &sent.otp_id.to_string(), OtpRig::dest())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SpJwtError::RateLimited {
            retry_after_secs: 60
        }
    );
}

#[tokio::test]
async fn create_otp_cannot_be_used_to_bypass_the_resend_cooldown() {
    let r = otp_rig();
    let (id, _) = created(&r).await;
    let err = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap_err();
    assert_eq!(
        err,
        SpJwtError::RateLimited {
            retry_after_secs: 60
        }
    );
    assert_eq!(r.sender.count(), 1);
}

#[tokio::test]
async fn resend_invalidates_previous_code_and_carries_attempts_forward() {
    let r = otp_rig();
    let (id, first) = created(&r).await;
    let first_row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    for n in 1..=3 {
        assert!(r.otp.verify_otp(&id, &wrong_code(&first, n)).await.is_err());
    }
    r.clock.advance(60);
    let sent = r
        .otp
        .resend_otp(&id, &first_row.id.to_string(), OtpRig::dest())
        .await
        .unwrap();
    let second = r.sender.last_code();
    let row = r.store.find_otp(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(
        (row.attempts, row.resend_count),
        (3, 1),
        "attempts are inherited, not reset"
    );
    assert!(
        r.store
            .find_otp(first_row.id)
            .await
            .unwrap()
            .unwrap()
            .expires_at
            <= NOW + 60,
        "old code superseded"
    );
    assert_eq!(r.count_events("OtpCodeExpired"), 1);
    // 5 wrong, resend, 5 more must NOT be possible: two more wrong guesses lock the chain.
    // (The superseded code never works; with a different value it counts as an attempt.)
    if first != second {
        assert!(r.otp.verify_otp(&id, &first).await.is_err());
        assert_eq!(
            r.store
                .find_otp(sent.otp_id)
                .await
                .unwrap()
                .unwrap()
                .attempts,
            4
        );
    }
    assert!(
        r.otp
            .verify_otp(&id, &wrong_code(&second, 9))
            .await
            .is_err()
    );
    let locked = r.store.find_otp(sent.otp_id).await.unwrap().unwrap();
    assert_eq!(locked.attempts, 5);
    assert_eq!(
        r.otp.verify_otp(&id, &second).await,
        Err(SpJwtError::Unauthenticated),
        "locked, even for the right code"
    );
}

#[tokio::test]
async fn an_old_superseded_code_stops_working_after_resend() {
    let r = otp_rig();
    let (id, first) = created(&r).await;
    let first_row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(60);
    r.otp
        .resend_otp(&id, &first_row.id.to_string(), OtpRig::dest())
        .await
        .unwrap();
    let second = r.sender.last_code();
    if first != second {
        assert_eq!(
            r.otp.verify_otp(&id, &first).await,
            Err(SpJwtError::Unauthenticated)
        );
    }
    assert!(r.otp.verify_otp(&id, &second).await.is_ok());
    // The superseded row itself can never be consumed.
    assert!(
        !r.store
            .consume_otp(first_row.id, sp_jwt_rust::Clock::now_unix(&*r.clock))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn resend_after_lock_is_refused_until_challenge_expiry() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    for n in 1..=5 {
        let _ = r.otp.verify_otp(&id, &wrong_code(&code, n)).await;
    }
    r.clock.advance(60);
    let err = r
        .otp
        .resend_otp(&id, &row.id.to_string(), OtpRig::dest())
        .await
        .unwrap_err();
    assert_eq!(
        err,
        SpJwtError::RateLimited {
            retry_after_secs: 240
        },
        "challenge expires at +300"
    );
    assert_eq!(r.sender.count(), 1);
    let err = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap_err();
    assert!(matches!(err, SpJwtError::RateLimited { .. }));
    // After the challenge expires there is nothing left to resend.
    r.clock.set(NOW + 300);
    let err = r
        .otp
        .resend_otp(&id, &row.id.to_string(), OtpRig::dest())
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Unauthenticated);
}

#[tokio::test]
async fn resend_with_other_destination_is_unauthenticated() {
    let r = otp_rig();
    let (id, _) = created(&r).await;
    let row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(60);
    for dest in [
        OtpDestination::email("eve@example.com"),
        OtpDestination::phone("ann@example.com", "sms"), // same address, other channel
        OtpDestination::email(""),
    ] {
        let err = r
            .otp
            .resend_otp(&id, &row.id.to_string(), dest)
            .await
            .unwrap_err();
        assert_eq!(err, SpJwtError::Unauthenticated);
    }
    assert_eq!(r.sender.count(), 1);
    // A row of another challenge or an unknown/malformed id is the same refusal.
    let other = r.challenge().await;
    for (c, o) in [
        (other.as_str(), row.id.to_string()),
        (id.as_str(), Uuid::new_v4().to_string()),
        (id.as_str(), "junk".to_owned()),
    ] {
        let err = r.otp.resend_otp(c, &o, OtpRig::dest()).await.unwrap_err();
        assert_eq!(err, SpJwtError::Unauthenticated);
    }
    // The right destination (any case/spacing, it is normalized) still works.
    assert!(
        r.otp
            .resend_otp(
                &id,
                &row.id.to_string(),
                OtpDestination::email(" ANN@example.com ")
            )
            .await
            .is_ok()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_correct_verifies_one_success() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let (otp, id, code) = (r.otp.clone(), id.clone(), code.clone());
        tasks.push(tokio::spawn(
            async move { otp.verify_otp(&id, &code).await },
        ));
    }
    let mut won = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => won += 1,
            Err(e) => assert_eq!(e, SpJwtError::Unauthenticated),
        }
    }
    assert_eq!(won, 1);
    assert_eq!(r.count_events("OtpCodeVerified"), 1);
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_hundred_concurrent_wrong_guesses_make_at_most_five_comparisons() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let mut tasks = Vec::new();
    for n in 0..100u32 {
        let (otp, id, guess) = (r.otp.clone(), id.clone(), wrong_code(&code, n));
        tasks.push(tokio::spawn(
            async move { otp.verify_otp(&id, &guess).await },
        ));
    }
    for t in tasks {
        assert_eq!(t.await.unwrap(), Err(SpJwtError::Unauthenticated));
    }
    assert_eq!(
        r.store.reserved.load(Ordering::SeqCst),
        5,
        "exactly max_attempts reservations"
    );
    assert_eq!(r.store.refused.load(Ordering::SeqCst), 95);
    assert_eq!(r.count_events("OtpCodeFailed"), 5);
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    assert_eq!(otp.attempts, 5);
    // Locked afterwards even against the right code.
    assert!(r.otp.verify_otp(&id, &code).await.is_err());
}

#[tokio::test]
async fn expired_otp_and_expired_challenge_fail_identically() {
    let r = otp_rig_with(|c| c.mfa.challenge_ttl_minutes = 10);
    let (id, code) = created(&r).await;
    r.clock.advance(300); // otp expired, challenge still live
    let otp_expired = r.otp.verify_otp(&id, &code).await.unwrap_err();
    // challenge expired, otp live
    let (id2, code2) = created(&r).await;
    r.challenges.expire(&id2).await.unwrap();
    let challenge_expired = r.otp.verify_otp(&id2, &code2).await.unwrap_err();
    assert_eq!(otp_expired, challenge_expired);
    assert_eq!(otp_expired, SpJwtError::Unauthenticated);
}

#[tokio::test]
async fn verify_after_challenge_completed_by_another_method_fails() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    r.challenges.complete(&id).await.unwrap(); // e.g. answered with TOTP
    assert_eq!(
        r.otp.verify_otp(&id, &code).await,
        Err(SpJwtError::Unauthenticated)
    );
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    assert_eq!(
        (otp.attempts, otp.verified_at),
        (0, None),
        "never reached the reservation"
    );
}

#[tokio::test]
async fn hostile_codes_are_unauthenticated() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let big = "1".repeat(1 << 20);
    let hostile: Vec<String> = vec![
        String::new(),
        "  ".into(),
        "\0".into(),
        "\0\0\0\0\0\0".into(),
        "１２３４５６".into(), // full-width
        "٠٠٠٠٠٠".into(),       // Arabic-Indic
        big,
        "1".repeat(33),
        "12345".into(),
        "1234567".into(),
        format!(" {code}"),
        format!("{code} "),
        format!("{code}\n"),
        "12345a".into(),
        "+12345".into(),
        "1e5000".into(),
    ];
    let before = r.hasher.dummy_verify_count();
    for h in &hostile {
        assert_eq!(
            r.otp.verify_otp(&id, h).await,
            Err(SpJwtError::Unauthenticated),
            "{} bytes",
            h.len()
        );
    }
    assert_eq!(
        r.hasher.dummy_verify_count() - before,
        hostile.len() as u64,
        "malformed input still does comparable work"
    );
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    assert_eq!(otp.attempts, 0, "malformed input cannot lock a user out");
    assert!(
        r.otp.verify_otp(&id, &code).await.is_ok(),
        "the real code still works"
    );
}

#[tokio::test]
async fn delivery_failure_deletes_row_does_not_arm_cooldown_and_returns_delivery_failed() {
    let r = otp_rig();
    let id = r.challenge().await;
    r.sender.fail.store(true, Ordering::SeqCst);
    let err = r.otp.create_otp(&id, OtpRig::dest()).await.unwrap_err();
    assert!(matches!(err, SpJwtError::DeliveryFailed { .. }), "{err:?}");
    assert_eq!(err.status(), 502);
    assert!(
        r.store.inner.otps_of(uuid_of(&id)).is_empty(),
        "no OTP row left behind"
    );
    assert_eq!(r.count_events("OtpDeliveryFailed"), 1);
    assert_eq!(r.count_events("OtpCodeCreated"), 0);
    assert_eq!(r.count_events("OtpCodeSent"), 0);
    // Neither the error nor the event contains the sender's message.
    let shown = format!("{err} {err:?} {:?}", r.events.events());
    assert!(
        !shown.contains("SECRET") && !shown.contains("gateway"),
        "{shown}"
    );
    // The cooldown is not armed: an immediate retry succeeds.
    r.sender.fail.store(false, Ordering::SeqCst);
    assert!(r.otp.create_otp(&id, OtpRig::dest()).await.is_ok());
    assert_eq!(r.store.inner.otps_of(uuid_of(&id)).len(), 1);
}

#[tokio::test]
async fn a_failed_resend_delivery_leaves_the_previous_code_valid() {
    let r = otp_rig();
    let (id, first) = created(&r).await;
    let first_row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(60);
    r.sender.fail.store(true, Ordering::SeqCst);
    let err = r
        .otp
        .resend_otp(&id, &first_row.id.to_string(), OtpRig::dest())
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::DeliveryFailed { .. }), "{err:?}");
    // Only the previous row is left, still open, and it is the one a verify consults.
    let rows = r.store.inner.otps_of(uuid_of(&id));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, first_row.id);
    assert!(rows[0].expires_at > NOW + 60, "still unexpired");
    assert_eq!(r.count_events("OtpCodeExpired"), 0);
    r.sender.fail.store(false, Ordering::SeqCst);
    r.otp.verify_otp(&id, &first).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_resends_leave_exactly_one_open_code() {
    let r = otp_rig();
    let (id, _) = created(&r).await;
    let first_row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(60);
    // Both resends read the same previous code before either writes.
    *r.store.latest_gate.lock().unwrap() = Some(Arc::new(tokio::sync::Barrier::new(2)));
    *r.store.supersede_gate.lock().unwrap() = Some(Arc::new(tokio::sync::Barrier::new(2)));
    let prev = first_row.id.to_string();
    let (a, b) = tokio::join!(
        r.otp.resend_otp(&id, &prev, OtpRig::dest()),
        r.otp.resend_otp(&id, &prev, OtpRig::dest())
    );
    *r.store.latest_gate.lock().unwrap() = None;
    *r.store.supersede_gate.lock().unwrap() = None;
    a.unwrap();
    b.unwrap();
    let now = NOW + 60;
    let open: Vec<_> = r
        .store
        .inner
        .otps_of(uuid_of(&id))
        .into_iter()
        .filter(|o| o.verified_at.is_none() && o.expires_at > now)
        .collect();
    assert_eq!(open.len(), 1, "{open:?}");
    let newest = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    assert_eq!(open[0].id, newest.id, "the open code is the newest one");
}

#[tokio::test]
async fn otp_events_sequence_sent_created_verified_with_ids_only() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    r.otp.verify_otp(&id, &code).await.unwrap();
    // PHP order: the sender runs (OtpCodeSent) before OtpCodeCreated is dispatched.
    assert_eq!(
        r.names(),
        [
            "MfaChallengeCreated",
            "OtpCodeSent",
            "OtpCodeCreated",
            "OtpCodeVerified",
            "MfaChallengeCompleted"
        ]
    );
    let text = format!("{:?}", r.events.events());
    assert!(!text.contains(&code) && !text.contains("ann@example.com") && !text.contains("a***"));
}

#[tokio::test]
async fn revoke_otp_expires_row_and_emits_expired() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let row = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.otp.revoke_otp(&row.id.to_string()).await.unwrap();
    assert_eq!(
        r.store.find_otp(row.id).await.unwrap().unwrap().expires_at,
        NOW
    );
    assert!(
        r.events
            .events()
            .contains(&SpJwtEvent::OtpCodeExpired { otp_id: row.id })
    );
    assert_eq!(
        r.otp.verify_otp(&id, &code).await,
        Err(SpJwtError::Unauthenticated)
    );
    // Unknown id and an already-expired row are quiet no-ops; a malformed id is refused.
    r.events.clear();
    assert!(r.otp.revoke_otp(&Uuid::new_v4().to_string()).await.is_ok());
    assert!(r.otp.revoke_otp(&row.id.to_string()).await.is_ok());
    assert!(r.events.events().is_empty());
    assert_eq!(
        r.otp.revoke_otp("junk").await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn revoking_an_old_row_never_expires_the_current_code() {
    let r = otp_rig();
    let (id, _) = created(&r).await;
    let old = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    r.clock.advance(60);
    r.otp
        .resend_otp(&id, &old.id.to_string(), OtpRig::dest())
        .await
        .unwrap();
    let current = r.sender.last_code();
    r.otp.revoke_otp(&old.id.to_string()).await.unwrap();
    assert!(r.otp.verify_otp(&id, &current).await.is_ok());
}

#[tokio::test]
async fn unknown_challenge_calls_dummy_verify() {
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let base = r.hasher.dummy_verify_count();
    let unknown = Uuid::new_v4().to_string();
    for bad in [unknown.as_str(), "junk", ""] {
        assert_eq!(
            r.otp.verify_otp(bad, "123456").await,
            Err(SpJwtError::Unauthenticated)
        );
    }
    assert_eq!(r.hasher.dummy_verify_count() - base, 3);
    // A challenge with no OTP yet, and a refused (locked) reservation, also do the dummy work.
    let empty = r.challenge().await;
    let before = r.hasher.dummy_verify_count();
    assert!(r.otp.verify_otp(&empty, "123456").await.is_err());
    assert_eq!(r.hasher.dummy_verify_count() - before, 1);
    for n in 1..=5 {
        let _ = r.otp.verify_otp(&id, &wrong_code(&code, n)).await;
    }
    let before = r.hasher.dummy_verify_count();
    assert!(r.otp.verify_otp(&id, &code).await.is_err());
    assert_eq!(
        r.hasher.dummy_verify_count() - before,
        1,
        "locked path does comparable work"
    );
    // create/resend on an unknown challenge are plain refusals.
    assert_eq!(
        r.otp.create_otp(&unknown, OtpRig::dest()).await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn a_code_of_one_challenge_never_verifies_another() {
    let r = otp_rig();
    let (a, a_code) = created(&r).await;
    let (b, b_code) = created(&r).await;
    if a_code != b_code {
        assert!(r.otp.verify_otp(&b, &a_code).await.is_err());
    }
    assert!(r.otp.verify_otp(&a, &a_code).await.is_ok());
    assert!(r.otp.verify_otp(&b, &b_code).await.is_ok());
}

#[tokio::test]
async fn memory_store_meets_the_store_contract() {
    mfa_store_contract(&sp_jwt_rust::modules::mfa::MemoryMfaStore::default()).await;
    mfa_store_contract(&mfa_common::CountingMfaStore::new()).await;
}

#[tokio::test]
async fn a_lost_consume_race_never_completes_the_challenge_or_emits_verified() {
    // A store whose `consume_otp` loses (as the second of two concurrent winners would).
    let r = otp_rig();
    let (id, code) = created(&r).await;
    let otp = r.store.latest_otp(uuid_of(&id)).await.unwrap().unwrap();
    // Simulate the rival having consumed the row between our reservation and our consume.
    r.store.inner.consume_otp(otp.id, NOW).await.unwrap();
    assert_eq!(
        r.otp.verify_otp(&id, &code).await,
        Err(SpJwtError::Unauthenticated)
    );
    assert_eq!(r.count_events("OtpCodeVerified"), 0);
    assert_eq!(r.count_events("MfaChallengeCompleted"), 0);
    // And through the broker with a racing store: reserve succeeds, consume reports a loss.
    let racing = Arc::new(mfa_common::RacingMfaStore::new());
    let (clock, events, sender) = (
        Arc::new(sp_jwt_rust::FixedClock::new(NOW)),
        Arc::new(sp_jwt_rust::RecordingEventSink::new()),
        Arc::new(mfa_common::Capture::default()),
    );
    let cfg = sp_jwt_rust::SpJwtConfig::default();
    let challenges = Arc::new(MfaChallengeBroker::new(
        racing.clone(),
        clock.clone(),
        events.clone(),
        cfg.mfa.clone(),
    ));
    let otp = OtpChallengeBroker::new(
        challenges.clone(),
        racing.clone(),
        mfa_common::hasher(),
        OtpSenders::new(None, Some(sender.clone())),
        clock,
        events.clone(),
        cfg.mfa.otp.clone(),
    );
    let id2 = challenges
        .create(&r.subject(), TokenContext::new().unwrap())
        .await
        .unwrap()
        .id
        .to_string();
    otp.create_otp(&id2, OtpRig::dest()).await.unwrap();
    assert_eq!(
        otp.verify_otp(&id2, &sender.last_code()).await,
        Err(SpJwtError::Unauthenticated)
    );
    let names: Vec<_> = events.events().iter().map(SpJwtEvent::name).collect();
    assert!(
        !names.contains(&"OtpCodeVerified") && !names.contains(&"MfaChallengeCompleted"),
        "{names:?}"
    );
    assert_eq!(racing.consume_calls.load(Ordering::SeqCst), 1);
}
