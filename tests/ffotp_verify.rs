//! SPAPI-43 Task 4: `FirstFactorOtpBroker::verify`, the user resolver contract and the sign-in.

mod ffotp_common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use ffotp_common::{EMAIL, FfRig, NOW, StubResolver, id, rig, rig_full, rig_with};
use sp_jwt_rust::modules::first_factor::MemoryFirstFactorOtpStore;
use sp_jwt_rust::modules::otp::OtpDestination;
use sp_jwt_rust::{SpJwtError, SpJwtEvent};
use uuid::Uuid;

const IP: Option<&str> = Some("10.0.0.1");

fn wrong(code: &str) -> String {
    if code == "000000" { "000001" } else { "000000" }.to_owned()
}

/// A request for the default destination; returns `(otp_id string, code)`.
async fn sent(r: &FfRig) -> (String, String) {
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    (sent.otp_id.to_string(), r.sender.last_code())
}

fn count(r: &FfRig, name: &str) -> usize {
    r.events
        .events()
        .iter()
        .filter(|e| e.name() == name)
        .count()
}

fn known_user_rig() -> FfRig {
    rig_full(
        Arc::new(MemoryFirstFactorOtpStore::default()),
        "testing",
        StubResolver::default().with_user(EMAIL, "42"),
        |_| {},
    )
}

#[tokio::test]
async fn correct_code_returns_pair_with_default_scopes_and_marks_row_verified() {
    let r = known_user_rig();
    let (otp_id, code) = sent(&r).await;
    let v = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    assert_eq!(v.subject.jwt_subject_id(), "42");
    let record = r
        .tokens
        .validate_access_token(v.pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(record.scopes, vec!["*".to_owned()]);
    assert_eq!(record.user_id, "42");
    assert!(v.pair.refresh_token.expose().contains('.'));
    let row = r
        .store
        .find(Uuid::parse_str(&otp_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.verified_at, Some(NOW));
    assert_eq!(r.resolver.creates.load(Ordering::SeqCst), 0);
    assert_eq!(
        r.resolver.verified_marks.lock().unwrap().clone(),
        vec![("42".to_owned(), "email".to_owned())]
    );
    // default_scopes follow config
    let r = rig_with(|c| c.default_scopes = vec!["profile:read".into(), "otp".into()]);
    let (otp_id, code) = sent(&r).await;
    let v = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    let record = r
        .tokens
        .validate_access_token(v.pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        record.scopes,
        vec!["profile:read".to_owned(), "otp".to_owned()]
    );
}

#[tokio::test]
async fn existing_user_is_resolved_and_unknown_user_is_created_with_requested_type() {
    let r = known_user_rig();
    let (otp_id, code) = sent(&r).await;
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    assert_eq!(
        (
            r.resolver.resolves.load(Ordering::SeqCst),
            r.resolver.creates.load(Ordering::SeqCst)
        ),
        (1, 0)
    );
    // an unknown destination is created, with the type from the request
    let bob = OtpDestination::email("bob@example.com");
    let sent = r
        .broker
        .request(bob.clone(), "signup", Some("customer"), IP)
        .await
        .unwrap();
    let v = r
        .broker
        .verify(
            &sent.otp_id.to_string(),
            &r.sender.last_code(),
            Some(bob),
            IP,
        )
        .await
        .unwrap();
    assert_eq!(r.resolver.creates.load(Ordering::SeqCst), 1);
    assert_eq!(
        r.resolver.created_types.lock().unwrap().clone(),
        vec![Some("customer".to_owned())]
    );
    assert!(
        v.subject.jwt_subject_id().starts_with("10"),
        "the created user's id"
    );
}

#[tokio::test]
async fn wrong_code_reserves_attempt_emits_failed_and_fifth_wrong_emits_locked() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    let row_id = Uuid::parse_str(&otp_id).unwrap();
    for n in 1..=5u16 {
        let error = r
            .broker
            .verify(&otp_id, &wrong(&code), Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
        assert_eq!(error, SpJwtError::Unauthenticated);
        assert_eq!(r.store.find(row_id).await.unwrap().unwrap().attempts, n);
        assert_eq!(count(&r, "FirstFactorOtpFailed"), usize::from(n));
        assert_eq!(count(&r, "FirstFactorOtpLocked"), usize::from(n == 5));
    }
    // a sixth guess is refused without a comparison and does not announce the lock again
    r.broker
        .verify(&otp_id, &wrong(&code), Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert_eq!(count(&r, "FirstFactorOtpFailed"), 5);
    assert_eq!(count(&r, "FirstFactorOtpLocked"), 1);
    assert_eq!(
        r.resolver.resolves.load(Ordering::SeqCst),
        0,
        "the resolver is never called before a code is proved"
    );
}

#[tokio::test]
async fn correct_code_after_lock_is_refused_and_correct_code_on_fifth_attempt_succeeds() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    for _ in 0..5 {
        r.broker
            .verify(&otp_id, &wrong(&code), Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
    }
    let error = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SpJwtError::Unauthenticated,
        "the right code does not unlock"
    );
    // a resend does not unlock either
    r.clock.advance(61);
    assert!(matches!(
        r.broker.resend(&otp_id, FfRig::dest(), IP).await,
        Err(SpJwtError::RateLimited { .. })
    ));
    // four wrong guesses, then the right one on the fifth attempt
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    for _ in 0..4 {
        r.broker
            .verify(&otp_id, &wrong(&code), Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
    }
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
}

#[tokio::test]
async fn guesses_do_not_reset_across_resend() {
    let r = rig();
    let (first, code) = sent(&r).await;
    for _ in 0..4 {
        r.broker
            .verify(&first, &wrong(&code), Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
    }
    r.clock.advance(61);
    let second = r.broker.resend(&first, FfRig::dest(), IP).await.unwrap();
    let (second_id, second_code) = (second.otp_id.to_string(), r.sender.last_code());
    // the superseded code no longer works at all
    assert_eq!(
        r.broker
            .verify(&first, &code, Some(FfRig::dest()), IP)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // only one guess is left on the new code
    r.broker
        .verify(&second_id, &wrong(&second_code), Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert_eq!(
        r.broker
            .verify(&second_id, &second_code, Some(FfRig::dest()), IP)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated,
        "five wrong guesses over the chain lock it"
    );
}

#[tokio::test]
async fn expired_unknown_verified_and_malformed_otp_ids_return_the_same_unauthenticated() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    let verified = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await;
    assert!(verified.is_ok());
    let (expired_id, expired_code) = {
        r.clock.advance(61);
        sent(&r).await
    };
    r.clock.advance(300);
    let before = r.hasher.dummy_verify_count();
    let errors = [
        r.broker
            .verify(&otp_id, &code, Some(FfRig::dest()), IP)
            .await
            .unwrap_err(), // already verified
        r.broker
            .verify(&expired_id, &expired_code, Some(FfRig::dest()), IP)
            .await
            .unwrap_err(), // expired
        r.broker
            .verify(&id(5).to_string(), "123456", Some(FfRig::dest()), IP)
            .await
            .unwrap_err(), // unknown
        r.broker
            .verify("not-a-uuid", "123456", Some(FfRig::dest()), IP)
            .await
            .unwrap_err(), // malformed id
        r.broker
            .verify(
                &format!("urn:uuid:{}", Uuid::nil()),
                "123456",
                Some(FfRig::dest()),
                IP,
            )
            .await
            .unwrap_err(),
        r.broker
            .verify("", "", Some(FfRig::dest()), IP)
            .await
            .unwrap_err(),
    ];
    for error in &errors {
        assert_eq!(error, &SpJwtError::Unauthenticated);
    }
    assert!(
        r.hasher.dummy_verify_count() >= before + 4,
        "unknown ids cost the same hashing"
    );
    assert!(
        count(&r, "FirstFactorOtpExpired") >= 1,
        "the expired code is reported"
    );
}

#[tokio::test]
async fn destination_mismatch_is_invalid_input_422_and_does_not_burn_an_attempt() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    let row_id = Uuid::parse_str(&otp_id).unwrap();
    let error = r
        .broker
        .verify(
            &otp_id,
            &code,
            Some(OtpDestination::email("other@example.com")),
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SpJwtError::InvalidInput {
            field: "challenge_destination"
        }
    );
    let error = r
        .broker
        .verify(
            &otp_id,
            &code,
            Some(OtpDestination::phone(EMAIL, "sms")),
            IP,
        )
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SpJwtError::InvalidInput {
            field: "challenge_destination"
        }
    );
    assert_eq!(r.store.find(row_id).await.unwrap().unwrap().attempts, 0);
    // the destination may be written differently: it is normalized
    r.broker
        .verify(
            &otp_id,
            &code,
            Some(OtpDestination::email("  ANN@example.COM ")),
            IP,
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn verify_without_a_destination_is_422_before_anything_is_spent() {
    // Only a hash of the address is stored: the resolver must never see an empty address, and
    // the code must stay usable for a request that names its destination.
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    for _ in 0..10 {
        let error = r.broker.verify(&otp_id, &code, None, IP).await.unwrap_err();
        assert!(matches!(
            error,
            SpJwtError::InvalidInput {
                field: "destination"
            }
        ));
    }
    assert_eq!(r.resolver.resolves.load(Ordering::SeqCst), 0);
    let row = r
        .store
        .find(Uuid::parse_str(&otp_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!((row.attempts, row.verified_at), (0, None));
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
}

#[tokio::test]
async fn code_longer_than_ten_bytes_or_non_digit_is_unauthenticated_without_store_attempt() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    let row_id = Uuid::parse_str(&otp_id).unwrap();
    let before = r.hasher.dummy_verify_count();
    for bad in [
        "12345678901",
        "abcdef",
        "12 456",
        "١٢٣٤٥٦",
        "",
        "+12345",
        "12345\0",
    ] {
        let error = r
            .broker
            .verify(&otp_id, bad, Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
        assert_eq!(error, SpJwtError::Unauthenticated, "{bad:?}");
    }
    assert_eq!(r.hasher.dummy_verify_count(), before + 7);
    assert_eq!(
        r.store.find(row_id).await.unwrap().unwrap().attempts,
        0,
        "malformed input spends no attempt"
    );
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn twenty_concurrent_correct_verifies_one_pair_one_user_created_one_verified_event() {
    for _ in 0..20 {
        let r = Arc::new(rig());
        let (otp_id, code) = sent(&r).await;
        let tasks: Vec<_> = (0..20)
            .map(|_| {
                let (r, otp_id, code) = (r.clone(), otp_id.clone(), code.clone());
                tokio::spawn(async move {
                    r.broker
                        .verify(&otp_id, &code, Some(FfRig::dest()), None)
                        .await
                })
            })
            .collect();
        let mut pairs = Vec::new();
        for t in tasks {
            match t.await.unwrap() {
                Ok(v) => pairs.push(v),
                Err(SpJwtError::Unauthenticated) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(pairs.len(), 1, "exactly one token pair");
        assert_eq!(
            r.resolver.creates.load(Ordering::SeqCst),
            1,
            "one user created"
        );
        assert_eq!(count(&r, "FirstFactorOtpVerified"), 1);
        assert_eq!(count(&r, "TokenIssued"), 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn one_hundred_parallel_wrong_codes_cause_at_most_five_comparisons() {
    for _ in 0..20 {
        let r = Arc::new(rig());
        let (otp_id, code) = sent(&r).await;
        let bad = wrong(&code);
        let tasks: Vec<_> = (0..100)
            .map(|_| {
                let (r, otp_id, bad) = (r.clone(), otp_id.clone(), bad.clone());
                tokio::spawn(async move {
                    r.broker
                        .verify(&otp_id, &bad, Some(FfRig::dest()), None)
                        .await
                })
            })
            .collect();
        for t in tasks {
            assert_eq!(t.await.unwrap().unwrap_err(), SpJwtError::Unauthenticated);
        }
        assert_eq!(
            count(&r, "FirstFactorOtpFailed"),
            5,
            "at most max_attempts comparisons ran"
        );
        // and the right code is now refused
        assert!(
            r.broker
                .verify(&otp_id, &code, Some(FfRig::dest()), None)
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn replay_of_verified_otp_id_fails() {
    let r = rig();
    let (otp_id, code) = sent(&r).await;
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    for _ in 0..3 {
        assert_eq!(
            r.broker
                .verify(&otp_id, &code, Some(FfRig::dest()), IP)
                .await
                .unwrap_err(),
            SpJwtError::Unauthenticated
        );
    }
    assert_eq!(count(&r, "TokenIssued"), 1);
}

#[tokio::test]
async fn create_returning_none_rejects_signup_with_unauthenticated_and_code_is_consumed() {
    let r = rig();
    r.resolver.reject_signup.store(true, Ordering::SeqCst);
    let (otp_id, code) = sent(&r).await;
    let error = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert_eq!(error, SpJwtError::Unauthenticated);
    let row = r
        .store
        .find(Uuid::parse_str(&otp_id).unwrap())
        .await
        .unwrap()
        .unwrap();
    assert!(row.verified_at.is_some(), "the code is spent");
    r.resolver.reject_signup.store(false, Ordering::SeqCst);
    assert!(
        r.broker
            .verify(&otp_id, &code, Some(FfRig::dest()), IP)
            .await
            .is_err()
    );
    assert_eq!(count(&r, "TokenIssued"), 0);
}

#[tokio::test]
async fn resolver_error_is_store_error_without_leaking_text() {
    let r = rig();
    r.resolver.fail.store(true, Ordering::SeqCst);
    let (otp_id, code) = sent(&r).await;
    let error = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert!(matches!(error, SpJwtError::Store(_)), "{error:?}");
    let shown = format!("{error} {error:?}");
    assert!(
        !shown.contains("hunter2") && !shown.contains("password"),
        "{shown}"
    );
}

#[tokio::test]
async fn verify_per_ip_limit_thirty_then_rate_limited() {
    let r = rig_with(|c| c.limits.verify_per_ip = 3);
    let (otp_id, code) = sent(&r).await;
    for _ in 0..3 {
        r.broker
            .verify(&otp_id, &wrong(&code), Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
    }
    // the fourth request is refused before the code is even looked at
    let error = r
        .broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        SpJwtError::RateLimited {
            retry_after_secs: 3_600
        }
    );
    // another IP is not affected
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), Some("10.0.0.2"))
        .await
        .unwrap();
}

#[tokio::test]
async fn verified_event_has_ids_only_and_never_the_code() {
    let r = known_user_rig();
    let (otp_id, code) = sent(&r).await;
    r.broker
        .verify(&otp_id, &code, Some(FfRig::dest()), IP)
        .await
        .unwrap();
    let json = serde_json::to_string(&r.events.events()).unwrap();
    let dump = format!("{:?}", r.events.events());
    for text in [&json, &dump] {
        assert!(
            !text.contains(&code) && !text.contains(EMAIL) && !text.contains("ann"),
            "{text}"
        );
    }
    assert!(
        r.events
            .events()
            .contains(&SpJwtEvent::FirstFactorOtpVerified {
                otp_id: Uuid::parse_str(&otp_id).unwrap()
            })
    );
}

#[tokio::test]
async fn test_mode_fixed_code_signs_in_through_the_same_checks() {
    let r = rig_with(|c| {
        c.test_mode = true;
        c.test_code = Some(sp_jwt_rust::Secret::new("123456"));
    });
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let otp_id = sent.otp_id.to_string();
    // still subject to attempts
    for _ in 0..5 {
        r.broker
            .verify(&otp_id, "000000", Some(FfRig::dest()), IP)
            .await
            .unwrap_err();
    }
    assert!(
        r.broker
            .verify(&otp_id, "123456", Some(FfRig::dest()), IP)
            .await
            .is_err()
    );
    // and single use (the locked code has to expire first)
    r.clock.advance(301);
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let otp_id = sent.otp_id.to_string();
    r.broker
        .verify(&otp_id, "123456", Some(FfRig::dest()), IP)
        .await
        .unwrap();
    assert!(
        r.broker
            .verify(&otp_id, "123456", Some(FfRig::dest()), IP)
            .await
            .is_err()
    );
    assert_eq!(r.sender.count(), 0);
}

#[tokio::test]
async fn test_mode_in_production_env_cannot_be_signed_into_with_the_fixed_code() {
    let r = rig_full(
        Arc::new(MemoryFirstFactorOtpStore::default()),
        "production",
        StubResolver::default(),
        |c| {
            c.test_mode = true;
            c.test_code = Some(sp_jwt_rust::Secret::new("123456"));
        },
    );
    let sent = r
        .broker
        .request(FfRig::dest(), "login", None, IP)
        .await
        .unwrap();
    let error = r
        .broker
        .verify(&sent.otp_id.to_string(), "123456", Some(FfRig::dest()), IP)
        .await;
    assert!(
        error.is_err(),
        "the fixed code is not accepted in production"
    );
    assert_eq!(r.sender.count(), 1, "a real code was sent");
}
