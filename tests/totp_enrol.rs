//! SPAPI-42 Task 4: TOTP enrolment and confirmation, recovery codes at rest.

mod mfa_common;

use std::collections::HashSet;

use mfa_common::{T0, code_at, totp_rig, totp_rig_with, totp_store_contract};
use sp_jwt_rust::modules::mfa::{MemoryTotpStore, TotpStore};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

const ALPHABET: &str = "abcdefghjkmnpqrstuvwxyz23456789";

fn is_recovery_format(code: &str) -> bool {
    let b = code.as_bytes();
    code.len() == 11
        && b[5] == b'-'
        && code
            .chars()
            .enumerate()
            .all(|(i, c)| i == 5 || ALPHABET.contains(c))
}

#[tokio::test]
async fn memory_totp_store_meets_the_store_contract() {
    totp_store_contract(&MemoryTotpStore::default()).await;
}

#[tokio::test]
async fn enrol_returns_secret_and_otpauth_uri_with_issuer_digits_period_and_stores_ciphertext_only()
{
    let r = totp_rig();
    let e = r
        .totp
        .enrol(&TestSubject::new("1"), "ann@example.com")
        .await
        .unwrap();
    let secret = e.secret.expose();
    assert_eq!(secret.len(), 32);
    assert!(
        secret
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    );
    assert_eq!(
        e.uri.expose(),
        format!(
            "otpauth://totp/Acme%20Co:ann%40example.com?secret={secret}&issuer=Acme%20Co&algorithm=SHA1&digits=6&period=30"
        )
    );
    let f = r.factor("1").await;
    assert_eq!(f.id, e.factor_id);
    assert!(f.confirmed_at.is_none() && f.last_used_step.is_none());
    assert!(!f.secret_encrypted.contains(secret));
    assert_eq!(
        r.cipher.decrypt(&f.secret_encrypted).unwrap().expose(),
        secret
    );
    assert_eq!(r.count_events("TotpEnrolled"), 1);
}

#[tokio::test]
async fn account_label_is_percent_encoded_and_blank_falls_back_to_the_subject_id() {
    let r = totp_rig();
    let e = r
        .totp
        .enrol(&TestSubject::new("1"), "ann+x@example.com")
        .await
        .unwrap();
    assert!(
        e.uri
            .expose()
            .starts_with("otpauth://totp/Acme%20Co:ann%2Bx%40example.com?")
    );
    let e = r.totp.enrol(&TestSubject::new("77"), "  ").await.unwrap();
    assert!(e.uri.expose().starts_with("otpauth://totp/Acme%20Co:77?"));
}

#[tokio::test]
async fn digits_and_period_follow_config_and_out_of_range_digits_are_refused() {
    let r = totp_rig_with(|c| {
        c.mfa.totp.digits = 8;
        c.mfa.totp.period = 60;
    });
    let e = r.totp.enrol(&TestSubject::new("1"), "a").await.unwrap();
    assert!(
        e.uri
            .expose()
            .ends_with("&algorithm=SHA1&digits=8&period=60")
    );
    for bad in [5, 9, 10, 0, -1] {
        let r = totp_rig_with(|c| c.mfa.totp.digits = bad);
        let err = r.totp.enrol(&TestSubject::new("1"), "a").await.unwrap_err();
        assert!(
            matches!(err, SpJwtError::Config(ref m) if m.contains("mfa.totp.digits")),
            "{bad}: {err:?}"
        );
    }
    let r = totp_rig_with(|c| c.mfa.totp.period = 0);
    assert!(matches!(
        r.totp.enrol(&TestSubject::new("1"), "a").await,
        Err(SpJwtError::Config(_))
    ));
}

#[tokio::test]
async fn factor_is_not_mfa_until_confirmed() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    assert!(!r.totp.has_confirmed_factor(&u).await.unwrap());
    r.totp.enrol(&u, "a").await.unwrap();
    assert!(!r.totp.has_confirmed_factor(&u).await.unwrap());
    let ch = r
        .challenges
        .create(&u, sp_jwt_rust::TokenContext::new().unwrap())
        .await
        .unwrap();
    assert_eq!(
        ch.methods,
        vec!["otp"],
        "an unconfirmed factor is not offered"
    );
    r.confirmed("2").await;
    let ch = r
        .challenges
        .create(
            &TestSubject::new("2"),
            sp_jwt_rust::TokenContext::new().unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch.methods, vec!["otp", "totp"]);
    assert!(
        r.totp
            .has_confirmed_factor(&TestSubject::new("2"))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn confirm_with_valid_code_returns_ten_recovery_codes_matching_format_and_stores_only_hashes()
{
    let r = totp_rig();
    let u = TestSubject::new("1");
    let e = r.totp.enrol(&u, "a").await.unwrap();
    let codes = r
        .totp
        .confirm(&u, &code_at(e.secret.expose(), T0))
        .await
        .unwrap();
    assert_eq!(codes.len(), 10);
    let plain: Vec<&str> = codes.iter().map(|c| c.expose()).collect();
    assert!(plain.iter().all(|c| is_recovery_format(c)), "{plain:?}");
    assert_eq!(plain.iter().collect::<HashSet<_>>().len(), 10, "unique");
    let f = r.factor("1").await;
    assert_eq!(
        (f.confirmed_at, f.last_used_step, f.failed_attempts),
        (Some(T0), Some(T0 / 30), 0)
    );
    let rows = r.store.open_recovery_codes(f.id).await.unwrap();
    assert_eq!(rows.len(), 10);
    for row in &rows {
        assert_eq!(row.code_hash.len(), 64);
        assert!(!plain.contains(&row.code_hash.as_str()));
        assert!(!format!("{row:?}").contains("hash\":"), "Debug redacts");
    }
    // Each stored hash is the HMAC of the normalized code (no dash, lowercase).
    for code in &plain {
        let normalized = code.replace('-', "");
        assert!(rows.iter().any(|row| r.hasher.verify(
            &normalized,
            &row.code_hash,
            row.hash_key_id.as_deref()
        )));
    }
    assert_eq!(r.count_events("TotpConfirmed"), 1);
    let text = format!("{:?}", r.events.events());
    assert!(plain.iter().all(|c| !text.contains(c)));
    assert!(!text.contains(e.secret.expose()));
}

#[tokio::test]
async fn recovery_code_count_follows_config() {
    let r = totp_rig_with(|c| c.mfa.totp.recovery_codes = 4);
    let (_, codes) = r.confirmed("1").await;
    assert_eq!(codes.len(), 4);
}

#[tokio::test]
async fn wrong_confirm_code_leaves_factor_unconfirmed_and_counts_an_attempt() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    let e = r.totp.enrol(&u, "a").await.unwrap();
    let good = code_at(e.secret.expose(), T0);
    let wrong = if good == "000000" { "000001" } else { "000000" };
    assert_eq!(
        r.totp.confirm(&u, wrong).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    let f = r.factor("1").await;
    assert_eq!(
        (f.confirmed_at, f.failed_attempts),
        (None, 1),
        "persisted though the call errored"
    );
    assert_eq!(r.count_events("TotpCodeFailed"), 1);
    assert!(r.store.open_recovery_codes(f.id).await.unwrap().is_empty());
}

#[tokio::test]
async fn five_wrong_confirm_codes_lock_the_factor_even_against_the_right_code() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    let e = r.totp.enrol(&u, "a").await.unwrap();
    let good = code_at(e.secret.expose(), T0);
    for n in 0..5 {
        let wrong = format!("{:06}", 100_000 + n);
        assert!(r.totp.confirm(&u, &wrong).await.is_err());
    }
    assert_eq!(r.count_events("TotpLocked"), 1);
    let f = r.factor("1").await;
    assert_eq!((f.failed_attempts, f.locked_until), (0, Some(T0 + 900)));
    assert!(r.totp.confirm(&u, &good).await.is_err(), "locked");
    r.clock.advance(900);
    let good = code_at(e.secret.expose(), r.now());
    assert!(
        r.totp.confirm(&u, &good).await.is_ok(),
        "unlocked after lockout_minutes"
    );
}

#[tokio::test]
async fn confirm_without_a_factor_or_on_a_confirmed_one_is_unauthenticated() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    assert_eq!(
        r.totp.confirm(&u, "123456").await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    let (secret, _) = r.confirmed("1").await;
    r.clock.advance(30);
    assert_eq!(
        r.totp
            .confirm(&u, &code_at(&secret, r.now()))
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
}

#[tokio::test]
async fn enrol_again_replaces_unconfirmed_but_confirmed_refuses() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    let first = r.totp.enrol(&u, "a").await.unwrap();
    let second = r.totp.enrol(&u, "a").await.unwrap();
    assert_ne!(first.factor_id, second.factor_id);
    assert_ne!(first.secret.expose(), second.secret.expose());
    assert_eq!(r.factor("1").await.id, second.factor_id);
    // The replaced secret no longer confirms.
    assert!(
        r.totp
            .confirm(&u, &code_at(first.secret.expose(), T0))
            .await
            .is_err()
    );
    r.totp
        .confirm(&u, &code_at(second.secret.expose(), T0 + 30 * 3))
        .await
        .ok();
    let (_, _) = r.confirmed("9").await;
    let err = r.totp.enrol(&TestSubject::new("9"), "a").await.unwrap_err();
    assert_eq!(err, SpJwtError::InvalidInput { field: "totp" });
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_enrols_leave_exactly_one_factor() {
    let r = totp_rig();
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let totp = r.totp.clone();
        tasks.push(tokio::spawn(async move {
            totp.enrol(&TestSubject::new("1"), "a").await
        }));
    }
    let mut ids = Vec::new();
    for t in tasks {
        ids.push(t.await.unwrap().unwrap().factor_id);
    }
    assert_eq!(r.store.factor_count(), 1);
    assert!(ids.contains(&r.factor("1").await.id));
}

#[tokio::test]
async fn enrol_is_refused_when_totp_disabled_or_key_missing() {
    let u = TestSubject::new("1");
    let r = totp_rig_with(|c| c.mfa.totp.enabled = false);
    let err = r.totp.enrol(&u, "a").await.unwrap_err();
    assert!(
        matches!(err, SpJwtError::Config(ref m) if m.contains("mfa.totp.enabled")),
        "{err:?}"
    );
    assert_eq!(r.store.factor_count(), 0);
    assert!(matches!(
        r.totp.confirm(&u, "123456").await,
        Err(SpJwtError::Config(_))
    ));
    // No key (or a bad one): refused naming the key. APP_KEY is never consulted: the config
    // has no such field (see `app_key_is_not_a_fallback` in totp_cipher).
    for key in [None, Some(sp_jwt_rust::Secret::new("short"))] {
        let r = totp_rig_with(|c| c.mfa.totp.encryption_key = key.clone());
        let err = r.totp.enrol(&u, "a").await.unwrap_err();
        assert!(
            matches!(err, SpJwtError::Config(ref m) if m.contains("mfa.totp.encryption_key")),
            "{err:?}"
        );
        assert_eq!(r.store.factor_count(), 0);
    }
}

#[tokio::test]
async fn enrolment_debug_and_events_never_contain_secret_or_uri() {
    let r = totp_rig();
    let e = r
        .totp
        .enrol(&TestSubject::new("1"), "ann@example.com")
        .await
        .unwrap();
    let shown = format!("{e:?}");
    assert!(
        !shown.contains(e.secret.expose()) && !shown.contains("otpauth") && !shown.contains("ann@"),
        "{shown}"
    );
    assert!(shown.contains(&e.factor_id.to_string()));
    let f = r.factor("1").await;
    assert!(!format!("{f:?}").contains(&f.secret_encrypted));
    let text = format!("{:?}", r.events.events());
    assert!(
        !text.contains(e.secret.expose()) && !text.contains("otpauth") && !text.contains("ann@")
    );
    assert_eq!(
        r.events.events(),
        vec![SpJwtEvent::TotpEnrolled {
            factor_id: e.factor_id,
            subject_type: "user".into(),
            subject_id: "1".into()
        }]
    );
}

#[tokio::test]
async fn another_users_factor_is_never_touched() {
    let r = totp_rig();
    let (a, b) = (TestSubject::new("1"), TestSubject::new("2"));
    let ea = r.totp.enrol(&a, "a").await.unwrap();
    let eb = r.totp.enrol(&b, "b").await.unwrap();
    // User 1 offering user 2's code fails and only counts against user 1.
    assert!(
        r.totp
            .confirm(&a, &code_at(eb.secret.expose(), T0))
            .await
            .is_err()
    );
    assert_eq!(r.factor("1").await.failed_attempts, 1);
    let fb = r.factor("2").await;
    assert_eq!((fb.failed_attempts, fb.confirmed_at), (0, None));
    assert!(
        r.totp
            .confirm(&b, &code_at(eb.secret.expose(), T0))
            .await
            .is_ok()
    );
    assert!(r.factor("1").await.confirmed_at.is_none());
    let _ = ea;
}

#[tokio::test]
async fn malformed_confirm_codes_spend_no_attempt_and_never_confirm() {
    let r = totp_rig();
    let u = TestSubject::new("1");
    r.totp.enrol(&u, "a").await.unwrap();
    let big = "1".repeat(1 << 20);
    for bad in [
        "",
        "  ",
        "abc",
        "12345",
        "1234567",
        "１２３４５６",
        "٠٠٠٠٠٠",
        "\0\0\0\0\0\0",
        big.as_str(),
        "12 34 5x",
    ] {
        assert_eq!(
            r.totp.confirm(&u, bad).await.unwrap_err(),
            SpJwtError::Unauthenticated,
            "{} bytes",
            bad.len()
        );
    }
    let f = r.factor("1").await;
    assert_eq!(
        (f.failed_attempts, f.confirmed_at, f.locked_until),
        (0, None, None)
    );
}
