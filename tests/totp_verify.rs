//! SPAPI-42 Task 5: TOTP verification, replay protection, lockout, recovery codes, disable.

mod mfa_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use mfa_common::{PERIOD, T0, TotpRig, code_at_step, totp_rig, totp_rig_with};
use sp_jwt_rust::modules::mfa::{TotpFactorRecord, TotpReservation, TotpStore};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{BoxFuture, SpJwtError, SpJwtResult, TokenContext};
use uuid::Uuid;

/// Step of the confirmation code (`last_used_step` after `confirmed`).
const S: i64 = T0 / PERIOD;

/// A confirmed user "1" with the clock moved to step `S + 1`.
async fn fresh() -> (TotpRig, String, Vec<String>) {
    fresh_with(|_| {}).await
}

async fn fresh_with(
    tweak: impl FnOnce(&mut sp_jwt_rust::SpJwtConfig),
) -> (TotpRig, String, Vec<String>) {
    let r = totp_rig_with(tweak);
    let (secret, codes) = r.confirmed("1").await;
    r.clock.advance(PERIOD);
    (r, secret, codes)
}

fn current(r: &TotpRig) -> i64 {
    r.now() / PERIOD
}

fn at(secret: &str, step: i64) -> String {
    code_at_step(secret, step, 6)
}

/// A 6-digit code that is not valid at any step near `step`.
fn wrong(secret: &str, step: i64, salt: u32) -> String {
    let near: Vec<String> = (step - 4..=step + 4).map(|s| at(secret, s)).collect();
    (0..)
        .map(|n| format!("{:06}", (salt * 7919 + n * 104_729) % 1_000_000))
        .find(|c| !near.contains(c))
        .unwrap()
}

fn is_unauth<T: std::fmt::Debug>(r: SpJwtResult<T>) -> bool {
    matches!(r, Err(SpJwtError::Unauthenticated))
}

async fn count_failed(r: &TotpRig) -> u16 {
    r.factor("1").await.failed_attempts
}

#[tokio::test]
async fn valid_code_completes_challenge_and_returns_context() {
    let (r, secret, _) = fresh().await;
    let ctx = TokenContext::new().unwrap();
    let ch = r
        .challenges
        .create(&TestSubject::new("1"), ctx)
        .await
        .unwrap();
    let out = r
        .totp
        .verify_totp(&ch.id.to_string(), &at(&secret, current(&r)))
        .await
        .unwrap();
    assert_eq!(out.session_id, Some(ch.session_id));
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
    assert_eq!(r.factor("1").await.last_used_step, Some(S + 1));
    // The challenge is spent.
    assert!(is_unauth(r.challenges.resolve(&ch.id.to_string()).await));
}

#[tokio::test]
async fn same_code_twice_is_refused_second_time() {
    let (r, secret, _) = fresh().await;
    let code = at(&secret, current(&r));
    let a = r.challenge_for("1").await;
    let b = r.challenge_for("1").await;
    r.totp.verify_totp(&a, &code).await.unwrap();
    assert!(is_unauth(r.totp.verify_totp(&b, &code).await));
    // The refused attempt did not complete the second challenge.
    assert!(r.challenges.resolve(&b).await.is_ok());
}

#[tokio::test]
async fn earlier_step_than_last_used_is_refused_and_a_later_step_works() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    r.totp.verify_totp(&ch, &at(&secret, c + 1)).await.unwrap();
    assert_eq!(r.factor("1").await.last_used_step, Some(c + 1));
    let ch = r.challenge_for("1").await;
    assert!(is_unauth(r.totp.verify_totp(&ch, &at(&secret, c)).await));
    assert!(is_unauth(
        r.totp.verify_totp(&ch, &at(&secret, c + 1)).await
    ));
    r.clock.advance(2 * PERIOD);
    r.totp
        .verify_totp(&ch, &at(&secret, current(&r)))
        .await
        .unwrap();
}

#[tokio::test]
async fn clock_moving_backwards_never_reopens_a_used_step() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    r.totp.verify_totp(&ch, &at(&secret, c)).await.unwrap();
    r.clock.set(T0);
    let ch = r.challenge_for("1").await;
    assert!(is_unauth(r.totp.verify_totp(&ch, &at(&secret, S)).await));
    assert!(is_unauth(r.totp.verify_totp(&ch, &at(&secret, c)).await));
}

#[tokio::test]
async fn drift_of_one_step_accepted_two_refused_and_window_zero_refuses_both() {
    for (offset, window, ok) in [
        (1, 1, true),
        (-1, 1, true),
        (0, 1, true),
        (2, 1, false),
        (-2, 1, false),
        (0, 0, true),
        (1, 0, false),
        (-1, 0, false),
        (2, 2, true),
        (3, 2, false),
    ] {
        let (r, secret, _) = fresh_with(|c| c.mfa.totp.window = window).await;
        r.clock.advance(5 * PERIOD);
        let c = current(&r);
        let ch = r.challenge_for("1").await;
        let res = r.totp.verify_totp(&ch, &at(&secret, c + offset)).await;
        assert_eq!(
            res.is_ok(),
            ok,
            "offset {offset} window {window}: {:?}",
            res.err()
        );
    }
}

#[tokio::test]
async fn five_wrong_codes_lock_for_fifteen_minutes_even_against_right_code() {
    // A long-lived challenge, so only the lock (not the challenge expiry) refuses.
    let (r, secret, _) = fresh_with(|c| c.mfa.challenge_ttl_minutes = 60).await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    for i in 0..5 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
    }
    let locked_at = r.now();
    let f = r.factor("1").await;
    assert_eq!(f.locked_until, Some(locked_at + 15 * 60));
    assert_eq!(r.count_events("TotpLocked"), 1);
    assert_eq!(r.count_events("TotpCodeFailed"), 5);
    assert!(is_unauth(
        r.totp.verify_totp(&ch, &at(&secret, current(&r))).await
    ));
    r.clock.set(locked_at + 14 * 60 + 59);
    assert!(is_unauth(
        r.totp.verify_totp(&ch, &at(&secret, current(&r))).await
    ));
    r.clock.set(locked_at + 15 * 60);
    r.totp
        .verify_totp(&ch, &at(&secret, current(&r)))
        .await
        .unwrap();
    assert_eq!(count_failed(&r).await, 0);
}

#[tokio::test]
async fn failed_attempt_count_persists_even_though_call_errors() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    for i in 0..3 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
        assert_eq!(count_failed(&r).await, i as u16 + 1);
    }
}

#[tokio::test]
async fn success_resets_failed_attempts() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    for i in 0..4 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
    }
    assert_eq!(count_failed(&r).await, 4);
    r.totp.verify_totp(&ch, &at(&secret, c)).await.unwrap();
    assert_eq!(count_failed(&r).await, 0);
    assert_eq!(r.factor("1").await.locked_until, None);
}

#[tokio::test]
async fn new_challenge_or_otp_resend_cannot_reset_totp_counter() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    for i in 0..3 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
    }
    for _ in 0..3 {
        r.challenge_for("1").await;
    }
    assert_eq!(count_failed(&r).await, 3);
    // A fresh challenge does not grant fresh guesses either.
    let fresh_ch = r.challenge_for("1").await;
    for i in 3..5 {
        assert!(is_unauth(
            r.totp.verify_totp(&fresh_ch, &wrong(&secret, c, i)).await
        ));
    }
    assert!(r.factor("1").await.locked_until.is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_parallel_correct_totp_submissions_one_success() {
    let (r, secret, _) = fresh().await;
    let code = at(&secret, current(&r));
    let ch = r.challenge_for("1").await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let (totp, ch, code) = (r.totp.clone(), ch.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            totp.verify_totp(&ch, &code).await.is_ok()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1);
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_parallel_challenges_with_one_totp_code_one_success() {
    let (r, secret, _) = fresh().await;
    let code = at(&secret, current(&r));
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let ch = r.challenge_for("1").await;
        let (totp, code) = (r.totp.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            totp.verify_totp(&ch, &code).await.is_ok()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1, "a TOTP step is single use");
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
}

/// Counts reservations that were granted, i.e. comparisons that were allowed to happen.
struct CountingTotpStore {
    inner: Arc<dyn TotpStore>,
    granted: Arc<AtomicUsize>,
    /// When set, every `find_factor` waits here, so all callers read the same stale factor.
    gate: Option<Arc<tokio::sync::Barrier>>,
    /// When set, the response of the reservation that is the `n`th granted one is lost (the
    /// write is committed, the caller sees a store error), like a dropped connection.
    lose_response_of: Option<usize>,
}

impl TotpStore for CountingTotpStore {
    fn find_factor<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<TotpFactorRecord>>> {
        Box::pin(async move {
            let found = self.inner.find_factor(t, i).await;
            if let Some(gate) = &self.gate {
                gate.wait().await;
            }
            found
        })
    }
    fn replace_unconfirmed_factor<'a>(
        &'a self,
        f: TotpFactorRecord,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.replace_unconfirmed_factor(f)
    }
    fn confirm_factor<'a>(
        &'a self,
        id: Uuid,
        step: i64,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.confirm_factor(id, step, now)
    }
    fn delete_factor<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.delete_factor(id)
    }
    fn reserve_attempt<'a>(
        &'a self,
        id: Uuid,
        now: i64,
        max: u16,
        lockout: i64,
    ) -> BoxFuture<'a, SpJwtResult<TotpReservation>> {
        Box::pin(async move {
            let out = self.inner.reserve_attempt(id, now, max, lockout).await?;
            if !matches!(out, TotpReservation::Locked) {
                let nth = self.granted.fetch_add(1, Ordering::SeqCst) + 1;
                if self.lose_response_of == Some(nth) {
                    return Err(SpJwtError::Store("connection lost".into()));
                }
            }
            Ok(out)
        })
    }
    fn release_lock<'a>(&'a self, id: Uuid, until: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.release_lock(id, until)
    }
    fn accept_step<'a>(&'a self, id: Uuid, step: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.accept_step(id, step)
    }
    fn reset_failures<'a>(&'a self, id: Uuid) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.reset_failures(id)
    }
    fn replace_recovery_codes<'a>(
        &'a self,
        id: Uuid,
        rows: Vec<sp_jwt_rust::modules::mfa::TotpRecoveryRecord>,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.replace_recovery_codes(id, rows)
    }
    fn open_recovery_codes<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Vec<sp_jwt_rust::modules::mfa::TotpRecoveryRecord>>> {
        self.inner.open_recovery_codes(id)
    }
    fn consume_recovery_code<'a>(&'a self, id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.consume_recovery_code(id, now)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_hundred_parallel_wrong_codes_never_exceed_max_attempts_comparisons_and_lock() {
    let (r, secret, _) = fresh().await;
    let granted = Arc::new(AtomicUsize::new(0));
    let totp = Arc::new(sp_jwt_rust::modules::mfa::TotpFactorBroker::new(
        Arc::new(CountingTotpStore {
            inner: r.store.clone(),
            granted: granted.clone(),
            gate: None,
            lose_response_of: None,
        }),
        r.hasher.clone(),
        r.challenges.clone(),
        r.clock.clone(),
        r.events.clone(),
        r.cfg.clone(),
    ));
    let ch = r.challenge_for("1").await;
    let c = current(&r);
    let mut tasks = Vec::new();
    for i in 0..100u32 {
        let (totp, ch, code) = (totp.clone(), ch.clone(), wrong(&secret, c, i));
        tasks.push(tokio::spawn(async move {
            totp.verify_totp(&ch, &code).await.is_err()
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap());
    }
    assert!(granted.load(Ordering::SeqCst) <= 5, "at most max_attempts");
    assert!(r.factor("1").await.locked_until.is_some());
    // Even the right code is refused while locked.
    assert!(is_unauth(totp.verify_totp(&ch, &at(&secret, c)).await));
}

#[tokio::test]
async fn the_attempt_that_reaches_the_cap_locks_in_the_same_write_even_if_the_caller_dies() {
    let (r, secret, _) = fresh().await;
    let totp = sp_jwt_rust::modules::mfa::TotpFactorBroker::new(
        Arc::new(CountingTotpStore {
            inner: r.store.clone(),
            granted: Arc::new(AtomicUsize::new(0)),
            gate: None,
            lose_response_of: Some(5),
        }),
        r.hasher.clone(),
        r.challenges.clone(),
        r.clock.clone(),
        r.events.clone(),
        r.cfg.clone(),
    );
    let ch = r.challenge_for("1").await;
    let c = current(&r);
    let locked_at = r.now();
    for i in 0..5 {
        assert!(totp.verify_totp(&ch, &wrong(&secret, c, i)).await.is_err());
    }
    // The fifth reservation committed and its caller never saw the outcome.
    let f = r.factor("1").await;
    assert_eq!(f.locked_until, Some(locked_at + 15 * 60));
    assert_eq!(f.failed_attempts, 0);
    assert!(is_unauth(totp.verify_totp(&ch, &at(&secret, c)).await));
}

#[tokio::test]
async fn a_right_code_on_the_attempt_that_reaches_the_cap_succeeds_and_leaves_no_lock() {
    let (r, secret, codes) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    for i in 0..4 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
    }
    r.totp.verify_totp(&ch, &at(&secret, c)).await.unwrap();
    let f = r.factor("1").await;
    assert_eq!((f.failed_attempts, f.locked_until), (0, None));
    assert_eq!(r.count_events("TotpLocked"), 0);

    // Same for a recovery code on the fifth attempt.
    let ch = r.challenge_for("1").await;
    for i in 10..14 {
        assert!(is_unauth(
            r.totp.verify_totp(&ch, &wrong(&secret, c, i)).await
        ));
    }
    r.totp.verify_recovery_code(&ch, &codes[0]).await.unwrap();
    let f = r.factor("1").await;
    assert_eq!((f.failed_attempts, f.locked_until), (0, None));
}

#[tokio::test]
async fn recovery_code_works_once_with_or_without_dash_and_any_case() {
    let (r, _, codes) = fresh().await;
    assert_eq!(codes.len(), 10);
    let spaced = format!(" {} ", codes[3].replace('-', " "));
    let variants = [
        codes[0].clone(),
        codes[1].replace('-', ""),
        codes[2].to_uppercase(),
        spaced,
    ];
    for v in &variants {
        let ch = r.challenge_for("1").await;
        r.totp.verify_recovery_code(&ch, v).await.unwrap();
    }
    assert_eq!(r.count_events("TotpRecoveryCodeUsed"), 4);
    for (i, code) in [&codes[0], &codes[1], &codes[2]].iter().enumerate() {
        let ch = r.challenge_for("1").await;
        assert!(
            is_unauth(r.totp.verify_recovery_code(&ch, code).await),
            "{i}"
        );
    }
    // An unused one still works.
    let ch = r.challenge_for("1").await;
    r.totp.verify_recovery_code(&ch, &codes[5]).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_parallel_uses_of_one_recovery_code_one_success_and_one_used_event() {
    let (r, _, codes) = fresh().await;
    let mut tasks = Vec::new();
    for _ in 0..20 {
        let ch = r.challenge_for("1").await;
        let (totp, code) = (r.totp.clone(), codes[0].clone());
        tasks.push(tokio::spawn(async move {
            totp.verify_recovery_code(&ch, &code).await.is_ok()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1);
    assert_eq!(r.count_events("TotpRecoveryCodeUsed"), 1);
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
}

#[tokio::test]
async fn recovery_code_is_not_a_totp_code_and_totp_code_is_not_a_recovery_code() {
    let (r, secret, codes) = fresh().await;
    let ch = r.challenge_for("1").await;
    assert!(is_unauth(r.totp.verify_totp(&ch, &codes[0]).await));
    assert!(is_unauth(
        r.totp
            .verify_recovery_code(&ch, &at(&secret, current(&r)))
            .await
    ));
    // Neither burned anything.
    assert!(r.challenges.resolve(&ch).await.is_ok());
    assert_eq!(r.count_events("TotpRecoveryCodeUsed"), 0);
    r.totp.verify_recovery_code(&ch, &codes[0]).await.unwrap();
}

#[tokio::test]
async fn wrong_recovery_codes_count_toward_the_lock() {
    let (r, _, codes) = fresh().await;
    let ch = r.challenge_for("1").await;
    for _ in 0..5 {
        assert!(is_unauth(
            r.totp.verify_recovery_code(&ch, "abcde-fghjk").await
        ));
    }
    assert!(r.factor("1").await.locked_until.is_some());
    assert!(is_unauth(r.totp.verify_recovery_code(&ch, &codes[0]).await));
}

#[tokio::test]
async fn user_without_confirmed_factor_fails_identically_and_runs_dummy_work() {
    let r = totp_rig();
    let before = r.hasher.dummy_verify_count();
    let ch = r.challenge_for("9").await;
    let a = r.totp.verify_totp(&ch, "123456").await.unwrap_err();
    let b = r
        .totp
        .verify_recovery_code(&ch, "abcde-fghjk")
        .await
        .unwrap_err();
    assert!(matches!(a, SpJwtError::Unauthenticated));
    assert!(matches!(b, SpJwtError::Unauthenticated));
    assert!(r.hasher.dummy_verify_count() >= before + 2);
    // An unconfirmed (enrolled only) factor is the same.
    r.totp.enrol(&TestSubject::new("8"), "x").await.unwrap();
    let ch = r.challenge_for("8").await;
    assert!(is_unauth(r.totp.verify_totp(&ch, "123456").await));
    assert_eq!(r.factor("8").await.failed_attempts, 0);
}

#[tokio::test]
async fn unknown_challenge_runs_dummy_work() {
    let r = totp_rig();
    let before = r.hasher.dummy_verify_count();
    assert!(is_unauth(
        r.totp
            .verify_totp(&Uuid::new_v4().to_string(), "123456")
            .await
    ));
    assert!(r.hasher.dummy_verify_count() > before);
}

#[tokio::test]
async fn challenge_of_user_a_never_uses_factor_of_user_b() {
    let r = totp_rig();
    let (secret_a, codes_a) = r.confirmed("a").await;
    let (secret_b, codes_b) = r.confirmed("b").await;
    r.clock.advance(PERIOD);
    let c = current(&r);
    let ch_a = r.challenge_for("a").await;
    assert!(is_unauth(
        r.totp.verify_totp(&ch_a, &at(&secret_b, c)).await
    ));
    assert!(is_unauth(
        r.totp.verify_recovery_code(&ch_a, &codes_b[0]).await
    ));
    let (fa, fb) = (
        r.store.find_factor("user", "a").await.unwrap().unwrap(),
        r.store.find_factor("user", "b").await.unwrap().unwrap(),
    );
    assert_ne!(secret_a, secret_b);
    assert_eq!(fa.failed_attempts, 2, "one failure per kind, none on b");
    assert_eq!((fb.failed_attempts, fb.last_used_step), (0, Some(S)));
    r.totp.verify_totp(&ch_a, &at(&secret_a, c)).await.unwrap();
    let _ = codes_a;
}

#[tokio::test]
async fn disable_needs_proof_then_removes_factor_and_all_recovery_codes_and_emits_disabled() {
    let (r, secret, _) = fresh().await;
    let user = TestSubject::new("1");
    let c = current(&r);
    assert!(is_unauth(
        r.totp.disable(&user, &wrong(&secret, c, 1)).await
    ));
    assert!(r.totp.has_confirmed_factor(&user).await.unwrap());
    let factor = r.factor("1").await;
    r.totp.disable(&user, &at(&secret, c)).await.unwrap();
    assert!(!r.totp.has_confirmed_factor(&user).await.unwrap());
    assert!(r.store.find_factor("user", "1").await.unwrap().is_none());
    assert!(
        r.store
            .open_recovery_codes(factor.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(r.count_events("TotpDisabled"), 1);
    // Nothing left to disable: the same failure.
    assert!(is_unauth(r.totp.disable(&user, &at(&secret, c + 1)).await));
}

#[tokio::test]
async fn disable_with_recovery_code_works_and_wrong_proof_counts_toward_lock() {
    let (r, _, codes) = fresh().await;
    let user = TestSubject::new("1");
    for n in 1..=2u16 {
        assert!(is_unauth(r.totp.disable(&user, "abcde-fghjk").await));
        assert_eq!(count_failed(&r).await, n);
    }
    r.totp.disable(&user, &codes[3]).await.unwrap();
    assert!(r.store.find_factor("user", "1").await.unwrap().is_none());
    assert_eq!(r.count_events("TotpDisabled"), 1);
}

#[tokio::test]
async fn regenerate_needs_proof_and_old_codes_stop_working() {
    let (r, secret, old) = fresh().await;
    let user = TestSubject::new("1");
    let c = current(&r);
    assert!(is_unauth(
        r.totp
            .regenerate_recovery_codes(&user, &wrong(&secret, c, 2))
            .await
    ));
    let new = r
        .totp
        .regenerate_recovery_codes(&user, &at(&secret, c))
        .await
        .unwrap();
    assert_eq!(new.len(), 10);
    let ch = r.challenge_for("1").await;
    assert!(is_unauth(r.totp.verify_recovery_code(&ch, &old[0]).await));
    r.totp
        .verify_recovery_code(&ch, new[0].expose())
        .await
        .unwrap();
    // A recovery code is proof too, and spends itself.
    let again = r
        .totp
        .regenerate_recovery_codes(&user, new[1].expose())
        .await
        .unwrap();
    assert_eq!(again.len(), 10);
    let ch = r.challenge_for("1").await;
    assert!(is_unauth(
        r.totp.verify_recovery_code(&ch, new[2].expose()).await
    ));
}

#[tokio::test]
async fn a_recovery_code_with_the_right_length_but_a_foreign_alphabet_spends_no_attempt() {
    let (r, _, codes) = fresh().await;
    let ch = r.challenge_for("1").await;
    // Same length and dash as a real code, but `i`, `l`, `o`, `0` and `1` are never generated.
    let shaped = "iiiil-oo011";
    assert_eq!(shaped.len(), codes[0].len());
    for _ in 0..10 {
        assert!(is_unauth(r.totp.verify_recovery_code(&ch, shaped).await));
        assert!(is_unauth(
            r.totp.disable(&TestSubject::new("1"), shaped).await
        ));
    }
    assert_eq!(count_failed(&r).await, 0);
    assert_eq!(r.factor("1").await.locked_until, None);
    // A well-formed wrong one does spend an attempt (the contrast that makes the above mean it).
    let well_formed = "aaaaa-aaaaa";
    assert!(is_unauth(
        r.totp.verify_recovery_code(&ch, well_formed).await
    ));
    assert_eq!(count_failed(&r).await, 1);
}

#[tokio::test]
async fn events_carry_ids_only_and_never_a_code() {
    let (r, secret, codes) = fresh().await;
    let c = current(&r);
    let ch = r.challenge_for("1").await;
    let _ = r.totp.verify_totp(&ch, &wrong(&secret, c, 1)).await;
    let good = at(&secret, c);
    r.totp.verify_totp(&ch, &good).await.unwrap();
    let ch = r.challenge_for("1").await;
    r.totp.verify_recovery_code(&ch, &codes[0]).await.unwrap();
    let dump = format!("{:?}", r.events.events());
    for needle in [secret.as_str(), good.as_str()]
        .into_iter()
        .chain(codes.iter().map(String::as_str))
    {
        assert!(!dump.contains(needle), "{needle}");
    }
    assert!(!dump.contains(&codes[0].replace('-', "")));
}

#[tokio::test]
async fn all_failure_causes_return_the_same_unauthenticated_value() {
    let (r, secret, _) = fresh().await;
    let c = current(&r);
    let good = r.challenge_for("1").await;
    let other = r.challenge_for("2").await;
    let mut shown = Vec::new();
    let mut push = |res: SpJwtResult<TokenContext>| {
        let err = res.expect_err("must fail");
        assert!(matches!(err, SpJwtError::Unauthenticated));
        shown.push(format!("{err:?}|{err}"));
    };
    push(r.totp.verify_totp("not-a-uuid", "123456").await);
    push(
        r.totp
            .verify_totp(&Uuid::new_v4().to_string(), "123456")
            .await,
    );
    push(r.totp.verify_totp(&good, &wrong(&secret, c, 1)).await);
    push(r.totp.verify_totp(&other, "123456").await);
    push(r.totp.verify_totp(&good, "").await);
    push(r.totp.verify_totp(&good, &"9".repeat(33)).await);
    for i in 2..6 {
        let _ = r.totp.verify_totp(&good, &wrong(&secret, c, i)).await;
    }
    push(r.totp.verify_totp(&good, &at(&secret, c)).await);
    let first = shown[0].clone();
    assert!(shown.iter().all(|s| *s == first), "{shown:?}");
}

#[tokio::test]
async fn hostile_codes_are_one_unauthenticated_and_spend_nothing() {
    let (r, secret, _) = fresh().await;
    let ch = r.challenge_for("1").await;
    let real = at(&secret, current(&r));
    let hostile = [
        String::new(),
        "   ".to_owned(),
        "\0\0\0\0\0\0".to_owned(),
        format!("{real}\0"),
        "１２３４５６".to_owned(),
        "١٢٣٤٥٦".to_owned(),
        "9".repeat(33),
        "x".repeat(1 << 20),
        "é".repeat(6),
    ];
    for code in &hostile {
        assert!(is_unauth(r.totp.verify_totp(&ch, code).await));
        assert!(is_unauth(r.totp.verify_recovery_code(&ch, code).await));
        assert!(is_unauth(
            r.totp.disable(&TestSubject::new("1"), code).await
        ));
    }
    assert_eq!(count_failed(&r).await, 0);
    r.totp.verify_totp(&ch, &real).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_commits_of_one_step_have_one_winner_when_all_read_the_same_stale_factor() {
    let (r, secret, _) = fresh().await;
    let code = at(&secret, current(&r));
    let totp = Arc::new(sp_jwt_rust::modules::mfa::TotpFactorBroker::new(
        Arc::new(CountingTotpStore {
            inner: r.store.clone(),
            granted: Arc::new(AtomicUsize::new(0)),
            gate: Some(Arc::new(tokio::sync::Barrier::new(4))),
            lose_response_of: None,
        }),
        r.hasher.clone(),
        r.challenges.clone(),
        r.clock.clone(),
        r.events.clone(),
        r.cfg.clone(),
    ));
    let mut tasks = Vec::new();
    for _ in 0..4 {
        let ch = r.challenge_for("1").await;
        let (totp, code) = (totp.clone(), code.clone());
        tasks.push(tokio::spawn(async move {
            totp.verify_totp(&ch, &code).await.is_ok()
        }));
    }
    let mut wins = 0;
    for t in tasks {
        wins += usize::from(t.await.unwrap());
    }
    assert_eq!(wins, 1, "the conditional step commit decides the race");
    assert_eq!(r.count_events("MfaChallengeCompleted"), 1);
}
