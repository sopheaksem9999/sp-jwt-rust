//! SPAPI-42 Task 6: the 50-task races against live PostgreSQL / MySQL. Ignored by default; set
//! `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` (a throwaway database the test may create
//! tables in) and run `cargo test --all-features -- --ignored`. The URLs are never printed.

mod mfa_common;

use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use mfa_common::{NOW, otp_row};
use sp_jwt_rust::SpJwtRustServiceProvider;
use sp_jwt_rust::modules::mfa::{
    MfaChallengeRecord, MfaStore, SqlMfaStore, SqlTotpStore, TotpFactorRecord, TotpRecoveryRecord,
    TotpReservation, TotpStore,
};
use sp_jwt_rust::testing::test_builder;
use uuid::Uuid;

fn app_for(var: &str) -> Application {
    let url = std::env::var(var).unwrap_or_else(|_| panic!("{var} is not set"));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "20")
        .create()
}

fn postgres() -> Application {
    app_for("SP_JWT_TEST_POSTGRES_URL")
}

fn mysql() -> Application {
    app_for("SP_JWT_TEST_MYSQL_URL")
}

async fn races(app: Application) {
    app.command("migrate").await.assert_successful();
    let (mfa, totp) = (
        Arc::new(SqlMfaStore::new(None)),
        Arc::new(SqlTotpStore::new(None)),
    );
    let (challenge, otp, factor, code) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    mfa.insert_challenge(MfaChallengeRecord {
        id: challenge,
        user_type: "user".into(),
        user_id: Uuid::new_v4().to_string(),
        session_id: Uuid::new_v4(),
        context: serde_json::json!({}),
        methods: vec!["otp".into()],
        completed_at: None,
        expires_at: NOW + 300,
        created_at: NOW,
    })
    .await
    .unwrap();
    let mut row = otp_row(1, 1, 0, NOW, NOW + 300);
    (row.id, row.challenge_id) = (otp, challenge);
    mfa.insert_otp(row).await.unwrap();
    let user = Uuid::new_v4().to_string();
    assert!(
        totp.replace_unconfirmed_factor(TotpFactorRecord {
            id: factor,
            user_type: "user".into(),
            user_id: user,
            secret_encrypted: "enc".into(),
            confirmed_at: None,
            last_used_step: None,
            failed_attempts: 0,
            locked_until: None,
            created_at: NOW,
        })
        .await
        .unwrap()
    );
    assert!(totp.confirm_factor(factor, 1, NOW).await.unwrap());
    totp.replace_recovery_codes(
        factor,
        vec![TotpRecoveryRecord {
            id: code,
            factor_id: factor,
            code_hash: "h".repeat(64),
            hash_key_id: None,
            used_at: None,
        }],
    )
    .await
    .unwrap();

    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (mfa, totp, barrier) = (mfa.clone(), totp.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            let reserved = mfa
                .reserve_otp_attempt(otp, NOW + 1)
                .await
                .unwrap()
                .is_some();
            let consumed = mfa.consume_otp(otp, NOW + 1).await.unwrap();
            let completed = mfa.complete_challenge(challenge, NOW + 1).await.unwrap();
            let step = totp.accept_step(factor, 9).await.unwrap();
            let recovery = totp.consume_recovery_code(code, NOW).await.unwrap();
            let totp_reserved = matches!(
                totp.reserve_attempt(factor, NOW, 5, 900).await.unwrap(),
                TotpReservation::Reserved { .. } | TotpReservation::Exhausted { .. }
            );
            (reserved, consumed, completed, step, recovery, totp_reserved)
        }));
    }
    let mut wins = [0usize; 6];
    for h in handles {
        let r = h.await.unwrap();
        for (slot, won) in wins.iter_mut().zip([r.0, r.1, r.2, r.3, r.4, r.5]) {
            *slot += usize::from(won);
        }
    }
    // otp reservations: at most max_attempts (3 in `otp_row`); one consume, one completion, one
    // step, one recovery code; TOTP reservations: at most 5 plus those freed by `accept_step`.
    assert!(wins[0] <= 3, "{wins:?}");
    assert_eq!(&wins[1..5], &[1, 1, 1, 1], "{wins:?}");
}

#[laravel::test(app = postgres)]
#[ignore = "needs SP_JWT_TEST_POSTGRES_URL"]
async fn fifty_task_races_on_postgres(app: Application) {
    races(app).await;
}

#[laravel::test(app = mysql)]
#[ignore = "needs SP_JWT_TEST_MYSQL_URL"]
async fn fifty_task_races_on_mysql(app: Application) {
    races(app).await;
}
