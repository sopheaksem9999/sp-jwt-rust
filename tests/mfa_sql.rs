//! SPAPI-42 Task 6: the SQL MFA stores against a real, file-backed SQLite database (WAL, busy
//! timeout). File-backed on purpose: `sqlite::memory:` is one database per connection, which
//! cannot show real concurrency.

mod mfa_common;

use std::cell::RefCell;
use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use mfa_common::{
    Capture, NOW, PERIOD, T0, code_at, hasher, mfa_store_contract, otp_row, totp_key,
    totp_store_contract,
};
use sp_jwt_rust::modules::mfa::{
    MfaChallengeBroker, MfaChallengeRecord, MfaStore, OtpChallengeBroker, SqlMfaStore,
    SqlTotpStore, TotpFactorBroker, TotpFactorRecord, TotpRecoveryRecord, TotpStore,
    TotpStoreLookup,
};
use sp_jwt_rust::modules::otp::{OtpDestination, OtpSenders};
use sp_jwt_rust::testing::{TestSubject, test_builder};
use sp_jwt_rust::{
    FixedClock, RecordingEventSink, SpJwtConfig, SpJwtError, SpJwtRustServiceProvider, TokenContext,
};
use uuid::Uuid;

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("mfa.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

async fn migrated(app: &Application) -> (SqlMfaStore, SqlTotpStore) {
    app.command("migrate").await.assert_successful();
    (SqlMfaStore::new(None), SqlTotpStore::new(None))
}

async fn rows(sql: &str) -> Vec<laravel::db::AnyRow> {
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(sql.to_owned()))
        .select()
        .await
        .unwrap()
}

async fn count(table: &str) -> usize {
    rows(&format!("SELECT id FROM {table}")).await.len()
}

async fn names(sql: &str) -> Vec<String> {
    rows(sql)
        .await
        .iter()
        .map(|r| r.try_get::<String>("name").unwrap())
        .collect()
}

fn challenge(id: u128) -> MfaChallengeRecord {
    MfaChallengeRecord {
        id: Uuid::from_u128(id),
        user_type: "user".into(),
        user_id: "1".into(),
        session_id: Uuid::from_u128(id + 1000),
        context: serde_json::json!({"scopes": ["a"], "n": {"é": [1, null]}}),
        methods: vec!["otp".into(), "totp".into()],
        completed_at: None,
        expires_at: NOW + 300,
        created_at: NOW,
    }
}

fn factor(id: u128, user: &str, confirmed: bool) -> TotpFactorRecord {
    TotpFactorRecord {
        id: Uuid::from_u128(id),
        user_type: "user".into(),
        user_id: user.into(),
        secret_encrypted: "enc".into(),
        confirmed_at: confirmed.then_some(NOW),
        last_used_step: None,
        failed_attempts: 0,
        locked_until: None,
        created_at: NOW,
    }
}

fn recovery(id: u128, factor: u128) -> TotpRecoveryRecord {
    TotpRecoveryRecord {
        id: Uuid::from_u128(id),
        factor_id: Uuid::from_u128(factor),
        code_hash: "h".repeat(64),
        hash_key_id: Some("default".into()),
        used_at: None,
    }
}

#[laravel::test(app = create)]
async fn migrations_create_tables_with_php_columns_and_unique_index(app: Application) {
    migrated(&app).await;
    let columns =
        |table: &'static str| async move { names(&format!("PRAGMA table_info({table})")).await };
    assert_eq!(
        columns("sp_jwt_mfa_challenges").await,
        [
            "id",
            "user_type",
            "user_id",
            "session_id",
            "context",
            "methods",
            "completed_at",
            "expires_at",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        columns("sp_jwt_mfa_otp_codes").await,
        [
            "id",
            "challenge_id",
            "channel",
            "destination_hash",
            "destination_masked",
            "code_hash",
            "hash_key_id",
            "attempts",
            "max_attempts",
            "resend_count",
            "last_sent_at",
            "verified_at",
            "expires_at",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        columns("sp_jwt_totp_factors").await,
        [
            "id",
            "user_type",
            "user_id",
            "secret_encrypted",
            "confirmed_at",
            "last_used_step",
            "failed_attempts",
            "locked_until",
            "created_at",
            "updated_at"
        ]
    );
    assert_eq!(
        columns("sp_jwt_totp_recovery_codes").await,
        [
            "id",
            "factor_id",
            "code_hash",
            "hash_key_id",
            "used_at",
            "created_at",
            "updated_at"
        ]
    );
    let indexes = names("SELECT name FROM sqlite_master WHERE type = 'index' AND name LIKE 'sp_jwt_%' ORDER BY name").await;
    for expected in [
        "sp_jwt_mfa_challenges_session_index",
        "sp_jwt_mfa_challenges_completed_index",
        "sp_jwt_mfa_challenges_expiry_index",
        "sp_jwt_mfa_challenges_user_index",
        "sp_jwt_mfa_otp_codes_challenge_index",
        "sp_jwt_mfa_otp_codes_channel_index",
        "sp_jwt_mfa_otp_codes_destination_index",
        "sp_jwt_mfa_otp_codes_hash_key_index",
        "sp_jwt_mfa_otp_codes_last_sent_index",
        "sp_jwt_mfa_otp_codes_verified_index",
        "sp_jwt_mfa_otp_codes_expiry_index",
        "sp_jwt_totp_factors_user_unique",
        "sp_jwt_totp_recovery_codes_factor_index",
    ] {
        assert!(
            indexes.iter().any(|i| i == expected),
            "{expected}: {indexes:?}"
        );
    }
    let unique = rows("PRAGMA index_list(sp_jwt_totp_factors)").await;
    assert!(unique.iter().any(|r| {
        r.try_get::<String>("name").unwrap() == "sp_jwt_totp_factors_user_unique"
            && r.try_get::<i64>("unique").unwrap() == 1
    }));
    // The unique index refuses a second factor of one user at the database level.
    let (_, totp) = (SqlMfaStore::new(None), SqlTotpStore::new(None));
    assert!(
        totp.replace_unconfirmed_factor(factor(1, "1", false))
            .await
            .unwrap()
    );
    let raw = laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(
            "INSERT INTO sp_jwt_totp_factors (id, user_type, user_id, secret_encrypted) \
             VALUES ('x', 'user', '1', 'e')"
                .to_owned(),
        ))
        .statement()
        .await;
    assert!(raw.is_err_and(|e| laravel::db::is_unique_violation(&e)));
}

#[laravel::test(app = create)]
async fn sql_mfa_store_meets_the_store_contract(app: Application) {
    let (mfa, _) = migrated(&app).await;
    mfa_store_contract(&mfa).await;
}

#[laravel::test(app = create)]
async fn sql_totp_store_meets_the_store_contract(app: Application) {
    let (_, totp) = migrated(&app).await;
    totp_store_contract(&totp).await;
}

#[laravel::test(app = create)]
async fn challenge_json_and_unicode_roundtrip_and_errors_carry_no_sql(app: Application) {
    let (mfa, _) = migrated(&app).await;
    let c = challenge(1);
    mfa.insert_challenge(c.clone()).await.unwrap();
    assert_eq!(mfa.find_challenge(c.id).await.unwrap(), Some(c.clone()));
    // A duplicate id is a generic store error: no SQL, no parameter, no driver text.
    let err = mfa.insert_challenge(c).await.unwrap_err();
    let shown = format!("{err} {err:?}");
    assert!(matches!(err, SpJwtError::Store(_)));
    for leak in ["INSERT", "sp_jwt_mfa", "UNIQUE", "constraint"] {
        assert!(!shown.contains(leak), "{leak}: {shown}");
    }
    // Hostile text is bound, never spliced.
    let mut c2 = challenge(2);
    c2.user_id = "1'; DROP TABLE sp_jwt_mfa_challenges; --".into();
    mfa.insert_challenge(c2.clone()).await.unwrap();
    assert_eq!(mfa.find_challenge(c2.id).await.unwrap(), Some(c2));
    assert_eq!(count("sp_jwt_mfa_challenges").await, 2);
}

#[laravel::test(app = create)]
async fn reserve_otp_attempt_is_atomic_across_fifty_tasks_exactly_max_succeed(app: Application) {
    let (mfa, _) = migrated(&app).await;
    let mfa = Arc::new(mfa);
    mfa.insert_challenge(challenge(1)).await.unwrap();
    mfa.insert_otp(otp_row(10, 1, 0, NOW, NOW + 300))
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (mfa, barrier) = (mfa.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            mfa.reserve_otp_attempt(Uuid::from_u128(10), NOW + 1).await
        }));
    }
    let mut counts = Vec::new();
    for h in handles {
        if let Some(n) = h.await.unwrap().unwrap() {
            counts.push(n);
        }
    }
    counts.sort_unstable();
    // `otp_row` allows 3 attempts: exactly those 3, each count seen once.
    assert_eq!(counts, [1, 2, 3]);
    assert_eq!(
        mfa.find_otp(Uuid::from_u128(10))
            .await
            .unwrap()
            .unwrap()
            .attempts,
        3
    );
}

#[laravel::test(app = create)]
async fn consume_otp_and_complete_challenge_single_winner_under_concurrency(app: Application) {
    let (mfa, _) = migrated(&app).await;
    let mfa = Arc::new(mfa);
    mfa.insert_challenge(challenge(1)).await.unwrap();
    mfa.insert_otp(otp_row(10, 1, 0, NOW, NOW + 300))
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (mfa, barrier) = (mfa.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            let otp = mfa.consume_otp(Uuid::from_u128(10), NOW + 1).await.unwrap();
            let done = mfa
                .complete_challenge(Uuid::from_u128(1), NOW + 1)
                .await
                .unwrap();
            (otp, done)
        }));
    }
    let (mut otp_wins, mut done_wins) = (0, 0);
    for h in handles {
        let (o, d) = h.await.unwrap();
        otp_wins += usize::from(o);
        done_wins += usize::from(d);
    }
    assert_eq!((otp_wins, done_wins), (1, 1));
}

#[laravel::test(app = create)]
async fn accept_step_conditional_update_single_winner(app: Application) {
    let (_, totp) = migrated(&app).await;
    let totp = Arc::new(totp);
    totp.replace_unconfirmed_factor(factor(1, "1", false))
        .await
        .unwrap();
    assert!(
        totp.confirm_factor(Uuid::from_u128(1), 5, NOW)
            .await
            .unwrap()
    );
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (totp, barrier) = (totp.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            totp.accept_step(Uuid::from_u128(1), 9).await.unwrap()
        }));
    }
    let mut wins = 0;
    for h in handles {
        wins += usize::from(h.await.unwrap());
    }
    assert_eq!(wins, 1);
    assert!(!totp.accept_step(Uuid::from_u128(1), 9).await.unwrap());
    assert!(!totp.accept_step(Uuid::from_u128(1), 8).await.unwrap());
    let f = totp.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!(f.last_used_step, Some(9));
}

#[laravel::test(app = create)]
async fn reserve_attempt_is_atomic_across_fifty_tasks_exactly_max_succeed(app: Application) {
    let (_, totp) = migrated(&app).await;
    let totp = Arc::new(totp);
    totp.replace_unconfirmed_factor(factor(1, "1", false))
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (totp, barrier) = (totp.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            totp.reserve_attempt(Uuid::from_u128(1), NOW, 5, 900)
                .await
                .unwrap()
        }));
    }
    let mut counts = Vec::new();
    let mut exhausted = 0;
    for h in handles {
        match h.await.unwrap() {
            sp_jwt_rust::modules::mfa::TotpReservation::Reserved { count } => counts.push(count),
            sp_jwt_rust::modules::mfa::TotpReservation::Exhausted { .. } => exhausted += 1,
            sp_jwt_rust::modules::mfa::TotpReservation::Locked => {}
        }
    }
    counts.sort_unstable();
    assert_eq!(counts, [1, 2, 3, 4]);
    assert_eq!(
        exhausted, 1,
        "exactly one attempt reaches the cap and locks"
    );
    let f = totp.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!((f.failed_attempts, f.locked_until), (0, Some(NOW + 900)));
}

#[laravel::test(app = create)]
async fn consume_recovery_code_single_winner(app: Application) {
    let (_, totp) = migrated(&app).await;
    let totp = Arc::new(totp);
    totp.replace_unconfirmed_factor(factor(1, "1", false))
        .await
        .unwrap();
    totp.replace_recovery_codes(Uuid::from_u128(1), vec![recovery(10, 1), recovery(11, 1)])
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let (totp, barrier) = (totp.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            totp.consume_recovery_code(Uuid::from_u128(10), NOW)
                .await
                .unwrap()
        }));
    }
    let mut wins = 0;
    for h in handles {
        wins += usize::from(h.await.unwrap());
    }
    assert_eq!(wins, 1);
    let open = totp.open_recovery_codes(Uuid::from_u128(1)).await.unwrap();
    assert_eq!(
        open.iter().map(|r| r.id).collect::<Vec<_>>(),
        [Uuid::from_u128(11)]
    );
}

#[laravel::test(app = create)]
async fn concurrent_supersede_reports_each_open_otp_exactly_once(app: Application) {
    let (mfa, _) = migrated(&app).await;
    let mfa = Arc::new(mfa);
    mfa.insert_challenge(challenge(1)).await.unwrap();
    for n in 0..3u16 {
        mfa.insert_otp(otp_row(
            10 + u128::from(n),
            1,
            n,
            NOW + i64::from(n),
            NOW + 300,
        ))
        .await
        .unwrap();
    }
    let barrier = Arc::new(tokio::sync::Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let (mfa, barrier) = (mfa.clone(), barrier.clone());
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            mfa.supersede_open_otps(Uuid::from_u128(1), NOW + 5)
                .await
                .unwrap()
        }));
    }
    let mut reported = Vec::new();
    for h in handles {
        reported.extend(h.await.unwrap());
    }
    reported.sort();
    let expected: Vec<Uuid> = (10..13).map(Uuid::from_u128).collect();
    assert_eq!(reported, expected);
}

#[laravel::test(app = create)]
async fn replace_unconfirmed_factor_is_transactional_and_unique_index_blocks_second_confirmed(
    app: Application,
) {
    let (_, totp) = migrated(&app).await;
    // Replacing an unconfirmed factor drops its recovery codes with it.
    assert!(
        totp.replace_unconfirmed_factor(factor(1, "1", false))
            .await
            .unwrap()
    );
    totp.replace_recovery_codes(Uuid::from_u128(1), vec![recovery(10, 1)])
        .await
        .unwrap();
    assert!(
        totp.replace_unconfirmed_factor(factor(2, "1", false))
            .await
            .unwrap()
    );
    assert_eq!(count("sp_jwt_totp_factors").await, 1);
    assert_eq!(count("sp_jwt_totp_recovery_codes").await, 0);
    // Once confirmed, a replacement is refused and nothing changes (rolled back).
    assert!(
        totp.confirm_factor(Uuid::from_u128(2), 1, NOW)
            .await
            .unwrap()
    );
    totp.replace_recovery_codes(Uuid::from_u128(2), vec![recovery(20, 2)])
        .await
        .unwrap();
    assert!(
        !totp
            .replace_unconfirmed_factor(factor(3, "1", false))
            .await
            .unwrap()
    );
    let kept = totp.find_factor("user", "1").await.unwrap().unwrap();
    assert_eq!(
        (kept.id, kept.confirmed_at),
        (Uuid::from_u128(2), Some(NOW))
    );
    assert_eq!(count("sp_jwt_totp_recovery_codes").await, 1);
    // Another user is unaffected.
    assert!(
        totp.replace_unconfirmed_factor(factor(4, "2", false))
            .await
            .unwrap()
    );
    assert_eq!(count("sp_jwt_totp_factors").await, 2);
}

/// One connection, so a `PRAGMA` applies to every query of the test.
fn create_single_connection() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("mfa.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "1")
        .create()
}

#[laravel::test(app = create_single_connection)]
async fn delete_factor_removes_recovery_codes_without_relying_on_fk(app: Application) {
    let (_, totp) = migrated(&app).await;
    // Foreign keys off: only the store's own explicit delete can remove the codes.
    laravel::db::default_connection()
        .unwrap()
        .query(laravel::db::sqlx::AssertSqlSafe(
            "PRAGMA foreign_keys = OFF".to_owned(),
        ))
        .statement()
        .await
        .unwrap();
    for (f, u, r) in [(1, "1", 10), (2, "2", 20)] {
        totp.replace_unconfirmed_factor(factor(f, u, false))
            .await
            .unwrap();
        totp.replace_recovery_codes(Uuid::from_u128(f), vec![recovery(r, f)])
            .await
            .unwrap();
    }
    totp.delete_factor(Uuid::from_u128(1)).await.unwrap();
    assert!(totp.find_factor("user", "1").await.unwrap().is_none());
    let left = rows("SELECT factor_id FROM sp_jwt_totp_recovery_codes").await;
    assert_eq!(left.len(), 1);
    assert_eq!(
        left[0].try_get::<Uuid>("factor_id").unwrap(),
        Uuid::from_u128(2)
    );
    // Deleting an unknown factor is a no-op.
    totp.delete_factor(Uuid::from_u128(99)).await.unwrap();
}

#[laravel::test(app = create)]
async fn recovery_codes_of_an_unknown_factor_are_refused(app: Application) {
    let (_, totp) = migrated(&app).await;
    let err = totp
        .replace_recovery_codes(Uuid::from_u128(7), vec![recovery(1, 7)])
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    assert_eq!(count("sp_jwt_totp_recovery_codes").await, 0);
}

struct SqlRig {
    challenges: Arc<MfaChallengeBroker>,
    otp: OtpChallengeBroker,
    totp: TotpFactorBroker,
    clock: Arc<FixedClock>,
    sender: Arc<Capture>,
    events: Arc<RecordingEventSink>,
}

fn sql_rig() -> SqlRig {
    let mut cfg = SpJwtConfig::default();
    cfg.mfa.totp.enabled = true;
    cfg.mfa.totp.encryption_key = Some(totp_key());
    let mfa: Arc<dyn MfaStore> = Arc::new(SqlMfaStore::new(None));
    let totp_store: Arc<dyn TotpStore> = Arc::new(SqlTotpStore::new(None));
    let clock = Arc::new(FixedClock::new(T0));
    let events = Arc::new(RecordingEventSink::new());
    let sender = Arc::new(Capture::default());
    let hasher = hasher();
    let challenges = Arc::new(
        MfaChallengeBroker::new(mfa.clone(), clock.clone(), events.clone(), cfg.mfa.clone())
            .with_totp_lookup(Arc::new(TotpStoreLookup::new(totp_store.clone()))),
    );
    SqlRig {
        otp: OtpChallengeBroker::new(
            challenges.clone(),
            mfa,
            hasher.clone(),
            OtpSenders::new(None, Some(sender.clone())),
            clock.clone(),
            events.clone(),
            cfg.mfa.otp.clone(),
        ),
        totp: TotpFactorBroker::new(
            totp_store,
            hasher,
            challenges.clone(),
            clock.clone(),
            events.clone(),
            cfg.mfa.totp.clone(),
        ),
        challenges,
        clock,
        sender,
        events,
    }
}

#[laravel::test(app = create)]
async fn broker_suites_from_tasks_3_to_5_pass_against_sql_stores(app: Application) {
    migrated(&app).await;
    let r = sql_rig();
    let user = TestSubject::new("1");
    let fresh = || async {
        r.challenges
            .create(&user, TokenContext::new().unwrap())
            .await
            .unwrap()
    };
    let unauth = |res: Result<TokenContext, SpJwtError>| {
        assert!(matches!(res, Err(SpJwtError::Unauthenticated)), "{res:?}")
    };

    // OTP: create, wrong guesses count (and survive a resend), right code completes once.
    let ch = fresh().await;
    let id = ch.id.to_string();
    let sent = r
        .otp
        .create_otp(&id, OtpDestination::email("ann@example.com"))
        .await
        .unwrap();
    let code = r.sender.last_code();
    let wrong = if code == "000000" { "000001" } else { "000000" };
    for _ in 0..2 {
        unauth(r.otp.verify_otp(&id, wrong).await);
    }
    r.clock.advance(61);
    r.otp
        .resend_otp(
            &id,
            &sent.otp_id.to_string(),
            OtpDestination::email("ann@example.com"),
        )
        .await
        .unwrap();
    let code = r.sender.last_code();
    let ctx = r.otp.verify_otp(&id, &code).await.unwrap();
    assert_eq!(ctx.session_id, Some(ch.session_id));
    unauth(r.otp.verify_otp(&id, &code).await);

    // TOTP: enrol, confirm, verify, replay refused, lock after five failures.
    let e = r.totp.enrol(&user, "ann@example.com").await.unwrap();
    let secret = e.secret.expose().to_owned();
    let codes = r
        .totp
        .confirm(&user, &code_at(&secret, r.clock_now()))
        .await
        .unwrap();
    assert_eq!(codes.len(), 10);
    r.clock.advance(PERIOD);
    let ch = fresh().await;
    assert_eq!(ch.methods, vec!["otp", "totp"]);
    let id = ch.id.to_string();
    let good = code_at(&secret, r.clock_now());
    for i in 0..4u32 {
        unauth(
            r.totp
                .verify_totp(&id, &format!("{:06}", 100_000 + i))
                .await,
        );
    }
    r.totp.verify_totp(&id, &good).await.unwrap();
    let again = fresh().await.id.to_string();
    unauth(r.totp.verify_totp(&again, &good).await);
    for i in 0..5u32 {
        unauth(
            r.totp
                .verify_totp(&again, &format!("{:06}", 200_000 + i))
                .await,
        );
    }
    unauth(
        r.totp
            .verify_totp(&again, &code_at(&secret, r.clock_now() + 2 * PERIOD))
            .await,
    );
    assert_eq!(r.events_named("TotpLocked"), 1);

    // Recovery code: once; and it proves disable.
    r.clock.advance(15 * 60);
    let third = fresh().await.id.to_string();
    r.totp
        .verify_recovery_code(&third, codes[0].expose())
        .await
        .unwrap();
    let fourth = fresh().await.id.to_string();
    unauth(
        r.totp
            .verify_recovery_code(&fourth, codes[0].expose())
            .await,
    );
    r.totp.disable(&user, codes[1].expose()).await.unwrap();
    assert!(!r.totp.has_confirmed_factor(&user).await.unwrap());
    assert_eq!(count("sp_jwt_totp_recovery_codes").await, 0);
}

impl SqlRig {
    fn clock_now(&self) -> i64 {
        sp_jwt_rust::Clock::now_unix(&*self.clock)
    }

    fn events_named(&self, name: &str) -> usize {
        self.events
            .events()
            .iter()
            .filter(|e| e.name() == name)
            .count()
    }
}
