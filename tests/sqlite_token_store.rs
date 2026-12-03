//! SPAPI-40 Task 6: `SqlTokenStore` against a real, file-backed SQLite database.
//!
//! File-backed on purpose: `sqlite::memory:` is one database per connection, which cannot show
//! real concurrency. Each test gets its own database file in a temporary directory.

use std::cell::RefCell;
use std::sync::Arc;

use laravel::foundation::Application;
use laravel::testing::prelude::*;
use serde_json::{Map, json};
use sp_jwt_rust::testing::{
    StaticSubjectResolver, TestSubject, test_builder, test_config, token_service_with,
};
use sp_jwt_rust::{
    AccessTokenRecord, FixedClock, IssuedRows, RecordingEventSink, RefreshTokenRecord,
    RotateOutcome, SpAlgorithm, SpJwtError, SpJwtEvent, SpJwtRustServiceProvider, SqlTokenStore,
    TokenContext, TokenService, TokenStore,
};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

thread_local! {
    static DIR: RefCell<Option<tempfile::TempDir>> = const { RefCell::new(None) };
}

fn create() -> Application {
    let dir = tempfile::tempdir().expect("temp dir");
    let url = format!(
        "sqlite://{}?mode=rwc&journal_mode=wal&busy_timeout=20000",
        dir.path().join("tokens.db").display()
    );
    DIR.with(|slot| *slot.borrow_mut() = Some(dir));
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("DATABASE_URL", url)
        .with_env("DB_MAX_CONNECTIONS", "10")
        .create()
}

async fn migrated(app: &Application) -> SqlTokenStore {
    app.command("migrate").await.assert_successful();
    SqlTokenStore::new(None)
}

fn access(id: u128, session: u128, user: &str) -> AccessTokenRecord {
    AccessTokenRecord {
        id: Uuid::from_u128(id),
        user_type: "user".into(),
        user_id: user.into(),
        session_id: Uuid::from_u128(session),
        device_id: Some("dev-1".into()),
        device_name: Some("Téléphone 📱".into()),
        subject_type: Some("tenant".into()),
        subject_id: Some("t-1".into()),
        scopes: vec!["orders:read".into(), "ünï:scope".into()],
        claims: Map::from_iter([
            (
                "nested".to_owned(),
                json!({"a": [1, 2, {"b": null}], "c": 1.5}),
            ),
            ("ünï".to_owned(), json!("çödé \u{1F600}")),
        ]),
        issuer: "https://issuer.test".into(),
        audience: Some("api".into()),
        key_id: Some("test-key".into()),
        ip_address: Some("203.0.113.9".into()),
        user_agent: Some("agent/1.0".into()),
        last_used_at: None,
        revoked_at: None,
        expires_at: NOW + 900,
        created_at: NOW,
    }
}

fn refresh(id: u128, access_id: u128, session: u128, user: &str) -> RefreshTokenRecord {
    RefreshTokenRecord {
        id: Uuid::from_u128(id),
        access_token_id: Uuid::from_u128(access_id),
        user_type: "user".into(),
        user_id: user.into(),
        session_id: Uuid::from_u128(session),
        secret_hash: "ab".repeat(32),
        hash_key_id: Some("default".into()),
        scopes: vec!["orders:read".into(), "ünï:scope".into()],
        claims: Map::from_iter([("ünï".to_owned(), json!("çödé \u{1F600}"))]),
        replaced_by_id: None,
        revoked_at: None,
        expires_at: NOW + 60 * 86_400,
        created_at: NOW,
    }
}

fn pair(n: u128, session: u128, user: &str) -> IssuedRows {
    IssuedRows {
        access: access(n * 2, session, user),
        refresh: refresh(n * 2 + 1, n * 2, session, user),
    }
}

async fn count(table: &'static str) -> usize {
    let db = laravel::db::default_connection().unwrap();
    db.query(laravel::db::sqlx::AssertSqlSafe(format!(
        "SELECT id FROM {table}"
    )))
    .select()
    .await
    .unwrap()
    .len()
}

#[laravel::test(app = create)]
async fn insert_find_roundtrip_with_json_scopes_claims_and_unicode(app: Application) {
    let store = migrated(&app).await;
    let rows = pair(1, 100, "1");
    store.insert_pair(rows.clone()).await.unwrap();
    assert_eq!(
        store.find_access(rows.access.id).await.unwrap(),
        Some(rows.access.clone())
    );
    assert_eq!(
        store.find_refresh(rows.refresh.id).await.unwrap(),
        Some(rows.refresh.clone())
    );
    assert_eq!(store.find_access(Uuid::from_u128(999)).await.unwrap(), None);
    assert_eq!(
        store.find_refresh(Uuid::from_u128(999)).await.unwrap(),
        None
    );
    // optional columns stay NULL
    let mut bare = pair(2, 101, "1");
    bare.access.device_id = None;
    bare.access.subject_type = None;
    bare.access.audience = None;
    bare.refresh.hash_key_id = None;
    bare.access.claims = Map::new();
    bare.refresh.scopes = vec![];
    store.insert_pair(bare.clone()).await.unwrap();
    assert_eq!(
        store.find_access(bare.access.id).await.unwrap(),
        Some(bare.access)
    );
    assert_eq!(
        store.find_refresh(bare.refresh.id).await.unwrap(),
        Some(bare.refresh)
    );
}

#[laravel::test(app = create)]
async fn values_are_bound_never_spliced_and_errors_carry_no_sql_or_parameters(app: Application) {
    let store = migrated(&app).await;
    let mut evil = pair(1, 100, "1'); DROP TABLE sp_jwt_access_tokens; --");
    evil.access.scopes = vec!["a'; DELETE FROM sp_jwt_refresh_tokens; --".into()];
    evil.access.device_name = Some("x' OR '1'='1".into());
    store.insert_pair(evil.clone()).await.unwrap();
    assert_eq!(
        store.find_access(evil.access.id).await.unwrap(),
        Some(evil.access.clone())
    );
    assert_eq!(count("sp_jwt_access_tokens").await, 1);
    // revoke_subject with a hostile id touches exactly that subject
    let other = pair(2, 101, "2");
    store.insert_pair(other.clone()).await.unwrap();
    let changed = store
        .revoke_subject(
            "user",
            "1'); DROP TABLE sp_jwt_access_tokens; --",
            None,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(changed, 2);
    assert!(
        store
            .find_access(other.access.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );

    // a failing statement (duplicate primary key) reports a fixed message
    let err = store.insert_pair(other.clone()).await.unwrap_err();
    let text = format!("{err} {err:?}");
    assert!(matches!(err, SpJwtError::Store(_)));
    for secret in [
        "INSERT",
        "sp_jwt_",
        &other.refresh.secret_hash,
        &other.access.id.to_string(),
        "UNIQUE",
        "constraint",
    ] {
        assert!(!text.contains(secret), "{secret} leaked in {text}");
    }
}

#[laravel::test(app = create)]
async fn timestamps_are_canonical_utc_text_and_parse_back(app: Application) {
    let store = migrated(&app).await;
    let mut rows = pair(1, 100, "1");
    rows.access.revoked_at = Some(NOW + 1);
    rows.access.last_used_at = Some(NOW + 2);
    store.insert_pair(rows.clone()).await.unwrap();
    let db = laravel::db::default_connection().unwrap();
    let row = db
        .query("SELECT CAST(expires_at AS TEXT) AS e, CAST(created_at AS TEXT) AS c, CAST(revoked_at AS TEXT) AS r, CAST(last_used_at AS TEXT) AS l, CAST(updated_at AS TEXT) AS u FROM sp_jwt_access_tokens")
        .select_one()
        .await
        .unwrap()
        .unwrap();
    let text = |c: &str| row.try_get::<Option<String>>(c).unwrap();
    // 1_800_000_000 is 2027-01-15 08:00:00 UTC
    assert_eq!(text("c").as_deref(), Some("2027-01-15 08:00:00"));
    assert_eq!(text("e").as_deref(), Some("2027-01-15 08:15:00"));
    assert_eq!(text("r").as_deref(), Some("2027-01-15 08:00:01"));
    assert_eq!(text("l").as_deref(), Some("2027-01-15 08:00:02"));
    assert_eq!(text("u").as_deref(), Some("2027-01-15 08:00:00"));
    let back = store.find_access(rows.access.id).await.unwrap().unwrap();
    assert_eq!(
        (
            back.created_at,
            back.expires_at,
            back.revoked_at,
            back.last_used_at
        ),
        (NOW, NOW + 900, Some(NOW + 1), Some(NOW + 2))
    );
    // a PHP-written row (Y-m-d H:i:s text) parses the same way
    db.query(laravel::db::sqlx::AssertSqlSafe(
        "UPDATE sp_jwt_access_tokens SET expires_at = '2030-02-03 04:05:06'".to_owned(),
    ))
    .statement()
    .await
    .unwrap();
    let php = store.find_access(rows.access.id).await.unwrap().unwrap();
    assert_eq!(php.expires_at, 1_896_321_906);
}

#[laravel::test(app = create)]
async fn rotate_winner_and_loser_on_sqlite(app: Application) {
    let store = migrated(&app).await;
    let first = pair(1, 100, "1");
    store.insert_pair(first.clone()).await.unwrap();

    let next = pair(2, 100, "1");
    let RotateOutcome::Rotated { old_refresh } = store
        .rotate(first.refresh.id, NOW + 10, next.clone())
        .await
        .unwrap()
    else {
        panic!("first rotation must win");
    };
    assert_eq!(old_refresh.id, first.refresh.id);
    assert_eq!(old_refresh.revoked_at, Some(NOW + 10));
    assert_eq!(old_refresh.replaced_by_id, Some(next.refresh.id));
    let old_access = store.find_access(first.access.id).await.unwrap().unwrap();
    assert_eq!(old_access.revoked_at, Some(NOW + 10));
    assert_eq!(
        store.find_access(next.access.id).await.unwrap(),
        Some(next.access.clone())
    );
    assert_eq!(
        store.find_refresh(next.refresh.id).await.unwrap(),
        Some(next.refresh.clone())
    );

    // second attempt on the same old row loses and reports the consumed row
    let again = pair(3, 100, "1");
    match store
        .rotate(first.refresh.id, NOW + 20, again.clone())
        .await
        .unwrap()
    {
        RotateOutcome::Reused { row } => {
            assert_eq!(row.id, first.refresh.id);
            assert_eq!(row.replaced_by_id, Some(next.refresh.id));
            assert_eq!(row.revoked_at, Some(NOW + 10));
        }
        other => panic!("expected Reused, got {other:?}"),
    }
    // unknown row
    let ghost = pair(4, 100, "1");
    assert_eq!(
        store
            .rotate(Uuid::from_u128(12345), NOW, ghost)
            .await
            .unwrap(),
        RotateOutcome::Missing
    );
    // a target of another session or subject is refused and changes nothing
    let foreign = pair(5, 555, "1");
    let err = store
        .rotate(next.refresh.id, NOW + 30, foreign.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    assert!(
        store
            .find_refresh(next.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    assert_eq!(store.find_access(foreign.access.id).await.unwrap(), None);
    let other_user = pair(6, 100, "2");
    assert!(
        store
            .rotate(next.refresh.id, NOW + 30, other_user)
            .await
            .is_err()
    );
    assert!(
        store
            .find_refresh(next.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
}

#[laravel::test(app = create)]
async fn loser_rollback_leaves_no_orphan_access_or_refresh_rows(app: Application) {
    let store = migrated(&app).await;
    let first = pair(1, 100, "1");
    store.insert_pair(first.clone()).await.unwrap();
    let winner = pair(2, 100, "1");
    assert!(matches!(
        store
            .rotate(first.refresh.id, NOW + 1, winner)
            .await
            .unwrap(),
        RotateOutcome::Rotated { .. }
    ));
    assert_eq!(
        (
            count("sp_jwt_access_tokens").await,
            count("sp_jwt_refresh_tokens").await
        ),
        (2, 2)
    );
    // losers (consumed row) and a missing row leave nothing behind
    let loser = pair(3, 100, "1");
    assert!(matches!(
        store
            .rotate(first.refresh.id, NOW + 2, loser.clone())
            .await
            .unwrap(),
        RotateOutcome::Reused { .. }
    ));
    let ghost = pair(4, 100, "1");
    assert_eq!(
        store
            .rotate(Uuid::from_u128(777), NOW + 2, ghost.clone())
            .await
            .unwrap(),
        RotateOutcome::Missing
    );
    for rows in [&loser, &ghost] {
        assert_eq!(store.find_access(rows.access.id).await.unwrap(), None);
        assert_eq!(store.find_refresh(rows.refresh.id).await.unwrap(), None);
    }
    assert_eq!(
        (
            count("sp_jwt_access_tokens").await,
            count("sp_jwt_refresh_tokens").await
        ),
        (2, 2)
    );
}

#[laravel::test(app = create)]
async fn fifty_concurrent_rotates_on_file_backed_sqlite_one_winner(app: Application) {
    let store = Arc::new(migrated(&app).await);
    let first = pair(1, 100, "1");
    store.insert_pair(first.clone()).await.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for n in 0..50u128 {
        let store = store.clone();
        let barrier = barrier.clone();
        let old = first.refresh.id;
        handles.push(laravel::task::spawn(async move {
            let next = pair(10 + n, 100, "1");
            barrier.wait().await;
            store.rotate(old, NOW + 5, next).await
        }));
    }
    let (mut winners, mut losers) = (0, 0);
    for handle in handles {
        match handle.await.unwrap().unwrap() {
            RotateOutcome::Rotated { .. } => winners += 1,
            RotateOutcome::Reused { .. } => losers += 1,
            RotateOutcome::Missing => panic!("the row exists"),
        }
    }
    assert_eq!((winners, losers), (1, 49));
    // exactly one new pair beyond the original: the 49 losers rolled back
    assert_eq!(
        (
            count("sp_jwt_access_tokens").await,
            count("sp_jwt_refresh_tokens").await
        ),
        (2, 2)
    );
    let old = store.find_refresh(first.refresh.id).await.unwrap().unwrap();
    assert!(old.revoked_at.is_some() && old.replaced_by_id.is_some());
}

#[laravel::test(app = create)]
async fn revoke_session_and_revoke_subject_update_only_matching_rows(app: Application) {
    let store = migrated(&app).await;
    let (a1, a2, b1) = (pair(1, 100, "1"), pair(2, 200, "1"), pair(3, 300, "2"));
    for p in [&a1, &a2, &b1] {
        store.insert_pair(p.clone()).await.unwrap();
    }
    let mut tenant = pair(4, 400, "1");
    tenant.access.user_type = "tenant".into();
    tenant.refresh.user_type = "tenant".into();
    store.insert_pair(tenant.clone()).await.unwrap();
    let live = |p: &IssuedRows| {
        let store = &store;
        let (a, r) = (p.access.id, p.refresh.id);
        async move {
            (
                store
                    .find_access(a)
                    .await
                    .unwrap()
                    .unwrap()
                    .revoked_at
                    .is_none(),
                store
                    .find_refresh(r)
                    .await
                    .unwrap()
                    .unwrap()
                    .revoked_at
                    .is_none(),
            )
        }
    };
    // session 100 only
    assert_eq!(
        store
            .revoke_session(Uuid::from_u128(100), NOW + 1)
            .await
            .unwrap(),
        2
    );
    assert_eq!(live(&a1).await, (false, false));
    assert_eq!(live(&a2).await, (true, true));
    assert_eq!(live(&b1).await, (true, true));
    // idempotent: nothing left to change, revoked_at not rewritten
    assert_eq!(
        store
            .revoke_session(Uuid::from_u128(100), NOW + 9)
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .find_access(a1.access.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW + 1)
    );
    // subject "user"/"1" except session 200 changes nothing more, then without the exception
    assert_eq!(
        store
            .revoke_subject("user", "1", Some(Uuid::from_u128(200)), NOW + 2)
            .await
            .unwrap(),
        0
    );
    assert_eq!(live(&a2).await, (true, true));
    assert_eq!(
        store
            .revoke_subject("user", "1", None, NOW + 3)
            .await
            .unwrap(),
        2
    );
    assert_eq!(live(&a2).await, (false, false));
    // other subject and same id under another type are untouched
    assert_eq!(live(&b1).await, (true, true));
    assert_eq!(live(&tenant).await, (true, true));
    // revoke one access row and its refresh row only
    store.revoke_access(b1.access.id, NOW + 4).await.unwrap();
    assert_eq!(live(&b1).await, (false, false));
    assert_eq!(live(&tenant).await, (true, true));
    store
        .revoke_access(Uuid::from_u128(424242), NOW + 4)
        .await
        .unwrap();
    // touch_last_used writes the column; unknown id is a no-op
    store
        .touch_last_used(tenant.access.id, NOW + 50)
        .await
        .unwrap();
    store
        .touch_last_used(Uuid::from_u128(424242), NOW + 50)
        .await
        .unwrap();
    assert_eq!(
        store
            .find_access(tenant.access.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(NOW + 50)
    );
}

#[laravel::test(app = create)]
async fn fk_replaced_by_set_null_on_delete_and_access_cascade_delete(app: Application) {
    let store = migrated(&app).await;
    let first = pair(1, 100, "1");
    store.insert_pair(first.clone()).await.unwrap();
    let next = pair(2, 100, "1");
    assert!(matches!(
        store
            .rotate(first.refresh.id, NOW + 1, next.clone())
            .await
            .unwrap(),
        RotateOutcome::Rotated { .. }
    ));
    let db = laravel::db::default_connection().unwrap();
    let delete = |table: &'static str, id: Uuid| {
        let db = db.clone();
        async move {
            db.query(laravel::db::sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE id = ?"
            )))
            .bind(id)
            .statement()
            .await
            .unwrap();
        }
    };
    delete("sp_jwt_refresh_tokens", next.refresh.id).await;
    assert_eq!(
        store
            .find_refresh(first.refresh.id)
            .await
            .unwrap()
            .unwrap()
            .replaced_by_id,
        None
    );
    delete("sp_jwt_access_tokens", first.access.id).await;
    assert_eq!(store.find_refresh(first.refresh.id).await.unwrap(), None);
}

// ---- the whole TokenService over the SQL store --------------------------------------------

struct Rig {
    service: Arc<TokenService>,
    events: Arc<RecordingEventSink>,
    clock: Arc<FixedClock>,
}

fn service_over(store: SqlTokenStore) -> Rig {
    let cfg = test_config(SpAlgorithm::Rs256);
    let clock = Arc::new(FixedClock::new(NOW));
    let events = Arc::new(RecordingEventSink::new());
    let resolver = Arc::new(StaticSubjectResolver::new());
    for id in ["1", "2"] {
        resolver.add(TestSubject::new(id));
    }
    let service = token_service_with(&cfg, clock.clone(), Arc::new(store), events.clone())
        .with_resolver(resolver);
    Rig {
        service: Arc::new(service),
        events,
        clock,
    }
}

fn ctx() -> TokenContext {
    TokenContext::new()
        .unwrap()
        .with_scopes(vec!["orders:read".into()])
}

#[laravel::test(app = create)]
async fn full_token_service_suite_passes_against_sqlite_store(app: Application) {
    let store = migrated(&app).await;
    let r = service_over(store);

    // issue, validate, rotate, replay with the right secret revokes the session (incl. the winner)
    let s = &r.service;
    let old = s
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let other_session = s
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    assert!(
        s.validate_access_token(old.access_token.expose())
            .await
            .is_ok()
    );
    r.clock.advance(5);
    let new = s
        .rotate_refresh_token(old.refresh_token.expose(), None)
        .await
        .unwrap();
    assert_eq!(new.session_id, old.session_id);
    assert_eq!(
        s.validate_access_token(old.access_token.expose()).await,
        Err(SpJwtError::Unauthenticated)
    );
    assert!(
        s.validate_access_token(new.access_token.expose())
            .await
            .is_ok()
    );
    r.events.clear();
    assert_eq!(
        s.rotate_refresh_token(old.refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert_eq!(
        s.validate_access_token(new.access_token.expose()).await,
        Err(SpJwtError::Unauthenticated)
    );
    assert!(
        r.events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::RefreshTokenReuseDetected { .. }))
    );
    // wrong secret revokes nothing
    let probe = s
        .issue_token_pair(&TestSubject::new("2"), ctx())
        .await
        .unwrap();
    let rotated = s
        .rotate_refresh_token(probe.refresh_token.expose(), None)
        .await
        .unwrap();
    let mut guessed = probe.refresh_token.expose().to_owned();
    guessed.pop();
    guessed.push(if probe.refresh_token.expose().ends_with('0') {
        '1'
    } else {
        '0'
    });
    assert!(s.rotate_refresh_token(&guessed, None).await.is_err());
    assert!(
        s.validate_access_token(rotated.access_token.expose())
            .await
            .is_ok()
    );
    // the other session of user 1 is untouched, then revoke_all_for_subject
    assert!(
        s.validate_access_token(other_session.access_token.expose())
            .await
            .is_ok()
    );
    s.revoke_all_for_subject("user", "1", None).await.unwrap();
    assert!(
        s.validate_access_token(other_session.access_token.expose())
            .await
            .is_err()
    );
    assert!(
        s.validate_access_token(rotated.access_token.expose())
            .await
            .is_ok()
    );
    // logout by refresh token
    assert!(
        s.revoke_session_by_refresh_token(rotated.refresh_token.expose())
            .await
            .unwrap()
    );
    assert!(
        s.validate_access_token(rotated.access_token.expose())
            .await
            .is_err()
    );
}

#[laravel::test(app = create)]
async fn fifty_concurrent_service_rotations_over_sqlite_one_winner_and_session_revoked(
    app: Application,
) {
    let store = migrated(&app).await;
    let r = service_over(store);
    let old = r
        .service
        .issue_token_pair(&TestSubject::new("1"), ctx())
        .await
        .unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let service = r.service.clone();
        let barrier = barrier.clone();
        let token = old.refresh_token.expose().to_owned();
        handles.push(laravel::task::spawn(async move {
            barrier.wait().await;
            service.rotate_refresh_token(&token, None).await
        }));
    }
    let mut winners = Vec::new();
    let mut losers = 0;
    for handle in handles {
        match handle.await.unwrap() {
            Ok(pair) => winners.push(pair),
            Err(e) => {
                assert_eq!(e, SpJwtError::Unauthenticated);
                losers += 1;
            }
        }
    }
    assert_eq!((winners.len(), losers), (1, 49));
    let events = r.events.events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, SpJwtEvent::TokenRefreshed { .. }))
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(e, SpJwtEvent::RefreshTokenReuseDetected { .. }))
            .count(),
        49
    );
    // the reuse policy burned the session, the winner's new pair included
    assert_eq!(
        r.service
            .validate_access_token(winners[0].access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
    assert_eq!(
        r.service
            .rotate_refresh_token(winners[0].refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert_eq!(
        (
            count("sp_jwt_access_tokens").await,
            count("sp_jwt_refresh_tokens").await
        ),
        (2, 2)
    );
}

#[laravel::test(app = create)]
async fn json_null_scopes_and_claims_in_a_php_written_row_read_as_empty(app: Application) {
    let store = migrated(&app).await;
    let rows = pair(1, 100, "1");
    store.insert_pair(rows.clone()).await.unwrap();
    let db = laravel::db::default_connection().unwrap();
    for table in ["sp_jwt_access_tokens", "sp_jwt_refresh_tokens"] {
        db.query(laravel::db::sqlx::AssertSqlSafe(format!(
            "UPDATE {table} SET scopes = 'null', claims = 'null'"
        )))
        .statement()
        .await
        .unwrap();
    }
    let access = store.find_access(rows.access.id).await.unwrap().unwrap();
    assert!(access.scopes.is_empty() && access.claims.is_empty());
    let refresh = store.find_refresh(rows.refresh.id).await.unwrap().unwrap();
    assert!(refresh.scopes.is_empty() && refresh.claims.is_empty());
    // a scalar that is not a list/object is still refused (fail closed)
    db.query(laravel::db::sqlx::AssertSqlSafe(
        "UPDATE sp_jwt_access_tokens SET scopes = '\"x\"'".to_owned(),
    ))
    .statement()
    .await
    .unwrap();
    assert!(store.find_access(rows.access.id).await.is_err());
}

#[laravel::test(app = create)]
async fn old_access_row_is_revoked_after_a_sql_rotation(app: Application) {
    let store = migrated(&app).await;
    let first = pair(1, 100, "1");
    store.insert_pair(first.clone()).await.unwrap();
    store
        .rotate(first.refresh.id, NOW + 7, pair(2, 100, "1"))
        .await
        .unwrap();
    let old = store.find_access(first.access.id).await.unwrap().unwrap();
    assert_eq!(old.revoked_at, Some(NOW + 7));
    let new = store
        .find_access(Uuid::from_u128(4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new.revoked_at, None);
}
