//! Shared helpers and store-level scenarios for the SPAPI-48 external identity tests (memory and
//! SQL stores run the same suite).
#![allow(dead_code)]

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sp_jwt_rust::modules::external::{
    AppKeyCipher, ExternalIdentity, ExternalIdentityRecord, ExternalIdentityService,
    ExternalIdentityStore, LinkMode, ProviderTokenCipher, UpsertOutcome,
};
use sp_jwt_rust::{
    FixedClock, RecordingEventSink, SpExternalIdentitiesConfig, SpJwtError, SpJwtResult,
};

pub const NOW: i64 = 1_800_000_000;

/// The PHP package's test app key (`tests/TestCase.php`: `base64:` + 32 x `k`).
pub const PHP_TEST_KEY: &str = "base64:a2tra2tra2tra2tra2tra2tra2tra2tra2tra2tra2s=";

/// Spawns inside the application when there is one (SQL stores need its context), else on tokio.
pub fn spawn<T, F>(future: F) -> tokio::task::JoinHandle<T>
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    if laravel::context::Context::current().is_some() {
        laravel::task::spawn(future)
    } else {
        tokio::spawn(future)
    }
}

pub fn aes_gcm_cipher() -> Arc<dyn ProviderTokenCipher> {
    Arc::new(AppKeyCipher::new(
        laravel::crypt::Encrypter::new(PHP_TEST_KEY, laravel::crypt::Cipher::Aes256Gcm).unwrap(),
    ))
}

pub fn cfg(store_tokens: bool, encrypt: bool) -> SpExternalIdentitiesConfig {
    SpExternalIdentitiesConfig {
        enabled: true,
        store_provider_tokens: store_tokens,
        encrypt_provider_tokens: encrypt,
        providers: Vec::new(),
    }
}

pub fn identity(provider: &str, subject: &str) -> ExternalIdentity {
    ExternalIdentity {
        provider: provider.to_owned(),
        provider_user_id: subject.to_owned(),
        email: Some("user@example.com".into()),
        email_verified: true,
        name: Some("Test User".into()),
        avatar: Some("https://example.test/avatar.png".into()),
        raw_profile: map(json!({"locale": "en"})),
        provider_tokens: map(json!({"access_token": "provider-secret"})),
    }
}

pub fn map(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

pub fn record(provider: &str, subject: &str) -> ExternalIdentityRecord {
    let mut r = ExternalIdentityRecord::new(provider, subject, NOW);
    r.email = Some("a@example.com".into());
    r.last_resolved_at = Some(NOW);
    r
}

pub struct Rig {
    pub service: Arc<ExternalIdentityService>,
    pub store: Arc<dyn ExternalIdentityStore>,
    pub events: Arc<RecordingEventSink>,
    pub clock: Arc<FixedClock>,
}

pub fn rig_with(
    config: &SpExternalIdentitiesConfig,
    store: Arc<dyn ExternalIdentityStore>,
    cipher: Option<Arc<dyn ProviderTokenCipher>>,
) -> Rig {
    let events = Arc::new(RecordingEventSink::new());
    let clock = Arc::new(FixedClock::new(NOW));
    let service = Arc::new(ExternalIdentityService::new(
        config,
        store.clone(),
        cipher,
        events.clone(),
        clock.clone(),
    ));
    Rig {
        service,
        store,
        events,
        clock,
    }
}

/// A cipher that always fails.
pub struct FailingCipher;

impl ProviderTokenCipher for FailingCipher {
    fn encrypt(&self, _plaintext: &str) -> SpJwtResult<String> {
        Err(SpJwtError::Crypto("boom".into()))
    }
    fn decrypt(&self, _ciphertext: &str) -> SpJwtResult<String> {
        Err(SpJwtError::Crypto("boom".into()))
    }
}

fn created(o: UpsertOutcome) -> ExternalIdentityRecord {
    match o {
        UpsertOutcome::Created(r) => r,
        other => panic!("expected Created, got {other:?}"),
    }
}

fn updated(o: UpsertOutcome) -> ExternalIdentityRecord {
    match o {
        UpsertOutcome::Updated(r) => r,
        other => panic!("expected Updated, got {other:?}"),
    }
}

fn link(t: &str, i: &str) -> LinkMode {
    LinkMode::LinkTo(t.to_owned(), i.to_owned())
}

/// Roundtrip, update-in-place, keep-link, id and created_at survive an update.
pub async fn suite_create_update_and_keep_link(s: &dyn ExternalIdentityStore) {
    assert!(s.find("google", "g-1").await.unwrap().is_none());
    let mut first = record("google", "g-1");
    first.name = Some("Ann".into());
    first.avatar = Some("https://example.test/é.png".into());
    first.raw_profile = map(json!({"k": [1, "é", {"x": null}]}));
    first.email_verified = true;
    let first_id = first.id;
    let c = created(s.upsert(first, link("user", "7")).await.unwrap());
    assert_eq!(c.id, first_id);
    assert_eq!(c.user_type.as_deref(), Some("user"));
    assert_eq!(c.user_id.as_deref(), Some("7"));
    assert_eq!(c.raw_profile, map(json!({"k": [1, "é", {"x": null}]})));
    assert!(c.email_verified);
    assert_eq!(c.created_at, NOW);
    assert_eq!(s.find("google", "g-1").await.unwrap(), Some(c.clone()));

    let mut second = record("google", "g-1");
    second.email = Some("b@example.com".into());
    second.email_verified = false;
    second.name = None;
    second.last_resolved_at = Some(NOW + 60);
    second.created_at = NOW + 60;
    let u = updated(s.upsert(second, LinkMode::Keep).await.unwrap());
    assert_eq!(u.id, first_id, "the id of the first row is kept");
    assert_eq!(u.created_at, NOW, "created_at is kept");
    assert_eq!(u.email.as_deref(), Some("b@example.com"));
    assert!(!u.email_verified);
    assert_eq!(u.name, None);
    assert_eq!(u.last_resolved_at, Some(NOW + 60));
    assert_eq!(u.user_id.as_deref(), Some("7"), "Keep keeps the link");
    assert_eq!(s.find("google", "g-1").await.unwrap(), Some(u));
}

pub async fn suite_conflicting_link_is_forbidden_and_changes_nothing(
    s: &dyn ExternalIdentityStore,
) {
    let a = created(
        s.upsert(record("github", "g-9"), link("user", "A"))
            .await
            .unwrap(),
    );
    let before = s.find("github", "g-9").await.unwrap().unwrap();
    assert_eq!(a, before);
    let mut hostile = record("github", "g-9");
    hostile.email = Some("attacker@example.com".into());
    hostile.name = Some("Mallory".into());
    hostile.set_stored_provider_tokens(Some(json!({"access_token": "evil"})));
    for (t, i) in [
        ("user", "B"),
        ("company", "A"),
        ("user", "a"),
        ("user", "A "),
    ] {
        let outcome = s.upsert(hostile.clone(), link(t, i)).await.unwrap();
        assert!(
            matches!(outcome, UpsertOutcome::ForbiddenAlreadyLinked),
            "{t}/{i}: {outcome:?}"
        );
        assert_eq!(s.find("github", "g-9").await.unwrap().unwrap(), before);
    }
    // the same subject may re-store; Keep may too
    updated(
        s.upsert(record("github", "g-9"), link("user", "A"))
            .await
            .unwrap(),
    );
    updated(
        s.upsert(record("github", "g-9"), LinkMode::Keep)
            .await
            .unwrap(),
    );
}

pub async fn suite_unlink_then_link_to_another_user(s: &dyn ExternalIdentityStore) {
    created(
        s.upsert(record("apple", "a-1"), link("user", "A"))
            .await
            .unwrap(),
    );
    assert!(!s.unlink("apple", "missing").await.unwrap());
    assert!(s.unlink("apple", "a-1").await.unwrap());
    let r = s.find("apple", "a-1").await.unwrap().unwrap();
    assert_eq!((r.user_type, r.user_id), (None, None));
    assert_eq!(
        r.email.as_deref(),
        Some("a@example.com"),
        "only the link is cleared"
    );
    let again = updated(
        s.upsert(record("apple", "a-1"), link("user", "B"))
            .await
            .unwrap(),
    );
    assert_eq!(again.user_id.as_deref(), Some("B"));
}

/// Provider and subject compare exactly: case, trailing space, accents (MySQL's default
/// collations would merge them).
pub async fn suite_exact_comparison(s: &dyn ExternalIdentityStore) {
    let subjects = ["Abc", "abc", "abç", "ABC", "a\u{0301}bc", "a b"];
    for subject in subjects {
        created(
            s.upsert(record("exact", subject), link("user", subject))
                .await
                .unwrap(),
        );
    }
    for subject in subjects {
        let found = s.find("exact", subject).await.unwrap().unwrap();
        assert_eq!(found.provider_user_id, subject);
        assert_eq!(found.user_id.as_deref(), Some(subject));
    }
    assert!(s.find("exact", "aBc").await.unwrap().is_none());
    assert!(s.find("exact", "abc ").await.unwrap().is_none());
    // user ids compare exactly too
    let outcome = s
        .upsert(record("exact", "Abc"), link("user", "abc"))
        .await
        .unwrap();
    assert!(matches!(outcome, UpsertOutcome::ForbiddenAlreadyLinked));
    // and unlink is exact
    assert!(!s.unlink("exact", "aBc").await.unwrap());
    assert!(
        s.find("exact", "Abc")
            .await
            .unwrap()
            .unwrap()
            .user_id
            .is_some()
    );
}

pub async fn suite_hostile_subjects_are_only_data(s: &dyn ExternalIdentityStore) {
    let long = "x".repeat(191);
    for subject in [
        "' OR 1=1 --",
        "a'; DROP TABLE sp_jwt_external_identities; --",
        "日本語\u{1F600}",
        long.as_str(),
        "%",
        "_",
    ] {
        created(
            s.upsert(record("sqli", subject), LinkMode::Keep)
                .await
                .unwrap(),
        );
        let found = s.find("sqli", subject).await.unwrap().unwrap();
        assert_eq!(found.provider_user_id, subject);
    }
    assert!(s.find("sqli", "' OR '1'='1").await.unwrap().is_none());
    assert!(
        s.find("sqli", "x").await.unwrap().is_none(),
        "no LIKE matching"
    );
    assert!(s.find("sqli", "").await.unwrap().is_none());
}

/// The stored token form round-trips verbatim and is not part of Debug or serde.
pub async fn suite_stored_tokens_roundtrip_and_stay_hidden(s: &dyn ExternalIdentityStore) {
    let mut r = record("tok", "t-1");
    let stored = json!({"enc": "CIPHERTEXT-PLACEHOLDER"});
    r.set_stored_provider_tokens(Some(stored.clone()));
    created(s.upsert(r, LinkMode::Keep).await.unwrap());
    let found = s.find("tok", "t-1").await.unwrap().unwrap();
    assert_eq!(found.stored_provider_tokens(), Some(&stored));
    assert!(!format!("{found:?}").contains("CIPHERTEXT-PLACEHOLDER"));
    assert!(
        !serde_json::to_string(&found)
            .unwrap()
            .contains("CIPHERTEXT-PLACEHOLDER")
    );
    // an update with no tokens clears them
    let mut again = record("tok", "t-1");
    again.set_stored_provider_tokens(None);
    let u = updated(s.upsert(again, LinkMode::Keep).await.unwrap());
    assert_eq!(u.stored_provider_tokens(), None);
}

/// 50 concurrent upserts of one pair: exactly one `Created`, one row (all calls see its id).
pub async fn suite_fifty_concurrent_upserts_make_one_row(s: Arc<dyn ExternalIdentityStore>) {
    let mut handles = Vec::new();
    for _ in 0..50 {
        let s = s.clone();
        handles.push(spawn(async move {
            s.upsert(record("race", "same"), link("user", "U")).await
        }));
    }
    let mut created_ids = Vec::new();
    let mut updated_n = 0;
    for h in handles {
        match h.await.unwrap().unwrap() {
            UpsertOutcome::Created(r) => created_ids.push(r.id),
            UpsertOutcome::Updated(_) => updated_n += 1,
            UpsertOutcome::ForbiddenAlreadyLinked => panic!("same subject must not be forbidden"),
        }
    }
    assert_eq!(created_ids.len(), 1, "exactly one insert");
    assert_eq!(updated_n, 49);
    let found = s.find("race", "same").await.unwrap().unwrap();
    assert_eq!(found.id, created_ids[0]);
}

/// 50 different users race for one pair: one wins, the rest are forbidden, the link is the
/// winner's.
pub async fn suite_fifty_competing_users_one_wins(s: Arc<dyn ExternalIdentityStore>) {
    let mut handles = Vec::new();
    for n in 0..50 {
        let s = s.clone();
        handles.push(spawn(async move {
            let user = n.to_string();
            (
                user.clone(),
                s.upsert(record("takeover", "same"), link("user", &user))
                    .await,
            )
        }));
    }
    let mut winners = Vec::new();
    let mut forbidden = 0;
    for h in handles {
        let (user, outcome) = h.await.unwrap();
        match outcome.unwrap() {
            UpsertOutcome::Created(_) => winners.push(user),
            UpsertOutcome::Updated(_) => panic!("a different user must never update a link"),
            UpsertOutcome::ForbiddenAlreadyLinked => forbidden += 1,
        }
    }
    assert_eq!(winners.len(), 1, "exactly one user links the identity");
    assert_eq!(forbidden, 49);
    let found = s.find("takeover", "same").await.unwrap().unwrap();
    assert_eq!(found.user_id.as_deref(), Some(winners[0].as_str()));
}

/// Keys and fields the stores themselves refuse (a host may call a store directly).
pub async fn suite_stores_refuse_invalid_keys_and_oversized_fields(s: &dyn ExternalIdentityStore) {
    let invalid = |r: SpJwtResult<UpsertOutcome>, field: &'static str| {
        assert_eq!(
            r.unwrap_err(),
            SpJwtError::InvalidInput { field },
            "{field}"
        );
    };
    invalid(
        s.upsert(record("Bad Provider", "x"), LinkMode::Keep).await,
        "provider",
    );
    invalid(s.upsert(record("", "x"), LinkMode::Keep).await, "provider");
    invalid(
        s.upsert(record("p", ""), LinkMode::Keep).await,
        "provider_user_id",
    );
    invalid(
        s.upsert(record("p", "a\0b"), LinkMode::Keep).await,
        "provider_user_id",
    );
    invalid(
        s.upsert(record("p", &"x".repeat(192)), LinkMode::Keep)
            .await,
        "provider_user_id",
    );
    let mut r = record("p", "ok-fields");
    r.name = Some("a\0".into());
    invalid(s.upsert(r, LinkMode::Keep).await, "name");
    let mut r = record("p", "ok-fields");
    r.raw_profile = map(json!({"k": "x".repeat(20_000)}));
    invalid(s.upsert(r, LinkMode::Keep).await, "raw_profile");
    let mut r = record("p", "ok-fields");
    r.set_stored_provider_tokens(Some(json!({"enc": "x".repeat(80_000)})));
    invalid(s.upsert(r, LinkMode::Keep).await, "provider_tokens");
    invalid(
        s.upsert(record("p", "ok-fields"), link("us\0er", "1"))
            .await,
        "subject",
    );
    invalid(
        s.upsert(record("p", "ok-fields"), link("user", &"1".repeat(65)))
            .await,
        "subject",
    );
    assert!(
        s.find("p", "ok-fields").await.unwrap().is_none(),
        "nothing was written"
    );
    // lookups of keys that cannot exist are a miss, never a database error
    assert!(s.find("Bad Provider", "x").await.unwrap().is_none());
    assert!(s.find("p", "a\0b").await.unwrap().is_none());
    assert!(!s.unlink("p", "a\0b").await.unwrap());
    assert!(!s.unlink("Bad Provider", "x").await.unwrap());
}

/// Every scenario above, in order (a store that passes this is a conforming store).
pub async fn run_store_suite(s: Arc<dyn ExternalIdentityStore>) {
    suite_create_update_and_keep_link(&*s).await;
    suite_conflicting_link_is_forbidden_and_changes_nothing(&*s).await;
    suite_unlink_then_link_to_another_user(&*s).await;
    suite_exact_comparison(&*s).await;
    suite_hostile_subjects_are_only_data(&*s).await;
    suite_stored_tokens_roundtrip_and_stay_hidden(&*s).await;
    suite_stores_refuse_invalid_keys_and_oversized_fields(&*s).await;
    suite_fifty_concurrent_upserts_make_one_row(s.clone()).await;
    suite_fifty_competing_users_one_wins(s.clone()).await;
}
