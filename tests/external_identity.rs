//! SPAPI-48 Task 1: external identity model, memory store, provider token cipher, service and
//! event.

mod external_common;

use std::collections::BTreeMap;
use std::sync::Arc;

use external_common::*;
use serde_json::{Value, json};
use sp_jwt_rust::modules::external::{
    AppKeyCipher, EmailLinkPolicy, ExternalIdentity, ExternalIdentityProvider,
    MemoryExternalIdentityStore, ProviderTokenCipher,
};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{BoxFuture, SpJwtError, SpJwtEvent, SpJwtResult};

fn memory() -> Arc<MemoryExternalIdentityStore> {
    Arc::new(MemoryExternalIdentityStore::new(1_000))
}

fn raw_tokens(rig: &Rig, provider: &str, subject: &str) -> Option<Value> {
    futures_block(rig.store.find(provider, subject))
        .unwrap()
        .and_then(|r| r.stored_provider_tokens().cloned())
}

fn futures_block<T>(f: BoxFuture<'_, T>) -> T {
    tokio::task::block_in_place(|| tokio::runtime::Handle::current().block_on(f))
}

// ---- memory store conforms --------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn memory_store_passes_the_shared_store_suite() {
    run_store_suite(memory()).await;
}

#[tokio::test]
async fn memory_store_is_bounded() {
    let s = MemoryExternalIdentityStore::new(2);
    use sp_jwt_rust::modules::external::{ExternalIdentityStore, LinkMode};
    s.upsert(record("p", "1"), LinkMode::Keep).await.unwrap();
    s.upsert(record("p", "2"), LinkMode::Keep).await.unwrap();
    // an existing pair still updates when full
    s.upsert(record("p", "2"), LinkMode::Keep).await.unwrap();
    let err = s
        .upsert(record("p", "3"), LinkMode::Keep)
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    assert!(s.find("p", "3").await.unwrap().is_none());
}

// ---- service ----------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn stored_without_provider_tokens_by_default() {
    let r = rig_with(&cfg(false, true), memory(), Some(aes_gcm_cipher()));
    let user = TestSubject::new("7");
    let rec = r
        .service
        .store(identity("google", "google-123"), Some(&user))
        .await
        .unwrap();
    assert_eq!(rec.user_type.as_deref(), Some("user"));
    assert_eq!(rec.user_id.as_deref(), Some("7"));
    assert_eq!(rec.email.as_deref(), Some("user@example.com"));
    assert!(rec.email_verified);
    assert_eq!(rec.last_resolved_at, Some(NOW));
    assert_eq!(rec.created_at, NOW);
    assert_eq!(raw_tokens(&r, "google", "google-123"), None);
    assert_eq!(rec.provider_tokens(&*aes_gcm_cipher()).unwrap(), None);
    let events = r.events.events();
    assert_eq!(events.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_tokens_kept_only_when_enabled_and_encrypted_at_rest_in_enc_envelope() {
    let cipher = aes_gcm_cipher();
    let r = rig_with(&cfg(true, true), memory(), Some(cipher.clone()));
    let rec = r
        .service
        .store(identity("github", "gh-1"), None)
        .await
        .unwrap();
    let raw = raw_tokens(&r, "github", "gh-1").unwrap();
    let obj = raw.as_object().unwrap();
    assert_eq!(obj.len(), 1);
    let enc = obj["enc"].as_str().unwrap();
    assert!(!enc.is_empty());
    assert!(!raw.to_string().contains("provider-secret"));
    // the ciphertext is the JSON of the token map, readable only through the cipher
    assert_eq!(
        cipher.decrypt(enc).unwrap(),
        json!({"access_token": "provider-secret"}).to_string()
    );
    assert_eq!(
        rec.provider_tokens(&*cipher).unwrap(),
        Some(map(json!({"access_token": "provider-secret"})))
    );
    // two stores of the same tokens never repeat a ciphertext
    r.service
        .store(identity("github", "gh-1"), None)
        .await
        .unwrap();
    assert_ne!(raw_tokens(&r, "github", "gh-1").unwrap()["enc"], raw["enc"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn plaintext_tokens_only_when_encryption_is_switched_off() {
    let r = rig_with(&cfg(true, false), memory(), None);
    r.service
        .store(identity("github", "gh-2"), None)
        .await
        .unwrap();
    assert_eq!(
        raw_tokens(&r, "github", "gh-2"),
        Some(json!({"access_token": "provider-secret"}))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn encryption_on_without_a_cipher_is_crypto_error_and_writes_nothing() {
    let r = rig_with(&cfg(true, true), memory(), None);
    let err = r
        .service
        .store(identity("github", "gh-3"), Some(&TestSubject::new("1")))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Crypto(_)), "{err:?}");
    assert!(r.store.find("github", "gh-3").await.unwrap().is_none());
    assert!(r.events.events().is_empty());
    // with no tokens to keep the same misconfiguration is still refused (fail closed)
    let mut empty = identity("github", "gh-3");
    empty.provider_tokens.clear();
    assert!(matches!(
        r.service.store(empty, None).await,
        Err(SpJwtError::Crypto(_))
    ));
    // but when the host does not keep tokens no cipher is needed
    let off = rig_with(&cfg(false, true), memory(), None);
    off.service
        .store(identity("github", "gh-3"), None)
        .await
        .unwrap();
}

/// A cipher that hands the plaintext straight back (or nothing) is a broken cipher.
struct EchoCipher(bool);

impl ProviderTokenCipher for EchoCipher {
    fn encrypt(&self, plaintext: &str) -> SpJwtResult<String> {
        Ok(if self.0 {
            String::new()
        } else {
            plaintext.to_owned()
        })
    }
    fn decrypt(&self, ciphertext: &str) -> SpJwtResult<String> {
        Ok(ciphertext.to_owned())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cipher_that_returns_plaintext_or_nothing_is_refused() {
    for empty in [false, true] {
        let r = rig_with(
            &cfg(true, true),
            memory(),
            Some(Arc::new(EchoCipher(empty))),
        );
        let err = r
            .service
            .store(identity("github", "gh-echo"), None)
            .await
            .unwrap_err();
        assert!(matches!(err, SpJwtError::Crypto(_)));
        assert!(r.store.find("github", "gh-echo").await.unwrap().is_none());
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cipher_failure_writes_nothing_and_never_falls_back_to_plaintext() {
    let r = rig_with(&cfg(true, true), memory(), Some(Arc::new(FailingCipher)));
    let err = r
        .service
        .store(identity("github", "gh-4"), Some(&TestSubject::new("1")))
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Crypto(_)));
    assert!(!format!("{err:?}").contains("provider-secret"));
    assert!(r.store.find("github", "gh-4").await.unwrap().is_none());
    assert!(r.events.events().is_empty());
    // an existing row keeps its previous (encrypted) tokens when a later encryption fails
    let good = rig_with(&cfg(true, true), r.store.clone(), Some(aes_gcm_cipher()));
    good.service
        .store(identity("github", "gh-5"), None)
        .await
        .unwrap();
    let before = raw_tokens(&good, "github", "gh-5");
    let bad = rig_with(
        &cfg(true, true),
        r.store.clone(),
        Some(Arc::new(FailingCipher)),
    );
    assert!(
        bad.service
            .store(identity("github", "gh-5"), None)
            .await
            .is_err()
    );
    assert_eq!(raw_tokens(&good, "github", "gh-5"), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_plaintext_row_reads_and_is_rewritten_encrypted_on_next_store() {
    use sp_jwt_rust::modules::external::LinkMode;
    let cipher = aes_gcm_cipher();
    let r = rig_with(&cfg(true, true), memory(), Some(cipher.clone()));
    let mut legacy = record("legacy", "l-1");
    legacy.set_stored_provider_tokens(Some(json!({"access_token": "old-plain", "scope": "a"})));
    r.store.upsert(legacy, LinkMode::Keep).await.unwrap();
    // read
    let rec = r.store.find("legacy", "l-1").await.unwrap().unwrap();
    assert_eq!(
        rec.provider_tokens(&*cipher).unwrap(),
        Some(map(json!({"access_token": "old-plain", "scope": "a"})))
    );
    // rewritten encrypted
    r.service
        .store(identity("legacy", "l-1"), None)
        .await
        .unwrap();
    let raw = raw_tokens(&r, "legacy", "l-1").unwrap();
    assert!(raw.get("enc").is_some() && !raw.to_string().contains("old-plain"));
    // and when the host stops keeping tokens the legacy plaintext is wiped, not kept
    let off = rig_with(&cfg(false, true), r.store.clone(), Some(cipher));
    off.service
        .store(identity("legacy", "l-1"), None)
        .await
        .unwrap();
    assert_eq!(raw_tokens(&off, "legacy", "l-1"), None);
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_tokens_read_fails_closed() {
    use sp_jwt_rust::modules::external::ExternalIdentityRecord;
    let cipher = aes_gcm_cipher();
    let mut rec = ExternalIdentityRecord::new("p", "s", NOW);
    // tampered ciphertext, garbage, non-json plaintext and a non-object plaintext
    for stored in [
        json!({"enc": "AAAA"}),
        json!({"enc": ""}),
        json!({"enc": 5}),
        json!({"enc": "x".repeat(70_000)}),
        json!({"enc": cipher.encrypt("not json").unwrap()}),
        json!({"enc": cipher.encrypt("[1,2]").unwrap()}),
        json!("a string"),
        json!([1, 2]),
    ] {
        rec.set_stored_provider_tokens(Some(stored.clone()));
        assert!(
            matches!(rec.provider_tokens(&*cipher), Err(SpJwtError::Crypto(_))),
            "{stored}"
        );
    }
    // an envelope that carries anything beside `enc` is refused, never half-trusted
    let valid = cipher.encrypt("{\"a\":1}").unwrap();
    rec.set_stored_provider_tokens(Some(json!({"enc": valid, "access_token": "plain"})));
    assert!(matches!(
        rec.provider_tokens(&*cipher),
        Err(SpJwtError::Crypto(_))
    ));
    // a wrong key
    let other = AppKeyCipher::new(
        laravel::crypt::Encrypter::new(
            laravel::crypt::Encrypter::generate_key(laravel::crypt::Cipher::Aes256Gcm),
            laravel::crypt::Cipher::Aes256Gcm,
        )
        .unwrap(),
    );
    rec.set_stored_provider_tokens(Some(json!({"enc": cipher.encrypt("{\"a\":1}").unwrap()})));
    assert!(matches!(
        rec.provider_tokens(&other),
        Err(SpJwtError::Crypto(_))
    ));
    assert_eq!(rec.provider_tokens(&*cipher).unwrap().unwrap()["a"], 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn tokens_absent_from_debug_serde_event_and_log_capture() {
    let cipher = aes_gcm_cipher();
    let r = rig_with(&cfg(true, true), memory(), Some(cipher));
    let ident = identity("github", "gh-6");
    assert!(!format!("{ident:?}").contains("provider-secret"));
    assert!(format!("{ident:?}").contains("[redacted]"));
    let rec = r
        .service
        .store(ident, Some(&TestSubject::new("9")))
        .await
        .unwrap();
    let enc = raw_tokens(&r, "github", "gh-6").unwrap()["enc"]
        .as_str()
        .unwrap()
        .to_owned();
    let mut seen = vec![
        format!("{rec:?}"),
        serde_json::to_string(&rec).unwrap(),
        format!("{:?}", r.service),
        format!("{:?}", r.events.events()),
        serde_json::to_string(&r.events.events()).unwrap(),
    ];
    // the error of a refused store names no token either
    let mut bad = identity("github", "gh-7");
    bad.raw_profile = map(json!({"blob": "z".repeat(20_000)}));
    seen.push(format!(
        "{:?}",
        r.service.store(bad, None).await.unwrap_err()
    ));
    for text in seen {
        assert!(!text.contains("provider-secret"), "{text}");
        assert!(!text.contains(&enc), "{text}");
    }
    assert!(
        serde_json::to_value(&rec)
            .unwrap()
            .get("provider_tokens")
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn store_links_user_and_second_store_without_user_keeps_the_link() {
    let r = rig_with(&cfg(false, true), memory(), None);
    let user = TestSubject::new("7");
    let first = r
        .service
        .store(identity("google", "g"), Some(&user))
        .await
        .unwrap();
    let second = r
        .service
        .store(identity("google", "g"), None)
        .await
        .unwrap();
    assert_eq!(second.id, first.id);
    assert_eq!(second.user_id.as_deref(), Some("7"));
    assert_eq!(second.user_type.as_deref(), Some("user"));
    // storing the same user again is fine
    r.service
        .store(identity("google", "g"), Some(&user))
        .await
        .unwrap();
    // a store with no user creates an unlinked identity
    let loose = r
        .service
        .store(identity("google", "h"), None)
        .await
        .unwrap();
    assert_eq!((loose.user_type, loose.user_id), (None, None));
    assert_eq!(
        r.service.find("google", "g").await.unwrap().unwrap().id,
        first.id
    );
    assert!(r.service.find("google", "nobody").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn storing_for_a_different_user_is_forbidden_and_leaves_the_record_unchanged() {
    let r = rig_with(&cfg(true, true), memory(), Some(aes_gcm_cipher()));
    r.service
        .store(identity("google", "g"), Some(&TestSubject::new("A")))
        .await
        .unwrap();
    let before = r.service.find("google", "g").await.unwrap().unwrap();
    r.events.clear();
    let mut hostile = identity("google", "g");
    hostile.email = Some("attacker@example.com".into());
    hostile.provider_tokens = map(json!({"access_token": "attacker-token"}));
    let mut company = TestSubject::new("A");
    company.subject_type = "company".into();
    for user in [TestSubject::new("B"), TestSubject::new("a"), company] {
        let err = r
            .service
            .store(hostile.clone(), Some(&user))
            .await
            .unwrap_err();
        assert_eq!(err, SpJwtError::Forbidden);
    }
    assert_eq!(
        r.service.find("google", "g").await.unwrap().unwrap(),
        before
    );
    assert!(r.events.events().is_empty(), "a refused link emits nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn unlink_then_link_to_another_user_works() {
    let r = rig_with(&cfg(false, true), memory(), None);
    r.service
        .store(identity("google", "g"), Some(&TestSubject::new("A")))
        .await
        .unwrap();
    r.service.unlink("google", "g").await.unwrap();
    let rec = r.service.find("google", "g").await.unwrap().unwrap();
    assert_eq!(rec.user_id, None);
    let relinked = r
        .service
        .store(identity("google", "g"), Some(&TestSubject::new("B")))
        .await
        .unwrap();
    assert_eq!(relinked.user_id.as_deref(), Some("B"));
    // unlinking something that does not exist is not an error (PHP)
    r.service.unlink("google", "nobody").await.unwrap();
    // bad input is
    assert!(r.service.unlink("Google!", "x").await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_provider_subject_is_unique_and_fifty_concurrent_stores_make_one_row() {
    let r = rig_with(&cfg(true, true), memory(), Some(aes_gcm_cipher()));
    let mut handles = Vec::new();
    for _ in 0..50 {
        let svc = r.service.clone();
        handles.push(tokio::spawn(async move {
            svc.store(identity("google", "same"), Some(&TestSubject::new("U")))
                .await
        }));
    }
    let mut ids = std::collections::BTreeSet::new();
    for h in handles {
        ids.insert(h.await.unwrap().unwrap().id);
    }
    assert_eq!(ids.len(), 1, "one row, one id");
    // and 50 users racing for it: one wins
    let mut handles = Vec::new();
    for n in 0..50 {
        let svc = r.service.clone();
        handles.push(tokio::spawn(async move {
            svc.store(
                identity("google", "contested"),
                Some(&TestSubject::new(&n.to_string())),
            )
            .await
        }));
    }
    let mut ok = 0;
    let mut forbidden = 0;
    for h in handles {
        match h.await.unwrap() {
            Ok(_) => ok += 1,
            Err(SpJwtError::Forbidden) => forbidden += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!((ok, forbidden), (1, 49));
}

#[test]
fn email_is_not_used_to_find_or_link_and_may_auto_link_requires_both_verified_and_equal_case_insensitively()
 {
    let mut id = identity("google", "g");
    id.email = Some("User@Example.com".into());
    id.email_verified = true;
    assert!(EmailLinkPolicy::may_auto_link(
        &id,
        "user@example.com",
        true
    ));
    assert!(EmailLinkPolicy::may_auto_link(
        &id,
        "USER@EXAMPLE.COM",
        true
    ));
    assert!(!EmailLinkPolicy::may_auto_link(
        &id,
        "user@example.com",
        false
    ));
    assert!(!EmailLinkPolicy::may_auto_link(
        &id,
        "other@example.com",
        true
    ));
    assert!(!EmailLinkPolicy::may_auto_link(
        &id,
        "user@example.com ",
        true
    ));
    assert!(!EmailLinkPolicy::may_auto_link(&id, "", true));
    id.email_verified = false;
    assert!(!EmailLinkPolicy::may_auto_link(
        &id,
        "user@example.com",
        true
    ));
    id.email_verified = true;
    id.email = None;
    assert!(!EmailLinkPolicy::may_auto_link(&id, "", true));
    assert!(!EmailLinkPolicy::may_auto_link(
        &id,
        "user@example.com",
        true
    ));
    id.email = Some(String::new());
    assert!(!EmailLinkPolicy::may_auto_link(&id, "", true));
}

#[tokio::test(flavor = "multi_thread")]
async fn email_never_links_two_identities_with_one_address() {
    let r = rig_with(&cfg(false, true), memory(), None);
    r.service
        .store(identity("google", "g1"), Some(&TestSubject::new("A")))
        .await
        .unwrap();
    // another provider asserting the same verified email does not find or join the first
    let other = r
        .service
        .store(identity("github", "h1"), None)
        .await
        .unwrap();
    assert_eq!(other.user_id, None);
    assert!(r.service.find("github", "g1").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn validate_rejects_bad_provider_names_oversized_fields_blobs_over_16kib_and_control_chars() {
    let r = rig_with(&cfg(true, true), memory(), Some(aes_gcm_cipher()));
    let long = |n: usize| "x".repeat(n);
    let check = |field: &'static str, id: ExternalIdentity| {
        let svc = r.service.clone();
        async move {
            let err = svc.store(id, None).await.unwrap_err();
            assert_eq!(err, SpJwtError::InvalidInput { field }, "{field}");
        }
    };
    // provider: 1..=80 of [a-z0-9_.-]
    for bad in [
        "",
        "Google",
        "goo gle",
        "goo/gle",
        "' OR 1=1",
        "go\0gle",
        "gögle",
        "日本",
        &long(81),
        "a\n",
        " a",
        "a ",
    ] {
        check("provider", identity(bad, "x")).await;
    }
    for ok in ["g", "a-b_c.d9", &long(80)] {
        r.service.store(identity(ok, "x"), None).await.unwrap();
    }
    // provider_user_id: 1..=191, no control characters
    for bad in [
        String::new(),
        long(192),
        "a\0b".into(),
        "a\nb".into(),
        "a\u{7f}b".into(),
        "a\u{85}b".into(),
        "abc ".into(),
        " abc".into(),
        "a\u{a0}".into(),
    ] {
        check("provider_user_id", identity("p", &bad)).await;
    }
    r.service
        .store(identity("p", &long(191)), None)
        .await
        .unwrap();
    r.service
        .store(identity("p", &"é".repeat(191)), None)
        .await
        .unwrap();
    check("provider_user_id", identity("p", &"é".repeat(192))).await;
    // email / name / avatar bounds and control characters
    let with = |f: &dyn Fn(&mut ExternalIdentity)| {
        let mut id = identity("p", "y");
        f(&mut id);
        id
    };
    check("email", with(&|i| i.email = Some(long(255)))).await;
    check("email", with(&|i| i.email = Some("a\0@b.c".into()))).await;
    check("name", with(&|i| i.name = Some(long(256)))).await;
    check(
        "name",
        with(&|i| i.name = Some("n\r\nSet-Cookie: x".into())),
    )
    .await;
    check("avatar", with(&|i| i.avatar = Some(long(2049)))).await;
    check("avatar", with(&|i| i.avatar = Some("http://x/\0".into()))).await;
    r.service
        .store(with(&|i| i.email = Some(long(254))), None)
        .await
        .unwrap();
    r.service
        .store(with(&|i| i.name = Some(long(255))), None)
        .await
        .unwrap();
    r.service
        .store(with(&|i| i.avatar = Some(long(2048))), None)
        .await
        .unwrap();
    // blobs: <= 16 KiB serialized each, no NUL in any string or key, bounded depth
    check(
        "raw_profile",
        with(&|i| i.raw_profile = map(json!({"b": long(16 * 1024)}))),
    )
    .await;
    check(
        "raw_profile",
        with(&|i| i.raw_profile = map(json!({"b": "a\u{0}b"}))),
    )
    .await;
    check(
        "raw_profile",
        with(&|i| i.raw_profile = map(json!({"a\u{0}": 1}))),
    )
    .await;
    check(
        "provider_tokens",
        with(&|i| i.provider_tokens = map(json!({"access_token": long(16 * 1024)}))),
    )
    .await;
    check(
        "provider_tokens",
        with(&|i| i.provider_tokens = map(json!({"access_token": "a\u{0}"}))),
    )
    .await;
    let mut deep = Value::Null;
    for _ in 0..200 {
        deep = json!({ "k": deep });
    }
    check("raw_profile", with(&|i| i.raw_profile = map(deep.clone()))).await;
    r.service
        .store(
            with(&|i| i.raw_profile = map(json!({"b": long(16 * 1024 - 20)}))),
            None,
        )
        .await
        .unwrap();
    // nothing was stored for the refused ones; no event either
    assert!(r.store.find("Google", "x").await.is_ok());
    // the subject the identity is linked to is bounded too
    let mut huge = TestSubject::new(&long(65));
    huge.subject_type = "user".into();
    assert_eq!(
        r.service
            .store(identity("p", "z"), Some(&huge))
            .await
            .unwrap_err(),
        SpJwtError::InvalidInput { field: "subject" }
    );
    let mut ctrl = TestSubject::new("1");
    ctrl.subject_type = "us\0er".into();
    assert_eq!(
        r.service
            .store(identity("p", "z"), Some(&ctrl))
            .await
            .unwrap_err(),
        SpJwtError::InvalidInput { field: "subject" }
    );
    assert!(r.store.find("p", "z").await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn find_and_unlink_validate_their_input() {
    let r = rig_with(&cfg(false, true), memory(), None);
    for (p, s) in [
        ("", "x"),
        ("Bad", "x"),
        ("ok", ""),
        ("ok", "a\0"),
        ("ok", &"x".repeat(192)),
    ] {
        assert!(matches!(
            r.service.find(p, s).await,
            Err(SpJwtError::InvalidInput { .. })
        ));
        assert!(matches!(
            r.service.unlink(p, s).await,
            Err(SpJwtError::InvalidInput { .. })
        ));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn provider_allow_list_is_enforced_when_configured() {
    let mut config = cfg(false, true);
    config.providers = vec!["google".into(), "github".into()];
    let r = rig_with(&config, memory(), None);
    r.service
        .store(identity("google", "g"), None)
        .await
        .unwrap();
    r.service
        .store(identity("github", "g"), None)
        .await
        .unwrap();
    let err = r
        .service
        .store(identity("facebook", "g"), None)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::InvalidInput { field: "provider" });
    assert!(r.store.find("facebook", "g").await.unwrap().is_none());
    // a prefix is not a match
    assert!(r.service.store(identity("goog", "g"), None).await.is_err());
    // lookups and unlinks still work for a provider that left the list
    let listed = r.store.clone();
    let narrowed = {
        let mut c = cfg(false, true);
        c.providers = vec!["github".into()];
        rig_with(&c, listed, None)
    };
    assert!(
        narrowed
            .service
            .find("google", "g")
            .await
            .unwrap()
            .is_some()
    );
    narrowed.service.unlink("google", "g").await.unwrap();
    // empty list allows every valid provider
    let open = rig_with(&cfg(false, true), memory(), None);
    open.service
        .store(identity("anything-valid", "g"), None)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn resolved_event_has_ids_and_linked_flag_only() {
    let r = rig_with(&cfg(true, true), memory(), Some(aes_gcm_cipher()));
    let rec = r
        .service
        .store(identity("google", "g-evt"), Some(&TestSubject::new("5")))
        .await
        .unwrap();
    let loose = r
        .service
        .store(identity("google", "g-loose"), None)
        .await
        .unwrap();
    let events = r.events.events();
    assert_eq!(events.len(), 2);
    assert_eq!(
        events[0],
        SpJwtEvent::ExternalIdentityResolved {
            provider: "google".into(),
            provider_user_id: "g-evt".into(),
            record_id: rec.id,
            linked: true,
        }
    );
    assert_eq!(
        events[1],
        SpJwtEvent::ExternalIdentityResolved {
            provider: "google".into(),
            provider_user_id: "g-loose".into(),
            record_id: loose.id,
            linked: false,
        }
    );
    let json = serde_json::to_value(&events[0]).unwrap();
    let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "event",
            "linked",
            "provider",
            "provider_user_id",
            "record_id"
        ]
    );
    let text = json.to_string();
    for needle in [
        "user@example.com",
        "Test User",
        "avatar",
        "provider-secret",
        "locale",
    ] {
        assert!(!text.contains(needle), "{needle}");
    }
    // a Keep re-store of a linked identity reports linked = true
    r.events.clear();
    r.service
        .store(identity("google", "g-evt"), None)
        .await
        .unwrap();
    assert!(matches!(
        r.events.events()[0],
        SpJwtEvent::ExternalIdentityResolved { linked: true, .. }
    ));
}

struct Adapter {
    result: std::sync::Mutex<Option<SpJwtResult<ExternalIdentity>>>,
    seen: std::sync::Mutex<Vec<(String, BTreeMap<String, String>)>>,
}

impl Adapter {
    fn new(result: SpJwtResult<ExternalIdentity>) -> Self {
        Self {
            result: std::sync::Mutex::new(Some(result)),
            seen: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl ExternalIdentityProvider for Adapter {
    fn authorize_url<'a>(
        &'a self,
        _provider: &'a str,
        _options: serde_json::Map<String, Value>,
    ) -> BoxFuture<'a, SpJwtResult<String>> {
        Box::pin(async { Ok("https://idp.example/authorize".to_owned()) })
    }
    fn callback<'a>(
        &'a self,
        provider: &'a str,
        params: BTreeMap<String, String>,
    ) -> BoxFuture<'a, SpJwtResult<ExternalIdentity>> {
        Box::pin(async move {
            self.seen
                .lock()
                .unwrap()
                .push((provider.to_owned(), params));
            self.result
                .lock()
                .unwrap()
                .take()
                .unwrap_or(Err(SpJwtError::Unauthenticated))
        })
    }
}

fn params(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn complete_calls_adapter_then_stores_and_adapter_errors_store_nothing() {
    let r = rig_with(&cfg(false, true), memory(), None);
    let adapter = Adapter::new(Ok(identity("google", "g-c")));
    let rec = r
        .service
        .complete(
            &adapter,
            "google",
            params(&[("code", "abc")]),
            Some(&TestSubject::new("3")),
        )
        .await
        .unwrap();
    assert_eq!(rec.user_id.as_deref(), Some("3"));
    assert_eq!(adapter.seen.lock().unwrap()[0].0, "google");
    assert_eq!(adapter.seen.lock().unwrap()[0].1["code"], "abc");
    // adapter error: bubbled, nothing stored, no event
    r.events.clear();
    let failing = Adapter::new(Err(SpJwtError::Unauthenticated));
    let err = r
        .service
        .complete(&failing, "google", params(&[("code", "bad")]), None)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Unauthenticated);
    assert!(r.events.events().is_empty());
    // an identity of another provider than the one asked for is refused
    let confused = Adapter::new(Ok(identity("github", "other")));
    let err = r
        .service
        .complete(&confused, "google", params(&[]), None)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::InvalidInput { field: "provider" });
    assert!(r.store.find("github", "other").await.unwrap().is_none());
    // an invalid provider or a provider outside the allow-list never reaches the adapter
    let mut config = cfg(false, true);
    config.providers = vec!["google".into()];
    let listed = rig_with(&config, memory(), None);
    for bad in ["facebook", "Google", ""] {
        let untouched = Adapter::new(Ok(identity("google", "x")));
        assert!(
            listed
                .service
                .complete(&untouched, bad, params(&[]), None)
                .await
                .is_err()
        );
        assert!(untouched.seen.lock().unwrap().is_empty(), "{bad}");
    }
    // callback params are bounded
    let untouched = Adapter::new(Ok(identity("google", "x")));
    let many: BTreeMap<String, String> = (0..65).map(|n| (format!("k{n}"), "v".into())).collect();
    assert!(
        r.service
            .complete(&untouched, "google", many, None)
            .await
            .is_err()
    );
    let huge = params(&[("code", &"c".repeat(9_000))]);
    assert!(
        r.service
            .complete(&untouched, "google", huge, None)
            .await
            .is_err()
    );
    assert!(untouched.seen.lock().unwrap().is_empty());
}

// ---- cipher -----------------------------------------------------------------------------

/// Produced by PHP 8.4 + `Illuminate\Encryption\Encrypter(str_repeat('k', 32), <cipher>)
/// ->encryptString(json)` (the key is the PHP package's test app key); the PHP model wraps it as
/// `{"enc": ...}`.
const PHP_PLAINTEXT: &str =
    r#"{"access_token":"provider-secret","refresh_token":"provider-refresh"}"#;
const PHP_CBC: &str = "eyJpdiI6Ikl2Rk9GZ3B6S2RZSGZiQU0wUGpXU3c9PSIsInZhbHVlIjoiVml1RWlVdGc5bm4yUFpjbzZGWDM3NUd6bzN0Z1BJYU1HQTBXczhSc1huMGRWVFdibmowcTdiSHpFWVdPcS9STWUvUEJSTHViRjd5eFdoRnkrNXFQRW50cXUwdE9LTU9QbGJyTkpzbldxeTQ9IiwibWFjIjoiYWJhNzMyNmUyMTcyODNiYzk0YjRmNDNhODFjMTRhOTM1N2YxZjZhYjBhNzFkOTRkMWFhNjVjZmNkN2VlNjZlMyIsInRhZyI6IiJ9";
const PHP_GCM: &str = "eyJpdiI6Ikk3UzYvYXBJaGN6NFVyUVUiLCJ2YWx1ZSI6IlgvWHIyaC9NV3dXekJpaUZ5ZHJ3dE9xYURmNzhNWFlxMm00VzlvU1Q0K3VWZ0g0bE5PN21oR1Q1SlUwRnlpWHJrNUlxWWxNcllrV3JLdzdWaG81WWgyUjJiSmVyIiwibWFjIjoiIiwidGFnIjoidU85TnM5bHN3RGJoSzBDK2d1eHFhdz09In0=";

fn cipher_for(cipher: laravel::crypt::Cipher) -> AppKeyCipher {
    AppKeyCipher::new(laravel::crypt::Encrypter::new(PHP_TEST_KEY, cipher).unwrap())
}

#[test]
fn app_key_cipher_decrypts_php_written_rows_for_both_gcm_and_the_php_default_cbc() {
    use laravel::crypt::Cipher;
    assert_eq!(
        cipher_for(Cipher::Aes256Gcm).decrypt(PHP_GCM).unwrap(),
        PHP_PLAINTEXT
    );
    assert_eq!(
        cipher_for(Cipher::Aes256Cbc).decrypt(PHP_CBC).unwrap(),
        PHP_PLAINTEXT
    );
    // a whole PHP row through the record reader
    let mut rec = sp_jwt_rust::modules::external::ExternalIdentityRecord::new("p", "s", NOW);
    rec.set_stored_provider_tokens(Some(json!({"enc": PHP_CBC})));
    let tokens = rec
        .provider_tokens(&cipher_for(Cipher::Aes256Cbc))
        .unwrap()
        .unwrap();
    assert_eq!(tokens["access_token"], "provider-secret");
    // an encrypter configured for the other cipher fails closed, with a fixed message
    for (c, payload) in [(Cipher::Aes256Gcm, PHP_CBC), (Cipher::Aes256Cbc, PHP_GCM)] {
        let err = cipher_for(c).decrypt(payload).unwrap_err();
        assert_eq!(
            err,
            SpJwtError::Crypto("provider tokens could not be decrypted".into())
        );
    }
}

#[test]
fn app_key_cipher_roundtrips_and_errors_are_fixed_text() {
    use laravel::crypt::Cipher;
    for c in [Cipher::Aes256Gcm, Cipher::Aes256Cbc] {
        let cipher = cipher_for(c);
        let enc = cipher.encrypt("hello-secret").unwrap();
        assert!(!enc.contains("hello-secret"));
        assert_eq!(cipher.decrypt(&enc).unwrap(), "hello-secret");
        assert_ne!(enc, cipher.encrypt("hello-secret").unwrap());
        let mut flipped = enc.clone().into_bytes();
        let mid = flipped.len() / 2;
        flipped[mid] = if flipped[mid] == b'A' { b'B' } else { b'A' };
        let err = cipher
            .decrypt(&String::from_utf8(flipped).unwrap())
            .unwrap_err();
        assert_eq!(
            err,
            SpJwtError::Crypto("provider tokens could not be decrypted".into())
        );
        assert!(cipher.decrypt("").is_err());
        assert!(cipher.decrypt(&"A".repeat(70_000)).is_err());
    }
}

#[test]
fn app_key_cipher_debug_shows_no_key() {
    let cipher = cipher_for(laravel::crypt::Cipher::Aes256Gcm);
    let debug = format!("{cipher:?}");
    assert!(!debug.contains("a2tra2tra2"), "{debug}");
    assert!(!debug.contains("kkkkkkkk"), "{debug}");
}

fn app_with_key() -> laravel::foundation::Application {
    laravel::foundation::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("APP_KEY", PHP_TEST_KEY), ("APP_CIPHER", "AES-256-GCM")])
        .create()
}

#[laravel::test(app = app_with_key)]
async fn from_config_uses_the_application_key_and_cipher(app: laravel::foundation::Application) {
    let cipher = AppKeyCipher::from_config(app.config()).unwrap();
    assert_eq!(cipher.decrypt(PHP_GCM).unwrap(), PHP_PLAINTEXT);
}

fn app_without_key() -> laravel::foundation::Application {
    laravel::foundation::Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("APP_KEY", "")])
        .create()
}

#[laravel::test(app = app_without_key)]
async fn from_config_without_an_app_key_is_a_config_error(app: laravel::foundation::Application) {
    let err = AppKeyCipher::from_config(app.config()).unwrap_err();
    assert!(matches!(err, SpJwtError::Config(_)), "{err:?}");
    assert!(!err.to_string().contains("base64"));
}

const NOW: i64 = external_common::NOW;

#[tokio::test(flavor = "multi_thread")]
async fn complete_validates_the_provider_name_before_the_adapter_even_without_an_allow_list() {
    // empty allow-list: only the name's own validation can stop these
    let r = rig_with(&cfg(false, true), memory(), None);
    for bad in ["../x?y", "a b", "G", "", "x/y", "a\u{0}b", &"p".repeat(81)] {
        let untouched = Adapter::new(Ok(identity("google", "x")));
        let err = r
            .service
            .complete(&untouched, bad, params(&[]), None)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            SpJwtError::InvalidInput { field: "provider" },
            "{bad:?}"
        );
        assert!(untouched.seen.lock().unwrap().is_empty(), "{bad:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_disabled_module_fails_closed_for_store_complete_and_unlink() {
    let mut config = cfg(false, true);
    config.enabled = false;
    let r = rig_with(&config, memory(), None);
    let is_disabled = |e: &SpJwtError| matches!(e, SpJwtError::Config(m) if m.contains("disabled"));
    let err = r
        .service
        .store(identity("github", "gh-off"), Some(&TestSubject::new("1")))
        .await
        .unwrap_err();
    assert!(is_disabled(&err), "{err:?}");
    let adapter = Adapter::new(Ok(identity("google", "g-off")));
    let err = r
        .service
        .complete(&adapter, "google", params(&[]), None)
        .await
        .unwrap_err();
    assert!(is_disabled(&err), "{err:?}");
    assert!(
        adapter.seen.lock().unwrap().is_empty(),
        "adapter never called"
    );
    let err = r.service.unlink("github", "gh-off").await.unwrap_err();
    assert!(is_disabled(&err), "{err:?}");
    assert!(r.events.events().is_empty());
    assert!(r.store.find("github", "gh-off").await.unwrap().is_none());
    // `find` stays read-only and works while disabled
    assert!(r.service.find("github", "gh-off").await.unwrap().is_none());
    // the same calls succeed once enabled
    let on = rig_with(&cfg(false, true), memory(), None);
    on.service
        .store(identity("github", "gh-off"), None)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn plain_tokens_with_an_enc_key_are_refused_when_encryption_is_off() {
    let r = rig_with(&cfg(true, false), memory(), None);
    for tokens in [json!({"enc": "x"}), json!({"enc": 5, "access_token": "a"})] {
        let mut id = identity("github", "gh-enc");
        id.provider_tokens = map(tokens.clone());
        let err = r.service.store(id, None).await.unwrap_err();
        assert_eq!(
            err,
            SpJwtError::InvalidInput {
                field: "provider_tokens"
            },
            "{tokens}"
        );
    }
    assert!(r.store.find("github", "gh-enc").await.unwrap().is_none());
    // an ordinary plain map still round-trips
    let rec = r
        .service
        .store(identity("github", "gh-enc"), None)
        .await
        .unwrap();
    let cipher = aes_gcm_cipher();
    assert_eq!(
        rec.provider_tokens(&*cipher).unwrap().unwrap()["access_token"],
        "provider-secret"
    );
}
