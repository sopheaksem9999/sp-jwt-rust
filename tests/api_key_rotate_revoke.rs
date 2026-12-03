//! SPAPI-45 Task 5: rotate and revoke (with owner-scoped variants).

mod api_key_common;

use std::sync::Arc;

use api_key_common::*;
use serde_json::json;
use sp_jwt_rust::modules::api_keys::{ApiKeyStore, ParsedKey};
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

const UNAUTH: SpJwtError = SpJwtError::Unauthenticated;
const BAD_KEY: SpJwtError = SpJwtError::InvalidInput { field: "api_key" };

fn full_ctx(owner: &str) -> sp_jwt_rust::modules::api_keys::ApiKeyContext {
    let mut c = ctx(owner);
    c.name = "Nightly sync".into();
    c.scopes = vec!["a".into(), "b".into()];
    c.claims = claims(&[("tenant_id", json!(7))]);
    c.allowed_ips = Some(vec!["203.0.113.0/24".into()]);
    c.created_by_type = Some("user".into());
    c.created_by_id = Some("admin-1".into());
    c.expires_at = Some(NOW + 30 * DAY);
    c
}

#[tokio::test]
async fn rotate_revokes_old_returns_new_plaintext_once_and_old_key_stops_validating_while_new_works()
 {
    let rig = Rig::new();
    let svc = rig.service();
    let old = svc.create_api_key(full_ctx("42")).await.unwrap();
    let new = svc.rotate_api_key(old.api_key.id).await.unwrap();
    assert_ne!(old.api_key.id, new.api_key.id);
    assert_ne!(old.api_key.public_id, new.api_key.public_id);
    assert_ne!(old.plaintext_key.expose(), new.plaintext_key.expose());
    let wire = ParsedKey::parse(new.plaintext_key.expose()).expect("same wire format");
    assert_eq!(wire.public_id, new.api_key.public_id);
    // the old one is revoked, the new one works from an allowed address
    assert_eq!(
        svc.validate_api_key(old.plaintext_key.expose(), ip("203.0.113.5"))
            .await
            .err(),
        Some(UNAUTH)
    );
    assert!(
        svc.validate_api_key(new.plaintext_key.expose(), ip("203.0.113.5"))
            .await
            .is_ok()
    );
    let old_row = rig.store.find(old.api_key.id).await.unwrap().unwrap();
    assert_eq!(old_row.revoked_at, Some(NOW));
    // only the hash of the new secret is stored
    let new_row = rig.store.find(new.api_key.id).await.unwrap().unwrap();
    let secret = new
        .plaintext_key
        .expose()
        .split_once('.')
        .unwrap()
        .1
        .to_owned();
    assert_eq!(new_row.secret_hash, rig.hasher.hash(&secret).hash);
    assert!(!format!("{new:?}{new_row:?}").contains(&secret));
}

#[tokio::test]
async fn rotate_copies_scopes_claims_allowed_ips_name_creator_and_keeps_old_expiry() {
    let rig = Rig::new();
    let svc = rig.service();
    let old = svc.create_api_key(full_ctx("42")).await.unwrap();
    rig.clock.advance(5 * DAY);
    let new = svc.rotate_api_key(old.api_key.id).await.unwrap().api_key;
    let before = old.api_key;
    assert_eq!(new.owner_type, before.owner_type);
    assert_eq!(new.owner_id, before.owner_id);
    assert_eq!(new.name, before.name);
    assert_eq!(new.scopes, before.scopes);
    assert_eq!(new.claims, before.claims);
    assert_eq!(new.allowed_ips, before.allowed_ips);
    assert_eq!(new.created_by_type, before.created_by_type);
    assert_eq!(new.created_by_id, before.created_by_id);
    assert_eq!(
        new.expires_at, before.expires_at,
        "the lifetime is not renewed"
    );
    assert_eq!(new.expires_at, Some(NOW + 30 * DAY));
    assert_eq!(new.created_at, NOW + 5 * DAY);
    assert_eq!((new.revoked_at, new.last_used_at), (None, None));
}

#[tokio::test]
async fn rotate_cannot_extend_lifetime_or_change_scopes_by_construction() {
    let mut rig = Rig::new();
    let svc = rig.service();
    // the signature takes an id only: scopes, claims and expiry cannot be chosen; and a key whose
    // lifetime now exceeds a lowered cap cannot be rotated at all
    let old = svc.create_api_key(full_ctx("42")).await.unwrap();
    rig.cfg.max_ttl_days = 10;
    let strict = rig.service();
    let rows_before = rig.store.len();
    assert_eq!(
        strict.rotate_api_key(old.api_key.id).await.err(),
        Some(SpJwtError::InvalidInput {
            field: "expires_at"
        })
    );
    assert_eq!(rig.store.len(), rows_before);
    assert!(
        rig.store
            .find(old.api_key.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );

    // an immortal key (created when never-expire was allowed) rotates into a bounded one
    let mut lax = Rig::new();
    lax.cfg.allow_never_expires = true;
    let immortal = lax.service().create_api_key(ctx("1")).await.unwrap();
    assert_eq!(immortal.api_key.expires_at, None);
    lax.cfg.allow_never_expires = false;
    let rotated = lax
        .service()
        .rotate_api_key(immortal.api_key.id)
        .await
        .unwrap();
    assert_eq!(rotated.api_key.expires_at, Some(NOW + 365 * DAY));
}

#[tokio::test]
async fn rotate_of_revoked_or_expired_key_is_invalid_input_and_creates_nothing() {
    let rig = Rig::new();
    let svc = rig.service();
    let revoked = svc.create_api_key(ctx("42")).await.unwrap();
    svc.revoke_api_key(revoked.api_key.id).await.unwrap();
    let expiring = svc
        .create_api_key({
            let mut c = ctx("42");
            c.expires_at = Some(NOW + 100);
            c
        })
        .await
        .unwrap();
    rig.clock.advance(100); // exactly at expiry: expired
    let rows = rig.store.len();
    rig.events.clear();
    for id in [
        revoked.api_key.id,
        expiring.api_key.id,
        uuid::Uuid::new_v4(),
    ] {
        assert_eq!(svc.rotate_api_key(id).await.err(), Some(BAD_KEY));
    }
    assert_eq!(rig.store.len(), rows);
    assert!(rig.events.events().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn twenty_concurrent_rotations_create_exactly_one_new_key() {
    let rig = Rig::new();
    let svc = Arc::new(rig.service());
    let old = svc.create_api_key(ctx("42")).await.unwrap();
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let svc = svc.clone();
            let id = old.api_key.id;
            tokio::spawn(async move { svc.rotate_api_key(id).await })
        })
        .collect();
    let mut ok = 0;
    for t in tasks {
        match t.await.unwrap() {
            Ok(_) => ok += 1,
            Err(e) => assert_eq!(e, BAD_KEY),
        }
    }
    assert_eq!(ok, 1);
    assert_eq!(rig.store.len(), 2, "the old key and exactly one successor");
    let rotated = rig
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::ApiKeyRotated { .. }))
        .count();
    assert_eq!(rotated, 1);
}

#[tokio::test]
async fn rotate_owned_with_wrong_owner_is_invalid_input_and_changes_nothing() {
    let rig = Rig::new();
    let svc = rig.service();
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    let rows = rig.store.len();
    for (kind, id) in [
        ("tenant", "43"),
        ("company", "42"),
        ("", ""),
        ("tenant", "4"),
    ] {
        assert_eq!(
            svc.rotate_api_key_owned(kind, id, key.api_key.id)
                .await
                .err(),
            Some(BAD_KEY)
        );
    }
    // unknown id and a foreign key are the same error
    assert_eq!(
        svc.rotate_api_key_owned("tenant", "42", uuid::Uuid::new_v4())
            .await
            .err(),
        Some(BAD_KEY)
    );
    assert_eq!(rig.store.len(), rows);
    assert!(
        rig.store
            .find(key.api_key.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at
            .is_none()
    );
    let new = svc
        .rotate_api_key_owned("tenant", "42", key.api_key.id)
        .await
        .unwrap();
    assert_eq!(new.api_key.owner_id, "42");
}

#[tokio::test]
async fn store_level_owner_predicate_holds_even_if_the_service_check_is_bypassed() {
    // the ownership predicate is part of the store statement, not only a service pre-check
    let rig = Rig::new();
    let svc = rig.service();
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    assert!(
        !rig.store
            .revoke(key.api_key.id, Some(("tenant", "43")), NOW)
            .await
            .unwrap()
    );
    assert!(
        !rig.store
            .revoke(key.api_key.id, Some(("company", "42")), NOW)
            .await
            .unwrap()
    );
    let row = rig.store.find(key.api_key.id).await.unwrap().unwrap();
    let mut forged = row.clone();
    forged.id = uuid::Uuid::new_v4();
    forged.public_id = "forgedforgedforg0".into();
    assert_eq!(
        rig.store
            .rotate(key.api_key.id, Some(("tenant", "43")), NOW, forged.clone())
            .await
            .unwrap(),
        sp_jwt_rust::modules::api_keys::ApiKeyRotateOutcome::Unavailable
    );
    assert_eq!(rig.store.len(), 1);
    assert!(
        rig.store
            .revoke(key.api_key.id, Some(("tenant", "42")), NOW)
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn revoke_is_idempotent_and_emits_event_each_effective_call_only() {
    let rig = Rig::new();
    let svc = rig.service();
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    rig.events.clear();
    svc.revoke_api_key(key.api_key.id).await.unwrap();
    rig.clock.advance(50);
    svc.revoke_api_key(key.api_key.id).await.unwrap();
    svc.revoke_api_key(uuid::Uuid::new_v4()).await.unwrap();
    assert_eq!(
        rig.events.events(),
        [SpJwtEvent::ApiKeyRevoked {
            api_key_id: key.api_key.id
        }]
    );
    // the first revocation time is kept
    assert_eq!(
        rig.store
            .find(key.api_key.id)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        Some(NOW)
    );
}

#[tokio::test]
async fn revoke_owned_returns_false_for_other_owner_and_true_for_owner() {
    let rig = Rig::new();
    let svc = rig.service();
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    rig.events.clear();
    assert!(
        !svc.revoke_api_key_owned("tenant", "43", key.api_key.id)
            .await
            .unwrap()
    );
    assert!(
        !svc.revoke_api_key_owned("company", "42", key.api_key.id)
            .await
            .unwrap()
    );
    assert!(
        !svc.revoke_api_key_owned("tenant", "42", uuid::Uuid::new_v4())
            .await
            .unwrap()
    );
    assert!(rig.events.events().is_empty());
    assert!(
        svc.validate_api_key(key.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    assert!(
        svc.revoke_api_key_owned("tenant", "42", key.api_key.id)
            .await
            .unwrap()
    );
    assert!(
        !svc.revoke_api_key_owned("tenant", "42", key.api_key.id)
            .await
            .unwrap(),
        "already revoked"
    );
    assert_eq!(
        svc.validate_api_key(key.plaintext_key.expose(), None)
            .await
            .err(),
        Some(UNAUTH)
    );
}

#[tokio::test]
async fn revoke_for_owner_affects_only_that_owner_and_returns_count() {
    let rig = Rig::new();
    let svc = rig.service();
    let a1 = svc.create_api_key(ctx("42")).await.unwrap();
    let a2 = svc.create_api_key(ctx("42")).await.unwrap();
    let other = svc.create_api_key(ctx("43")).await.unwrap();
    let mut company = ctx("42");
    company.owner_type = "company".into();
    let company = svc.create_api_key(company).await.unwrap();
    svc.revoke_api_key(a2.api_key.id).await.unwrap();
    assert_eq!(
        svc.revoke_api_keys_for_owner("tenant", "42").await.unwrap(),
        1,
        "only live keys count"
    );
    assert_eq!(
        svc.revoke_api_keys_for_owner("tenant", "42").await.unwrap(),
        0
    );
    assert!(
        svc.validate_api_key(a1.plaintext_key.expose(), None)
            .await
            .is_err()
    );
    assert!(
        svc.validate_api_key(other.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    assert!(
        svc.validate_api_key(company.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn revoked_key_fails_validation_immediately() {
    let rig = Rig::new();
    let svc = rig.service();
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    assert!(
        svc.validate_api_key(key.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    svc.revoke_api_key(key.api_key.id).await.unwrap();
    assert_eq!(
        svc.validate_api_key(key.plaintext_key.expose(), None)
            .await
            .err(),
        Some(UNAUTH)
    );
}

#[tokio::test]
async fn rotated_event_carries_old_and_new_ids_only() {
    let rig = Rig::new();
    let svc = rig.service();
    let old = svc.create_api_key(full_ctx("42")).await.unwrap();
    rig.events.clear();
    let new = svc.rotate_api_key(old.api_key.id).await.unwrap();
    assert_eq!(
        rig.events.events(),
        [
            SpJwtEvent::ApiKeyRevoked {
                api_key_id: old.api_key.id
            },
            SpJwtEvent::ApiKeyCreated {
                api_key_id: new.api_key.id,
                owner_type: "tenant".into(),
                owner_id: "42".into()
            },
            SpJwtEvent::ApiKeyRotated {
                old_api_key_id: old.api_key.id,
                api_key_id: new.api_key.id
            },
        ]
    );
    let text = events_text(&rig.events);
    for forbidden in [
        new.plaintext_key.expose(),
        old.plaintext_key.expose(),
        "Nightly sync",
        "203.0.113",
        "admin-1",
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

#[tokio::test]
async fn rotate_retries_a_duplicate_public_id_three_attempts_in_all_and_changes_nothing_on_failure()
{
    use std::sync::atomic::Ordering;
    let rig = Rig::new();
    let spy = SpyStore::new(rig.store.clone());
    let svc = rig.service_over(spy.clone());
    let old = svc.create_api_key(ctx("42")).await.unwrap();
    spy.duplicates.store(2, Ordering::SeqCst);
    let new = svc.rotate_api_key(old.api_key.id).await.unwrap();
    assert_eq!(spy.rotates.load(Ordering::SeqCst), 3);
    assert!(
        svc.validate_api_key(new.plaintext_key.expose(), None)
            .await
            .is_ok()
    );

    spy.duplicates.store(3, Ordering::SeqCst);
    let rows = rig.store.len();
    assert!(matches!(
        svc.rotate_api_key(new.api_key.id).await,
        Err(SpJwtError::Store(_))
    ));
    assert_eq!(rig.store.len(), rows);
    assert!(
        svc.validate_api_key(new.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
}
