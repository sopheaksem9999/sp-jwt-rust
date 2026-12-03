//! SPAPI-40 Task 4: `rotate_refresh_token`, single-flight rotation and reuse detection.

mod common;

use std::sync::Arc;

use common::{CountingStore, NOW, Rig, rig, rig_over, rig_with};
use serde_json::{Map, json};
use sp_jwt_rust::testing::{TestSubject, test_config};
use sp_jwt_rust::token::{JwtCodec, TokenPair};
use sp_jwt_rust::{
    BoxFuture, ConfigSigningKeyRepository, FixedClock, JwtSubject, ReuseDetection, Secret,
    SpAlgorithm, SpHashKeyItemConfig, SpJwtError, SpJwtEvent, SpJwtResult, SubjectResolver,
    TokenContext, TokenStore,
};
use uuid::Uuid;

fn ctx() -> TokenContext {
    TokenContext::new().unwrap()
}

async fn issue_for(r: &Rig, user: &str, session: Option<Uuid>) -> TokenPair {
    let mut c = ctx().with_scopes(vec!["orders:read".into()]);
    if let Some(s) = session {
        c = c.with_session_id(s);
    }
    r.service
        .issue_token_pair(&TestSubject::new(user), c)
        .await
        .unwrap()
}

async fn issue(r: &Rig) -> TokenPair {
    issue_for(r, "1", None).await
}

fn rotated(r: &Rig, token: &str) -> impl std::future::Future<Output = SpJwtResult<TokenPair>> {
    let service = r.service.clone();
    let token = token.to_owned();
    async move { service.rotate_refresh_token(&token, None).await }
}

fn count_events(r: &Rig, pred: impl Fn(&SpJwtEvent) -> bool) -> usize {
    r.events.events().iter().filter(|e| pred(e)).count()
}

fn flip_last_hex(token: &str) -> String {
    let mut chars: Vec<char> = token.chars().collect();
    let last = chars.len() - 1;
    chars[last] = if chars[last] == '0' { '1' } else { '0' };
    chars.into_iter().collect()
}

async fn refresh_row(r: &Rig, id: Uuid) -> sp_jwt_rust::RefreshTokenRecord {
    r.store.find_refresh(id).await.unwrap().unwrap()
}

async fn access_row(r: &Rig, id: Uuid) -> sp_jwt_rust::AccessTokenRecord {
    r.store.find_access(id).await.unwrap().unwrap()
}

#[tokio::test]
async fn rotate_returns_new_pair_and_old_refresh_is_revoked_and_linked() {
    let r = rig();
    let old = issue(&r).await;
    r.clock.advance(30);
    let new = rotated(&r, old.refresh_token.expose()).await.unwrap();
    assert_ne!(new.refresh_id, old.refresh_id);
    assert_ne!(new.access_id, old.access_id);
    assert_ne!(new.refresh_token.expose(), old.refresh_token.expose());
    let old_row = refresh_row(&r, old.refresh_id).await;
    assert_eq!(old_row.revoked_at, Some(NOW + 30));
    assert_eq!(old_row.replaced_by_id, Some(new.refresh_id));
    assert_eq!(
        access_row(&r, old.access_id).await.revoked_at,
        Some(NOW + 30)
    );
    // the new pair is live
    assert!(
        r.service
            .validate_access_token(new.access_token.expose())
            .await
            .is_ok()
    );
    assert_eq!(new.refresh_expires_at, NOW + 30 + 60 * 86_400);
    // exactly one TokenRefreshed, naming the old row, after the new TokenIssued
    let events = r.events.events();
    assert_eq!(events.len(), 3);
    assert!(matches!(events[0], SpJwtEvent::TokenIssued { .. }));
    assert!(
        matches!(&events[1], SpJwtEvent::TokenIssued { refresh_token_id, .. } if *refresh_token_id == new.refresh_id)
    );
    assert!(
        matches!(&events[2], SpJwtEvent::TokenRefreshed { previous_refresh_token_id, refresh_token_id, session_id, .. }
        if *previous_refresh_token_id == old.refresh_id && *refresh_token_id == new.refresh_id && *session_id == old.session_id)
    );
}

#[tokio::test]
async fn scopes_and_custom_claims_survive_rotation() {
    let r = rig();
    let mut subject = TestSubject::new("1");
    subject.claims = Map::from_iter([("plan".to_owned(), json!("pro"))]);
    let old = r
        .service
        .issue_token_pair(
            &subject,
            ctx()
                .with_scopes(vec!["a".into(), "b".into()])
                .with_claim("tenant_id", json!(9))
                .unwrap()
                .with_subject("tenant", "9")
                .with_audience("api")
                .with_device("dev-1", Some("Phone")),
        )
        .await
        .unwrap();
    let new = rotated(&r, old.refresh_token.expose()).await.unwrap();
    let (a, b) = (
        access_row(&r, old.access_id).await,
        access_row(&r, new.access_id).await,
    );
    assert_eq!(a.scopes, b.scopes);
    assert_eq!(a.claims, b.claims);
    assert_eq!(b.claims.get("tenant_id"), Some(&json!(9)));
    assert_eq!(b.claims.get("plan"), Some(&json!("pro")));
    assert_eq!(
        (
            &a.subject_type,
            &a.subject_id,
            &a.audience,
            &a.device_id,
            &a.device_name
        ),
        (
            &b.subject_type,
            &b.subject_id,
            &b.audience,
            &b.device_id,
            &b.device_name
        )
    );
    assert_eq!(b.subject_type.as_deref(), Some("tenant"));
    assert_eq!(b.audience.as_deref(), Some("api"));
    assert_eq!(b.device_id.as_deref(), Some("dev-1"));
    assert_eq!(refresh_row(&r, new.refresh_id).await.scopes, ["a", "b"]);
    // and in the signed token
    let cfg = test_config(SpAlgorithm::Rs256);
    let codec = JwtCodec::new(
        Arc::new(ConfigSigningKeyRepository::new(&cfg).unwrap()),
        &cfg,
        Arc::new(FixedClock::new(NOW)),
    );
    let claims = codec.verify(new.access_token.expose()).unwrap();
    assert_eq!(claims.scopes, ["a", "b"]);
    assert_eq!(claims.custom.get("tenant_id"), Some(&json!(9)));
    assert_eq!(claims.subject.unwrap().id, "9");
}

#[tokio::test]
async fn session_id_is_stable_across_rotations() {
    let r = rig();
    let mut pair = issue(&r).await;
    let session = pair.session_id;
    for _ in 0..3 {
        pair = rotated(&r, pair.refresh_token.expose()).await.unwrap();
        assert_eq!(pair.session_id, session);
        assert_eq!(access_row(&r, pair.access_id).await.session_id, session);
    }
}

#[tokio::test]
async fn replay_of_rotated_token_with_correct_secret_revokes_session_and_emits_reuse_event() {
    let r = rig();
    let s1 = Uuid::from_u128(1);
    let s2 = Uuid::from_u128(2);
    let old = issue_for(&r, "1", Some(s1)).await;
    let other_session = issue_for(&r, "1", Some(s2)).await;
    let winner = rotated(&r, old.refresh_token.expose()).await.unwrap();
    r.events.clear();

    // the replay of the rotated token (right secret) is refused and burns the session
    assert_eq!(
        rotated(&r, old.refresh_token.expose()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert!(
        refresh_row(&r, winner.refresh_id)
            .await
            .revoked_at
            .is_some()
    );
    assert!(access_row(&r, winner.access_id).await.revoked_at.is_some());
    assert_eq!(
        r.service
            .validate_access_token(winner.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
    assert_eq!(
        rotated(&r, winner.refresh_token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    let reuse: Vec<_> = r
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::RefreshTokenReuseDetected { .. }))
        .collect();
    assert!(
        matches!(&reuse[0], SpJwtEvent::RefreshTokenReuseDetected { refresh_token_id, session_id, subject_id, .. }
        if *refresh_token_id == old.refresh_id && *session_id == s1 && subject_id == "1")
    );
    assert_eq!(
        count_events(
            &r,
            |e| matches!(e, SpJwtEvent::SessionRevoked { session_id } if *session_id == s1)
        ),
        2 // the replay and the follow-up replay of the winner's token each apply the policy
    );
    // the other session of the same user is untouched under revoke_session
    assert!(
        r.service
            .validate_access_token(other_session.access_token.expose())
            .await
            .is_ok()
    );
    assert!(
        rotated(&r, other_session.refresh_token.expose())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn replay_with_wrong_secret_does_not_revoke_or_emit() {
    let r = rig();
    let old = issue(&r).await;
    let winner = rotated(&r, old.refresh_token.expose()).await.unwrap();
    r.events.clear();
    let revokes_before = r.store.count("revoke_session") + r.store.count("revoke_subject");

    // someone who knows only the (public) token id replays it with a guessed secret
    let guessed = flip_last_hex(old.refresh_token.expose());
    assert_eq!(
        rotated(&r, &guessed).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    let id_only = format!("{}.{}", old.refresh_id, "0".repeat(64));
    assert_eq!(
        rotated(&r, &id_only).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );

    assert!(r.events.events().is_empty(), "no event for a wrong secret");
    assert_eq!(
        r.store.count("revoke_session") + r.store.count("revoke_subject"),
        revokes_before
    );
    assert!(
        refresh_row(&r, winner.refresh_id)
            .await
            .revoked_at
            .is_none()
    );
    assert!(
        r.service
            .validate_access_token(winner.access_token.expose())
            .await
            .is_ok()
    );
    // control: the right secret does trigger it
    assert!(rotated(&r, old.refresh_token.expose()).await.is_err());
    assert!(
        refresh_row(&r, winner.refresh_id)
            .await
            .revoked_at
            .is_some()
    );
}

async fn revoke_user_scenario(policy: ReuseDetection) {
    let r = rig_with(|c| c.reuse_detection = policy);
    let a1 = issue_for(&r, "1", Some(Uuid::from_u128(1))).await;
    let a2 = issue_for(&r, "1", Some(Uuid::from_u128(2))).await;
    let b1 = issue_for(&r, "2", Some(Uuid::from_u128(3))).await;
    rotated(&r, a1.refresh_token.expose()).await.unwrap();
    assert!(rotated(&r, a1.refresh_token.expose()).await.is_err());
    // every session of user 1 is gone, user 2 is untouched
    for pair in [&a1, &a2] {
        assert!(
            r.service
                .validate_access_token(pair.access_token.expose())
                .await
                .is_err()
        );
        assert!(refresh_row(&r, pair.refresh_id).await.revoked_at.is_some());
    }
    assert!(
        r.service
            .validate_access_token(b1.access_token.expose())
            .await
            .is_ok()
    );
    assert!(rotated(&r, b1.refresh_token.expose()).await.is_ok());
}

#[tokio::test]
async fn revoke_user_policy_revokes_every_session_of_subject_but_not_other_subjects() {
    revoke_user_scenario(ReuseDetection::RevokeUser).await;
}

#[tokio::test]
async fn revoke_all_alias_equals_revoke_user() {
    assert_eq!(
        ReuseDetection::parse_strict("revoke_all"),
        Some(ReuseDetection::RevokeUser)
    );
    assert_eq!(
        "revoke_all".parse::<ReuseDetection>(),
        Ok(ReuseDetection::RevokeUser)
    );
    revoke_user_scenario(ReuseDetection::parse_strict("revoke_all").unwrap()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fifty_concurrent_rotations_one_winner_rest_unauthenticated_and_session_revoked() {
    let r = rig();
    let old = issue(&r).await;
    let barrier = Arc::new(tokio::sync::Barrier::new(50));
    let mut tasks = Vec::new();
    for _ in 0..50 {
        let service = r.service.clone();
        let token = old.refresh_token.expose().to_owned();
        let barrier = barrier.clone();
        tasks.push(tokio::spawn(async move {
            barrier.wait().await;
            service.rotate_refresh_token(&token, None).await
        }));
    }
    let mut winners = Vec::new();
    let mut losers = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(pair) => winners.push(pair),
            Err(e) => {
                assert_eq!(e, SpJwtError::Unauthenticated);
                losers += 1;
            }
        }
    }
    assert_eq!((winners.len(), losers), (1, 49));
    let winner = &winners[0];
    // exactly one TokenRefreshed, one new pair beyond the original
    assert_eq!(
        count_events(&r, |e| matches!(e, SpJwtEvent::TokenRefreshed { .. })),
        1
    );
    assert_eq!(
        count_events(&r, |e| matches!(e, SpJwtEvent::TokenIssued { .. })),
        2
    );
    assert_eq!(
        refresh_row(&r, old.refresh_id).await.replaced_by_id,
        Some(winner.refresh_id)
    );
    // the policy fired for every loser (revoke_session): the winner's new pair is revoked too
    assert_eq!(
        count_events(&r, |e| matches!(
            e,
            SpJwtEvent::RefreshTokenReuseDetected { .. }
        )),
        49
    );
    assert!(
        refresh_row(&r, winner.refresh_id)
            .await
            .revoked_at
            .is_some()
    );
    assert_eq!(
        r.service
            .validate_access_token(winner.access_token.expose())
            .await,
        Err(SpJwtError::Unauthenticated)
    );
}

#[tokio::test]
async fn expired_refresh_unauthenticated_without_reuse_event() {
    let r = rig();
    let old = issue(&r).await;
    r.clock.set(NOW + 60 * 86_400); // exactly at expiry: still usable (PHP `isPast`)
    assert!(rotated(&r, old.refresh_token.expose()).await.is_ok());
    let fresh = issue(&r).await;
    r.events.clear();
    r.clock.set(fresh.refresh_expires_at + 1);
    assert_eq!(
        rotated(&r, fresh.refresh_token.expose()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert!(r.events.events().is_empty());
    assert!(refresh_row(&r, fresh.refresh_id).await.revoked_at.is_none());
    assert_eq!(r.store.count("rotate"), 1);
}

#[tokio::test]
async fn deleted_subject_unauthenticated() {
    let r = rig();
    let old = issue(&r).await;
    r.resolver.remove("user", "1");
    r.events.clear();
    assert_eq!(
        rotated(&r, old.refresh_token.expose()).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // nothing was consumed: the row is intact and no event fired
    assert!(refresh_row(&r, old.refresh_id).await.revoked_at.is_none());
    assert!(r.events.events().is_empty());
    assert_eq!(r.store.count("rotate"), 0);
    // restoring the subject makes the same token work (proves the refusal was the subject)
    r.resolver.add(TestSubject::new("1"));
    assert!(rotated(&r, old.refresh_token.expose()).await.is_ok());
}

struct WrongIdResolver;

impl SubjectResolver for WrongIdResolver {
    fn find<'a>(
        &'a self,
        _t: &'a str,
        _id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async {
            Ok(Some(
                Arc::new(TestSubject::new("999")) as Arc<dyn JwtSubject>
            ))
        })
    }
}

#[tokio::test]
async fn resolver_missing_or_returning_another_subject_is_refused_without_consuming_the_token() {
    let r = rig();
    let old = issue(&r).await;
    let mismatched = Arc::new(
        sp_jwt_rust::testing::token_service_with(
            &r.cfg,
            r.clock.clone(),
            r.store.clone(),
            r.events.clone(),
        )
        .with_resolver(Arc::new(WrongIdResolver)),
    );
    assert_eq!(
        mismatched
            .rotate_refresh_token(old.refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    let unconfigured = sp_jwt_rust::testing::token_service_with(
        &r.cfg,
        r.clock.clone(),
        r.store.clone(),
        r.events.clone(),
    );
    assert!(matches!(
        unconfigured
            .rotate_refresh_token(old.refresh_token.expose(), None)
            .await,
        Err(SpJwtError::Config(_))
    ));
    assert!(refresh_row(&r, old.refresh_id).await.revoked_at.is_none());
}

#[tokio::test]
async fn malformed_refresh_strings_never_reach_the_store() {
    let r = rig();
    let pair = issue(&r).await;
    let good = pair.refresh_token.expose().to_owned();
    let (id, secret) = good.split_once('.').unwrap();
    let baseline = r.store.total();
    let bad: Vec<String> = vec![
        "a".repeat(1024 * 1024),
        format!("{id}.{}", "a".repeat(1024 * 1024)),
        String::new(),
        ".".into(),
        id.to_owned(),
        format!("{id}{secret}"),
        format!("{id}.{secret}.{secret}"),
        format!("{id}.{secret}."),
        format!("{id}.{}", &secret[..63]),
        format!("{id}.{secret}0"),
        format!("not-a-uuid-not-a-uuid-not-a-uuid-xxxx.{secret}"),
        format!("{}.{secret}", id.to_uppercase().replace('-', "_")),
        format!(
            "{id}.{}",
            secret
                .to_uppercase()
                .replace(|c: char| c.is_ascii_digit(), "A")
        ),
        format!("{id}.{}", "g".repeat(64)),
        format!("{id}.{}\0", &secret[..63]),
        format!("\0{id}.{secret}"),
        format!("{id}.{}", "é".repeat(32)),
        format!("{}.{secret}", "é".repeat(18)),
        format!("{id}.{}", "\u{1F600}".repeat(16)),
        format!(" {id}.{secret}"),
        format!("{id}.{secret} "),
        format!("{id}:{secret}"),
    ];
    for token in &bad {
        assert_eq!(
            rotated(&r, token).await.unwrap_err(),
            SpJwtError::Unauthenticated,
            "{:?}",
            token.chars().take(20).collect::<String>()
        );
    }
    assert_eq!(
        r.store.total(),
        baseline,
        "a malformed token reached the store"
    );
    assert!(r.events.events().len() == 1);
    // control: the well-formed token reaches the store and rotates
    assert!(rotated(&r, &good).await.is_ok());
    assert!(r.store.total() > baseline);
}

#[tokio::test]
async fn tampered_secret_one_bit_flipped_unauthenticated() {
    let r = rig();
    let old = issue(&r).await;
    let tampered = flip_last_hex(old.refresh_token.expose());
    assert_ne!(tampered, old.refresh_token.expose());
    assert_eq!(
        rotated(&r, &tampered).await.unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // not consumed, no reuse
    assert!(refresh_row(&r, old.refresh_id).await.revoked_at.is_none());
    assert_eq!(
        count_events(&r, |e| matches!(
            e,
            SpJwtEvent::RefreshTokenReuseDetected { .. }
        )),
        0
    );
    assert!(rotated(&r, old.refresh_token.expose()).await.is_ok());
}

fn hash_cfg(active: &str, items: &[(&str, &str, &str)]) -> sp_jwt_rust::SpJwtConfig {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.hash_keys.active_id = active.to_owned();
    cfg.hash_keys.items = items
        .iter()
        .map(|(id, state, key)| {
            (
                (*id).to_owned(),
                SpHashKeyItemConfig {
                    state: (*state).to_owned(),
                    key: Some(Secret::new(*key)),
                },
            )
        })
        .collect();
    cfg
}

#[tokio::test]
async fn hash_key_rotation_old_token_verifies_until_old_key_removed() {
    const OLD: &str = "old-hash-key-0123456789abcdef0123456789abcdef";
    const NEW: &str = "new-hash-key-0123456789abcdef0123456789abcdef";
    let store = Arc::new(CountingStore::default());
    let before = rig_over(hash_cfg("old", &[("old", "active", OLD)]), store.clone());
    before.resolver.add(TestSubject::new("1"));
    let minted = issue(&before).await;
    assert_eq!(
        refresh_row(&before, minted.refresh_id)
            .await
            .hash_key_id
            .as_deref(),
        Some("old")
    );

    // active switches to `new`, `old` stays as a legacy key: the token verifies and the
    // rotated pair is hashed with the new key
    let after = rig_over(
        hash_cfg("new", &[("old", "legacy", OLD), ("new", "active", NEW)]),
        store.clone(),
    );
    let next = rotated(&after, minted.refresh_token.expose())
        .await
        .unwrap();
    assert_eq!(
        refresh_row(&after, next.refresh_id)
            .await
            .hash_key_id
            .as_deref(),
        Some("new")
    );

    // a token minted under `old`, with `old` removed: refused, not consumed, no event
    let minted2 = issue(&before).await;
    let removed = rig_over(hash_cfg("new", &[("new", "active", NEW)]), store.clone());
    assert_eq!(
        rotated(&removed, minted2.refresh_token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // ... or compromised
    let compromised = rig_over(
        hash_cfg(
            "new",
            &[("old", "compromised", OLD), ("new", "active", NEW)],
        ),
        store.clone(),
    );
    assert_eq!(
        rotated(&compromised, minted2.refresh_token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert!(
        refresh_row(&after, minted2.refresh_id)
            .await
            .revoked_at
            .is_none()
    );
    assert!(compromised.events.events().is_empty() && removed.events.events().is_empty());
    // control: with `old` legacy again the same token works
    assert!(
        rotated(&after, minted2.refresh_token.expose())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn context_override_replaces_scopes_but_cannot_set_reserved_claims() {
    let r = rig();
    let old = issue(&r).await;
    let mut ov = ctx()
        .with_scopes(vec!["x".into()])
        .with_claim("k", json!(1))
        .unwrap();
    ov.session_id = Some(Uuid::from_u128(999)); // ignored: the session is the row's
    let new = r
        .service
        .rotate_refresh_token(old.refresh_token.expose(), Some(ov))
        .await
        .unwrap();
    let row = access_row(&r, new.access_id).await;
    assert_eq!(row.scopes, ["x"]);
    assert_eq!(row.claims.get("k"), Some(&json!(1)));
    assert_eq!(new.session_id, old.session_id);

    // reserved claims set through the public field are refused before anything is consumed
    for reserved in [
        "exp", "sub", "sid", "scopes", "jti", "iss", "aud", "iat", "nbf", "subject",
    ] {
        let mut bad = ctx();
        bad.claims.insert(reserved.to_owned(), json!("evil"));
        let err = r
            .service
            .rotate_refresh_token(new.refresh_token.expose(), Some(bad))
            .await
            .unwrap_err();
        assert_eq!(
            err,
            SpJwtError::InvalidInput { field: "claims" },
            "{reserved}"
        );
    }
    assert!(refresh_row(&r, new.refresh_id).await.revoked_at.is_none());
    assert_eq!(r.store.count("rotate"), 1);
    assert!(rotated(&r, new.refresh_token.expose()).await.is_ok());
}

#[tokio::test]
async fn unknown_id_costs_one_dummy_hmac_and_a_known_id_does_not() {
    let r = rig();
    let old = issue(&r).await;
    assert_eq!(r.service.dummy_verify_count(), 0);
    let unknown = format!("{}.{}", Uuid::new_v4(), "a".repeat(64));
    assert!(rotated(&r, &unknown).await.is_err());
    assert_eq!(r.service.dummy_verify_count(), 1);
    // malformed input is refused before the HMAC stage entirely
    assert!(rotated(&r, "garbage").await.is_err());
    assert_eq!(r.service.dummy_verify_count(), 1);
    // a known row verifies for real (no dummy)
    assert!(rotated(&r, old.refresh_token.expose()).await.is_ok());
    assert_eq!(r.service.dummy_verify_count(), 1);
}

struct BlockUser(&'static str);

impl sp_jwt_rust::TokenContextValidator for BlockUser {
    fn validate<'a>(
        &'a self,
        subject: &'a dyn JwtSubject,
        _ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        let blocked = subject.jwt_subject_id() == self.0;
        Box::pin(async move {
            if blocked {
                Err(SpJwtError::Forbidden)
            } else {
                Ok(())
            }
        })
    }
}

#[tokio::test]
async fn validator_blocking_refresh_leaves_old_token_unconsumed_and_ok_path_still_rotates() {
    let r = rig();
    let blocked = issue_for(&r, "1", None).await;
    let fine = issue_for(&r, "2", None).await;
    let service = sp_jwt_rust::testing::token_service_with(
        &r.cfg,
        r.clock.clone(),
        r.store.clone(),
        r.events.clone(),
    )
    .with_resolver(r.resolver.clone())
    .with_validators(vec![Arc::new(BlockUser("1"))]);
    r.events.clear();
    assert_eq!(
        service
            .rotate_refresh_token(blocked.refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert!(
        refresh_row(&r, blocked.refresh_id)
            .await
            .revoked_at
            .is_none()
    );
    assert_eq!(r.store.count("rotate"), 0);
    assert!(r.events.events().is_empty());
    // another subject passes the same validator and rotates
    assert!(
        service
            .rotate_refresh_token(fine.refresh_token.expose(), None)
            .await
            .is_ok()
    );
    // the unblocked (validator-free) service still accepts the first token: it was not burned
    assert!(rotated(&r, blocked.refresh_token.expose()).await.is_ok());
}
