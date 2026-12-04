//! SPAPI-46 Task 5: proof-gated upgrade to a user, and the revoke cascade.

mod device_common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use device_common::*;
use sp_jwt_rust::modules::devices::{DeviceRegistration, DeviceStore};
use sp_jwt_rust::store::session::{SessionRow, SessionStore};
use sp_jwt_rust::testing::TestSubject;
use sp_jwt_rust::{
    AccessTokenAuthenticator, AccessTokenRecord, BoxFuture, IssuedRows, JwtPrincipal,
    MemoryTokenStore, RefreshTokenRecord, RotateOutcome, SpJwtError, SpJwtEvent, SpJwtResult,
    TokenStore,
};
use uuid::Uuid;

async fn register(
    rig: &DeviceRig,
    platform: &str,
) -> sp_jwt_rust::modules::devices::DeviceRegistrationResult {
    rig.service
        .register(DeviceRegistration::new(platform))
        .await
        .unwrap()
}

async fn proof_of(
    rig: &DeviceRig,
    made: &sp_jwt_rust::modules::devices::DeviceRegistrationResult,
) -> sp_jwt_rust::modules::devices::DeviceProof {
    rig.service
        .authenticate(made.credential.expose(), None)
        .await
        .unwrap()
}

fn user() -> TestSubject {
    TestSubject::new("1")
}

#[tokio::test]
async fn upgrade_ends_only_the_guest_session_and_embeds_device_in_user_token() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let b = register(&rig, "android").await;
    let elsewhere = user_login(&rig, "1", None).await;
    let proof = proof_of(&rig, &a).await;

    let pair = rig
        .service
        .upgrade_to_user(&proof, &user(), None, true)
        .await
        .unwrap();

    assert!(!access_ok(&rig, &a.tokens).await, "A's guest access ended");
    assert!(
        !refresh_ok(&rig, &a.tokens).await,
        "A's guest refresh ended"
    );
    assert!(access_ok(&rig, &b.tokens).await, "B is another device");
    assert!(
        access_ok(&rig, &elsewhere).await,
        "the user's other session"
    );
    let row = rig
        .tokens
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        (row.user_type.as_str(), row.user_id.as_str()),
        ("user", "1")
    );
    assert_eq!(
        row.device_id.as_deref(),
        Some(a.device.public_id.to_string().as_str())
    );
    let linked = rig.service.devices_for_user(&user()).await.unwrap();
    assert_eq!(linked.len(), 1);
    assert_eq!(linked[0].id, a.device.id);
    assert!(
        rig.service
            .devices_for_user(&TestSubject::new("2"))
            .await
            .unwrap()
            .is_empty()
    );
    let upgraded: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::DeviceUpgradedToUser { .. }))
        .collect();
    assert_eq!(
        upgraded,
        vec![SpJwtEvent::DeviceUpgradedToUser {
            device_id: a.device.public_id,
            subject_type: "user".into(),
            subject_id: "1".into(),
            session_id: pair.session_id,
        }]
    );
}

#[tokio::test]
async fn upgrade_can_keep_guest_session_and_twice_keeps_one_link_row() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    let first = rig
        .service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap();
    assert!(
        access_ok(&rig, &a.tokens).await,
        "the guest session was kept"
    );
    let second = rig
        .service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap();
    assert_ne!(first.session_id, second.session_id);
    assert_eq!(
        rig.service.devices_for_user(&user()).await.unwrap().len(),
        1
    );
    // one live link row: revoking the user's links changes exactly one
    assert_eq!(
        rig.devices
            .inner
            .revoke_links(&a.device.id, Some(("user", "1")), NOW)
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn proof_from_credential_of_device_a_cannot_upgrade_device_b() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let b = register(&rig, "ios").await;
    let proof_a = proof_of(&rig, &a).await;
    rig.service
        .upgrade_to_user(&proof_a, &user(), None, true)
        .await
        .unwrap();
    assert!(
        access_ok(&rig, &b.tokens).await,
        "B's guest session is untouched"
    );
    assert!(refresh_ok(&rig, &b.tokens).await);
    let linked: Vec<String> = rig
        .service
        .devices_for_user(&user())
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(linked, vec![a.device.id.clone()], "B has no link");
    // a wrong credential gives no proof at all
    let wrong = format!("{}.{}", b.device.public_id, "0".repeat(64));
    assert!(rig.service.authenticate(&wrong, None).await.is_err());
}

#[tokio::test]
async fn proof_from_principal_rejects_user_token_revoked_device_and_unknown_device() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    // a live device token gives a proof for that device
    let principal = rig
        .tokens
        .authenticate(a.tokens.access_token.expose())
        .await
        .unwrap();
    let proof = rig.service.proof_from_principal(&principal).await.unwrap();
    assert_eq!(proof.id, a.device.id);
    // a user token gives none
    let u = user_login(&rig, "1", None).await;
    let user_principal = rig
        .tokens
        .authenticate(u.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        rig.service
            .proof_from_principal(&user_principal)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // a principal that claims to be a device but names none, or a fabricated token
    let mut unknown = principal.clone();
    unknown.subject_id = Uuid::new_v4().to_string();
    let mut fabricated = principal.clone();
    fabricated.token_id = Uuid::new_v4();
    let mut wrong_session = principal.clone();
    wrong_session.session_id = Uuid::new_v4();
    let mut as_user = principal.clone();
    as_user.subject_type = "user".into();
    for forged in [&unknown, &fabricated, &wrong_session, &as_user] {
        assert_eq!(
            rig.service.proof_from_principal(forged).await.unwrap_err(),
            SpJwtError::Unauthenticated
        );
    }
    // the token was revoked after the principal was read
    rig.tokens
        .revoke_session(principal.session_id)
        .await
        .unwrap();
    assert!(rig.service.proof_from_principal(&principal).await.is_err());
    // a revoked device
    let b = register(&rig, "ios").await;
    let principal_b = rig
        .tokens
        .authenticate(b.tokens.access_token.expose())
        .await
        .unwrap();
    rig.devices.inner.revoke(&b.device.id, NOW).await.unwrap();
    assert!(
        rig.service
            .proof_from_principal(&principal_b)
            .await
            .is_err()
    );
    let _: JwtPrincipal = principal_b;
}

#[tokio::test]
async fn revoked_device_cannot_be_upgraded_even_with_an_earlier_proof() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    rig.service.revoke(a.device.public_id).await.unwrap();
    let issued_before = rig
        .events
        .events()
        .iter()
        .filter(
            |e| matches!(e, SpJwtEvent::TokenIssued { subject_type, .. } if subject_type == "user"),
        )
        .count();
    for end_guest in [true, false] {
        assert_eq!(
            rig.service
                .upgrade_to_user(&proof, &user(), None, end_guest)
                .await
                .unwrap_err(),
            SpJwtError::Unauthenticated
        );
    }
    assert!(
        rig.service
            .devices_for_user(&user())
            .await
            .unwrap()
            .is_empty()
    );
    let issued_after = rig
        .events
        .events()
        .iter()
        .filter(
            |e| matches!(e, SpJwtEvent::TokenIssued { subject_type, .. } if subject_type == "user"),
        )
        .count();
    assert_eq!(issued_before, issued_after, "no user token was issued");
    assert!(
        !rig.events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceUpgradedToUser { .. }))
    );
}

#[tokio::test]
async fn upgrade_rejects_a_device_subject_as_the_user() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    let mut device_subject = TestSubject::new(&a.device.id);
    device_subject.subject_type = "device".into();
    assert_eq!(
        rig.service
            .upgrade_to_user(&proof, &device_subject, None, true)
            .await
            .unwrap_err(),
        SpJwtError::InvalidInput { field: "user" }
    );
    assert!(access_ok(&rig, &a.tokens).await, "nothing was touched");
    assert!(
        rig.devices
            .inner
            .devices_for_user("device", &a.device.id)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(rig.devices.count("upsert_link"), 0);
}

#[tokio::test]
async fn upgrade_never_revokes_other_users_or_other_devices_sessions() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let b = register(&rig, "ios").await;
    // user 2 and user 1 each have a session started on A and one on B
    let u2_on_a = user_login(&rig, "2", Some(&a.device)).await;
    let u1_on_a = user_login(&rig, "1", Some(&a.device)).await;
    let u1_on_b = user_login(&rig, "1", Some(&b.device)).await;
    let proof = proof_of(&rig, &a).await;
    rig.service
        .upgrade_to_user(&proof, &user(), None, true)
        .await
        .unwrap();
    for pair in [&u2_on_a, &u1_on_a, &u1_on_b, &b.tokens] {
        assert!(access_ok(&rig, pair).await);
        assert!(refresh_ok(&rig, pair).await);
    }
    assert!(!access_ok(&rig, &a.tokens).await);
}

/// A token store whose `insert_pair` can be made to fail; everything else is the memory store.
struct Flaky {
    inner: MemoryTokenStore,
    fail_insert: AtomicBool,
    fail_revoke_device: AtomicBool,
    /// Revokes this device row (in this store) right after the next `insert_pair` succeeds.
    revoke_after_insert: std::sync::Mutex<Option<(Arc<CountingDevices>, String)>>,
}

impl Flaky {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            inner: MemoryTokenStore::default(),
            fail_insert: AtomicBool::new(false),
            fail_revoke_device: AtomicBool::new(false),
            revoke_after_insert: std::sync::Mutex::new(None),
        })
    }
}

impl TokenStore for Flaky {
    fn insert_pair<'a>(&'a self, rows: IssuedRows) -> BoxFuture<'a, SpJwtResult<()>> {
        if self.fail_insert.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("insert failed".into())) });
        }
        let hook = self.revoke_after_insert.lock().unwrap().take();
        let inserted = self.inner.insert_pair(rows);
        Box::pin(async move {
            inserted.await?;
            if let Some((devices, id)) = hook {
                devices.inner.revoke(&id, NOW).await?;
            }
            Ok(())
        })
    }
    fn find_access<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<AccessTokenRecord>>> {
        self.inner.find_access(id)
    }
    fn find_refresh<'a>(
        &'a self,
        id: Uuid,
    ) -> BoxFuture<'a, SpJwtResult<Option<RefreshTokenRecord>>> {
        self.inner.find_refresh(id)
    }
    fn rotate<'a>(
        &'a self,
        old_id: Uuid,
        now: i64,
        next: IssuedRows,
    ) -> BoxFuture<'a, SpJwtResult<RotateOutcome>> {
        self.inner.rotate(old_id, now, next)
    }
    fn touch_last_used<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.touch_last_used(access_id, now)
    }
    fn revoke_session<'a>(&'a self, session_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.inner.revoke_session(session_id, now)
    }
    fn revoke_subject<'a>(
        &'a self,
        user_type: &'a str,
        user_id: &'a str,
        except_session: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.inner
            .revoke_subject(user_type, user_id, except_session, now)
    }
    fn revoke_access<'a>(&'a self, access_id: Uuid, now: i64) -> BoxFuture<'a, SpJwtResult<()>> {
        self.inner.revoke_access(access_id, now)
    }
    fn revoke_device<'a>(
        &'a self,
        device_id: &'a str,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        if self.fail_revoke_device.load(Ordering::SeqCst) {
            return Box::pin(async { Err(SpJwtError::Store("revoke failed".into())) });
        }
        self.inner.revoke_device(device_id, now)
    }
}

impl SessionStore for Flaky {
    fn active_sessions<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        now: i64,
        limit: usize,
    ) -> BoxFuture<'a, SpJwtResult<Vec<SessionRow>>> {
        self.inner.active_sessions(t, i, now, limit)
    }
    fn revoke_owned_session<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        s: Uuid,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<u64>> {
        self.inner.revoke_owned_session(t, i, s, now)
    }
    fn revoke_device_sessions<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        d: &'a str,
        except: Option<Uuid>,
        now: i64,
    ) -> BoxFuture<'a, SpJwtResult<Vec<Uuid>>> {
        self.inner.revoke_device_sessions(t, i, d, except, now)
    }
    fn device_known<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        d: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.device_known(t, i, d)
    }
    fn has_login_history<'a>(&'a self, t: &'a str, i: &'a str) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.has_login_history(t, i)
    }
    fn ip_ua_known<'a>(
        &'a self,
        t: &'a str,
        i: &'a str,
        ip: Option<&'a str>,
        ua: Option<&'a str>,
    ) -> BoxFuture<'a, SpJwtResult<bool>> {
        self.inner.ip_ua_known(t, i, ip, ua)
    }
}

#[tokio::test]
async fn upgrade_failure_after_link_leaves_device_recoverable_via_credential_exchange() {
    let store = Flaky::new();
    let rig = device_rig_over(|_| {}, None, store.clone());
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    store.fail_insert.store(true, Ordering::SeqCst);
    let err = rig
        .service
        .upgrade_to_user(&proof, &user(), None, true)
        .await
        .unwrap_err();
    assert!(matches!(err, SpJwtError::Store(_)));
    // the documented intermediate state: linked, guest session ended
    assert_eq!(
        rig.service.devices_for_user(&user()).await.unwrap().len(),
        1
    );
    assert!(!access_ok(&rig, &a.tokens).await);
    // the device recovers through its credential
    store.fail_insert.store(false, Ordering::SeqCst);
    let again = rig
        .service
        .authenticate(a.credential.expose(), None)
        .await
        .unwrap();
    let pair = rig.service.issue_token_pair(&again, None).await.unwrap();
    assert!(access_ok(&rig, &pair).await);
    // and a failure of the link itself changes nothing else
    rig.devices.fail_link.store(true, Ordering::SeqCst);
    let before = access_ok(&rig, &pair).await;
    assert!(
        rig.service
            .upgrade_to_user(&again, &user(), None, true)
            .await
            .is_err()
    );
    assert_eq!(
        access_ok(&rig, &pair).await,
        before,
        "no guest session was ended before the link"
    );
}

#[tokio::test]
async fn revoke_kills_device_tokens_and_every_users_tokens_issued_on_that_device_but_not_their_other_sessions()
 {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let b = register(&rig, "ios").await;
    let u1_on_a = user_login(&rig, "1", Some(&a.device)).await;
    let u2_on_a = user_login(&rig, "2", Some(&a.device)).await;
    let u1_elsewhere = user_login(&rig, "1", None).await;
    let u1_on_b = user_login(&rig, "1", Some(&b.device)).await;
    let proof = proof_of(&rig, &a).await;
    let upgraded = rig
        .service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap();
    rig.events.clear();

    rig.service.revoke(a.device.public_id).await.unwrap();
    let events = rig.events.events(); // before the probes below (replays emit more)

    for pair in [&a.tokens, &u1_on_a, &u2_on_a, &upgraded] {
        assert!(
            !access_ok(&rig, pair).await,
            "an access token on the device survived"
        );
        assert!(
            !refresh_ok(&rig, pair).await,
            "a refresh token on the device survived"
        );
    }
    for pair in [&u1_elsewhere, &u1_on_b, &b.tokens] {
        assert!(access_ok(&rig, pair).await);
        assert!(refresh_ok(&rig, pair).await);
    }
    // the device is revoked: no credential exchange, no listing, no links
    assert!(
        rig.service
            .authenticate(a.credential.expose(), None)
            .await
            .is_err()
    );
    assert!(
        rig.service
            .devices_for_user(&user())
            .await
            .unwrap()
            .is_empty()
    );
    let row = rig.devices.inner.find(&a.device.id).await.unwrap().unwrap();
    assert_eq!(row.revoked_at, Some(NOW));
    // one SessionRevoked per revoked session, no duplicates
    let revoked: Vec<Uuid> = events
        .into_iter()
        .filter_map(|e| match e {
            SpJwtEvent::SessionRevoked { session_id } => Some(session_id),
            _ => None,
        })
        .collect();
    let mut unique = revoked.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), revoked.len());
    for pair in [&u1_on_a, &u2_on_a, &upgraded] {
        assert!(revoked.contains(&pair.session_id));
    }
}

#[tokio::test]
async fn revoked_devices_refresh_token_is_unauthenticated_through_token_service() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let u_on_a = user_login(&rig, "1", Some(&a.device)).await;
    rig.service.revoke(a.device.public_id).await.unwrap();
    for pair in [&a.tokens, &u_on_a] {
        assert_eq!(
            rig.tokens
                .rotate_refresh_token(pair.refresh_token.expose(), None)
                .await
                .unwrap_err(),
            SpJwtError::Unauthenticated
        );
    }
    // a device whose row is revoked but whose tokens were never swept is refused by the
    // resolver, not only by the row state
    let c = register(&rig, "ios").await;
    rig.devices.inner.revoke(&c.device.id, NOW).await.unwrap();
    assert_eq!(
        rig.tokens
            .rotate_refresh_token(c.tokens.refresh_token.expose(), None)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
}

#[tokio::test]
async fn revoke_marks_the_device_revoked_before_touching_tokens_and_a_retry_finishes() {
    let store = Flaky::new();
    let rig = device_rig_over(|_| {}, None, store.clone());
    let a = register(&rig, "ios").await;
    store.fail_revoke_device.store(true, Ordering::SeqCst);
    assert!(rig.service.revoke(a.device.public_id).await.is_err());
    // the device cannot refresh or exchange even though the sweep failed
    assert!(
        rig.service
            .authenticate(a.credential.expose(), None)
            .await
            .is_err()
    );
    assert!(!refresh_ok(&rig, &a.tokens).await);
    store.fail_revoke_device.store(false, Ordering::SeqCst);
    rig.service.revoke(a.device.public_id).await.unwrap();
    assert!(!access_ok(&rig, &a.tokens).await);
}

#[tokio::test]
async fn revoke_for_user_affects_only_that_user_and_lists_respect_it() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    let u1 = rig
        .service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap();
    let u2 = rig
        .service
        .upgrade_to_user(&proof, &TestSubject::new("2"), None, false)
        .await
        .unwrap();
    let u1_other = user_login(&rig, "1", None).await;
    rig.events.clear();

    rig.service
        .revoke_for_user(&user(), a.device.public_id)
        .await
        .unwrap();

    assert!(!access_ok(&rig, &u1).await && !refresh_ok(&rig, &u1).await);
    for pair in [&u2, &u1_other, &a.tokens] {
        assert!(access_ok(&rig, pair).await);
    }
    assert!(
        rig.service
            .devices_for_user(&user())
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rig.service
            .devices_for_user(&TestSubject::new("2"))
            .await
            .unwrap()
            .len(),
        1
    );
    // the device itself is still registered and can exchange its credential
    assert!(
        rig.service
            .authenticate(a.credential.expose(), None)
            .await
            .is_ok()
    );
    assert!(rig.events.events().contains(&SpJwtEvent::SessionRevoked {
        session_id: u1.session_id
    }));
    // the user's links are cleared even when they have no live session on the device
    rig.service
        .revoke_for_user(&user(), a.device.public_id)
        .await
        .unwrap();
}

#[tokio::test]
async fn revoke_unknown_device_is_ok_and_emits_nothing() {
    let rig = device_rig();
    rig.service.revoke(Uuid::new_v4()).await.unwrap();
    rig.service
        .revoke_for_user(&user(), Uuid::new_v4())
        .await
        .unwrap();
    assert!(rig.events.events().is_empty());
    assert_eq!(rig.devices.count("revoke"), 0);
}

#[tokio::test]
async fn device_revoked_event_has_ids_only_and_user_when_scoped() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    rig.service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap();
    rig.events.clear();
    rig.service
        .revoke_for_user(&user(), a.device.public_id)
        .await
        .unwrap();
    let scoped: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::DeviceRevoked { .. }))
        .collect();
    assert_eq!(
        scoped,
        vec![SpJwtEvent::DeviceRevoked {
            device_id: a.device.public_id,
            user: Some(("user".into(), "1".into())),
        }]
    );
    rig.events.clear();
    rig.service.revoke(a.device.public_id).await.unwrap();
    let whole: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::DeviceRevoked { .. }))
        .collect();
    assert_eq!(
        whole,
        vec![SpJwtEvent::DeviceRevoked {
            device_id: a.device.public_id,
            user: None
        }]
    );
    let text = serde_json::to_string(&whole).unwrap();
    assert!(!text.contains("credential") && !text.contains(a.credential.expose()));
}

/// Revoking a device while its sessions are being refreshed leaves nothing usable behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_refresh_rotations_cannot_resurrect_a_revoked_device() {
    for _ in 0..30 {
        let rig = Arc::new(device_rig());
        let a = register(&rig, "ios").await;
        let mut pairs = vec![a.tokens.clone()];
        for n in 0..6 {
            pairs.push(user_login(&rig, if n % 2 == 0 { "1" } else { "2" }, Some(&a.device)).await);
        }
        let barrier = Arc::new(tokio::sync::Barrier::new(pairs.len() * 2 + 1));
        let mut handles = Vec::new();
        let mut rotated = Vec::new();
        for pair in &pairs {
            for _ in 0..2 {
                let (rig, barrier, token) = (
                    rig.clone(),
                    barrier.clone(),
                    pair.refresh_token.expose().to_owned(),
                );
                handles.push(tokio::spawn(async move {
                    barrier.wait().await;
                    rig.tokens.rotate_refresh_token(&token, None).await.ok()
                }));
            }
        }
        let revoker = {
            let (rig, barrier, public) = (rig.clone(), barrier.clone(), a.device.public_id);
            tokio::spawn(async move {
                barrier.wait().await;
                rig.service.revoke(public).await.unwrap();
            })
        };
        for h in handles {
            if let Some(pair) = h.await.unwrap() {
                rotated.push(pair);
            }
        }
        revoker.await.unwrap();
        for pair in &rotated {
            assert!(
                !access_ok(&rig, pair).await,
                "a rotation outlived the device revoke"
            );
            assert!(!refresh_ok(&rig, pair).await);
        }
    }
}

#[tokio::test]
async fn device_for_principal_requires_the_device_subject_type() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let principal = rig
        .tokens
        .authenticate(a.tokens.access_token.expose())
        .await
        .unwrap();
    assert_eq!(
        rig.service
            .device_for_principal(&principal)
            .await
            .unwrap()
            .id,
        a.device.id
    );
    // a user principal whose id happens to be a device row id is not that device
    let mut as_user = principal.clone();
    as_user.subject_type = "user".into();
    assert_eq!(
        rig.service
            .device_for_principal(&as_user)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    rig.devices.inner.revoke(&a.device.id, NOW).await.unwrap();
    assert!(rig.service.device_for_principal(&principal).await.is_err());
}

#[tokio::test]
async fn a_proof_taken_before_a_revoke_cannot_mint_a_token_afterwards() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    rig.service.revoke(a.device.public_id).await.unwrap();
    let err = rig
        .service
        .issue_token_pair(&proof, None)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Unauthenticated);
    // no valid token for the device exists: neither the first pair nor any newer one
    assert!(!access_ok(&rig, &a.tokens).await);
    let issued = rig
        .events
        .events()
        .iter()
        .filter(|e| matches!(e, SpJwtEvent::TokenIssued { subject_type, .. } if subject_type == "device"))
        .count();
    assert_eq!(issued, 1, "no second device pair was issued");
}

#[tokio::test]
async fn a_revoke_that_lands_between_the_check_and_the_issue_leaves_no_valid_token() {
    let store = Flaky::new();
    let rig = device_rig_over(|_| {}, None, store.clone());
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    *store.revoke_after_insert.lock().unwrap() = Some((rig.devices.clone(), a.device.id.clone()));
    let err = rig
        .service
        .issue_token_pair(&proof, None)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Unauthenticated);
    // the pair that was just written was revoked again: sweep the device and nothing is live
    let live = rig
        .token_store
        .revoke_device(&a.device.public_id.to_string(), NOW)
        .await
        .unwrap();
    assert!(
        live.is_empty(),
        "the post-issue sweep already revoked every session"
    );
}

#[tokio::test]
async fn a_revoke_during_the_attestation_await_cannot_yield_a_token() {
    let verifier = RevokingVerifier::new();
    let rig = device_rig_with(|_| {}, Some(verifier.clone()));
    verifier.service.set(rig.service.clone()).ok();
    let a = register(&rig, "ios").await;
    let mut data = serde_json::Map::new();
    data.insert("proof".into(), "x".into());
    // authenticate runs the verifier, which revokes the device mid-flight
    let result = rig
        .service
        .authenticate(a.credential.expose(), Some(data))
        .await;
    match result {
        Err(_) => {}
        Ok(proof) => {
            assert!(rig.service.issue_token_pair(&proof, None).await.is_err());
        }
    }
    assert!(!access_ok(&rig, &a.tokens).await);
    assert!(
        rig.service
            .authenticate(a.credential.expose(), None)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn proof_from_principal_needs_the_device_subject_type_even_for_a_live_user_token() {
    let rig = device_rig();
    let a = register(&rig, "ios").await;
    // a real user token whose subject id equals a device row id
    let pair = user_login(&rig, &a.device.id, None).await;
    let principal = rig
        .tokens
        .authenticate(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.subject_id, a.device.id);
    assert_eq!(
        rig.service
            .proof_from_principal(&principal)
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
}

#[tokio::test]
async fn upgrade_revokes_the_pair_it_just_issued_when_the_device_was_revoked_meanwhile() {
    let store = Flaky::new();
    let rig = device_rig_over(|_| {}, None, store.clone());
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    *store.revoke_after_insert.lock().unwrap() = Some((rig.devices.clone(), a.device.id.clone()));
    let err = rig
        .service
        .upgrade_to_user(&proof, &user(), None, false)
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::Unauthenticated);
    let live = rig
        .token_store
        .revoke_device(&a.device.public_id.to_string(), NOW)
        .await
        .unwrap();
    assert!(live.is_empty(), "the issued user pair was revoked again");
    assert!(
        !rig.events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceUpgradedToUser { .. }))
    );
}

#[tokio::test]
async fn a_failed_token_issue_during_register_leaves_no_device_row() {
    let store = Flaky::new();
    let rig = device_rig_over(|_| {}, None, store.clone());
    store.fail_insert.store(true, Ordering::SeqCst);
    assert!(
        rig.service
            .register(DeviceRegistration::new("ios"))
            .await
            .is_err()
    );
    assert_eq!(rig.devices.count("insert"), 1);
    assert_eq!(
        rig.devices.count("delete"),
        1,
        "the credential-less row was removed"
    );
    assert!(
        !rig.events
            .events()
            .iter()
            .any(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. }))
    );
}

#[tokio::test]
async fn control_characters_in_name_and_version_and_long_user_ids_are_invalid_input() {
    let rig = device_rig();
    for bad in ["a\u{0}b", "tab\there", "line\nbreak", "\u{7f}"] {
        let mut reg = DeviceRegistration::new("ios");
        reg.name = Some(bad.into());
        assert_eq!(
            rig.service.register(reg).await.unwrap_err(),
            SpJwtError::InvalidInput { field: "name" }
        );
        let mut reg = DeviceRegistration::new("ios");
        reg.client_version = Some(bad.into());
        assert_eq!(
            rig.service.register(reg).await.unwrap_err(),
            SpJwtError::InvalidInput {
                field: "client_version"
            }
        );
    }
    let a = register(&rig, "ios").await;
    let proof = proof_of(&rig, &a).await;
    let long = TestSubject::new(&"u".repeat(65));
    assert_eq!(
        rig.service
            .upgrade_to_user(&proof, &long, None, true)
            .await
            .unwrap_err(),
        SpJwtError::InvalidInput { field: "user" }
    );
    assert!(access_ok(&rig, &a.tokens).await, "nothing was touched");
    let ok = TestSubject::new(&"u".repeat(64));
    rig.service
        .upgrade_to_user(&proof, &ok, None, false)
        .await
        .unwrap();
}
