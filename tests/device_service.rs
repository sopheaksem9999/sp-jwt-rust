//! SPAPI-46 Task 4: `DeviceService` register / authenticate / issue, and the fail-closed
//! attestation matrix.

mod device_common;

use std::sync::Arc;
use std::time::Duration;

use device_common::*;
use serde_json::{Map, Value, json};
use sp_jwt_rust::modules::devices::{
    AttestationVerifier, DeviceError, DeviceFailure, DeviceRegistration, DeviceStore,
    NullAttestationVerifier,
};
use sp_jwt_rust::{AccessTokenAuthenticator, SpJwtError, SpJwtEvent};

fn reg(platform: &str) -> DeviceRegistration {
    DeviceRegistration::new(platform)
}

fn attestation() -> Map<String, Value> {
    match json!({"token": "attestation-proof-xyz"}) {
        Value::Object(m) => m,
        _ => unreachable!(),
    }
}

fn required(cfg: &mut sp_jwt_rust::SpJwtConfig) {
    cfg.devices.attestation_required = true;
}

fn failure(error: DeviceError) -> DeviceFailure {
    match error {
        DeviceError::Rejected(f) => f,
        DeviceError::Error(e) => panic!("expected a rejection, got {e:?}"),
    }
}

#[tokio::test]
async fn register_returns_credential_once_and_stores_only_its_hash() {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    let credential = made.credential.expose().to_owned();
    let (public, secret) = credential.split_once('.').unwrap();
    assert_eq!(public, made.device.public_id.to_string());
    assert_eq!(secret.len(), 64);
    assert!(
        secret
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let row = rig
        .devices
        .inner
        .find(&made.device.id)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(row.secret_hash, secret);
    assert!(
        rig.hasher
            .verify(secret, &row.secret_hash, row.hash_key_id.as_deref())
    );
    assert!(!format!("{row:?}{:?}", made.credential).contains(secret));
    // two devices never share a credential
    let other = rig.service.register(reg("web")).await.unwrap();
    assert_ne!(other.credential.expose(), credential);
}

#[tokio::test]
async fn register_issues_device_token_with_device_scope_and_device_id_claim() {
    let rig = device_rig();
    let mut r = reg("android");
    r.name = Some("Pixel".into());
    let made = rig.service.register(r).await.unwrap();
    let row = rig
        .tokens
        .validate_access_token(made.tokens.access_token.expose())
        .await
        .unwrap();
    assert_eq!(row.user_type, "device");
    assert_eq!(row.user_id, made.device.id);
    assert_eq!(row.scopes, vec!["device".to_owned()]);
    assert_eq!(
        row.device_id.as_deref(),
        Some(made.device.public_id.to_string().as_str())
    );
    assert_eq!(row.device_name.as_deref(), Some("Pixel"));
    let principal = rig
        .tokens
        .authenticate(made.tokens.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.subject_type, "device");
    // the device refresh token rotates through the core token service
    let next = rig
        .tokens
        .rotate_refresh_token(made.tokens.refresh_token.expose(), None)
        .await
        .unwrap();
    assert!(
        rig.tokens
            .validate_access_token(next.access_token.expose())
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn register_emits_device_registered_with_ids_only() {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    let events: Vec<_> = rig
        .events
        .events()
        .into_iter()
        .filter(|e| matches!(e, SpJwtEvent::DeviceRegistered { .. }))
        .collect();
    assert_eq!(
        events,
        vec![SpJwtEvent::DeviceRegistered {
            device_id: made.device.public_id
        }]
    );
    let text = serde_json::to_string(&events).unwrap();
    let secret = made
        .credential
        .expose()
        .split_once('.')
        .unwrap()
        .1
        .to_owned();
    assert!(!text.contains(&secret) && !text.contains("credential"));
    assert!(!text.contains(made.tokens.access_token.expose()));
}

#[tokio::test]
async fn register_rejects_platform_outside_list_name_over_255_client_version_over_50() {
    let rig = device_rig();
    for bad in ["", "IOS", "ios ", "windows", "ios\0"] {
        assert!(
            matches!(
                rig.service.register(reg(bad)).await,
                Err(SpJwtError::InvalidInput { field: "platform" })
            ),
            "{bad:?}"
        );
    }
    let mut r = reg("ios");
    r.name = Some("n".repeat(256));
    assert!(matches!(
        rig.service.register(r).await,
        Err(SpJwtError::InvalidInput { field: "name" })
    ));
    let mut r = reg("ios");
    r.name = Some("é".repeat(255));
    assert!(
        rig.service.register(r).await.is_ok(),
        "255 characters are fine"
    );
    let mut r = reg("ios");
    r.client_version = Some("v".repeat(51));
    assert!(matches!(
        rig.service.register(r).await,
        Err(SpJwtError::InvalidInput {
            field: "client_version"
        })
    ));
    let mut r = reg("ios");
    r.attestation = Some(Map::from_iter([("x".to_owned(), json!("a".repeat(9000)))]));
    assert!(matches!(
        rig.service.register(r).await,
        Err(SpJwtError::InvalidInput {
            field: "attestation"
        })
    ));
    // nothing was persisted for the rejected ones (only the one valid registration)
    assert_eq!(rig.devices.count("insert"), 1);
}

#[tokio::test]
async fn authenticate_accepts_valid_credential_and_updates_last_seen() {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    rig.clock.advance(500);
    let proof = rig
        .service
        .authenticate(made.credential.expose(), None)
        .await
        .unwrap();
    assert_eq!(proof.public_id, made.device.public_id);
    assert_eq!(proof.last_seen_at, Some(NOW + 500));
    let row = rig
        .devices
        .inner
        .find(&made.device.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.last_seen_at, Some(NOW + 500));
    let pair = rig.service.issue_token_pair(&proof, None).await.unwrap();
    let access = rig
        .tokens
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(access.user_id, made.device.id);
}

#[tokio::test]
async fn authenticate_unknown_wrong_secret_revoked_malformed_oversized_are_identical_unauthenticated()
 {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    let cred = made.credential.expose().to_owned();
    let (public, secret) = cred.split_once('.').unwrap();
    let revoked = rig.service.register(reg("ios")).await.unwrap();
    rig.devices
        .inner
        .revoke(&revoked.device.id, NOW)
        .await
        .unwrap();

    let wrong_secret = format!("{public}.{}", "0".repeat(64));
    let unknown = format!("{}.{secret}", uuid::Uuid::new_v4());
    let upper = format!("{}.{secret}", public.to_uppercase());
    let upper_secret = format!("{public}.{}", secret.to_uppercase());
    let short = format!("{public}.{}", &secret[..63]);
    let long = format!("{public}.{secret}0");
    let giant = "a".repeat(1 << 20);
    let nul = format!("{public}.{secret}\0");
    let revoked_cred = revoked.credential.expose().to_owned();
    let well_formed_but_bad = [&wrong_secret, &unknown, &revoked_cred];
    for c in well_formed_but_bad {
        assert_eq!(
            failure(rig.service.authenticate_checked(c, None).await.unwrap_err()),
            DeviceFailure::Credential
        );
        assert_eq!(
            rig.service.authenticate(c, None).await.unwrap_err(),
            SpJwtError::Unauthenticated
        );
    }
    // malformed and oversized: same answer and the store is never touched
    let before = rig.devices.total();
    let malformed = [
        "nonsense".to_owned(),
        format!("{public}."),
        format!(".{secret}"),
        format!("{public}.{secret}.{secret}"),
        "a.b.c".to_owned(),
        upper,
        upper_secret,
        short,
        long,
        giant,
        nul,
        String::new(),
        format!(" {public}.{secret}"),
        format!("{public}.{secret}\n"),
        format!("{}.{secret}", public.replace('-', "")),
    ];
    for c in &malformed {
        assert_eq!(
            failure(rig.service.authenticate_checked(c, None).await.unwrap_err()),
            DeviceFailure::Credential,
            "{c:.40}"
        );
    }
    assert_eq!(
        rig.devices.total(),
        before,
        "malformed credentials never reach the store"
    );
    assert_eq!(
        DeviceFailure::Credential.message(),
        "Device credential is invalid."
    );
    // the good one still works
    assert!(rig.service.authenticate(&cred, None).await.is_ok());
}

#[tokio::test]
async fn unknown_uuid_still_performs_one_dummy_hmac() {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    let secret = made
        .credential
        .expose()
        .split_once('.')
        .unwrap()
        .1
        .to_owned();
    let dummies = rig.hasher.dummy_verify_count();
    let verifies = rig.hasher.verify_count();
    let unknown = format!("{}.{secret}", uuid::Uuid::new_v4());
    assert!(rig.service.authenticate(&unknown, None).await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), dummies + 1);
    assert_eq!(rig.hasher.verify_count(), verifies);
    // a malformed credential costs the same single dummy HMAC
    assert!(rig.service.authenticate("nonsense", None).await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), dummies + 2);
    // a known device verifies the secret (once) and never runs the dummy
    let wrong = format!("{}.{}", made.device.public_id, "1".repeat(64));
    assert!(rig.service.authenticate(&wrong, None).await.is_err());
    assert_eq!(rig.hasher.dummy_verify_count(), dummies + 2);
    assert_eq!(rig.hasher.verify_count(), verifies + 1);
    // a revoked device with the right secret still verifies it first (same work)
    rig.devices
        .inner
        .revoke(&made.device.id, NOW)
        .await
        .unwrap();
    assert!(
        rig.service
            .authenticate(made.credential.expose(), None)
            .await
            .is_err()
    );
    assert_eq!(rig.hasher.verify_count(), verifies + 2);
}

#[tokio::test]
async fn attestation_optional_without_verifier_registers_unattested() {
    let rig = device_rig();
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let made = rig.service.register(r).await.unwrap();
    assert_eq!(made.device.attested_at, None);
    assert_eq!(
        rig.devices
            .inner
            .find(&made.device.id)
            .await
            .unwrap()
            .unwrap()
            .attested_at,
        None
    );
}

#[tokio::test]
async fn attestation_required_without_verifier_fails_closed_even_if_data_sent() {
    for verifier in [
        None,
        Some(Arc::new(NullAttestationVerifier) as Arc<dyn AttestationVerifier>),
    ] {
        let rig = device_rig_with(required, verifier);
        for data in [None, Some(attestation()), Some(Map::new())] {
            let mut r = reg("ios");
            r.attestation = data;
            assert_eq!(
                failure(rig.service.register_checked(r).await.unwrap_err()),
                DeviceFailure::NoVerifier
            );
        }
        assert_eq!(rig.devices.count("insert"), 0, "nothing persisted");
    }
    assert_eq!(
        DeviceFailure::NoVerifier.message(),
        "Device attestation is required but no verifier is bound."
    );
    assert!(NullAttestationVerifier.is_null());
}

#[tokio::test]
async fn attestation_required_absent_or_empty_fails() {
    let verifier = Verifier::new(Verdict::Accept);
    let rig = device_rig_with(required, Some(verifier.clone()));
    for data in [None, Some(Map::new())] {
        let mut r = reg("ios");
        r.attestation = data;
        assert_eq!(
            failure(rig.service.register_checked(r).await.unwrap_err()),
            DeviceFailure::AttestationRequired
        );
    }
    assert_eq!(verifier.calls(), 0);
    assert_eq!(rig.devices.count("insert"), 0);
    assert_eq!(
        DeviceFailure::AttestationRequired.message(),
        "Device attestation is required."
    );
}

#[tokio::test]
async fn attestation_verifier_true_sets_attested_at_false_or_err_fails_nothing_persisted() {
    let ok = Verifier::new(Verdict::Accept);
    let rig = device_rig_with(required, Some(ok.clone()));
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let made = rig.service.register(r).await.unwrap();
    assert_eq!(made.device.attested_at, Some(NOW));
    assert_eq!(ok.seen.lock().unwrap().as_slice(), ["registration"]);
    for verdict in [Verdict::Reject, Verdict::Error] {
        let rig = device_rig_with(|_| {}, Some(Verifier::new(verdict)));
        let mut r = reg("ios");
        r.attestation = Some(attestation());
        let err = rig.service.register_checked(r).await.unwrap_err();
        assert_eq!(failure(err), DeviceFailure::AttestationFailed);
        assert_eq!(
            rig.devices.count("insert"),
            0,
            "a failed attestation leaves nothing behind"
        );
        assert!(
            rig.token_store
                .find_access(uuid::Uuid::nil())
                .await
                .unwrap()
                .is_none()
        );
    }
    assert_eq!(
        DeviceFailure::AttestationFailed.message(),
        "Device attestation failed."
    );
}

#[tokio::test(start_paused = true)]
async fn attestation_verifier_that_hangs_fails_after_timeout() {
    let rig = device_rig_with(|_| {}, Some(Verifier::new(Verdict::Hang)));
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let task = {
        let service = rig.service.clone();
        tokio::spawn(async move { service.register_checked(r).await })
    };
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!task.is_finished(), "still within the 5 s allowance");
    tokio::time::sleep(Duration::from_secs(2)).await;
    let err = task.await.unwrap().unwrap_err();
    assert_eq!(failure(err), DeviceFailure::AttestationFailed);
    assert_eq!(rig.devices.count("insert"), 0);
}

#[tokio::test]
async fn on_authenticate_enforced_only_when_required_and_on_authenticate_true() {
    // required but not on_authenticate: a credential exchange needs no attestation
    let ok = Verifier::new(Verdict::Accept);
    let rig = device_rig_with(required, Some(ok.clone()));
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let made = rig.service.register(r).await.unwrap();
    assert!(
        rig.service
            .authenticate(made.credential.expose(), None)
            .await
            .is_ok()
    );
    assert_eq!(ok.calls(), 1, "only the registration was attested");

    // required and on_authenticate: absent data fails, valid data stamps attested_at
    let ok = Verifier::new(Verdict::Accept);
    let rig = device_rig_with(
        |c| {
            c.devices.attestation_required = true;
            c.devices.attestation_on_authenticate = true;
        },
        Some(ok.clone()),
    );
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let made = rig.service.register(r).await.unwrap();
    rig.clock.advance(60);
    assert_eq!(
        failure(
            rig.service
                .authenticate_checked(made.credential.expose(), None)
                .await
                .unwrap_err()
        ),
        DeviceFailure::AttestationRequired
    );
    let proof = rig
        .service
        .authenticate(made.credential.expose(), Some(attestation()))
        .await
        .unwrap();
    assert_eq!(proof.attested_at, Some(NOW + 60));
    assert_eq!(
        ok.seen.lock().unwrap().last().map(String::as_str),
        Some("device")
    );

    // on_authenticate without required is not enforced
    let rig = device_rig_with(|c| c.devices.attestation_on_authenticate = true, None);
    let made = rig.service.register(reg("ios")).await.unwrap();
    assert!(
        rig.service
            .authenticate(made.credential.expose(), None)
            .await
            .is_ok()
    );

    // a verifier that rejects the authenticate-time data refuses the exchange
    let rig = device_rig_with(
        |c| {
            c.devices.attestation_required = true;
            c.devices.attestation_on_authenticate = true;
        },
        Some(Verifier::new(Verdict::Reject)),
    );
    // register needs an accepting verifier, so seed the device directly
    let seeded = {
        let mut d = device(5);
        let secret = "ab".repeat(32);
        let hashed = rig.hasher.hash(&secret);
        d.secret_hash = hashed.hash;
        d.hash_key_id = Some(hashed.hash_key_id);
        rig.devices.inner.insert(d.clone()).await.unwrap();
        format!("{}.{secret}", d.public_id)
    };
    assert_eq!(
        failure(
            rig.service
                .authenticate_checked(&seeded, Some(attestation()))
                .await
                .unwrap_err()
        ),
        DeviceFailure::AttestationFailed
    );
}

#[tokio::test]
async fn attestation_data_never_appears_in_logs_errors_or_rows() {
    let verifier = Verifier::new(Verdict::Error);
    let rig = device_rig_with(|_| {}, Some(verifier));
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    let err = rig.service.register_checked(r).await.unwrap_err();
    let shown = format!("{err:?} {err}");
    assert!(!shown.contains("attestation-proof-xyz"));
    assert!(
        !shown.contains("secret-detail"),
        "a verifier's error text is dropped"
    );
    // an accepted attestation is not stored either
    let rig = device_rig_with(|_| {}, Some(Verifier::new(Verdict::Accept)));
    let mut r = reg("ios");
    r.attestation = Some(attestation());
    r.metadata = Map::from_iter([("k".to_owned(), json!("v"))]);
    let made = rig.service.register(r).await.unwrap();
    let row = rig
        .devices
        .inner
        .find(&made.device.id)
        .await
        .unwrap()
        .unwrap();
    assert!(!format!("{row:?}{:?}", rig.events.events()).contains("attestation-proof-xyz"));
    assert_eq!(row.metadata.get("k"), Some(&json!("v")));
}

#[tokio::test]
async fn a_store_failure_after_a_good_credential_is_an_error_not_a_pass() {
    let rig = device_rig();
    let made = rig.service.register(reg("ios")).await.unwrap();
    rig.devices
        .fail_touch
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let err = rig
        .service
        .authenticate_checked(made.credential.expose(), None)
        .await
        .unwrap_err();
    assert!(matches!(err, DeviceError::Error(SpJwtError::Store(_))));
}

#[tokio::test]
async fn the_verifier_never_sees_the_stored_secret_hash_and_debug_redacts_the_blob() {
    let verifier = Verifier::new(Verdict::Accept);
    let rig = device_rig_with(|_| {}, Some(verifier.clone()));
    let mut data = serde_json::Map::new();
    data.insert("blob".into(), "SECRET-BLOB-VALUE".into());
    let mut reg = DeviceRegistration::new("ios");
    reg.attestation = Some(data.clone());
    reg.metadata.insert("m".into(), "SECRET-META-VALUE".into());
    let debug = format!("{reg:?}");
    assert!(
        !debug.contains("SECRET-BLOB-VALUE") && !debug.contains("SECRET-META-VALUE"),
        "{debug}"
    );
    let made = rig.service.register(reg).await.unwrap();
    rig.service
        .authenticate(made.credential.expose(), Some(data))
        .await
        .unwrap();
    let hashes = verifier.device_hashes.lock().unwrap().clone();
    assert_eq!(hashes.len(), 1);
    assert!(hashes[0].is_empty(), "the verifier got the stored hash");
    for text in verifier.debug.lock().unwrap().iter() {
        assert!(
            !text.contains("SECRET-BLOB-VALUE") && !text.contains("SECRET-META-VALUE"),
            "{text}"
        );
        assert!(!text.contains(&made.device.secret_hash), "{text}");
    }
}
