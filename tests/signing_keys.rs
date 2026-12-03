//! SPAPI-39 Task 1: algorithm allow-list, key states, `ConfigSigningKeyRepository`.

use std::str::FromStr;

use sp_jwt_rust::testing::{second_rsa_test_keys, test_config, test_keys};
use sp_jwt_rust::{
    ConfigSigningKeyRepository, KeyState, Secret, SigningKeyRepository, SpAlgorithm, SpJwtConfig,
    SpJwtError,
};

fn repo(cfg: &SpJwtConfig) -> ConfigSigningKeyRepository {
    ConfigSigningKeyRepository::new(cfg).expect("valid test config")
}

/// Active `test-key` plus a second RSA key `old-key` in the given state.
fn with_old(state: &str) -> SpJwtConfig {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys
        .items
        .insert("old-key".into(), second_rsa_test_keys().item(state));
    cfg
}

#[test]
fn parse_algorithm_accepts_six_and_rejects_none_and_hs256() {
    for a in SpAlgorithm::ALL {
        assert_eq!(SpAlgorithm::from_str(a.as_str()).unwrap(), a);
    }
    for bad in [
        "none", "NONE", "HS256", "HS512", "PS256", "rs256", "", "RS256 ",
    ] {
        assert!(SpAlgorithm::from_str(bad).is_err(), "{bad}");
    }
    assert_eq!(SpAlgorithm::EdDsa.as_str(), "EdDSA");
}

#[test]
fn active_key_must_have_private_key_and_be_active() {
    let r = repo(&test_config(SpAlgorithm::Rs256));
    let key = r.active().unwrap();
    assert_eq!(key.kid, "test-key");
    assert_eq!(key.state, KeyState::Active);
    assert!(key.can_sign() && key.can_verify());

    // public-only active key
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.items.insert(
        "test-key".into(),
        test_keys(SpAlgorithm::Rs256).public_item("active"),
    );
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());

    // active kid is a previous-state key
    let mut cfg = with_old("previous");
    cfg.keys.active_kid = Some("old-key".into());
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());

    // no active kid / unknown active kid
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.active_kid = None;
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
    cfg.keys.active_kid = Some("missing".into());
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}

#[test]
fn active_kid_in_compromised_list_fails_construction() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.compromised_kids = vec!["test-key".into()];
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}

#[test]
fn compromised_env_list_beats_item_state() {
    let mut cfg = with_old("active");
    cfg.keys.compromised_kids = vec!["old-key".into()];
    let r = repo(&cfg);
    assert!(r.for_verification("old-key").is_err());
    assert!(r.for_verification("test-key").is_ok());
}

#[test]
fn previous_kids_env_demotes_active_item_to_previous_verify_only() {
    let mut cfg = with_old("active");
    cfg.keys.previous_kids = vec!["old-key".into()];
    let r = repo(&cfg);
    let old = r.for_verification("old-key").unwrap();
    assert_eq!(old.state, KeyState::Previous);
    assert!(old.can_verify() && !old.can_sign());
}

#[test]
fn public_keys_lists_active_then_previous_never_compromised() {
    let mut cfg = with_old("previous");
    let mut third = test_keys(SpAlgorithm::Rs256).item("compromised");
    third.state = "active".into();
    cfg.keys.items.insert("aaa-bad".into(), third);
    cfg.keys.compromised_kids = vec!["aaa-bad".into()];
    let r = repo(&cfg);
    let kids: Vec<String> = r
        .public_keys(false)
        .unwrap()
        .into_iter()
        .map(|k| k.kid)
        .collect();
    assert_eq!(kids, ["test-key", "old-key"]);
    let active: Vec<String> = r
        .public_keys(true)
        .unwrap()
        .into_iter()
        .map(|k| k.kid)
        .collect();
    assert_eq!(active, ["test-key"]);
}

#[test]
fn unknown_empty_and_malformed_kid_are_rejected() {
    let r = repo(&test_config(SpAlgorithm::Rs256));
    let long = "a".repeat(101);
    for kid in [
        "",
        "nope",
        "../x",
        long.as_str(),
        "a\u{0}b",
        "é",
        "a b",
        "test-key\n",
    ] {
        assert_eq!(
            r.for_verification(kid).unwrap_err(),
            SpJwtError::Unauthenticated,
            "{kid:?}"
        );
    }
    assert!(r.for_verification("test-key").is_ok());
    // exactly 100 valid chars is within bounds (still unknown)
    assert!(r.for_verification(&"a".repeat(100)).is_err());
}

#[test]
fn verification_keys_carry_no_private_material() {
    let r = repo(&test_config(SpAlgorithm::Rs256));
    assert!(!r.for_verification("test-key").unwrap().can_sign());
    assert!(r.public_keys(false).unwrap().iter().all(|k| !k.can_sign()));
}

#[test]
fn debug_output_never_contains_pem_body() {
    let material = test_keys(SpAlgorithm::Rs256);
    let r = repo(&test_config(SpAlgorithm::Rs256));
    let key = r.active().unwrap();
    let dump = format!("{key:?}");
    assert!(dump.contains("test-key"));
    for pem in [material.private_pem(), material.public_pem()] {
        let body: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        assert!(body.len() > 3);
        for line in body {
            assert!(!dump.contains(line.trim()), "Debug leaked key text");
        }
    }
    assert!(!dump.contains("BEGIN"));
    assert!(!format!("{r:?}").contains("BEGIN"));
}

#[test]
fn construction_errors_never_contain_key_text() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = test_keys(SpAlgorithm::Rs256).item("active");
    item.private_key = Some(Secret::new(
        "-----BEGIN PRIVATE KEY-----\nTOPSECRETBODY\n-----END PRIVATE KEY-----",
    ));
    item.private_key_path = None;
    cfg.keys.items.insert("test-key".into(), item);
    let err = ConfigSigningKeyRepository::new(&cfg).unwrap_err();
    assert!(!err.to_string().contains("TOPSECRETBODY"));
    assert!(!err.to_string().contains("BEGIN"));
}

#[test]
fn rsa_key_with_es256_algorithm_fails_construction() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.algorithm = "ES256".into();
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
    // and the converse
    let mut cfg = test_config(SpAlgorithm::Es256);
    cfg.algorithm = "RS256".into();
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
    // P-256 key with ES384
    cfg.algorithm = "ES384".into();
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
    cfg.algorithm = "HS256".into();
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}

#[test]
fn every_algorithm_loads_its_fixture_pair() {
    for a in SpAlgorithm::ALL {
        let r = repo(&test_config(a));
        assert_eq!(r.active().unwrap().algorithm, a);
    }
}

#[test]
fn mismatched_public_and_private_key_fails_construction() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = test_keys(SpAlgorithm::Rs256).item("active");
    item.public_key_path = Some(second_rsa_test_keys().public_path);
    cfg.keys.items.insert("test-key".into(), item);
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}

#[test]
fn private_pem_given_as_public_key_is_rejected() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = test_keys(SpAlgorithm::Rs256).item("active");
    item.public_key_path = Some(item.private_key_path.clone().unwrap());
    cfg.keys.items.insert("test-key".into(), item);
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}

#[test]
fn inline_pem_and_private_only_forms_are_supported() {
    let m = test_keys(SpAlgorithm::Es256);
    let mut cfg = test_config(SpAlgorithm::Es256);
    let mut item = sp_jwt_rust::SpKeyItemConfig {
        state: "active".into(),
        ..Default::default()
    };
    item.private_key = Some(Secret::new(m.private_pem()));
    cfg.keys.items.insert("test-key".into(), item);
    let key = repo(&cfg).active().unwrap();
    assert!(key.can_sign());
    assert!(key.public_pem.contains("BEGIN PUBLIC KEY"));
}

#[test]
fn oversized_key_file_is_rejected() {
    let dir = std::env::temp_dir().join(format!("spjwt-big-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let big = dir.join("big.pem");
    std::fs::write(&big, vec![b'a'; 70 * 1024]).unwrap();
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = test_keys(SpAlgorithm::Rs256).item("active");
    item.private_key_path = Some(big.to_string_lossy().into_owned());
    cfg.keys.items.insert("test-key".into(), item);
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn flush_rereads_key_files() {
    let dir = std::env::temp_dir().join(format!("spjwt-flush-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (test_keys(SpAlgorithm::Rs256), second_rsa_test_keys());
    let (priv_p, pub_p) = (dir.join("k.private.pem"), dir.join("k.public.pem"));
    std::fs::copy(&a.private_path, &priv_p).unwrap();
    std::fs::copy(&a.public_path, &pub_p).unwrap();
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = a.item("active");
    item.private_key_path = Some(priv_p.to_string_lossy().into_owned());
    item.public_key_path = Some(pub_p.to_string_lossy().into_owned());
    cfg.keys.items.insert("test-key".into(), item);
    let r = repo(&cfg);
    let before = r.active().unwrap().public_pem;

    std::fs::copy(&b.private_path, &priv_p).unwrap();
    std::fs::copy(&b.public_path, &pub_p).unwrap();
    assert_eq!(
        r.active().unwrap().public_pem,
        before,
        "served from memory until flush"
    );
    r.flush();
    let after = r.active().unwrap().public_pem;
    assert_ne!(after, before);

    // a failed re-read keeps the last good keys
    std::fs::remove_file(&priv_p).unwrap();
    r.flush();
    assert_eq!(r.active().unwrap().public_pem, after);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn reconfigure_applies_a_new_compromised_list_atomically() {
    let mut cfg = with_old("previous");
    let r = repo(&cfg);
    assert!(r.for_verification("old-key").is_ok());
    cfg.keys.compromised_kids = vec!["old-key".into()];
    r.reconfigure(&cfg).unwrap();
    assert!(r.for_verification("old-key").is_err());
    // an invalid new config is refused and the old state is kept
    cfg.keys.compromised_kids = vec!["test-key".into()];
    assert!(r.reconfigure(&cfg).is_err());
    assert!(r.for_verification("test-key").is_ok());
}

#[test]
fn rsa_key_under_2048_bits_is_refused() {
    use rsa::pkcs8::{EncodePrivateKey, LineEnding};
    let weak = rsa::RsaPrivateKey::new(&mut rand::rngs::OsRng, 1024).unwrap();
    let pem = weak.to_pkcs8_pem(LineEnding::LF).unwrap();
    let mut cfg = test_config(SpAlgorithm::Rs256);
    let mut item = sp_jwt_rust::SpKeyItemConfig {
        state: "active".into(),
        ..Default::default()
    };
    item.private_key = Some(Secret::new(pem.as_str()));
    cfg.keys.items.insert("test-key".into(), item);
    assert!(ConfigSigningKeyRepository::new(&cfg).is_err());
}
