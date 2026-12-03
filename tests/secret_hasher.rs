//! SPAPI-40 Task 1: `HashKeyRepository` and `SecretHasher`.

use std::collections::BTreeMap;
use std::sync::Arc;

use sp_jwt_rust::{
    HashKeyRepository, HashKeyState, Secret, SecretHasher, SpHashKeyItemConfig, SpHashKeysConfig,
};

const KEY_A: &str = "test-only-hash-key-0123456789abcdef0123456789abcdef";
const KEY_B: &str = "other-only-hash-key-0123456789abcdef0123456789abcdef";

fn item(state: &str, key: &str) -> SpHashKeyItemConfig {
    SpHashKeyItemConfig {
        state: state.to_owned(),
        key: Some(Secret::new(key)),
    }
}

fn cfg(active: &str, items: &[(&str, &str, &str)]) -> SpHashKeysConfig {
    SpHashKeysConfig {
        active_id: active.to_owned(),
        items: items
            .iter()
            .map(|(id, state, key)| ((*id).to_owned(), item(state, key)))
            .collect::<BTreeMap<_, _>>(),
    }
}

fn hasher(cfg: &SpHashKeysConfig) -> SecretHasher {
    SecretHasher::new(Arc::new(HashKeyRepository::new(cfg).unwrap()))
}

#[test]
fn hash_is_hmac_sha256_hex_matching_php_vector() {
    // Generated with PHP: hash_hmac('sha256', 'secret', KEY_A).
    let h = hasher(&cfg("default", &[("default", "active", KEY_A)]));
    let hashed = h.hash("secret");
    assert_eq!(
        hashed.hash,
        "e7729566d364f9e90f0a42dc566a4b32654438c1d9536683a7c76d4863c76532"
    );
    assert_eq!(hashed.hash_key_id, "default");
    assert_eq!(hashed.hash.len(), 64);
}

#[test]
fn verify_true_for_correct_false_for_wrong_secret_and_wrong_length_hash() {
    let h = hasher(&cfg("default", &[("default", "active", KEY_A)]));
    let good = h.hash("secret").hash;
    assert!(h.verify("secret", &good, Some("default")));
    assert!(!h.verify("secreT", &good, Some("default")));
    assert!(!h.verify("secret", &good[..63], Some("default")));
    assert!(!h.verify("secret", &format!("{good}0"), Some("default")));
    assert!(!h.verify("secret", "", Some("default")));
    // differs only in the last / first character (a prefix-only comparison would accept)
    let mut last = good.clone();
    last.replace_range(63..64, if good.ends_with('0') { "1" } else { "0" });
    assert!(!h.verify("secret", &last, Some("default")));
    let mut first = good.clone();
    first.replace_range(0..1, if good.starts_with('0') { "1" } else { "0" });
    assert!(!h.verify("secret", &first, Some("default")));
    assert!(!h.verify("secret", &good.to_uppercase(), Some("default")));
}

#[test]
fn verify_uses_row_hash_key_id_so_legacy_key_still_verifies() {
    let old = hasher(&cfg("old", &[("old", "active", KEY_A)]));
    let stored = old.hash("secret");
    // `old` is now a legacy key and `new` is active.
    let rotated = hasher(&cfg(
        "new",
        &[("old", "legacy", KEY_A), ("new", "active", KEY_B)],
    ));
    assert!(rotated.verify("secret", &stored.hash, Some("old")));
    // a hash made by the new key does not verify under the old key id, and vice versa
    let fresh = rotated.hash("secret");
    assert_eq!(fresh.hash_key_id, "new");
    assert!(!rotated.verify("secret", &fresh.hash, Some("old")));
    assert!(rotated.verify("secret", &fresh.hash, Some("new")));
}

#[test]
fn verify_null_key_id_falls_back_to_active() {
    let h = hasher(&cfg("default", &[("default", "active", KEY_A)]));
    let good = h.hash("secret").hash;
    assert!(h.verify("secret", &good, None));
    assert!(h.verify("secret", &good, Some("")));
    let other = hasher(&cfg("default", &[("default", "active", KEY_B)]));
    assert!(!other.verify("secret", &good, None));
}

#[test]
fn compromised_or_unknown_key_never_verifies() {
    let before = hasher(&cfg("old", &[("old", "active", KEY_A)]));
    let stored = before.hash("secret").hash;
    let h = hasher(&cfg(
        "new",
        &[("old", "compromised", KEY_A), ("new", "active", KEY_B)],
    ));
    assert!(!h.verify("secret", &stored, Some("old")));
    assert!(!h.verify("secret", &stored, Some("removed")));
    // the same key, still legacy, verifies (so the refusal is the state, not the key)
    let legacy = hasher(&cfg(
        "new",
        &[("old", "legacy", KEY_A), ("new", "active", KEY_B)],
    ));
    assert!(legacy.verify("secret", &stored, Some("old")));
}

#[test]
fn keys_shorter_than_32_bytes_or_empty_are_rejected_at_construction() {
    for key in ["", "short", &KEY_A[..31]] {
        let err = HashKeyRepository::new(&cfg("default", &[("default", "active", key)]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("hash_keys.items"), "{err}");
        assert!(!err.contains("short"));
    }
    assert!(
        HashKeyRepository::new(&cfg("default", &[("default", "active", &KEY_A[..32])])).is_ok()
    );
    // a legacy key is checked too
    assert!(
        HashKeyRepository::new(&cfg(
            "default",
            &[("default", "active", KEY_A), ("old", "legacy", "tiny")]
        ))
        .is_err()
    );
    // missing key
    let mut missing = cfg("default", &[("default", "active", KEY_A)]);
    missing.items.get_mut("default").unwrap().key = None;
    assert!(HashKeyRepository::new(&missing).is_err());
    // active id not configured, compromised active key, unknown state
    assert!(HashKeyRepository::new(&cfg("nope", &[("default", "active", KEY_A)])).is_err());
    assert!(HashKeyRepository::new(&cfg("default", &[("default", "compromised", KEY_A)])).is_err());
    assert!(HashKeyRepository::new(&cfg("default", &[("default", "bogus", KEY_A)])).is_err());
}

#[test]
fn hash_key_debug_is_redacted() {
    let repo = HashKeyRepository::new(&cfg("default", &[("default", "active", KEY_A)])).unwrap();
    let shown = format!("{:?} {:?}", repo.active(), repo);
    assert!(!shown.contains(KEY_A));
    assert!(shown.contains("redacted"));
    assert_eq!(repo.active().state, HashKeyState::Active);
    let hasher = SecretHasher::new(Arc::new(repo));
    assert!(!format!("{hasher:?}").contains(KEY_A));
}

#[test]
fn dummy_verify_is_always_false_does_one_hmac_and_increments_the_test_counter() {
    let h = hasher(&cfg("default", &[("default", "active", KEY_A)]));
    assert_eq!(h.dummy_verify_count(), 0);
    assert!(!h.dummy_verify());
    assert_eq!(h.dummy_verify_count(), 1);
    // unknown key id: one dummy; known key: none
    assert!(!h.verify("secret", "x", Some("missing")));
    assert_eq!(h.dummy_verify_count(), 2);
    let good = h.hash("secret").hash;
    assert!(h.verify("secret", &good, Some("default")));
    assert_eq!(h.dummy_verify_count(), 2);
}
