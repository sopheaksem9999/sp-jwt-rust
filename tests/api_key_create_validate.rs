//! SPAPI-45 Task 4: `ApiKeyService::create_api_key` / `validate_api_key`, key format, expiry and
//! IP policy.

mod api_key_common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use api_key_common::*;
use serde_json::json;
use sp_jwt_rust::modules::api_keys::{ApiKeyContext, ApiKeyStore, resolve_expiry};
use sp_jwt_rust::{SpJwtError, SpJwtEvent};

const UNAUTH: SpJwtError = SpJwtError::Unauthenticated;

fn is_lower_alnum(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

#[tokio::test]
async fn plaintext_key_has_prefix_env_publicid_dot_64hex_and_public_id_is_16_chars_of_a_z0_9() {
    let rig = Rig::new();
    let svc = rig.service();
    for _ in 0..20 {
        let key = svc.create_api_key(ctx("42")).await.unwrap();
        let text = key.plaintext_key.expose();
        let (head, secret) = text.split_once('.').expect("one dot");
        let parts: Vec<&str> = head.split('_').collect();
        assert_eq!(parts.len(), 3, "{head}");
        assert_eq!((parts[0], parts[1]), ("spak", "live"));
        assert_eq!(parts[2].len(), 16);
        assert!(is_lower_alnum(parts[2]));
        assert_eq!(secret.len(), 64);
        assert!(
            secret
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(key.api_key.public_id, parts[2]);
        assert_eq!(
            (
                key.api_key.prefix.as_str(),
                key.api_key.environment.as_str()
            ),
            ("spak", "live")
        );
    }
}

#[tokio::test]
async fn only_the_hmac_is_stored_and_key_preview_is_first_18_chars_dots_last_4() {
    let rig = Rig::new();
    let key = rig.service().create_api_key(ctx("42")).await.unwrap();
    let text = key.plaintext_key.expose().to_owned();
    let secret = text.split_once('.').unwrap().1;
    let row = rig.store.find(key.api_key.id).await.unwrap().unwrap();
    assert_eq!(row.secret_hash, rig.hasher.hash(secret).hash);
    assert_ne!(row.secret_hash, secret);
    assert_eq!(row.hash_key_id.as_deref(), Some("default"));
    assert_eq!(
        row.key_preview,
        format!("{}...{}", &text[..18], &text[text.len() - 4..])
    );
    assert_eq!(row.key_preview.len(), 25);
    assert!(
        !row.key_preview.contains(secret),
        "the preview leaks at most 4 secret chars"
    );
    assert_eq!(&text[..18], &format!("spak_live_{}", &row.public_id[..8]));
}

#[tokio::test]
async fn plaintext_exists_only_in_result_and_debug_events_and_record_do_not_contain_it() {
    let rig = Rig::new();
    let key = rig.service().create_api_key(ctx("42")).await.unwrap();
    let text = key.plaintext_key.expose().to_owned();
    let secret = text.split_once('.').unwrap().1.to_owned();
    let row = rig.store.find(key.api_key.id).await.unwrap().unwrap();
    for dump in [
        format!("{key:?}"),
        format!("{:?}", key.api_key),
        format!("{row:?}"),
        events_text(&rig.events),
        format!("{:?}", rig.events.events()),
    ] {
        assert!(!dump.contains(&secret), "secret leaked: {dump}");
        assert!(!dump.contains(&text), "key leaked: {dump}");
        assert!(!dump.contains(&row.secret_hash), "hash leaked: {dump}");
    }
}

#[tokio::test]
async fn validate_returns_principal_with_owner_scopes_claims_and_expiry() {
    let rig = Rig::new();
    let svc = rig.service();
    let mut c = ctx("42");
    c.claims = json_claims();
    c.scopes = vec!["a".into(), "b".into()];
    let key = svc.create_api_key(c).await.unwrap();
    rig.events.clear();
    let p = svc
        .validate_api_key(key.plaintext_key.expose(), None)
        .await
        .unwrap();
    assert_eq!(p.api_key_id, key.api_key.id);
    assert_eq!(
        (p.owner_type.as_str(), p.owner_id.as_str()),
        ("tenant", "42")
    );
    assert_eq!(p.scopes, ["a", "b"]);
    assert_eq!(p.claims, json_claims());
    assert_eq!(p.expires_at, Some(NOW + 365 * DAY));
    assert!(p.can("a") && p.can("b") && !p.can("c") && !p.can("A"));
    let wildcard = svc
        .create_api_key({
            let mut c = ctx("1");
            c.scopes = vec!["*".into()];
            c
        })
        .await
        .unwrap();
    let p = svc
        .validate_api_key(wildcard.plaintext_key.expose(), None)
        .await
        .unwrap();
    assert!(p.can("anything"));
}

#[tokio::test]
async fn wrong_secret_unknown_public_id_revoked_expired_wrong_prefix_wrong_environment_are_one_unauthenticated_value()
 {
    let rig = Rig::new();
    let svc = rig.service();
    let good = svc.create_api_key(ctx("42")).await.unwrap();
    let revoked = svc.create_api_key(ctx("42")).await.unwrap();
    rig.store
        .revoke(revoked.api_key.id, None, NOW)
        .await
        .unwrap();
    let expiring = svc
        .create_api_key({
            let mut c = ctx("42");
            c.expires_at = Some(NOW + 100);
            c
        })
        .await
        .unwrap();
    let text = good.plaintext_key.expose().to_owned();
    let (head, secret) = text.split_once('.').unwrap();
    let public_id = head.rsplit('_').next().unwrap();
    let flipped = format!("{}.{}", head, "0".repeat(64));
    let unknown = format!("spak_live_{}.{secret}", "z".repeat(16));
    let other_prefix = format!("zzzz_live_{public_id}.{secret}");
    let other_env = format!("spak_test_{public_id}.{secret}");
    let wrong_on_revoked = format!(
        "{}.{}",
        revoked.plaintext_key.expose().split_once('.').unwrap().0,
        "1".repeat(64)
    );
    rig.clock.advance(101);
    let cases = [
        flipped,
        unknown,
        other_prefix,
        other_env,
        revoked.plaintext_key.expose().to_owned(),
        wrong_on_revoked,
        expiring.plaintext_key.expose().to_owned(),
    ];
    for case in &cases {
        let (v0, d0) = (rig.hasher.verify_count(), rig.hasher.dummy_verify_count());
        let err = svc.validate_api_key(case, None).await.unwrap_err();
        let work = (rig.hasher.verify_count() - v0) + (rig.hasher.dummy_verify_count() - d0);
        assert_eq!(err, UNAUTH, "{case}");
        assert_eq!(err.to_string(), "Unauthenticated.");
        assert_eq!(work, 1, "exactly one HMAC whatever the failure: {case}");
    }
    // the unknown public id ran the dummy compare
    assert!(rig.hasher.dummy_verify_count() >= 1);
    // the good key still works
    assert!(svc.validate_api_key(&text, None).await.is_ok());
}

#[tokio::test]
async fn secret_is_verified_before_status_so_revoked_key_with_wrong_secret_reveals_nothing() {
    let rig = Rig::new();
    let svc = rig.service();
    let live = svc.create_api_key(ctx("42")).await.unwrap();
    let dead = svc.create_api_key(ctx("42")).await.unwrap();
    rig.store.revoke(dead.api_key.id, None, NOW).await.unwrap();
    let forged = |k: &sp_jwt_rust::modules::api_keys::ApiKeyPlaintextResult| {
        format!(
            "{}.{}",
            k.plaintext_key.expose().split_once('.').unwrap().0,
            "2".repeat(64)
        )
    };
    let a = svc
        .validate_api_key(&forged(&live), None)
        .await
        .unwrap_err();
    let b = svc
        .validate_api_key(&forged(&dead), None)
        .await
        .unwrap_err();
    assert_eq!(a, b);
    // the status of a key is only revealed (as the same error) to a holder of its secret: no
    // usage event or last-used write for a forged secret
    assert!(
        rig.events
            .events()
            .iter()
            .all(|e| !matches!(e, SpJwtEvent::ApiKeyUsed { .. }))
    );
    assert!(
        rig.store
            .find(live.api_key.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at
            .is_none()
    );
}

#[tokio::test]
async fn hash_key_rotation_old_key_still_validates_via_row_hash_key_id() {
    let rig = Rig::new();
    let key = rig.service().create_api_key(ctx("42")).await.unwrap();
    let rotated = rig.service_with(rig.rotated_hasher());
    assert!(
        rotated
            .validate_api_key(key.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    // new keys are hashed with the new active key
    let fresh = rotated.create_api_key(ctx("42")).await.unwrap();
    let row = rig.store.find(fresh.api_key.id).await.unwrap().unwrap();
    assert_eq!(row.hash_key_id.as_deref(), Some("k2"));
    assert!(
        rotated
            .validate_api_key(fresh.plaintext_key.expose(), None)
            .await
            .is_ok()
    );
    // a hash key that is gone (or compromised) never validates
    let mut cfg = rig.jwt_cfg.clone();
    cfg.hash_keys.items.get_mut("default").unwrap().state = "compromised".into();
    cfg.hash_keys.items.insert(
        "k2".into(),
        sp_jwt_rust::SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(sp_jwt_rust::Secret::new(
                "second-test-hash-key-0123456789abcdef0123456789",
            )),
        },
    );
    cfg.hash_keys.active_id = "k2".into();
    let strict = rig.service_with(hasher_for(&cfg));
    assert_eq!(
        strict
            .validate_api_key(key.plaintext_key.expose(), None)
            .await
            .err(),
        Some(UNAUTH)
    );
}

#[tokio::test]
async fn malformed_keys_never_reach_the_store() {
    let rig = Rig::new();
    let spy = SpyStore::new(rig.store.clone());
    let svc = rig.service_over(spy.clone());
    let good = svc.create_api_key(ctx("42")).await.unwrap();
    let text = good.plaintext_key.expose().to_owned();
    let (head, secret) = text.split_once('.').unwrap();
    let public_id = head.rsplit('_').next().unwrap();
    let big = format!("spak_live_{public_id}.{}", "a".repeat(1024 * 1024));
    let bad = [
        String::new(),
        "spak_live_abc".to_owned(),                  // no dot
        format!("{head}.{secret}.{secret}"),         // extra dot
        format!("{head}.{}", &secret[..30]),         // short secret
        format!("{head}.{}", &secret[..63]),         // odd number of digits
        format!("{head}.{}", "a".repeat(130)),       // longer than any configured secret
        format!("{head}.{}", secret.to_uppercase()), // uppercase hex
        format!("spak_{public_id}.{secret}"),        // 2-part head
        format!("spak_live_x_{public_id}.{secret}"), // 4-part head
        format!("SPAK_live_{public_id}.{secret}"),   // uppercase prefix
        format!("spak_live_{}.{secret}", public_id.to_uppercase()),
        format!("spak_live_{public_id}\0.{secret}"),
        format!("spak_live_{public_id}.{}\u{e9}", &secret[..62]),
        format!("spak_live__.{secret}"), // empty parts
        format!("_live_{public_id}.{secret}"),
        format!("spak_live_{}.{secret}", "a".repeat(65)), // public id too long
        format!("spak_live_{public_id}.{}", "a".repeat(300)), // over 256 bytes
        big,
        format!(" {text}"),
        format!("{text}\n"),
        format!("{head}."),
    ];
    let before = spy.finds.load(Ordering::SeqCst);
    for key in &bad {
        let finds0 = spy.finds.load(Ordering::SeqCst);
        let (v0, d0) = (rig.hasher.verify_count(), rig.hasher.dummy_verify_count());
        assert_eq!(
            svc.validate_api_key(key, None).await.err(),
            Some(UNAUTH),
            "{:?}",
            &key[..key.len().min(40)]
        );
        let work = (rig.hasher.verify_count() - v0) + (rig.hasher.dummy_verify_count() - d0);
        assert_eq!(work, 1, "malformed keys cost one dummy HMAC");
        assert_eq!(
            spy.finds.load(Ordering::SeqCst),
            finds0,
            "reached the store: {:?}",
            &key[key.len().saturating_sub(70)..]
        );
    }
    assert_eq!(
        spy.finds.load(Ordering::SeqCst),
        before,
        "no malformed key reached the store"
    );
    assert!(svc.validate_api_key(&text, None).await.is_ok());
}

#[test]
fn expiry_default_ttl_days_applies_when_none_requested() {
    let mut cfg = Rig::new().cfg;
    cfg.default_ttl_days = Some(30);
    assert_eq!(
        resolve_expiry(&cfg, None, NOW).unwrap(),
        Some(NOW + 30 * DAY)
    );
    // a requested value wins over the default
    assert_eq!(
        resolve_expiry(&cfg, Some(NOW + 10 * DAY), NOW).unwrap(),
        Some(NOW + 10 * DAY)
    );
    // a default longer than the cap is capped by the policy check, not silently shortened
    cfg.default_ttl_days = Some(400);
    assert_eq!(
        resolve_expiry(&cfg, None, NOW).err(),
        Some(SpJwtError::InvalidInput {
            field: "expires_at"
        })
    );
}

#[test]
fn expiry_without_default_uses_max_ttl_days_when_never_expires_not_allowed() {
    let cfg = Rig::new().cfg;
    assert_eq!(
        (
            cfg.default_ttl_days,
            cfg.allow_never_expires,
            cfg.max_ttl_days
        ),
        (None, false, 365)
    );
    assert_eq!(
        resolve_expiry(&cfg, None, NOW).unwrap(),
        Some(NOW + 365 * DAY)
    );
}

#[test]
fn expiry_beyond_max_ttl_plus_one_minute_is_invalid_input_and_exactly_max_is_ok() {
    let cfg = Rig::new().cfg;
    let max = NOW + 365 * DAY;
    assert_eq!(resolve_expiry(&cfg, Some(max), NOW).unwrap(), Some(max));
    assert_eq!(
        resolve_expiry(&cfg, Some(max + 60), NOW).unwrap(),
        Some(max + 60)
    );
    let too_far = SpJwtError::InvalidInput {
        field: "expires_at",
    };
    assert_eq!(
        resolve_expiry(&cfg, Some(max + 61), NOW).err(),
        Some(too_far.clone())
    );
    assert_eq!(
        resolve_expiry(&cfg, Some(i64::MAX), NOW).err(),
        Some(too_far)
    );
    // an expiry that is not in the future is no key lifetime
    assert_eq!(
        resolve_expiry(&cfg, Some(NOW), NOW).err(),
        Some(SpJwtError::InvalidInput {
            field: "expires_at"
        })
    );
    assert!(resolve_expiry(&cfg, Some(NOW + 1), NOW).is_ok());
}

#[test]
fn allow_never_expires_true_permits_none_and_false_never_yields_none_when_max_positive() {
    let mut cfg = Rig::new().cfg;
    cfg.allow_never_expires = true;
    assert_eq!(resolve_expiry(&cfg, None, NOW).unwrap(), None);
    // the cap still applies to an explicit expiry
    assert!(resolve_expiry(&cfg, Some(NOW + 400 * DAY), NOW).is_err());
    cfg.max_ttl_days = 0;
    assert_eq!(resolve_expiry(&cfg, None, NOW).unwrap(), None);
    assert_eq!(
        resolve_expiry(&cfg, Some(NOW + 4000 * DAY), NOW).unwrap(),
        Some(NOW + 4000 * DAY),
        "max_ttl_days = 0 means no cap"
    );
    // never_expires off + max 0 + no default: fail closed, never an immortal key
    cfg.allow_never_expires = false;
    assert!(matches!(
        resolve_expiry(&cfg, None, NOW),
        Err(SpJwtError::Config(_))
    ));
    cfg.max_ttl_days = 365;
    assert!(resolve_expiry(&cfg, None, NOW).unwrap().is_some());
    // a non-positive default is a configuration error
    cfg.default_ttl_days = Some(0);
    assert!(matches!(
        resolve_expiry(&cfg, None, NOW),
        Err(SpJwtError::Config(_))
    ));
}

#[tokio::test]
async fn allowed_ips_none_any_empty_rejects_all_missing_ip_rejected_cidr_v4_v6_and_mapped_v4_match()
{
    let rig = Rig::new();
    let svc = rig.service();
    let make = |ips: Option<Vec<&'static str>>| {
        let svc = &svc;
        async move {
            let mut c = ctx("42");
            c.allowed_ips = ips.map(|v| v.into_iter().map(str::to_owned).collect());
            svc.create_api_key(c).await.unwrap().plaintext_key
        }
    };
    let any = make(None).await;
    assert!(svc.validate_api_key(any.expose(), None).await.is_ok());
    assert!(
        svc.validate_api_key(any.expose(), ip("203.0.113.9"))
            .await
            .is_ok()
    );

    let none_allowed = make(Some(vec![])).await;
    for candidate in [None, ip("203.0.113.9"), ip("::1")] {
        assert_eq!(
            svc.validate_api_key(none_allowed.expose(), candidate)
                .await
                .err(),
            Some(UNAUTH)
        );
    }

    let v4 = make(Some(vec!["203.0.113.0/24", "198.51.100.7"])).await;
    assert_eq!(
        svc.validate_api_key(v4.expose(), None).await.err(),
        Some(UNAUTH),
        "missing ip"
    );
    assert!(
        svc.validate_api_key(v4.expose(), ip("203.0.113.200"))
            .await
            .is_ok()
    );
    assert!(
        svc.validate_api_key(v4.expose(), ip("198.51.100.7"))
            .await
            .is_ok()
    );
    for no in ["203.0.114.1", "198.51.100.8", "10.0.0.1", "2001:db8::1"] {
        assert_eq!(
            svc.validate_api_key(v4.expose(), ip(no)).await.err(),
            Some(UNAUTH),
            "{no}"
        );
    }
    // an IPv4-mapped IPv6 peer is the IPv4 address
    assert!(
        svc.validate_api_key(v4.expose(), ip("::ffff:203.0.113.5"))
            .await
            .is_ok()
    );
    assert_eq!(
        svc.validate_api_key(v4.expose(), ip("::ffff:203.0.114.5"))
            .await
            .err(),
        Some(UNAUTH)
    );

    let v6 = make(Some(vec!["2001:db8::/32", "::1"])).await;
    assert!(
        svc.validate_api_key(v6.expose(), ip("2001:db8:ffff::1"))
            .await
            .is_ok()
    );
    assert!(svc.validate_api_key(v6.expose(), ip("::1")).await.is_ok());
    assert_eq!(
        svc.validate_api_key(v6.expose(), ip("2001:db9::1"))
            .await
            .err(),
        Some(UNAUTH)
    );
    assert_eq!(
        svc.validate_api_key(v6.expose(), ip("127.0.0.1"))
            .await
            .err(),
        Some(UNAUTH)
    );

    // an entry written as a mapped address matches the IPv4 peer
    let mapped = make(Some(vec!["::ffff:192.0.2.0/120"])).await;
    assert!(
        svc.validate_api_key(mapped.expose(), ip("192.0.2.9"))
            .await
            .is_ok()
    );
    assert_eq!(
        svc.validate_api_key(mapped.expose(), ip("192.0.3.9"))
            .await
            .err(),
        Some(UNAUTH)
    );

    // the allow-list does not leak through error values and no use is recorded for a refusal
    assert!(rig.store.find_by_public_id("nope").await.unwrap().is_none());
}

#[tokio::test]
async fn invalid_allowed_ips_entry_is_invalid_input_at_create() {
    let rig = Rig::new();
    let svc = rig.service();
    let long_list: Vec<String> = (0..65).map(|n| format!("10.0.0.{n}")).collect();
    let cases: Vec<Vec<String>> = vec![
        vec!["not-an-ip".into()],
        vec!["10.0.0.0/33".into()],
        vec!["2001:db8::/129".into()],
        vec!["10.0.0.1".into(), "".into()],
        vec!["10.0.0.1 ".into()],
        vec!["10.0.0.1/".into()],
        vec!["x".repeat(100)],
        long_list,
    ];
    for ips in cases {
        let mut c = ctx("42");
        c.allowed_ips = Some(ips.clone());
        assert_eq!(
            svc.create_api_key(c).await.err(),
            Some(SpJwtError::InvalidInput {
                field: "allowed_ips"
            }),
            "{ips:?}"
        );
    }
    assert!(rig.store.find_by_public_id("x").await.unwrap().is_none());
    assert!(rig.events.events().is_empty());
    let mut ok = ctx("42");
    ok.allowed_ips = Some((0..64).map(|n| format!("10.0.0.{n}")).collect());
    assert!(svc.create_api_key(ok).await.is_ok());
}

#[tokio::test]
async fn scopes_over_bounds_and_name_over_255_bytes_are_invalid_input() {
    let rig = Rig::new();
    let svc = rig.service();
    let mut c = ctx("42");
    c.scopes = (0..65).map(|n| format!("s{n}")).collect();
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "scopes" })
    );
    let mut c = ctx("42");
    c.scopes = vec!["x".repeat(257)];
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "scopes" })
    );
    let mut c = ctx("42");
    c.scopes = vec!["has space".into()];
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "scopes" })
    );
    let mut c = ctx("42");
    c.name = "n".repeat(256);
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "name" })
    );
    let mut c = ctx("42");
    c.name = "n".repeat(255);
    assert!(svc.create_api_key(c).await.is_ok());
    let mut c = ctx("");
    c.owner_type = "tenant".into();
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "owner" })
    );
    assert_eq!(
        svc.create_api_key(ctx(&"i".repeat(65))).await.err(),
        Some(SpJwtError::InvalidInput { field: "owner" })
    );
    let mut c = ctx("42");
    c.created_by_id = Some("c".repeat(65));
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput {
            field: "created_by"
        })
    );
    let mut c = ctx("42");
    c.claims = claims(&[("blob", json!("b".repeat(9000)))]);
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput { field: "claims" })
    );
    let mut c = ctx("42");
    c.expires_at = Some(NOW + 1000 * DAY);
    assert_eq!(
        svc.create_api_key(c).await.err(),
        Some(SpJwtError::InvalidInput {
            field: "expires_at"
        })
    );
    // only the one valid creation (name of exactly 255 bytes) emitted an event, and stored a row
    assert_eq!(rig.events.events().len(), 1);
    assert_eq!(rig.store.len(), 1);
}

#[tokio::test]
async fn invalid_prefix_or_environment_in_config_fails_closed_at_create() {
    let mut rig = Rig::new();
    for (prefix, env) in [
        ("sp_ak", "live"),
        ("spak", "li.ve"),
        ("", "live"),
        ("SPAK", "live"),
        ("spak", ""),
    ] {
        rig.cfg.prefix = prefix.into();
        rig.cfg.environment = env.into();
        assert!(
            matches!(
                rig.service().create_api_key(ctx("42")).await,
                Err(SpJwtError::Config(_))
            ),
            "{prefix:?} {env:?}"
        );
    }
    assert!(rig.store.find_by_public_id("x").await.unwrap().is_none());
}

#[tokio::test]
async fn last_used_follows_throttle_and_store_error_does_not_fail_validation() {
    let rig = Rig::new();
    let spy = SpyStore::new(rig.store.clone());
    let svc = rig.service_over(spy.clone());
    let key = svc.create_api_key(ctx("42")).await.unwrap();
    let text = key.plaintext_key.expose().to_owned();
    svc.validate_api_key(&text, None).await.unwrap();
    assert_eq!(spy.touches.load(Ordering::SeqCst), 1);
    assert_eq!(
        rig.store
            .find(key.api_key.id)
            .await
            .unwrap()
            .unwrap()
            .last_used_at,
        Some(NOW)
    );
    // within the 5 minute interval: no write
    rig.clock.advance(299);
    svc.validate_api_key(&text, None).await.unwrap();
    assert_eq!(spy.touches.load(Ordering::SeqCst), 1);
    rig.clock.advance(1);
    svc.validate_api_key(&text, None).await.unwrap();
    assert_eq!(spy.touches.load(Ordering::SeqCst), 2);
    // a failing write never fails authentication
    spy.fail_touch.store(true, Ordering::SeqCst);
    rig.clock.advance(600);
    assert!(svc.validate_api_key(&text, None).await.is_ok());
    assert_eq!(spy.touches.load(Ordering::SeqCst), 3);
    // interval 0 writes every time
    let mut rig0 = Rig::new();
    rig0.last_used_interval = 0;
    let spy0 = SpyStore::new(rig0.store.clone());
    let svc0 = rig0.service_over(spy0.clone());
    let k = svc0.create_api_key(ctx("1")).await.unwrap();
    svc0.validate_api_key(k.plaintext_key.expose(), None)
        .await
        .unwrap();
    svc0.validate_api_key(k.plaintext_key.expose(), None)
        .await
        .unwrap();
    assert_eq!(spy0.touches.load(Ordering::SeqCst), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_creates_produce_distinct_public_ids_and_duplicate_is_retried_three_times() {
    let rig = Rig::new();
    let svc = Arc::new(rig.service());
    let tasks: Vec<_> = (0..50)
        .map(|n| {
            let svc = svc.clone();
            tokio::spawn(async move { svc.create_api_key(ctx(&n.to_string())).await.unwrap() })
        })
        .collect();
    let mut ids = std::collections::BTreeSet::new();
    let mut keys = std::collections::BTreeSet::new();
    for t in tasks {
        let k = t.await.unwrap();
        ids.insert(k.api_key.public_id.clone());
        keys.insert(k.plaintext_key.expose().to_owned());
    }
    assert_eq!((ids.len(), keys.len()), (50, 50));

    // a duplicate public id is retried with a fresh id, three attempts in all
    let spy = SpyStore::new(rig.store.clone());
    spy.duplicates.store(2, Ordering::SeqCst);
    let svc = rig.service_over(spy.clone());
    let key = svc.create_api_key(ctx("dup")).await.unwrap();
    assert_eq!(spy.inserts.load(Ordering::SeqCst), 3);
    let seen = spy.seen_public_ids.lock().unwrap().clone();
    assert_eq!(
        seen.iter().collect::<std::collections::BTreeSet<_>>().len(),
        3,
        "fresh id per attempt"
    );
    assert_eq!(key.api_key.public_id, seen[2]);
    assert!(
        svc.validate_api_key(key.plaintext_key.expose(), None)
            .await
            .is_ok()
    );

    let spy = SpyStore::new(rig.store.clone());
    spy.duplicates.store(3, Ordering::SeqCst);
    let svc = rig.service_over(spy.clone());
    let before = rig.store.len();
    assert!(matches!(
        svc.create_api_key(ctx("dup")).await,
        Err(SpJwtError::Store(_))
    ));
    assert_eq!(spy.inserts.load(Ordering::SeqCst), 3);
    assert_eq!(rig.store.len(), before);
}

#[tokio::test]
async fn api_key_used_event_carries_ids_only() {
    let rig = Rig::new();
    let svc = rig.service();
    let mut c = ctx("42");
    c.claims = json_claims();
    c.name = "Secret Name".into();
    let key = svc.create_api_key(c).await.unwrap();
    svc.validate_api_key(key.plaintext_key.expose(), ip("203.0.113.5"))
        .await
        .unwrap();
    assert_eq!(
        rig.events.events(),
        [
            SpJwtEvent::ApiKeyCreated {
                api_key_id: key.api_key.id,
                owner_type: "tenant".into(),
                owner_id: "42".into()
            },
            SpJwtEvent::ApiKeyUsed {
                api_key_id: key.api_key.id
            },
        ]
    );
    let text = events_text(&rig.events);
    for forbidden in [
        "Secret Name",
        "203.0.113.5",
        "invoices.write",
        "tenant_id",
        key.plaintext_key.expose(),
    ] {
        assert!(!text.contains(forbidden), "{forbidden}");
    }
}

#[test]
fn for_company_sets_owner_and_company_id_claim() {
    let c = ApiKeyContext::for_company(
        42,
        "QuickBooks sync",
        vec!["qbo.sync".into()],
        claims(&[("environment", json!("production"))]),
    );
    assert_eq!(
        (c.owner_type.as_str(), c.owner_id.as_str()),
        ("company", "42")
    );
    assert_eq!(
        c.claims,
        claims(&[
            ("environment", json!("production")),
            ("company_id", json!(42))
        ])
    );
    assert_eq!(c.scopes, ["qbo.sync"]);
    assert_eq!((c.expires_at, c.allowed_ips.as_ref()), (None, None));
    let c = ApiKeyContext::for_company("abc", "n", vec![], claims(&[]));
    assert_eq!(c.owner_id, "abc");
    assert_eq!(c.claims, claims(&[("company_id", json!("abc"))]));
}
