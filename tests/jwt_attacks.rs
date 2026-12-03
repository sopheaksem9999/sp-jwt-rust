//! SPAPI-39 Task 4: `JwtCodec::verify` (pinned algorithm, kid states, skew, iss/aud, limits).

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, EncodingKey};
use serde_json::{Map, Value, json};
use sp_jwt_rust::testing::{second_rsa_test_keys, test_config, test_keys};
use sp_jwt_rust::token::{JwtCodec, NewAccessClaims, VerifyFailure};
use sp_jwt_rust::{ConfigSigningKeyRepository, FixedClock, SpAlgorithm, SpJwtConfig, SpJwtError};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn b64(v: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(v)
}

struct Fx {
    codec: JwtCodec,
    cfg: SpJwtConfig,
}

fn fx_with(cfg: SpJwtConfig) -> Fx {
    let repo = Arc::new(ConfigSigningKeyRepository::new(&cfg).unwrap());
    Fx {
        codec: JwtCodec::new(repo, &cfg, Arc::new(FixedClock::new(NOW))),
        cfg,
    }
}

fn fx() -> Fx {
    fx_with(test_config(SpAlgorithm::Rs256))
}

fn new_claims() -> NewAccessClaims {
    NewAccessClaims {
        sub: "42".into(),
        jti: Uuid::from_u128(1),
        sid: Uuid::from_u128(2),
        scopes: vec!["a".into()],
        subject: None,
        audience: None,
        custom: Map::new(),
    }
}

fn good_payload(f: &Fx) -> Value {
    serde_json::to_value(f.codec.claims_for(new_claims()).unwrap()).unwrap()
}

/// Signs `header`.`payload` exactly as given with the RSA fixture key (a valid signature over
/// attacker-chosen content), so only the behaviour under test can reject it.
fn forge(header: &Value, payload: &Value) -> String {
    let key =
        EncodingKey::from_rsa_pem(test_keys(SpAlgorithm::Rs256).private_pem().as_bytes()).unwrap();
    let msg = format!(
        "{}.{}",
        b64(header.to_string().as_bytes()),
        b64(payload.to_string().as_bytes())
    );
    let sig = jsonwebtoken::crypto::sign(msg.as_bytes(), &key, Algorithm::RS256).unwrap();
    format!("{msg}.{sig}")
}

fn std_header() -> Value {
    json!({"alg":"RS256","typ":"JWT","kid":"test-key"})
}

fn fail(f: &Fx, jwt: &str) -> VerifyFailure {
    assert_eq!(
        f.codec.verify(jwt).unwrap_err(),
        SpJwtError::Unauthenticated
    );
    f.codec.verify_detailed(jwt).unwrap_err()
}

#[test]
fn valid_token_verifies_for_active_and_previous_kid() {
    let f = fx();
    let (jwt, _) = f
        .codec
        .sign(&f.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    let claims = f.codec.verify(&jwt).unwrap();
    assert_eq!(
        (claims.sub.as_str(), claims.scopes.as_slice()),
        ("42", ["a".to_owned()].as_slice())
    );

    // previous: token signed by the old key, config now lists it as previous
    let mut old_cfg = test_config(SpAlgorithm::Rs256);
    old_cfg.keys.active_kid = Some("old-key".into());
    old_cfg.keys.items.clear();
    old_cfg
        .keys
        .items
        .insert("old-key".into(), second_rsa_test_keys().item("active"));
    let old = fx_with(old_cfg);
    let (old_jwt, kid) = old
        .codec
        .sign(&old.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    assert_eq!(kid, "old-key");

    let mut rotated = test_config(SpAlgorithm::Rs256);
    rotated.keys.items.insert(
        "old-key".into(),
        second_rsa_test_keys().public_item("previous"),
    );
    let r = fx_with(rotated);
    assert!(r.codec.verify(&old_jwt).is_ok());
    // and the new active key's tokens still verify
    let (new_jwt, _) = r
        .codec
        .sign(&r.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    assert!(r.codec.verify(&new_jwt).is_ok());
}

#[test]
fn compromised_kid_rejected_even_with_valid_signature() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.items.insert(
        "old-key".into(),
        second_rsa_test_keys().public_item("previous"),
    );
    // token signed by the (real) old key
    let mut old_cfg = test_config(SpAlgorithm::Rs256);
    old_cfg.keys.active_kid = Some("old-key".into());
    old_cfg.keys.items.clear();
    old_cfg
        .keys
        .items
        .insert("old-key".into(), second_rsa_test_keys().item("active"));
    let old = fx_with(old_cfg);
    let (jwt, _) = old
        .codec
        .sign(&old.codec.claims_for(new_claims()).unwrap())
        .unwrap();

    assert!(
        fx_with(cfg.clone()).codec.verify(&jwt).is_ok(),
        "control: accepted as previous"
    );
    cfg.keys.compromised_kids = vec!["old-key".into()];
    assert_eq!(fail(&fx_with(cfg), &jwt), VerifyFailure::UnknownKey);
}

#[test]
fn removed_kid_rejected() {
    let f = fx();
    let jwt = forge(
        &json!({"alg":"RS256","typ":"JWT","kid":"gone-key"}),
        &good_payload(&f),
    );
    assert_eq!(fail(&f, &jwt), VerifyFailure::UnknownKey);
}

#[test]
fn alg_none_token_rejected() {
    let f = fx();
    let h = b64(json!({"alg":"none","typ":"JWT","kid":"test-key"})
        .to_string()
        .as_bytes());
    let p = b64(good_payload(&f).to_string().as_bytes());
    // empty signature segment, and a variant with a junk signature
    assert_eq!(fail(&f, &format!("{h}.{p}.")), VerifyFailure::Malformed);
    assert_eq!(
        fail(&f, &format!("{h}.{p}.AAAA")),
        VerifyFailure::AlgMismatch
    );
    let h = b64(json!({"alg":"None","kid":"test-key"})
        .to_string()
        .as_bytes());
    assert_eq!(
        fail(&f, &format!("{h}.{p}.AAAA")),
        VerifyFailure::AlgMismatch
    );
}

#[test]
fn hs256_signed_with_public_pem_as_secret_rejected() {
    let f = fx();
    let public = test_keys(SpAlgorithm::Rs256).public_pem();
    let msg = format!(
        "{}.{}",
        b64(json!({"alg":"HS256","typ":"JWT","kid":"test-key"})
            .to_string()
            .as_bytes()),
        b64(good_payload(&f).to_string().as_bytes())
    );
    let sig = jsonwebtoken::crypto::sign(
        msg.as_bytes(),
        &EncodingKey::from_secret(public.as_bytes()),
        Algorithm::HS256,
    )
    .unwrap();
    let jwt = format!("{msg}.{sig}");
    assert_eq!(fail(&f, &jwt), VerifyFailure::AlgMismatch);
}

#[test]
fn header_alg_differs_from_configured_rejected() {
    // ES256 header on an RS256 deployment, and RS384/RS512 headers over an RS256 key.
    let f = fx();
    for alg in ["ES256", "RS384", "RS512", "EdDSA", "PS256"] {
        let jwt = forge(
            &json!({"alg":alg,"typ":"JWT","kid":"test-key"}),
            &good_payload(&f),
        );
        assert_eq!(fail(&f, &jwt), VerifyFailure::AlgMismatch, "{alg}");
    }
    // and the reverse: an ES256 deployment refuses a header claiming RS256
    let e = fx_with(test_config(SpAlgorithm::Es256));
    let jwt = forge(&std_header(), &good_payload(&e));
    assert_eq!(fail(&e, &jwt), VerifyFailure::AlgMismatch);
}

#[test]
fn every_algorithm_round_trips_and_pins() {
    for alg in SpAlgorithm::ALL {
        let f = fx_with(test_config(alg));
        let (jwt, _) = f
            .codec
            .sign(&f.codec.claims_for(new_claims()).unwrap())
            .unwrap();
        assert!(f.codec.verify(&jwt).is_ok(), "{alg}");
    }
}

#[test]
fn missing_kid_and_malformed_kid_rejected() {
    let f = fx();
    let p = good_payload(&f);
    for header in [
        json!({"alg":"RS256","typ":"JWT"}),
        json!({"alg":"RS256","typ":"JWT","kid":""}),
        json!({"alg":"RS256","typ":"JWT","kid":"../etc"}),
        json!({"alg":"RS256","typ":"JWT","kid":"a\u{0}b"}),
        json!({"alg":"RS256","typ":"JWT","kid":"é"}),
        json!({"alg":"RS256","typ":"JWT","kid":"k".repeat(101)}),
        json!({"alg":"RS256","typ":"JWT","kid":5}),
        json!({"alg":"RS256","typ":"JWT","kid":["test-key"]}),
    ] {
        let jwt = forge(&header, &p);
        assert!(f.codec.verify(&jwt).is_err(), "{header}");
        assert!(matches!(
            fail(&f, &jwt),
            VerifyFailure::BadKid | VerifyFailure::Malformed
        ));
    }
}

#[test]
fn missing_or_unusual_typ_header_is_ignored_and_does_not_affect_verification() {
    let f = fx();
    let p = good_payload(&f);
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_ok(), "control");
    for header in [
        json!({"alg":"RS256","kid":"test-key"}),
        json!({"alg":"RS256","typ":"at+jwt","kid":"test-key"}),
        json!({"alg":"RS256","typ":"jwt","kid":"test-key"}),
        json!({"alg":"RS256","typ":"","kid":"test-key"}),
    ] {
        assert!(f.codec.verify(&forge(&header, &p)).is_ok(), "{header}");
    }
}

fn with_exp(f: &Fx, exp: i64) -> String {
    let mut p = good_payload(f);
    p["exp"] = exp.into();
    forge(&std_header(), &p)
}

#[test]
fn exp_skew_boundaries() {
    let f = fx(); // skew 60
    assert!(f.codec.verify(&with_exp(&f, NOW - 59)).is_ok());
    assert_eq!(fail(&f, &with_exp(&f, NOW - 61)), VerifyFailure::Expired);
    assert_eq!(
        fail(&f, &with_exp(&f, NOW - 60)),
        VerifyFailure::Expired,
        "boundary matches PHP (>=)"
    );

    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.clock_skew_seconds = 0;
    let strict = fx_with(cfg);
    assert!(strict.codec.verify(&with_exp(&strict, NOW + 1)).is_ok());
    assert_eq!(
        fail(&strict, &with_exp(&strict, NOW)),
        VerifyFailure::Expired
    );
    assert_eq!(
        fail(&strict, &with_exp(&strict, NOW - 1)),
        VerifyFailure::Expired
    );
}

#[test]
fn nbf_and_iat_skew_boundaries() {
    let f = fx();
    let mut p = good_payload(&f);
    p["nbf"] = (NOW + 59).into();
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_ok());
    p["nbf"] = (NOW + 61).into();
    assert_eq!(
        fail(&f, &forge(&std_header(), &p)),
        VerifyFailure::NotYetValid
    );

    let mut p = good_payload(&f);
    p["iat"] = (NOW + 59).into();
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_ok());
    p["iat"] = (NOW + 61).into();
    assert_eq!(
        fail(&f, &forge(&std_header(), &p)),
        VerifyFailure::IssuedInFuture
    );

    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.clock_skew_seconds = 0;
    let strict = fx_with(cfg);
    let mut p = good_payload(&strict);
    p["nbf"] = (NOW + 1).into();
    assert_eq!(
        fail(&strict, &forge(&std_header(), &p)),
        VerifyFailure::NotYetValid
    );
}

#[test]
fn wrong_issuer_and_wrong_audience_rejected_and_audience_absent_ok_when_unconfigured() {
    let f = fx();
    let mut p = good_payload(&f);
    p["iss"] = "https://evil.test".into();
    assert_eq!(fail(&f, &forge(&std_header(), &p)), VerifyFailure::Issuer);
    let mut p = good_payload(&f);
    p.as_object_mut().unwrap().remove("iss");
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_err());

    // audience not configured: tokens without aud pass
    assert!(
        f.codec
            .verify(&forge(&std_header(), &good_payload(&f)))
            .is_ok()
    );

    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.audience = Some("api://x".into());
    let a = fx_with(cfg);
    let (ok, _) = a
        .codec
        .sign(&a.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    assert!(a.codec.verify(&ok).is_ok());
    let mut p = good_payload(&a);
    p["aud"] = "api://other".into();
    assert_eq!(fail(&a, &forge(&std_header(), &p)), VerifyFailure::Audience);
    p.as_object_mut().unwrap().remove("aud");
    assert_eq!(fail(&a, &forge(&std_header(), &p)), VerifyFailure::Audience);
    // an `aud` array in a foreign token is not equal to the configured string
    p["aud"] = json!(["api://x"]);
    assert!(a.codec.verify(&forge(&std_header(), &p)).is_err());
}

#[test]
fn two_segments_empty_segments_non_base64_and_array_header_rejected() {
    let f = fx();
    let good = forge(&std_header(), &good_payload(&f));
    let segs: Vec<&str> = good.split('.').collect();
    let p = segs[1];
    let obj = b64(b"{}");
    for jwt in [
        format!("{}.{}", segs[0], segs[1]),
        format!("{}.{}.{}.x", segs[0], segs[1], segs[2]),
        format!("..{}", segs[2]),
        format!(".{p}.{}", segs[2]),
        format!("{}..{}", segs[0], segs[2]),
        format!("{}.{p}.", segs[0]),
        format!("!!!.{p}.{}", segs[2]),
        format!("{}.!!!.{}", segs[0], segs[2]),
        format!("{}=.{p}.{}", segs[0], segs[2]),
        format!("{}.{p}.{}", b64(b"[1,2]"), segs[2]),
        format!("{}.{p}.{}", b64(b"\"str\""), segs[2]),
        format!("{}.{p}.{}", b64(b"not json"), segs[2]),
        format!("{}.{}.{}", segs[0], b64(b"[1]"), segs[2]),
        format!("{}.{obj}.{}", segs[0], segs[2]),
        String::new(),
        "Bearer".into(),
    ] {
        assert!(f.codec.verify(&jwt).is_err(), "{jwt}");
    }
    assert!(f.codec.verify(&good).is_ok(), "control");
}

#[test]
fn token_over_8kib_rejected_before_crypto() {
    let f = fx();
    let huge = format!(
        "{}.{}.{}",
        "a".repeat(40 * 1024),
        "b".repeat(40 * 1024),
        "c".repeat(20 * 1024)
    );
    assert!(huge.len() > 100 * 1024);
    assert_eq!(fail(&f, &huge), VerifyFailure::TooLarge);

    // a *valid* signed token that is just over the limit is refused on size alone
    let mut p = good_payload(&f);
    p["pad"] = "x".repeat(9 * 1024).into();
    let big = forge(&std_header(), &p);
    assert!(big.len() > 8192);
    assert_eq!(fail(&f, &big), VerifyFailure::TooLarge);
    // and one comfortably under the limit passes
    p["pad"] = "x".repeat(2 * 1024).into();
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_ok());
}

#[test]
fn wrong_claim_types_rejected() {
    let f = fx();
    for (k, v) in [
        ("exp", json!("1900000000")),
        ("exp", json!(1_900_000_000.5)),
        ("nbf", json!("0")),
        ("iat", json!("0")),
        ("sub", json!(42)),
        ("sub", json!(null)),
        ("scopes", json!("a b")),
        ("scopes", json!([1, 2])),
        ("scopes", json!({"a": 1})),
        ("jti", json!("not-a-uuid")),
        ("sid", json!(5)),
    ] {
        let mut p = good_payload(&f);
        p[k] = v.clone();
        assert!(
            f.codec.verify(&forge(&std_header(), &p)).is_err(),
            "{k}={v}"
        );
    }
    for missing in ["exp", "sub", "scopes", "jti", "sid", "nbf", "iat"] {
        let mut p = good_payload(&f);
        p.as_object_mut().unwrap().remove(missing);
        assert!(
            f.codec.verify(&forge(&std_header(), &p)).is_err(),
            "missing {missing}"
        );
    }
}

#[test]
fn tampered_signature_and_tampered_payload_rejected() {
    let f = fx();
    let (jwt, _) = f
        .codec
        .sign(&f.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    let segs: Vec<&str> = jwt.split('.').collect();

    let mut sig = segs[2].as_bytes().to_vec();
    let last = sig.len() - 3;
    sig[last] = if sig[last] == b'A' { b'B' } else { b'A' };
    let tampered_sig = format!(
        "{}.{}.{}",
        segs[0],
        segs[1],
        String::from_utf8(sig).unwrap()
    );
    assert_eq!(fail(&f, &tampered_sig), VerifyFailure::BadSignature);

    let mut p: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segs[1]).unwrap()).unwrap();
    p["sub"] = "1".into();
    let tampered_payload = format!("{}.{}.{}", segs[0], b64(p.to_string().as_bytes()), segs[2]);
    assert_eq!(fail(&f, &tampered_payload), VerifyFailure::BadSignature);

    // signed by a different RSA key under the same kid
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys
        .items
        .insert("test-key".into(), second_rsa_test_keys().item("active"));
    let other = fx_with(cfg);
    let (foreign, _) = other
        .codec
        .sign(&other.codec.claims_for(new_claims()).unwrap())
        .unwrap();
    assert_eq!(fail(&f, &foreign), VerifyFailure::BadSignature);
}

#[test]
fn custom_claims_survive_a_round_trip() {
    let f = fx();
    let mut n = new_claims();
    n.custom.insert("tenant_id".into(), json!(9));
    let (jwt, _) = f.codec.sign(&f.codec.claims_for(n).unwrap()).unwrap();
    assert_eq!(f.codec.verify(&jwt).unwrap().custom["tenant_id"], 9);
    let _ = &f.cfg;
}

#[test]
fn negative_clock_skew_behaves_as_zero_and_large_skew_is_capped() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.clock_skew_seconds = -5;
    let f = fx_with(cfg);
    // with an unclamped -5 these would be rejected (exp "expired", nbf "in the future")
    assert!(f.codec.verify(&with_exp(&f, NOW + 3)).is_ok());
    let mut p = good_payload(&f);
    p["nbf"] = NOW.into();
    assert!(f.codec.verify(&forge(&std_header(), &p)).is_ok());

    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.clock_skew_seconds = 100_000;
    let big = fx_with(cfg);
    assert!(big.codec.verify(&with_exp(&big, NOW - 299)).is_ok());
    assert_eq!(
        fail(&big, &with_exp(&big, NOW - 301)),
        VerifyFailure::Expired
    );
}
