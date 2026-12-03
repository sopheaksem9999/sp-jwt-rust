//! SPAPI-39 Task 3: `AccessClaims` and `JwtCodec::sign`.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value, json};
use sp_jwt_rust::testing::{test_config, test_keys};
use sp_jwt_rust::token::{AccessClaims, JwtCodec, NewAccessClaims, TokenSubject};
use sp_jwt_rust::{ConfigSigningKeyRepository, FixedClock, SpAlgorithm, SpJwtConfig, SpJwtError};
use uuid::Uuid;

const NOW: i64 = 1_800_000_000;

fn codec_for(cfg: &SpJwtConfig) -> JwtCodec {
    let repo = Arc::new(ConfigSigningKeyRepository::new(cfg).unwrap());
    JwtCodec::new(repo, cfg, Arc::new(FixedClock::new(NOW)))
}

fn new_claims() -> NewAccessClaims {
    NewAccessClaims {
        sub: "42".into(),
        jti: Uuid::from_u128(1),
        sid: Uuid::from_u128(2),
        scopes: vec!["orders:read".into()],
        subject: None,
        audience: None,
        custom: Map::new(),
    }
}

fn parts(jwt: &str) -> (Value, Value) {
    let seg = |i: usize| -> Value {
        let raw = URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(i).unwrap())
            .unwrap();
        serde_json::from_slice(&raw).unwrap()
    };
    (seg(0), seg(1))
}

#[test]
fn signed_token_header_is_alg_typ_jwt_kid_active() {
    let c = codec_for(&test_config(SpAlgorithm::Rs256));
    let claims = c.claims_for(new_claims()).unwrap();
    let (jwt, kid) = c.sign(&claims).unwrap();
    assert_eq!(kid, "test-key");
    let (header, _) = parts(&jwt);
    assert_eq!(header, json!({"alg":"RS256","typ":"JWT","kid":"test-key"}));
}

#[test]
fn payload_has_exact_claim_names_and_sub_is_string() {
    let c = codec_for(&test_config(SpAlgorithm::Rs256));
    let claims = c.claims_for(new_claims()).unwrap();
    let (_, payload) = parts(&c.sign(&claims).unwrap().0);
    assert_eq!(
        payload,
        json!({
            "iss":"https://issuer.test","sub":"42",
            "jti":"00000000-0000-0000-0000-000000000001",
            "sid":"00000000-0000-0000-0000-000000000002",
            "iat":NOW,"nbf":NOW,"exp":NOW+900,"scopes":["orders:read"]
        })
    );
    assert!(payload["sub"].is_string());
    assert!(payload.get("aud").is_none() && payload.get("subject").is_none());
}

#[test]
fn audience_and_subject_claims_appear_when_set() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.audience = Some("api://x".into());
    let c = codec_for(&cfg);
    let mut n = new_claims();
    n.subject = Some(TokenSubject {
        subject_type: "tenant".into(),
        id: "7".into(),
    });
    let (_, p) = parts(&c.sign(&c.claims_for(n).unwrap()).unwrap().0);
    assert_eq!(p["aud"], "api://x");
    assert_eq!(p["subject"], json!({"type":"tenant","id":"7"}));
    // a per-token audience overrides the configured one
    let mut n = new_claims();
    n.audience = Some("other".into());
    let (_, p) = parts(&c.sign(&c.claims_for(n).unwrap()).unwrap().0);
    assert_eq!(p["aud"], "other");
}

#[test]
fn exp_is_iat_plus_access_ttl_minutes_times_60() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.access_ttl_minutes = 5;
    let c = codec_for(&cfg);
    let claims = c.claims_for(new_claims()).unwrap();
    assert_eq!((claims.iat, claims.nbf, claims.exp), (NOW, NOW, NOW + 300));
}

#[test]
fn custom_claims_flatten_into_payload_and_reserved_ones_error() {
    let c = codec_for(&test_config(SpAlgorithm::Rs256));
    let mut n = new_claims();
    n.custom.insert("tenant_id".into(), json!(9));
    let (_, p) = parts(&c.sign(&c.claims_for(n).unwrap()).unwrap().0);
    assert_eq!(p["tenant_id"], 9);

    for reserved in [
        "iss", "scopes", "jti", "exp", "sid", "sub", "aud", "subject", "iat", "nbf",
    ] {
        let mut n = new_claims();
        n.custom.insert(reserved.into(), json!("x"));
        assert!(
            matches!(c.claims_for(n), Err(SpJwtError::InvalidInput { .. })),
            "{reserved}"
        );
    }
    // sign() refuses hand-built claims too
    let mut claims = c.claims_for(new_claims()).unwrap();
    claims.custom.insert("iss".into(), json!("evil"));
    assert!(c.sign(&claims).is_err());
}

#[test]
fn sign_refuses_exp_not_after_iat() {
    let c = codec_for(&test_config(SpAlgorithm::Rs256));
    let mut claims: AccessClaims = c.claims_for(new_claims()).unwrap();
    claims.exp = claims.iat;
    assert!(c.sign(&claims).is_err());
    claims.exp = claims.iat - 1;
    assert!(c.sign(&claims).is_err());
}

#[test]
fn every_algorithm_signs_and_header_alg_matches() {
    for alg in SpAlgorithm::ALL {
        let mut cfg = test_config(alg);
        cfg.algorithm = alg.as_str().into();
        let c = codec_for(&cfg);
        let (jwt, _) = c.sign(&c.claims_for(new_claims()).unwrap()).unwrap();
        let (header, _) = parts(&jwt);
        assert_eq!(header["alg"], alg.as_str());
        assert_eq!(header["kid"], "test-key");
        // `test_keys` is only used to make sure the fixture exists for the family
        assert!(!test_keys(alg).private_pem().is_empty());
    }
}

#[test]
fn unicode_scopes_roundtrip_utf8() {
    let c = codec_for(&test_config(SpAlgorithm::Rs256));
    let mut n = new_claims();
    n.scopes = vec!["café:lire".into(), "日本語:read".into(), "🔑".into()];
    let (_, p) = parts(&c.sign(&c.claims_for(n).unwrap()).unwrap().0);
    assert_eq!(p["scopes"], json!(["café:lire", "日本語:read", "🔑"]));
}
