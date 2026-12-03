//! SPAPI-39 Task 2: `JwksFormatter` (RFC 7517 JWKs).
#![cfg(feature = "jwks")]

use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation, jwk::JwkSet};
use serde_json::{Value, json};
use sp_jwt_rust::testing::{test_config, test_keys};
use sp_jwt_rust::{
    ConfigSigningKeyRepository, JwksFormatter, KeyState, SigningKey, SigningKeyRepository,
    SpAlgorithm,
};

// Values derived once with `openssl` from the fixture public keys.
const RSA_N: &str = "vxYd3D_mOnZMD0cHO0faW4jYNnUb-1KaQ_YzOsvpzPAYctXFxW8ehckJQ_NJxaVH-dbjne5wX5A2NDp2GOIF6dtefiePkPvsRI7krbTzhW6M8bOMOaEdEu-4byJ29KU7KtUeXCMECF78swl8xiHT6SYC81My4coCbnryOqoOt1MHJm4E4vzGYsXnsDhH-IHaAeEV9lZMb-yPd39gWJ4GHIAeIzg1kpM9KknB26Kn3He-S1lWK81xtOWQbYnnk6Y4hCCHUp2lnR5_05mOknrdhKWGMxM0hwK_lmatKuC_rhSceH_MSksJVBQpFaY9iEYiI_4L2fzf9S23919f1DASOw";

fn keys(alg: SpAlgorithm) -> Vec<SigningKey> {
    ConfigSigningKeyRepository::new(&test_config(alg))
        .unwrap()
        .public_keys(false)
        .unwrap()
}

fn first_jwk(alg: SpAlgorithm) -> Value {
    JwksFormatter::format(&keys(alg)).unwrap()["keys"][0].clone()
}

#[test]
fn rsa_jwk_has_kty_use_kid_alg_n_e_unpadded() {
    let jwk = first_jwk(SpAlgorithm::Rs256);
    assert_eq!(
        jwk,
        json!({"kty":"RSA","use":"sig","kid":"test-key","alg":"RS256","n":RSA_N,"e":"AQAB"})
    );
    for k in ["n", "e"] {
        let v = jwk[k].as_str().unwrap();
        assert!(!v.contains(['=', '+', '/']));
    }
}

#[test]
fn rsa_jwk_alg_follows_configured_algorithm() {
    // The same RSA key under RS512 advertises RS512.
    assert_eq!(first_jwk(SpAlgorithm::Rs512)["alg"], "RS512");
    assert_eq!(first_jwk(SpAlgorithm::Rs384)["alg"], "RS384");
}

#[test]
fn ec_and_okp_jwks_have_crv_x_y_and_crv_x() {
    assert_eq!(
        first_jwk(SpAlgorithm::Es256),
        json!({"kty":"EC","use":"sig","kid":"test-key","alg":"ES256","crv":"P-256",
          "x":"KYj3JjNsZRX3uZPeSCEsN_3Q5pYbt37pahqXcaCUWSk","y":"9l2pVdZlnGfbcqJ4yfscm7UPVDasYz5Wr89f7ZMF86M"})
    );
    assert_eq!(
        first_jwk(SpAlgorithm::Es384),
        json!({"kty":"EC","use":"sig","kid":"test-key","alg":"ES384","crv":"P-384",
          "x":"Ls_dMJ3CIodqRLfmWqk29zuKViMYLaOrsKqgEH7jq16NR-wvWmx90FgAkreLqpWi",
          "y":"Se7Nqz_25DocC5TKvuwk8D0FDxmxvlhLRtv3F2-8qSj4sf7Vy-2Xs20kInsdH76b"})
    );
    assert_eq!(
        first_jwk(SpAlgorithm::EdDsa),
        json!({"kty":"OKP","use":"sig","kid":"test-key","alg":"EdDSA","crv":"Ed25519",
          "x":"GGRi_wBB5WwHbqGez8QGf_RvRN6_2BORQSjiQXolBzY"})
    );
}

#[test]
fn jwks_contains_no_private_members() {
    for alg in SpAlgorithm::ALL {
        let body = JwksFormatter::format(&keys(alg)).unwrap().to_string();
        for member in [
            "\"d\"", "\"p\"", "\"q\"", "\"dp\"", "\"dq\"", "\"qi\"", "\"k\"", "PRIVATE", "BEGIN",
        ] {
            assert!(!body.contains(member), "{alg}: {member}");
        }
    }
}

#[test]
fn public_key_that_is_actually_private_pem_is_rejected() {
    let m = test_keys(SpAlgorithm::Rs256);
    let r = SigningKey::from_pems(
        "k",
        SpAlgorithm::Rs256,
        KeyState::Active,
        None,
        Some(&m.private_pem()),
    );
    assert!(r.is_err());
}

#[test]
fn empty_key_list_is_an_empty_set() {
    assert_eq!(JwksFormatter::format(&[]).unwrap(), json!({"keys": []}));
}

#[test]
fn jwks_round_trip_verifies_a_signed_token() {
    for (alg, jwt_alg) in [
        (SpAlgorithm::Rs256, Algorithm::RS256),
        (SpAlgorithm::Rs384, Algorithm::RS384),
        (SpAlgorithm::Rs512, Algorithm::RS512),
        (SpAlgorithm::Es256, Algorithm::ES256),
        (SpAlgorithm::Es384, Algorithm::ES384),
        (SpAlgorithm::EdDsa, Algorithm::EdDSA),
    ] {
        let m = test_keys(alg);
        let pem = m.private_pem();
        let enc = match jwt_alg {
            Algorithm::EdDSA => EncodingKey::from_ed_pem(pem.as_bytes()),
            Algorithm::ES256 | Algorithm::ES384 => EncodingKey::from_ec_pem(pem.as_bytes()),
            _ => EncodingKey::from_rsa_pem(pem.as_bytes()),
        }
        .unwrap();
        let token = jsonwebtoken::encode(
            &Header::new(jwt_alg),
            &json!({"exp": 4_000_000_000_i64}),
            &enc,
        )
        .unwrap();

        // only the published JWKS is used to verify
        let set: JwkSet =
            serde_json::from_value(JwksFormatter::format(&keys(alg)).unwrap()).unwrap();
        let dec = DecodingKey::from_jwk(&set.keys[0]).unwrap();
        let mut v = Validation::new(jwt_alg);
        v.validate_aud = false;
        jsonwebtoken::decode::<Value>(&token, &dec, &v).unwrap_or_else(|e| panic!("{alg}: {e}"));
    }
}
