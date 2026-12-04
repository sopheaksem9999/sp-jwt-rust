//! SPAPI-48 Task 4: `JwtTokenTestHelper` (core: user tokens; the device and API key helpers are
//! in `token_helper_modules.rs`).

mod common;

use std::sync::Arc;

use common::{CountingStore, NOW};
use serde_json::json;
use sp_jwt_rust::hooks::{HookRegistry, before_hook};
use sp_jwt_rust::testing::{
    JwtTokenTestHelper, StaticSubjectResolver, TestSubject, TokenOptions, test_config, test_keys,
};
use sp_jwt_rust::token::JwtCodec;
use sp_jwt_rust::{
    AccessTokenAuthenticator, AppEnv, BoxFuture, Clock, ConfigSigningKeyRepository, FixedClock,
    HashKeyRepository, JwtSubject, NullEventSink, SecretHasher, SpAlgorithm, SpJwtConfig,
    SpJwtError, SpJwtResult, TokenContext, TokenContextValidator, TokenService,
};
use uuid::Uuid;

struct Refuse(&'static str);

impl TokenContextValidator for Refuse {
    fn validate<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async move {
            if ctx.scopes.iter().any(|s| s == self.0) {
                Err(SpJwtError::Forbidden)
            } else {
                Ok(())
            }
        })
    }
}

struct Rig {
    helper: JwtTokenTestHelper,
    tokens: Arc<TokenService>,
    clock: Arc<FixedClock>,
    store: Arc<CountingStore>,
    keys: Arc<ConfigSigningKeyRepository>,
    cfg: SpJwtConfig,
}

fn build(cfg: SpJwtConfig, hooks: Option<HookRegistry>) -> Rig {
    let clock = Arc::new(FixedClock::new(NOW));
    let store = Arc::new(CountingStore::default());
    let keys = Arc::new(ConfigSigningKeyRepository::new(&cfg).unwrap());
    let codec = Arc::new(JwtCodec::new(keys.clone(), &cfg, clock.clone()));
    let hasher = Arc::new(SecretHasher::new(Arc::new(
        HashKeyRepository::new(&cfg.hash_keys).unwrap(),
    )));
    let resolver = StaticSubjectResolver::new();
    resolver.add(TestSubject::new("1"));
    let mut service = TokenService::new(
        codec,
        store.clone(),
        hasher,
        clock.clone(),
        Arc::new(NullEventSink),
        &cfg,
    )
    .with_validators(vec![Arc::new(Refuse("forbidden-scope"))])
    .with_resolver(Arc::new(resolver));
    if let Some(hooks) = hooks {
        service = service.with_hooks(Arc::new(hooks));
    }
    let tokens = Arc::new(service);
    let helper = JwtTokenTestHelper::new(
        tokens.clone(),
        &cfg,
        &AppEnv::new("testing", false),
        clock.clone(),
    )
    .unwrap();
    Rig {
        helper,
        tokens,
        clock,
        store,
        keys,
        cfg,
    }
}

fn rig() -> Rig {
    build(test_config(SpAlgorithm::Rs256), None)
}

fn user() -> TestSubject {
    TestSubject::new("1")
}

#[test]
fn refuses_to_construct_in_production() {
    let r = rig();
    for name in ["production", "Production", " PROD ", "prod", "PRODUCTION\n"] {
        let err = JwtTokenTestHelper::new(
            r.tokens.clone(),
            &r.cfg,
            &AppEnv::new(name, true),
            r.clock.clone(),
        )
        .unwrap_err();
        assert!(matches!(err, SpJwtError::Config(_)), "{name}: {err:?}");
        assert!(err.to_string().contains("production"));
    }
    // an allow-list: every other spelling refuses, not only the two production names
    for name in [
        "live",
        "prd",
        "prod-eu",
        "production-1",
        "pro\u{200b}duction",
        "ｐroduction",
        "staging",
        "stage",
        "",
        "   ",
        "locall",
    ] {
        let err = JwtTokenTestHelper::new(
            r.tokens.clone(),
            &r.cfg,
            &AppEnv::new(name, true),
            r.clock.clone(),
        )
        .unwrap_err();
        assert!(matches!(err, SpJwtError::Config(_)), "{name:?}: {err:?}");
    }
    for name in [
        "local",
        "testing",
        "dev",
        "development",
        " Testing ",
        "LOCAL",
    ] {
        JwtTokenTestHelper::new(
            r.tokens.clone(),
            &r.cfg,
            &AppEnv::new(name, false),
            r.clock.clone(),
        )
        .unwrap_or_else(|e| panic!("{name}: {e:?}"));
    }
    // the clock must be the one the token service runs on, or `expired_token` tests nothing
    let other = Arc::new(FixedClock::new(NOW));
    let err = JwtTokenTestHelper::new(
        r.tokens.clone(),
        &r.cfg,
        &AppEnv::new("testing", false),
        other,
    )
    .unwrap_err();
    assert!(matches!(err, SpJwtError::Config(_)), "{err:?}");
    assert!(format!("{:?}", r.helper).starts_with("JwtTokenTestHelper"));
}

#[tokio::test]
async fn created_token_validates_through_the_real_authenticator_with_requested_scopes_claims_and_device()
 {
    let r = rig();
    let session = Uuid::new_v4();
    let pair = r
        .helper
        .create_token(
            &user(),
            TokenOptions {
                scopes: vec!["client".into(), "orders:read".into()],
                claims: json!({"company_id": 42}).as_object().unwrap().clone(),
                subject_type: Some("company".into()),
                subject_id: Some("42".into()),
                device_id: Some("dev-1".into()),
                device_name: Some("Test phone".into()),
                session_id: Some(session),
            },
        )
        .await
        .unwrap();
    let principal = r
        .tokens
        .authenticate(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.scopes, ["client", "orders:read"]);
    assert_eq!(principal.claims["company_id"], 42);
    assert_eq!(principal.session_id, session);
    assert_eq!(principal.subject_id, "1");
    let row = r
        .tokens
        .validate_access_token(pair.access_token.expose())
        .await
        .unwrap();
    assert_eq!(row.subject_type.as_deref(), Some("company"));
    assert_eq!(row.subject_id.as_deref(), Some("42"));
    assert_eq!(row.device_id.as_deref(), Some("dev-1"));
    assert_eq!(row.device_name.as_deref(), Some("Test phone"));
    // defaults: the subject's scopes, a fresh session
    let plain = r
        .helper
        .create_token(&user(), TokenOptions::default())
        .await
        .unwrap();
    assert_ne!(plain.session_id, session);
    assert_eq!(
        r.tokens
            .authenticate(plain.access_token.expose())
            .await
            .unwrap()
            .scopes,
        ["*"]
    );
    // the refresh token really rotates
    r.tokens
        .rotate_refresh_token(pair.refresh_token.expose(), None)
        .await
        .unwrap();
    // half a subject type is refused rather than guessed
    let err = r
        .helper
        .create_token(
            &user(),
            TokenOptions {
                subject_type: Some("company".into()),
                ..TokenOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::InvalidInput { field: "subject" });
}

#[tokio::test]
async fn created_token_still_runs_context_validators_and_hooks() {
    let mut hooks = HookRegistry::new();
    hooks.before_token_issue(before_hook(|_s, mut c| {
        Box::pin(async move {
            c.claims.insert("hooked".into(), json!(true));
            Ok(c)
        })
    }));
    let r = build(test_config(SpAlgorithm::Rs256), Some(hooks));
    let refused = r
        .helper
        .create_token(
            &user(),
            TokenOptions {
                scopes: vec!["forbidden-scope".into()],
                ..TokenOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(refused, SpJwtError::Forbidden);
    assert_eq!(
        r.store.count("insert_pair"),
        0,
        "a refused token is never stored"
    );
    // reserved claims are refused by the real pipeline
    let err = r
        .helper
        .create_token(
            &user(),
            TokenOptions {
                claims: json!({"sub": "evil"}).as_object().unwrap().clone(),
                ..TokenOptions::default()
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err, SpJwtError::InvalidInput { field: "claims" });
    let ok = r
        .helper
        .create_token(&user(), TokenOptions::default())
        .await
        .unwrap();
    let principal = r
        .tokens
        .authenticate(ok.access_token.expose())
        .await
        .unwrap();
    assert_eq!(principal.claims["hooked"], true);
    // the other two minting paths go through the same pipeline
    assert!(
        r.helper
            .expired_token(
                &user(),
                TokenOptions {
                    scopes: vec!["forbidden-scope".into()],
                    ..TokenOptions::default()
                },
            )
            .await
            .is_err()
    );
    assert!(
        r.helper
            .tampered_token(
                &user(),
                TokenOptions {
                    scopes: vec!["forbidden-scope".into()],
                    ..TokenOptions::default()
                },
            )
            .await
            .is_err()
    );
    assert!(
        r.helper
            .compromised_kid_token(&user(), "leaked")
            .await
            .is_ok()
    );
    assert_eq!(
        r.clock.now_unix(),
        NOW,
        "refused mints never touch the clock"
    );
}

#[tokio::test]
async fn expired_token_is_rejected_by_validate_access_token() {
    let r = rig();
    let fresh = r
        .helper
        .create_token(&user(), TokenOptions::default())
        .await
        .unwrap();
    r.tokens
        .validate_access_token(fresh.access_token.expose())
        .await
        .unwrap();
    let pair = r
        .helper
        .expired_token(&user(), TokenOptions::default())
        .await
        .unwrap();
    let ttl = r.cfg.access_ttl_minutes * 60;
    let skew = r.cfg.clock_skew_seconds.clamp(0, 300);
    assert_eq!(r.clock.now_unix(), NOW + ttl + skew + 1);
    assert_eq!(
        r.tokens
            .validate_access_token(pair.access_token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    assert_eq!(
        r.tokens
            .authenticate(pair.access_token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // advancing the shared clock expired the earlier token as well
    assert!(
        r.tokens
            .validate_access_token(fresh.access_token.expose())
            .await
            .is_err()
    );
    // a little earlier it would still have been valid (the helper overshoots, never undershoots)
    let r2 = rig();
    let p = r2
        .helper
        .create_token(&user(), TokenOptions::default())
        .await
        .unwrap();
    r2.clock.advance(ttl + skew - 1);
    r2.tokens
        .validate_access_token(p.access_token.expose())
        .await
        .unwrap();
}

fn is_base64url(segment: &str) -> bool {
    !segment.is_empty()
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[tokio::test]
async fn tampered_token_is_rejected_and_is_still_three_segment_base64url() {
    for algorithm in [SpAlgorithm::Rs256, SpAlgorithm::Es256, SpAlgorithm::EdDsa] {
        let r = build(test_config(algorithm), None);
        let original = r
            .helper
            .create_token(&user(), TokenOptions::default())
            .await
            .unwrap();
        let tampered = r
            .helper
            .tampered_token(&user(), TokenOptions::default())
            .await
            .unwrap();
        let text = tampered.expose();
        let parts: Vec<&str> = text.split('.').collect();
        assert_eq!(parts.len(), 3, "{algorithm}");
        assert!(parts.iter().all(|p| is_base64url(p)), "{algorithm}");
        let good: Vec<&str> = original.access_token.expose().split('.').collect();
        assert_eq!(good[0], parts[0], "header untouched");
        assert_ne!(good[2], parts[2]);
        // the original is fine, the tampered one is refused by the real validator
        r.tokens
            .validate_access_token(original.access_token.expose())
            .await
            .unwrap();
        assert_eq!(
            r.tokens.validate_access_token(text).await.unwrap_err(),
            SpJwtError::Unauthenticated,
            "{algorithm}"
        );
        assert!(r.tokens.authenticate(text).await.is_err());
        assert!(!format!("{tampered:?}").contains(text));
    }
}

#[tokio::test]
async fn compromised_kid_token_is_rejected_when_kid_is_compromised_and_accepted_shape_otherwise() {
    // the host trusts the key `leaked` (previous state) next to its active one
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.items.insert(
        "leaked".into(),
        test_keys(SpAlgorithm::Rs256).public_item("previous"),
    );
    let r = build(cfg.clone(), None);
    let token = r
        .helper
        .compromised_kid_token(&user(), "leaked")
        .await
        .unwrap();
    let parts: Vec<&str> = token.expose().split('.').collect();
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|p| is_base64url(p)));
    let header: serde_json::Value = serde_json::from_slice(&base64_decode(parts[0])).unwrap();
    assert_eq!(header["kid"], "leaked");
    // before the compromise a real service accepts it (it is a real, stored token) ...
    r.tokens
        .validate_access_token(token.expose())
        .await
        .unwrap();
    // ... and once the kid is listed as compromised it refuses it
    let mut compromised = cfg;
    compromised.keys.compromised_kids = vec!["leaked".into()];
    r.keys.reconfigure(&compromised).unwrap();
    assert_eq!(
        r.tokens
            .validate_access_token(token.expose())
            .await
            .unwrap_err(),
        SpJwtError::Unauthenticated
    );
    // a kid the host does not know at all is refused too
    let stranger = r
        .helper
        .compromised_kid_token(&user(), "stranger")
        .await
        .unwrap();
    assert!(
        r.tokens
            .validate_access_token(stranger.expose())
            .await
            .is_err()
    );
    // kids the signing layer refuses are an error, not a token
    for bad in ["", "a b", "k\0", &"k".repeat(300)] {
        assert!(
            r.helper.compromised_kid_token(&user(), bad).await.is_err(),
            "{bad:?}"
        );
    }
}

fn base64_decode(segment: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(segment)
        .unwrap()
}

/// `testing` is a feature of the crate that no default build enables: nothing of the helper
/// exists in a production binary. (Source-text assertion: a compile-fail doctest would run with
/// this crate's own dev-dependency features.)
#[test]
fn helper_is_unavailable_without_the_testing_feature() {
    let lib = include_str!("../src/lib.rs");
    assert!(
        lib.contains("#[cfg(any(test, feature = \"testing\"))]\npub mod testing;"),
        "the testing module must stay behind the feature"
    );
    let manifest = include_str!("../Cargo.toml");
    let default = manifest
        .lines()
        .find(|l| l.starts_with("default = ["))
        .expect("default features");
    assert!(!default.contains("testing"), "{default}");
    let helper = include_str!("../src/testing/token_helper.rs");
    assert!(helper.contains("allows_test_mode()"));
    assert!(
        !helper.contains("is_production()"),
        "an allow-list, not a deny-list"
    );
}
