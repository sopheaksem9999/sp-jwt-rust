//! SPAPI-38 Task 4: `JwtSubject`, `TokenContext`, `JwtPrincipal`, validators.

use std::sync::Arc;

use serde_json::{Map, Value, json};
use sp_jwt_rust::contracts::{
    JwtPrincipal, JwtSubject, RESERVED_CLAIMS, SubjectResolver, TokenContext,
    TokenContextValidator, validate_scopes,
};
use sp_jwt_rust::{BoxFuture, SpJwtError, SpJwtResult};
use uuid::Uuid;

fn p(scopes: &[&str]) -> JwtPrincipal {
    JwtPrincipal {
        subject_id: "1".into(),
        subject_type: "user".into(),
        session_id: Uuid::nil(),
        token_id: Uuid::nil(),
        scopes: scopes.iter().map(|s| (*s).to_owned()).collect(),
        claims: Map::new(),
    }
}

fn ctx() -> TokenContext {
    TokenContext::new().expect("context")
}

#[test]
fn reserved_claims_are_rejected() {
    for k in RESERVED_CLAIMS {
        assert!(ctx().with_claim(k, json!(1)).is_err(), "{k}");
    }
}

#[test]
fn custom_claim_keys_cannot_shadow_case_variants_issue() {
    // JWT claims are case-sensitive: "SUB" is a different claim from "sub".
    assert!(ctx().with_claim("SUB", json!(1)).is_ok());
    assert!(ctx().with_claim("sub", json!(1)).is_err());
    assert_eq!(
        ctx().with_claim("sub", json!(1)).unwrap_err(),
        SpJwtError::InvalidInput { field: "claims" }
    );
}

#[test]
fn principal_wildcard_scope_grants_all() {
    assert!(p(&["*"]).can("orders:read"));
    assert!(!p(&["orders:read"]).can("orders:write"));
    assert!(p(&["orders:read"]).can("orders:read"));
    assert!(!p(&[]).can("orders:read"));
}

#[test]
fn principal_scope_match_is_exact_not_prefix() {
    assert!(!p(&["orders"]).can("orders:read"));
    assert!(!p(&["orders:read"]).can("orders"));
}

#[test]
fn unicode_and_oversized_scopes_are_bounded() {
    let ok = |s: &[&str]| validate_scopes(&s.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>());
    assert!(ok(&["orders:read", "*", "straße:lesen"]).is_ok());
    assert!(validate_scopes(&["a".repeat(256)]).is_ok());
    assert!(validate_scopes(&["a".repeat(257)]).is_err());
    // 129 two-byte chars = 258 bytes: bounded in bytes, not chars
    assert!(validate_scopes(&["é".repeat(129)]).is_err());
    assert!(ok(&["has space"]).is_err());
    assert!(ok(&["tab\there"]).is_err());
    assert!(ok(&["nul\0"]).is_err());
    assert!(ok(&["line\nbreak"]).is_err());
    assert!(ok(&["nbsp\u{a0}x"]).is_err());
    assert!(ok(&[""]).is_err());
    let many: Vec<String> = (0..64).map(|i| format!("s{i}")).collect();
    assert!(validate_scopes(&many).is_ok());
    let too_many: Vec<String> = (0..65).map(|i| format!("s{i}")).collect();
    assert_eq!(
        validate_scopes(&too_many),
        Err(SpJwtError::InvalidInput { field: "scopes" })
    );
}

struct OnlyId;
impl JwtSubject for OnlyId {
    fn jwt_subject_id(&self) -> String {
        "42".into()
    }
}

#[test]
fn default_subject_uses_wildcard_scope_and_user_type() {
    let s = OnlyId;
    assert_eq!(s.jwt_subject_id(), "42");
    assert_eq!(s.jwt_subject_type(), "user");
    assert_eq!(s.jwt_scopes(), vec!["*"]);
    assert!(s.jwt_custom_claims().is_empty());
}

#[test]
fn token_context_json_roundtrip_is_lossless_and_from_json_rejects_reserved_claims_and_oversized_scopes()
 {
    let c = ctx()
        .with_scopes(vec!["a:b".into(), "c".into()])
        .with_claim("plan", json!({"tier": "pro", "n": [1, 2]}))
        .unwrap()
        .with_device("dev-1", Some("Pixel"))
        .with_tenant_id("t-9")
        .unwrap();
    let back = TokenContext::from_json(c.to_json()).unwrap();
    assert_eq!(back, c);

    // reserved claim smuggled in through JSON
    let mut v = c.to_json();
    v["claims"]["jti"] = json!("x");
    assert!(TokenContext::from_json(v).is_err());
    // oversized scope
    let mut v = c.to_json();
    v["scopes"] = json!(["a".repeat(300)]);
    assert!(TokenContext::from_json(v).is_err());
    // not an object / wrong types
    assert!(TokenContext::from_json(json!("nope")).is_err());
    assert!(TokenContext::from_json(json!({"scopes": 5})).is_err());
    // a minimal object is fine
    assert!(TokenContext::from_json(json!({})).is_ok());
}

#[test]
fn with_device_sets_device_id_and_name_only() {
    let before = ctx();
    let after = before.clone().with_device("dev-1", Some("Pixel"));
    assert_eq!(after.device_id.as_deref(), Some("dev-1"));
    assert_eq!(after.device_name.as_deref(), Some("Pixel"));
    assert_eq!(after.scopes, before.scopes);
    assert_eq!(after.claims, before.claims);
    assert_eq!(after.session_id, before.session_id);
    assert_eq!(after.subject_type, before.subject_type);
    let nameless = before.with_device("dev-2", None);
    assert_eq!(nameless.device_name, None);
}

#[test]
fn tenant_and_company_helpers_match_php() {
    let c = ctx().with_tenant_id("t1").unwrap();
    assert_eq!(c.subject_type.as_deref(), Some("tenant"));
    assert_eq!(c.subject_id.as_deref(), Some("t1"));
    assert_eq!(c.claims["tenant_id"], json!("t1"));
    let c = ctx().with_company_id(7).unwrap();
    assert_eq!(c.subject_type.as_deref(), Some("company"));
    assert_eq!(c.subject_id.as_deref(), Some("7"));
    assert_eq!(c.claims["company_id"], json!(7));
}

#[test]
fn new_context_has_a_session_id_and_no_scopes() {
    let a = ctx();
    let b = ctx();
    assert!(a.session_id.is_some());
    assert_ne!(a.session_id, b.session_id);
    assert!(a.scopes.is_empty());
}

struct DenyAll;
impl TokenContextValidator for DenyAll {
    fn validate<'a>(
        &'a self,
        _subject: &'a dyn JwtSubject,
        _ctx: &'a TokenContext,
    ) -> BoxFuture<'a, SpJwtResult<()>> {
        Box::pin(async { Err(SpJwtError::Forbidden) })
    }
}

struct Fixed;
impl SubjectResolver for Fixed {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>> {
        Box::pin(async move {
            Ok((subject_type == "user" && id == "42")
                .then(|| Arc::new(OnlyId) as Arc<dyn JwtSubject>))
        })
    }
}

#[tokio::test]
async fn validator_and_resolver_traits_are_object_safe() {
    let v: Arc<dyn TokenContextValidator> = Arc::new(DenyAll);
    assert_eq!(
        v.validate(&OnlyId, &ctx()).await,
        Err(SpJwtError::Forbidden)
    );
    let r: Arc<dyn SubjectResolver> = Arc::new(Fixed);
    assert!(r.find("user", "42").await.unwrap().is_some());
    assert!(r.find("user", "43").await.unwrap().is_none());
    let _: Value = Value::Null;
}
