use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::error::{BoxFuture, SpJwtError, SpJwtResult};

/// Claims that custom claims must not shadow (`TokenContext::RESERVED_CLAIMS` in PHP).
pub const RESERVED_CLAIMS: [&str; 10] = [
    "iss", "sub", "aud", "exp", "nbf", "iat", "jti", "sid", "scopes", "subject",
];

const MAX_SCOPES: usize = 64;
const MAX_SCOPE_BYTES: usize = 256;

/// Whatever a token is issued for (a user, a device, an API client).
pub trait JwtSubject: Send + Sync {
    /// The JWT `sub` (a string).
    fn jwt_subject_id(&self) -> String;

    /// Stable type name stored in the `user_type` column (PHP stores a class name here).
    fn jwt_subject_type(&self) -> &str {
        "user"
    }

    fn jwt_scopes(&self) -> Vec<String> {
        vec!["*".to_owned()]
    }

    fn jwt_custom_claims(&self) -> Map<String, Value> {
        Map::new()
    }
}

/// Resolves a subject again on refresh (the host maps `subject_type` + id to its own model).
pub trait SubjectResolver: Send + Sync {
    fn find<'a>(
        &'a self,
        subject_type: &'a str,
        id: &'a str,
    ) -> BoxFuture<'a, SpJwtResult<Option<Arc<dyn JwtSubject>>>>;
}

/// The one scope-bound check: at most 64 scopes, each 1..=256 bytes, no control or whitespace
/// characters. A Rust-side hardening applied when a token is issued (PHP has no limit).
pub fn validate_scopes(scopes: &[String]) -> SpJwtResult<()> {
    let invalid = || SpJwtError::InvalidInput { field: "scopes" };
    if scopes.len() > MAX_SCOPES {
        return Err(invalid());
    }
    for scope in scopes {
        if scope.is_empty()
            || scope.len() > MAX_SCOPE_BYTES
            || scope.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(invalid());
        }
    }
    Ok(())
}

fn validate_claims(claims: &Map<String, Value>) -> SpJwtResult<()> {
    if claims.keys().any(|k| RESERVED_CLAIMS.contains(&k.as_str())) {
        return Err(SpJwtError::InvalidInput { field: "claims" });
    }
    Ok(())
}

/// What an issue runs with (the PHP `TokenContext` DTO). Immutable builder: every `with_*`
/// returns a changed copy.
#[derive(Debug, Clone, PartialEq)]
pub struct TokenContext {
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub audience: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    pub session_id: Option<Uuid>,
    pub metadata: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ContextWire {
    scopes: Vec<String>,
    claims: Map<String, Value>,
    subject_type: Option<String>,
    subject_id: Option<String>,
    audience: Option<String>,
    device_id: Option<String>,
    device_name: Option<String>,
    session_id: Option<Uuid>,
    metadata: Map<String, Value>,
}

impl Default for ContextWire {
    fn default() -> Self {
        Self {
            scopes: Vec::new(),
            claims: Map::new(),
            subject_type: None,
            subject_id: None,
            audience: None,
            device_id: None,
            device_name: None,
            session_id: None,
            metadata: Map::new(),
        }
    }
}

fn value_text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl TokenContext {
    /// A fresh context with a new session id (PHP `TokenContext::make()`).
    pub fn new() -> SpJwtResult<Self> {
        Ok(Self {
            scopes: Vec::new(),
            claims: Map::new(),
            subject_type: None,
            subject_id: None,
            audience: None,
            device_id: None,
            device_name: None,
            session_id: Some(Uuid::new_v4()),
            metadata: Map::new(),
        })
    }

    /// The checks every issued context passes: no reserved claim names, bounded valid scopes.
    /// Run on a context a hook returned.
    pub(crate) fn revalidate(&self) -> SpJwtResult<()> {
        validate_claims(&self.claims)?;
        validate_scopes(&self.scopes)
    }

    #[must_use]
    pub fn with_scopes(mut self, scopes: Vec<String>) -> Self {
        self.scopes = scopes;
        self
    }

    /// Adds or replaces a custom claim; reserved claim names are refused (case-sensitive).
    pub fn with_claim(mut self, key: &str, value: Value) -> SpJwtResult<Self> {
        if RESERVED_CLAIMS.contains(&key) {
            return Err(SpJwtError::InvalidInput { field: "claims" });
        }
        self.claims.insert(key.to_owned(), value);
        Ok(self)
    }

    #[must_use]
    pub fn with_subject(mut self, subject_type: &str, subject_id: &str) -> Self {
        self.subject_type = Some(subject_type.to_owned());
        self.subject_id = Some(subject_id.to_owned());
        self
    }

    #[must_use]
    pub fn with_audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_owned());
        self
    }

    #[must_use]
    pub fn with_session_id(mut self, session_id: Uuid) -> Self {
        self.session_id = Some(session_id);
        self
    }

    #[must_use]
    pub fn with_metadata(mut self, metadata: Map<String, Value>) -> Self {
        self.metadata = metadata;
        self
    }

    /// Sets `device_id` / `device_name` and nothing else.
    #[must_use]
    pub fn with_device(mut self, public_id: &str, name: Option<&str>) -> Self {
        self.device_id = Some(public_id.to_owned());
        self.device_name = name.map(str::to_owned);
        self
    }

    /// Subject `tenant:<id>` plus the `tenant_id` claim.
    pub fn with_tenant_id(self, id: impl Into<Value>) -> SpJwtResult<Self> {
        let id = id.into();
        let text = value_text(&id);
        self.with_subject("tenant", &text)
            .with_claim("tenant_id", id)
    }

    /// Subject `company:<id>` plus the `company_id` claim.
    pub fn with_company_id(self, id: impl Into<Value>) -> SpJwtResult<Self> {
        let id = id.into();
        let text = value_text(&id);
        self.with_subject("company", &text)
            .with_claim("company_id", id)
    }

    pub fn with_tenant_ids(self, ids: Vec<Value>) -> SpJwtResult<Self> {
        self.with_claim("tenant_ids", Value::Array(ids))
    }

    pub fn with_company_ids(self, ids: Vec<Value>) -> SpJwtResult<Self> {
        self.with_claim("company_ids", Value::Array(ids))
    }

    pub fn with_impersonated(self, value: bool) -> SpJwtResult<Self> {
        self.with_claim("impersonated", Value::Bool(value))
    }

    /// Lossless JSON form (a challenge row stores it).
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "scopes": self.scopes,
            "claims": self.claims,
            "subject_type": self.subject_type,
            "subject_id": self.subject_id,
            "audience": self.audience,
            "device_id": self.device_id,
            "device_name": self.device_name,
            "session_id": self.session_id,
            "metadata": self.metadata,
        })
    }

    /// Reads [`TokenContext::to_json`] back, re-running the reserved-claim and scope-bound
    /// checks (stored JSON is not trusted).
    pub fn from_json(value: Value) -> SpJwtResult<Self> {
        let wire: ContextWire = serde_json::from_value(value)
            .map_err(|_| SpJwtError::InvalidInput { field: "context" })?;
        validate_claims(&wire.claims)?;
        validate_scopes(&wire.scopes)?;
        Ok(Self {
            scopes: wire.scopes,
            claims: wire.claims,
            subject_type: wire.subject_type,
            subject_id: wire.subject_id,
            audience: wire.audience,
            device_id: wire.device_id,
            device_name: wire.device_name,
            session_id: wire.session_id,
            metadata: wire.metadata,
        })
    }
}

/// The authenticated caller a guard hands to handlers.
#[derive(Debug, Clone, PartialEq)]
pub struct JwtPrincipal {
    pub subject_id: String,
    pub subject_type: String,
    pub session_id: Uuid,
    pub token_id: Uuid,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
}

impl JwtPrincipal {
    /// Exact scope match; `*` matches everything.
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == "*" || s == scope)
    }
}
