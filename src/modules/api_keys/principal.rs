use serde_json::{Map, Value};
use uuid::Uuid;

/// The authenticated API key a handler gets (PHP `ApiKeyPrincipal`); the middleware stores it in
/// the request extensions.
#[derive(Debug, Clone, PartialEq)]
pub struct ApiKeyPrincipal {
    pub api_key_id: Uuid,
    pub owner_type: String,
    pub owner_id: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub expires_at: Option<i64>,
}

impl ApiKeyPrincipal {
    /// Exact, case-sensitive scope match; `*` matches everything.
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == "*" || s == scope)
    }
}
