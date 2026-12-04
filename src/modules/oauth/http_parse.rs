//! [`OAuthRequest`]: the parameters of a token, revoke or introspect request.
//!
//! Form-encoded or a JSON object of strings (Laravel parses both). The body is bounded before it
//! is looked at; unknown keys are kept but ignored by callers; a duplicated form key keeps the
//! first value; an empty value is absent. Query-string parameters are never read here.

use std::collections::BTreeMap;

use super::error::OAuthError;

/// Largest request body (`413` at the HTTP layer, [`OAuthError::InvalidRequest`] here).
pub const MAX_BODY_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OAuthRequest {
    params: BTreeMap<String, String>,
}

fn is_json(content_type: &str) -> bool {
    let essence = content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    essence == "application/json" || essence.ends_with("+json")
}

fn is_form(content_type: &str) -> bool {
    content_type
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .eq_ignore_ascii_case("application/x-www-form-urlencoded")
}

impl OAuthRequest {
    /// Parses a body. An unknown content type or an empty body is an empty request.
    pub fn parse(content_type: Option<&str>, body: &[u8]) -> Result<Self, OAuthError> {
        if body.len() > MAX_BODY_BYTES {
            return Err(OAuthError::InvalidRequest);
        }
        let mut params = BTreeMap::new();
        let content_type = content_type.unwrap_or_default();
        if body.is_empty() {
            return Ok(Self { params });
        }
        if is_json(content_type) {
            let serde_json::Value::Object(map) =
                serde_json::from_slice(body).map_err(|_| OAuthError::InvalidRequest)?
            else {
                return Err(OAuthError::InvalidRequest);
            };
            for (key, value) in map {
                let serde_json::Value::String(text) = value else {
                    return Err(OAuthError::InvalidRequest);
                };
                params.insert(key, text);
            }
        } else if is_form(content_type) {
            for (key, value) in url::form_urlencoded::parse(body) {
                params
                    .entry(key.into_owned())
                    .or_insert_with(|| value.into_owned());
            }
        }
        Ok(Self { params })
    }

    /// The value of `key`, `None` when absent or empty.
    pub fn get(&self, key: &str) -> Option<&str> {
        self.params
            .get(key)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    }

    /// Whether the request carries `key` at all, even with an empty value.
    pub fn has(&self, key: &str) -> bool {
        self.params.contains_key(key)
    }

    pub fn require(&self, key: &str) -> Result<&str, OAuthError> {
        self.get(key).ok_or(OAuthError::InvalidRequest)
    }
}
