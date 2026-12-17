//! What a validated OAuth token stands for, the token response and the introspection payload.

use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::secret::Secret;

/// The caller of a resource route, from a valid OAuth access token. Distinct from a first-party
/// `JwtPrincipal`: scope matching is exact, `*` is not a wildcard.
#[derive(Debug, Clone, PartialEq)]
pub struct OAuthPrincipal {
    pub client_id: Uuid,
    pub user_type: Option<String>,
    pub user_id: Option<String>,
    pub grant_type: String,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub token_id: Uuid,
    pub expires_at: i64,
    pub resource: Option<String>,
}

impl OAuthPrincipal {
    pub fn can(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }
}

/// The body of a successful token response. The tokens are [`Secret`]s: `Debug` redacts them.
#[derive(Debug, Clone)]
pub struct OAuthTokenResponse {
    pub access_token: Secret,
    pub token_type: &'static str,
    pub expires_in: i64,
    pub refresh_token: Option<Secret>,
    pub scopes: Vec<String>,
    /// RFC 8693 2.2.1; only a token exchange sets it.
    pub issued_token_type: Option<&'static str>,
}

impl OAuthTokenResponse {
    /// `{ access_token, token_type, expires_in, scope, [refresh_token] }`; `scope` is a space
    /// separated string, empty when there are none.
    pub fn to_json(&self) -> Value {
        let mut body = Map::new();
        body.insert("access_token".into(), json!(self.access_token.expose()));
        body.insert("token_type".into(), json!(self.token_type));
        body.insert("expires_in".into(), json!(self.expires_in));
        body.insert("scope".into(), json!(self.scopes.join(" ")));
        if let Some(refresh) = &self.refresh_token {
            body.insert("refresh_token".into(), json!(refresh.expose()));
        }
        if let Some(kind) = self.issued_token_type {
            body.insert("issued_token_type".into(), json!(kind));
        }
        Value::Object(body)
    }
}

/// The result of an introspection. Inactive carries nothing.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OAuthIntrospection {
    pub active: bool,
    pub client_id: Option<Uuid>,
    pub user_type: Option<String>,
    pub user_id: Option<String>,
    pub grant_type: Option<String>,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub token_id: Option<Uuid>,
    pub expires_at: Option<i64>,
}

/// `YYYY-MM-DDTHH:MM:SS.000000Z` (how the PHP package serialised a Carbon date).
fn iso(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    // civil-from-days (Howard Hinnant)
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.000000Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

impl OAuthIntrospection {
    pub fn inactive() -> Self {
        Self::default()
    }

    /// RFC 7662: `{active:false}` or `{active, scope, client_id, [sub], token_type, exp, jti}`.
    /// Never the claims. `sub` is absent for a machine token.
    pub fn to_rfc_json(&self) -> Value {
        if !self.active {
            return json!({ "active": false });
        }
        let mut body = Map::new();
        body.insert("active".into(), json!(true));
        body.insert("scope".into(), json!(self.scopes.join(" ")));
        if let Some(client) = self.client_id {
            body.insert("client_id".into(), json!(client.to_string()));
        }
        if let Some(sub) = &self.user_id {
            body.insert("sub".into(), json!(sub));
        }
        body.insert("token_type".into(), json!("Bearer"));
        if let Some(exp) = self.expires_at {
            body.insert("exp".into(), json!(exp));
        }
        if let Some(jti) = self.token_id {
            body.insert("jti".into(), json!(jti.to_string()));
        }
        Value::Object(body)
    }

    /// The pre-0.1.25 PHP shape (`legacy_responses`): the payload's public properties,
    /// camelCase, nulls included.
    pub fn to_legacy_json(&self) -> Value {
        json!({
            "active": self.active,
            "clientId": self.client_id.map(|c| c.to_string()),
            "userType": self.user_type,
            "userId": self.user_id,
            "grantType": self.grant_type,
            "scopes": self.scopes,
            "claims": self.claims,
            "tokenId": self.token_id.map(|t| t.to_string()),
            "expiresAt": self.expires_at.map(iso),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::iso;

    #[test]
    fn iso_dates() {
        assert_eq!(iso(0), "1970-01-01T00:00:00.000000Z");
        assert_eq!(iso(1_800_000_000), "2027-01-15T08:00:00.000000Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00.000000Z");
        assert_eq!(iso(-86_400), "1969-12-31T00:00:00.000000Z");
    }
}
