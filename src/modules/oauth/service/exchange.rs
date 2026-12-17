//! The token exchange grant (RFC 8693), access-token to access-token only.
//!
//! The exchange can only narrow: the new token never has a scope the subject lacked, never
//! outlives it and carries one more `act` level and one more `exchange_depth`. Delegation
//! (`actor_token`), `audience` and `resource` are refused, not ignored.

use serde_json::{Map, Value};

use super::{IssueSpec, OAuthServerService};
use crate::events::SpJwtEvent;
use crate::modules::oauth::client_auth::ClientCredentials;
use crate::modules::oauth::clients::GRANT_TOKEN_EXCHANGE;
use crate::modules::oauth::error::OAuthError;
use crate::modules::oauth::http_parse::OAuthRequest;
use crate::modules::oauth::principal::OAuthTokenResponse;
use crate::modules::oauth::scopes::OAuthScopeRepository;

/// The grant type URN.
pub const TOKEN_EXCHANGE_GRANT: &str = GRANT_TOKEN_EXCHANGE;
/// The only token type exchanged, accepted and issued.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Parameters this server does not implement; presence alone (even empty) is a refusal.
const REFUSED_PARAMS: &[&str] = &["actor_token", "actor_token_type", "audience", "resource"];

impl OAuthServerService {
    pub(crate) async fn issue_exchanged_token(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        if !self.cfg.token_exchange.enabled {
            return Err(OAuthError::UnsupportedGrantType);
        }
        let client = self
            .authenticate_grant_client(creds, GRANT_TOKEN_EXCHANGE)
            .await?;
        if REFUSED_PARAMS.iter().any(|p| req.has(p)) {
            return Err(OAuthError::InvalidRequest);
        }
        if req.has("requested_token_type")
            && req.get("requested_token_type") != Some(ACCESS_TOKEN_TYPE)
        {
            return Err(OAuthError::InvalidRequest);
        }
        let subject_token = req.require("subject_token")?;
        if req.require("subject_token_type")? != ACCESS_TOKEN_TYPE {
            return Err(OAuthError::InvalidRequest);
        }

        // Every subject failure is the same invalid_grant: a store outage is the only exception.
        let subject = match self.validate_resource_token(subject_token).await {
            Ok(subject) => subject,
            Err(OAuthError::ServerError) => return Err(OAuthError::ServerError),
            Err(_) => return Err(OAuthError::InvalidGrant),
        };
        if !client.allows_exchange_from(subject.client_id) {
            return Err(OAuthError::InvalidGrant);
        }

        let previous = match subject.claims.get("exchange_depth") {
            None => 0,
            Some(v) => match v.as_i64().filter(|d| *d >= 0) {
                Some(d) => d,
                None => return Err(OAuthError::InvalidGrant),
            },
        };
        let depth = previous.saturating_add(1);
        if depth > self.cfg.token_exchange.max_depth.clamp(1, 5) {
            return Err(OAuthError::InvalidGrant);
        }

        let requested = OAuthScopeRepository::parse(req.get("scope"))?;
        let scopes = if requested.is_empty() {
            subject
                .scopes
                .iter()
                .filter(|s| client.allows_scope(s))
                .cloned()
                .collect()
        } else {
            let scopes = OAuthScopeRepository::validate_for_client(&client, &requested)?;
            if !scopes.iter().all(|s| subject.scopes.contains(s)) {
                return Err(OAuthError::InvalidScope);
            }
            scopes
        };

        let mut act = Map::new();
        act.insert("client_id".into(), Value::String(client.id.to_string()));
        if let Some(inner) = subject.claims.get("act") {
            act.insert("act".into(), inner.clone());
        }
        let mut claims = subject.claims.clone();
        claims.insert("act".into(), Value::Object(act));
        claims.insert(
            "exchanged_from".into(),
            Value::String(subject.token_id.to_string()),
        );
        claims.insert("exchange_depth".into(), Value::from(depth));

        let user = subject.user_type.clone().zip(subject.user_id.clone());
        let (mut response, token_id) = self
            .issue_access_with_id(IssueSpec {
                client: &client,
                user,
                grant_type: GRANT_TOKEN_EXCHANGE,
                scopes,
                claims,
                resource: None,
                family_id: None,
                not_after: Some(subject.expires_at),
            })
            .await?;
        response.issued_token_type = Some(ACCESS_TOKEN_TYPE);
        self.events.dispatch(SpJwtEvent::OAuthTokenExchanged {
            client_id: client.id,
            token_id,
            subject_token_id: subject.token_id,
        });
        Ok(response)
    }
}
