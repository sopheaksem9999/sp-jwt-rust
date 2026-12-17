//! The `client_credentials` grant: machine tokens for a confidential client.

use serde_json::{Map, Value};

use super::{IssueSpec, OAuthServerService};
use crate::modules::oauth::client_auth::ClientCredentials;
use crate::modules::oauth::clients::GRANT_CLIENT_CREDENTIALS;
use crate::modules::oauth::error::OAuthError;
use crate::modules::oauth::http_parse::OAuthRequest;
use crate::modules::oauth::principal::OAuthTokenResponse;
use crate::modules::oauth::records::OAuthClientRecord;
use crate::modules::oauth::scopes::OAuthScopeRepository;

impl OAuthServerService {
    /// Authenticates the client **for** `grant`: unknown, revoked, wrong secret and a client
    /// that does not hold the grant are the same `invalid_client`.
    pub(crate) async fn authenticate_grant_client(
        &self,
        creds: &ClientCredentials,
        grant: &str,
    ) -> Result<OAuthClientRecord, OAuthError> {
        let client = self.authenticate_client(creds).await?;
        if client.allows_grant(grant) {
            Ok(client)
        } else {
            Err(OAuthError::InvalidClient)
        }
    }

    /// The `owner_type` / `owner_id` claims, only when `owner_claims` is on and the client has
    /// both.
    fn owner_claims(&self, client: &OAuthClientRecord) -> Map<String, Value> {
        let mut claims = Map::new();
        if self.cfg.owner_claims
            && let (Some(owner_type), Some(owner_id)) = (&client.owner_type, &client.owner_id)
        {
            claims.insert("owner_type".into(), Value::String(owner_type.clone()));
            claims.insert("owner_id".into(), Value::String(owner_id.clone()));
        }
        claims
    }

    /// `grant_type=client_credentials`: the client must be confidential (PHP let a public client
    /// through with no secret) and hold the grant; `scope` is checked against `allowed_scopes`
    /// (empty means none). No refresh token.
    pub(crate) async fn issue_client_credentials(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let client = self
            .authenticate_grant_client(creds, GRANT_CLIENT_CREDENTIALS)
            .await?;
        if !client.confidential {
            return Err(OAuthError::InvalidClient);
        }
        let scopes = OAuthScopeRepository::validate_for_client(
            &client,
            &OAuthScopeRepository::parse(req.get("scope"))?,
        )?;
        let claims = self.owner_claims(&client);
        let resource = self.validate_resource(req.get("resource"))?;
        self.issue_access(IssueSpec {
            client: &client,
            user: None,
            grant_type: GRANT_CLIENT_CREDENTIALS,
            scopes,
            claims,
            resource,
            family_id: None,
            not_after: None,
        })
        .await
    }
}
