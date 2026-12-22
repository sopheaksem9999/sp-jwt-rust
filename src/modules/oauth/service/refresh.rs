//! The `refresh_token` grant (RFC 6749 6) with rotation and reuse detection.
//!
//! The secret is verified before anything else, so a caller without the token changes nothing.
//! A revoked token presented with a valid secret is reuse: the whole family is revoked. The old
//! row is retired and the successor stored in one conditional update, so concurrent refreshes
//! have exactly one winner; a loser has presented a token that was just retired, which is reuse.

use uuid::Uuid;

use super::{IssueSpec, OAuthServerService, server_error};
use crate::modules::oauth::client_auth::ClientCredentials;
use crate::modules::oauth::clients::GRANT_REFRESH_TOKEN;
use crate::modules::oauth::error::OAuthError;
use crate::modules::oauth::http_parse::OAuthRequest;
use crate::modules::oauth::principal::OAuthTokenResponse;
use crate::modules::oauth::records::OAuthRefreshRecord;
use crate::modules::oauth::scopes::OAuthScopeRepository;

impl OAuthServerService {
    /// Revokes everything the reused token belongs to. A legacy row without a family can only
    /// take its own access token with it. `invalid_grant` only when the revoke succeeded: a
    /// failed revoke is a retryable `server_error`, so the family is never left live behind a
    /// reply that looks like a clean detection.
    async fn handle_refresh_reuse(&self, row: &OAuthRefreshRecord) -> OAuthError {
        let now = self.clock.now_unix();
        let revoked = match row.family_id {
            Some(family) => self
                .token_store
                .revoke_family(family, now)
                .await
                .map(|_| ()),
            None => self
                .token_store
                .revoke_access(row.access_token_id, now)
                .await
                .map(|_| ()),
        };
        match revoked {
            Ok(()) => OAuthError::InvalidGrant,
            Err(error) => server_error(error),
        }
    }

    /// `POST /token` with `grant_type=refresh_token`.
    pub(crate) async fn issue_refresh_token_grant(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let client = self
            .authenticate_grant_client(creds, GRANT_REFRESH_TOKEN)
            .await?;
        let token = req.require("refresh_token")?;
        let row = self
            .verified_refresh(token)
            .await
            .map_err(server_error)?
            // Another client's token is as invalid as an unknown one, and nothing changes.
            .filter(|row| row.client_id == client.id)
            .ok_or(OAuthError::InvalidGrant)?;
        if row.revoked_at.is_some() {
            return Err(self.handle_refresh_reuse(&row).await);
        }
        let now = self.clock.now_unix();
        if row.expires_at <= now {
            return Err(OAuthError::InvalidGrant);
        }
        // Optional narrowing: within what the token holds and what the client may still hold.
        let scopes = match req.get("scope") {
            None => row.scopes.clone(),
            Some(requested) => {
                let requested = OAuthScopeRepository::parse(Some(requested))?;
                if row.scopes.is_empty() && self.ignores_scopes(&client) {
                    Vec::new()
                } else if !requested.iter().all(|s| row.scopes.contains(s)) {
                    return Err(OAuthError::InvalidScope);
                } else {
                    OAuthScopeRepository::validate_for_client(&client, &requested)?
                }
            }
        };
        let req_resource = req.get("resource");
        let resource = match (row.resource.as_deref(), req_resource) {
            (Some(bound_res), Some(req_res)) => {
                let validated = self
                    .validate_resource(Some(req_res))?
                    .ok_or(OAuthError::InvalidTarget)?;
                if validated != bound_res {
                    return Err(OAuthError::InvalidTarget);
                }
                Some(validated)
            }
            (Some(bound_res), None) => self.validate_resource(Some(bound_res))?,
            (None, Some(req_res)) => self.validate_resource(Some(req_res))?,
            (None, None) => {
                if self.cfg.require_resource {
                    return Err(OAuthError::InvalidTarget);
                }
                None
            }
        };
        let family = row.family_id.unwrap_or_else(Uuid::new_v4);
        let spec = IssueSpec {
            client: &client,
            user: row.user_type.clone().zip(row.user_id.clone()),
            grant_type: GRANT_REFRESH_TOKEN,
            scopes,
            claims: row.claims.clone(),
            resource,
            family_id: Some(family),
            not_after: None,
        };
        let minted = self.build_tokens(&spec, true);
        let Some((next_refresh, _)) = minted.refresh.clone() else {
            return Err(OAuthError::ServerError);
        };
        let rotated = self
            .token_store
            .rotate_refresh(row.id, now, minted.access.clone(), next_refresh)
            .await
            .map_err(server_error)?;
        if !rotated {
            // The old row was retired by someone else between the read and the update.
            return Err(self.handle_refresh_reuse(&row).await);
        }
        self.issued_event(&minted);
        Ok(Self::response_of(&minted, &spec.scopes))
    }
}
