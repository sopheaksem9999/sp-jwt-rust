//! [`OAuthServerService`]: the OAuth server's core. Token validation, introspection, revocation
//! and client authentication live here; each grant adds its own `impl` block in its own file.
//!
//! Failure policy: one uniform outcome per failure class, and every failing credential check
//! costs exactly one HMAC (a dummy one when there is nothing to verify against), so neither the
//! status nor the time says which check failed.

use std::sync::Arc;

use serde_json::{Map, Value};
use uuid::Uuid;

mod authorization_code;
mod client_credentials;
mod device;
mod exchange;
mod refresh;

use super::client_auth::ClientCredentials;
use super::clients::{GRANT_REFRESH_TOKEN, OAuthClientRepository};
use super::consents::OAuthConsentRepository;
use super::error::OAuthError;
use super::http_parse::OAuthRequest;
use super::principal::{OAuthIntrospection, OAuthPrincipal, OAuthTokenResponse};
use super::records::{OAuthAccessRecord, OAuthClientRecord, OAuthRefreshRecord};
use super::store::{OAuthClientStore, OAuthGrantStore, OAuthTokenStore};
use super::tokens::{ACCESS_PREFIX, REFRESH_PREFIX, mint_opaque, parse_token};
use crate::clock::Clock;
use crate::config::SpOauthServerConfig;
use crate::error::{BoxFuture, SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::{RateLimitStore, SecretHasher};
use crate::token::LastUsedThrottle;

/// Attempts at minting a pair whose public id was already taken (a 2^-124 event).
const MINT_ATTEMPTS: usize = 3;

pub struct OAuthServerService {
    pub(crate) clients: OAuthClientRepository,
    pub(crate) consents: OAuthConsentRepository,
    pub(crate) token_store: Arc<dyn OAuthTokenStore>,
    pub(crate) grant_store: Arc<dyn OAuthGrantStore>,
    pub(crate) hasher: Arc<SecretHasher>,
    pub(crate) rate_limits: Arc<dyn RateLimitStore>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) events: Arc<dyn EventSink>,
    pub(crate) cfg: SpOauthServerConfig,
    pub(crate) last_used_interval_minutes: i64,
}

impl std::fmt::Debug for OAuthServerService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthServerService").finish_non_exhaustive()
    }
}

/// What a new token (pair) is for.
pub(crate) struct IssueSpec<'a> {
    pub client: &'a OAuthClientRecord,
    pub user: Option<(String, String)>,
    pub grant_type: &'a str,
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    pub resource: Option<String>,
    pub family_id: Option<Uuid>,
    /// The access token never outlives this (token exchange).
    pub not_after: Option<i64>,
}

/// The rows and plaintexts of one minted pair.
pub(crate) struct Minted {
    pub access: OAuthAccessRecord,
    pub access_token: Secret,
    pub refresh: Option<(OAuthRefreshRecord, Secret)>,
    pub expires_in: i64,
}

/// One grant: reads the request, authenticates the client for the grant, issues tokens.
pub(crate) type GrantHandler = for<'a> fn(
    &'a OAuthServerService,
    &'a OAuthRequest,
    &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>>;

fn client_credentials_grant<'a>(
    s: &'a OAuthServerService,
    r: &'a OAuthRequest,
    c: &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>> {
    Box::pin(s.issue_client_credentials(r, c))
}

fn authorization_code_grant<'a>(
    s: &'a OAuthServerService,
    r: &'a OAuthRequest,
    c: &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>> {
    Box::pin(s.issue_authorization_code_token(r, c))
}

fn refresh_token_grant<'a>(
    s: &'a OAuthServerService,
    r: &'a OAuthRequest,
    c: &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>> {
    Box::pin(s.issue_refresh_token_grant(r, c))
}

fn device_code_grant<'a>(
    s: &'a OAuthServerService,
    r: &'a OAuthRequest,
    c: &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>> {
    Box::pin(s.issue_device_code_token(r, c))
}

fn token_exchange_grant<'a>(
    s: &'a OAuthServerService,
    r: &'a OAuthRequest,
    c: &'a ClientCredentials,
) -> BoxFuture<'a, Result<OAuthTokenResponse, OAuthError>> {
    Box::pin(s.issue_exchanged_token(r, c))
}

/// The grants this server speaks, keyed by `grant_type`; later grants add a line each.
const GRANTS: &[(&str, GrantHandler)] = &[
    (
        "urn:ietf:params:oauth:grant-type:token-exchange",
        token_exchange_grant,
    ),
    (
        "urn:ietf:params:oauth:grant-type:device_code",
        device_code_grant,
    ),
    ("authorization_code", authorization_code_grant),
    ("client_credentials", client_credentials_grant),
    ("refresh_token", refresh_token_grant),
];

pub(crate) fn server_error(_: SpJwtError) -> OAuthError {
    OAuthError::ServerError
}

impl OAuthServerService {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client_store: Arc<dyn OAuthClientStore>,
        token_store: Arc<dyn OAuthTokenStore>,
        grant_store: Arc<dyn OAuthGrantStore>,
        hasher: Arc<SecretHasher>,
        rate_limits: Arc<dyn RateLimitStore>,
        clock: Arc<dyn Clock>,
        events: Arc<dyn EventSink>,
        cfg: SpOauthServerConfig,
        last_used_interval_minutes: i64,
    ) -> Self {
        Self {
            clients: OAuthClientRepository::new(
                client_store,
                hasher.clone(),
                events.clone(),
                clock.clone(),
            ),
            consents: OAuthConsentRepository::new(
                grant_store.clone(),
                events.clone(),
                clock.clone(),
            ),
            token_store,
            grant_store,
            hasher,
            rate_limits,
            clock,
            events,
            cfg,
            last_used_interval_minutes,
        }
    }

    /// Whether requested scopes are dropped for `client` rather than refused: the option is on
    /// and neither the server nor the client has a scope list.
    pub(crate) fn ignores_scopes(&self, client: &OAuthClientRecord) -> bool {
        self.cfg.accept_unlisted_scopes
            && self.cfg.scopes.is_empty()
            && client.allowed_scopes.is_empty()
    }

    /// `POST /token`: dispatches on `grant_type` (missing is `invalid_request`, unknown or
    /// disabled is `unsupported_grant_type`, both before the client is looked at, as PHP does).
    pub async fn issue_token(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let grant = req.require("grant_type")?;
        let handler = GRANTS
            .iter()
            .find(|(name, _)| *name == grant)
            .map(|(_, handler)| *handler)
            .ok_or(OAuthError::UnsupportedGrantType)?;
        handler(self, req, creds).await
    }

    pub fn clients(&self) -> &OAuthClientRepository {
        &self.clients
    }

    pub fn consents(&self) -> &OAuthConsentRepository {
        &self.consents
    }

    pub fn config(&self) -> &SpOauthServerConfig {
        &self.cfg
    }

    /// `legacy_responses`.
    pub fn legacy_responses(&self) -> bool {
        self.cfg.legacy_responses
    }

    /// Authenticates the calling client (no grant check; used by revoke and introspect and as
    /// the first step of every grant). An unknown id, a revoked client, a missing secret and a
    /// wrong secret are the same `invalid_client` and each costs one HMAC.
    pub async fn authenticate_client(
        &self,
        creds: &ClientCredentials,
    ) -> Result<OAuthClientRecord, OAuthError> {
        let Ok(id) = Uuid::parse_str(&creds.client_id) else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidClient);
        };
        let client = self.clients.find_active(id).await.map_err(server_error)?;
        let Some(client) = client else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidClient);
        };
        if self
            .clients
            .validate_secret(&client, creds.client_secret.as_ref())
        {
            Ok(client)
        } else {
            Err(OAuthError::InvalidClient)
        }
    }

    // ---- minting ------------------------------------------------------------------------

    fn access_ttl_secs(&self) -> i64 {
        self.cfg.access_token_ttl_minutes.max(1).saturating_mul(60)
    }

    pub(crate) fn refresh_ttl_secs(&self) -> i64 {
        self.cfg
            .refresh_token_ttl_days
            .max(1)
            .saturating_mul(86_400)
    }

    /// Validates an RFC 8707 `resource` indicator against syntax and `allowed_resources` /
    /// `require_resource` policy.
    pub(crate) fn validate_resource(
        &self,
        resource: Option<&str>,
    ) -> Result<Option<String>, OAuthError> {
        match resource {
            None => {
                if self.cfg.require_resource {
                    Err(OAuthError::InvalidTarget)
                } else {
                    Ok(None)
                }
            }
            Some(res) => {
                if !super::valid_resource_uri(res) {
                    return Err(OAuthError::InvalidTarget);
                }
                if !self.cfg.allowed_resources.is_empty()
                    && !self
                        .cfg
                        .allowed_resources
                        .iter()
                        .any(|allowed| allowed == res)
                {
                    return Err(OAuthError::InvalidTarget);
                }
                Ok(Some(res.to_owned()))
            }
        }
    }

    /// The access (and optionally refresh) rows and plaintexts. Nothing is stored.
    pub(crate) fn build_tokens(&self, spec: &IssueSpec<'_>, with_refresh: bool) -> Minted {
        let now = self.clock.now_unix();
        let mut expires_at = now.saturating_add(self.access_ttl_secs());
        if let Some(limit) = spec.not_after {
            expires_at = expires_at.min(limit);
        }
        let (public_id, secret, access_token) = mint_opaque(ACCESS_PREFIX);
        let hashed = self.hasher.hash(secret.expose());
        let access = OAuthAccessRecord {
            id: Uuid::new_v4(),
            client_id: spec.client.id,
            user_type: spec.user.as_ref().map(|u| u.0.clone()),
            user_id: spec.user.as_ref().map(|u| u.1.clone()),
            grant_type: spec.grant_type.to_owned(),
            public_id,
            secret_hash: hashed.hash,
            hash_key_id: Some(hashed.hash_key_id),
            scopes: spec.scopes.clone(),
            claims: spec.claims.clone(),
            resource: spec.resource.clone(),
            family_id: spec.family_id,
            last_used_at: None,
            revoked_at: None,
            expires_at,
            created_at: now,
        };
        let refresh = with_refresh.then(|| {
            let (public_id, secret, token) = mint_opaque(REFRESH_PREFIX);
            let hashed = self.hasher.hash(secret.expose());
            let row = OAuthRefreshRecord {
                id: Uuid::new_v4(),
                access_token_id: access.id,
                client_id: spec.client.id,
                user_type: access.user_type.clone(),
                user_id: access.user_id.clone(),
                public_id,
                secret_hash: hashed.hash,
                hash_key_id: Some(hashed.hash_key_id),
                scopes: spec.scopes.clone(),
                claims: spec.claims.clone(),
                resource: spec.resource.clone(),
                family_id: spec.family_id,
                replaced_by_id: None,
                revoked_at: None,
                expires_at: now.saturating_add(self.refresh_ttl_secs()),
                created_at: now,
            };
            (row, token)
        });
        Minted {
            expires_in: (expires_at - now).max(0),
            access,
            access_token,
            refresh,
        }
    }

    pub(crate) fn response_of(minted: &Minted, scopes: &[String]) -> OAuthTokenResponse {
        OAuthTokenResponse {
            access_token: minted.access_token.clone(),
            token_type: "Bearer",
            expires_in: minted.expires_in,
            refresh_token: minted.refresh.as_ref().map(|(_, token)| token.clone()),
            scopes: scopes.to_vec(),
            issued_token_type: None,
        }
    }

    pub(crate) fn issued_event(&self, minted: &Minted) {
        let a = &minted.access;
        self.events.dispatch(SpJwtEvent::OAuthTokenIssued {
            client_id: a.client_id,
            access_token_id: a.id,
            grant_type: a.grant_type.clone(),
            user: a.user_type.clone().zip(a.user_id.clone()),
        });
    }

    /// Issues an access token only (no refresh token).
    pub(crate) async fn issue_access(
        &self,
        spec: IssueSpec<'_>,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        self.issue_access_with_id(spec).await.map(|(r, _)| r)
    }

    /// [`Self::issue_access`] plus the new token's row id.
    pub(crate) async fn issue_access_with_id(
        &self,
        spec: IssueSpec<'_>,
    ) -> Result<(OAuthTokenResponse, Uuid), OAuthError> {
        for _ in 0..MINT_ATTEMPTS {
            let minted = self.build_tokens(&spec, false);
            if self
                .token_store
                .insert_access(minted.access.clone())
                .await
                .map_err(server_error)?
            {
                self.issued_event(&minted);
                return Ok((Self::response_of(&minted, &spec.scopes), minted.access.id));
            }
        }
        Err(OAuthError::ServerError)
    }

    /// Issues an access token and, when the client holds the `refresh_token` grant, a refresh
    /// token: both rows or neither.
    pub(crate) async fn issue_pair(
        &self,
        spec: IssueSpec<'_>,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let with_refresh = spec.client.allows_grant(GRANT_REFRESH_TOKEN);
        for _ in 0..MINT_ATTEMPTS {
            let minted = self.build_tokens(&spec, with_refresh);
            let stored = match &minted.refresh {
                Some((refresh, _)) => {
                    self.token_store
                        .insert_pair(minted.access.clone(), refresh.clone())
                        .await
                }
                None => self.token_store.insert_access(minted.access.clone()).await,
            }
            .map_err(server_error)?;
            if stored {
                self.issued_event(&minted);
                return Ok(Self::response_of(&minted, &spec.scopes));
            }
        }
        Err(OAuthError::ServerError)
    }

    // ---- resource token validation -------------------------------------------------------

    /// Looks up an access token and verifies its secret first. `Ok(None)` for malformed,
    /// unknown and wrong-secret tokens, each after one HMAC.
    async fn verified_access(&self, token: &str) -> SpJwtResult<Option<OAuthAccessRecord>> {
        let Some((public_id, secret)) = parse_token(token, ACCESS_PREFIX) else {
            self.hasher.dummy_verify();
            return Ok(None);
        };
        let Some(row) = self.token_store.find_access_by_public_id(public_id).await? else {
            self.hasher.dummy_verify();
            return Ok(None);
        };
        // The store compares public ids exactly, but the check is cheap and the lookup key of a
        // case-insensitive database must never be the only defence.
        if row.public_id != public_id
            || !self
                .hasher
                .verify(secret, &row.secret_hash, row.hash_key_id.as_deref())
        {
            return Ok(None);
        }
        Ok(Some(row))
    }

    /// Validates a resource token: well formed, found, secret verified (constant time) before
    /// anything else is looked at, not revoked, not expired (`expires_at > now`, no skew) and
    /// its client still active. Every failure is `InvalidGrant`; a store failure is
    /// `ServerError`. `last_used_at` is written per the throttle and a failed write never
    /// fails the validation.
    pub async fn validate_resource_token(&self, token: &str) -> Result<OAuthPrincipal, OAuthError> {
        let row = self
            .verified_access(token)
            .await
            .map_err(server_error)?
            .ok_or(OAuthError::InvalidGrant)?;
        let now = self.clock.now_unix();
        if row.revoked_at.is_some() || row.expires_at <= now {
            return Err(OAuthError::InvalidGrant);
        }
        if self
            .clients
            .find_active(row.client_id)
            .await
            .map_err(server_error)?
            .is_none()
        {
            return Err(OAuthError::InvalidGrant);
        }
        if LastUsedThrottle::due(row.last_used_at, self.last_used_interval_minutes, now) {
            let _ = self.token_store.touch_access_last_used(row.id, now).await;
        }
        Ok(OAuthPrincipal {
            client_id: row.client_id,
            user_type: row.user_type,
            user_id: row.user_id,
            grant_type: row.grant_type,
            scopes: row.scopes,
            claims: row.claims,
            token_id: row.id,
            expires_at: row.expires_at,
            resource: row.resource,
        })
    }

    /// RFC 7662. Malformed, unknown, wrong-secret, foreign (another client's), expired and
    /// revoked tokens are all `{active:false}`. Never returns claims. `Err` only when the store
    /// failed (an outage is not "inactive").
    pub async fn introspect(
        &self,
        token: &str,
        client: &OAuthClientRecord,
    ) -> SpJwtResult<OAuthIntrospection> {
        let Some(row) = self.verified_access(token).await? else {
            return Ok(OAuthIntrospection::inactive());
        };
        let now = self.clock.now_unix();
        if row.client_id != client.id || row.revoked_at.is_some() || row.expires_at <= now {
            return Ok(OAuthIntrospection::inactive());
        }
        if self.clients.find_active(row.client_id).await?.is_none() {
            return Ok(OAuthIntrospection::inactive());
        }
        Ok(OAuthIntrospection {
            active: true,
            client_id: Some(row.client_id),
            user_type: row.user_type,
            user_id: row.user_id,
            grant_type: Some(row.grant_type),
            scopes: row.scopes,
            claims: row.claims,
            token_id: Some(row.id),
            expires_at: Some(row.expires_at),
        })
    }

    // ---- revocation ----------------------------------------------------------------------

    /// RFC 7009: revokes a token **of the calling client**. The secret must verify; malformed,
    /// unknown, foreign and wrong-secret tokens are a quiet no-op with the same work done.
    /// Revoking an access token revokes that token only; revoking a refresh token revokes its
    /// whole family (and the linked access token of a legacy row without one). `hint`
    /// `refresh_token` looks at refresh tokens only; otherwise access then refresh.
    pub async fn revoke_token(
        &self,
        token: &str,
        hint: Option<&str>,
        client: &OAuthClientRecord,
    ) -> SpJwtResult<()> {
        if hint != Some("refresh_token") && parse_token(token, ACCESS_PREFIX).is_some() {
            return self.revoke_access_token(token, client).await;
        }
        self.revoke_refresh_token(token, client).await
    }

    async fn revoke_access_token(
        &self,
        token: &str,
        client: &OAuthClientRecord,
    ) -> SpJwtResult<()> {
        let Some(row) = self.verified_access(token).await? else {
            return Ok(());
        };
        if row.client_id != client.id {
            return Ok(());
        }
        if self
            .token_store
            .revoke_access(row.id, self.clock.now_unix())
            .await?
        {
            self.events.dispatch(SpJwtEvent::OAuthTokenRevoked {
                client_id: client.id,
                token_id: row.id,
            });
        }
        Ok(())
    }

    /// Looks up a refresh token and verifies its secret first (same policy as access tokens).
    pub(crate) async fn verified_refresh(
        &self,
        token: &str,
    ) -> SpJwtResult<Option<OAuthRefreshRecord>> {
        let Some((public_id, secret)) = parse_token(token, REFRESH_PREFIX) else {
            self.hasher.dummy_verify();
            return Ok(None);
        };
        let Some(row) = self
            .token_store
            .find_refresh_by_public_id(public_id)
            .await?
        else {
            self.hasher.dummy_verify();
            return Ok(None);
        };
        if row.public_id != public_id
            || !self
                .hasher
                .verify(secret, &row.secret_hash, row.hash_key_id.as_deref())
        {
            return Ok(None);
        }
        Ok(Some(row))
    }

    async fn revoke_refresh_token(
        &self,
        token: &str,
        client: &OAuthClientRecord,
    ) -> SpJwtResult<()> {
        let Some(row) = self.verified_refresh(token).await? else {
            return Ok(());
        };
        if row.client_id != client.id {
            return Ok(());
        }
        let now = self.clock.now_unix();
        let changed = match row.family_id {
            Some(family) => self.token_store.revoke_family(family, now).await? > 0,
            None => {
                let refresh = self.token_store.revoke_refresh(row.id, now).await?;
                let access = self
                    .token_store
                    .revoke_access(row.access_token_id, now)
                    .await?;
                refresh || access
            }
        };
        if changed {
            self.events.dispatch(SpJwtEvent::OAuthTokenRevoked {
                client_id: client.id,
                token_id: row.id,
            });
        }
        Ok(())
    }
}

pub use device::{OAuthDeviceAuthorization, OAuthDeviceCodeRequest};
pub use exchange::{ACCESS_TOKEN_TYPE, TOKEN_EXCHANGE_GRANT};

pub use authorization_code::{
    AuthorizeError, AuthorizeParams, OAuthAuthorizationCode, OAuthAuthorizationRequest,
    OAuthConsentContext,
};
