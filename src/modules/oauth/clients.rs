//! [`OAuthClientRepository`]: client lifecycle and secret verification.
//!
//! A confidential client's secret is 32 random bytes as hex, shown once, stored as an HMAC
//! (`SecretHasher`) with a four-character preview. Verification is constant time; a missing,
//! empty, oversized or wrong secret each costs exactly one HMAC.

use std::sync::Arc;

use url::Url;
use uuid::Uuid;

use super::records::OAuthClientRecord;
use super::scopes::{MAX_SCOPES, dedupe_scopes};
use super::store::OAuthClientStore;
use super::util::{has_control, random_hex};
use crate::clock::Clock;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, SpJwtEvent};
use crate::secret::Secret;
use crate::security::SecretHasher;

pub const GRANT_AUTHORIZATION_CODE: &str = "authorization_code";
pub const GRANT_CLIENT_CREDENTIALS: &str = "client_credentials";
pub const GRANT_REFRESH_TOKEN: &str = "refresh_token";
pub const GRANT_DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const GRANT_TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

const KNOWN_GRANTS: [&str; 5] = [
    GRANT_AUTHORIZATION_CODE,
    GRANT_CLIENT_CREDENTIALS,
    GRANT_REFRESH_TOKEN,
    GRANT_DEVICE_CODE,
    GRANT_TOKEN_EXCHANGE,
];

pub const MAX_REDIRECT_URIS: usize = 20;
pub const MAX_REDIRECT_URI_BYTES: usize = 2048;
const MAX_NAME_CHARS: usize = 255;
const MAX_OWNER_TYPE_BYTES: usize = 255;
const MAX_OWNER_ID_BYTES: usize = 64;
const MAX_EXCHANGE_CLIENTS: usize = 50;
/// A presented secret longer than this is wrong without being hashed in full.
const MAX_SECRET_BYTES: usize = 256;

/// What a new client is.
#[derive(Debug, Clone, PartialEq)]
pub struct OAuthClientData {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub allowed_grants: Vec<String>,
    pub allowed_scopes: Vec<String>,
    /// Default `true`; a public client has no secret.
    pub confidential: bool,
    pub first_party: bool,
    pub owner_type: Option<String>,
    pub owner_id: Option<String>,
    pub exchange_subject_clients: Vec<Uuid>,
}

impl Default for OAuthClientData {
    fn default() -> Self {
        Self {
            name: String::new(),
            redirect_uris: Vec::new(),
            allowed_grants: Vec::new(),
            allowed_scopes: Vec::new(),
            confidential: true,
            first_party: false,
            owner_type: None,
            owner_id: None,
            exchange_subject_clients: Vec::new(),
        }
    }
}

/// A client and, once, its plaintext secret.
#[derive(Debug, Clone)]
pub struct OAuthClientSecret {
    pub client: OAuthClientRecord,
    pub secret: Option<Secret>,
}

fn invalid(field: &'static str) -> SpJwtError {
    SpJwtError::InvalidInput { field }
}

fn loopback_host(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
}

/// Absolute `https` (or `http` for a loopback host), no fragment, no userinfo, at most 2048
/// bytes, no whitespace or control character.
pub(crate) fn valid_redirect_uri(uri: &str) -> bool {
    if uri.is_empty()
        || uri.len() > MAX_REDIRECT_URI_BYTES
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    // The URL parser forgives what a client would read differently: backslashes become slashes
    // and `https:///host` collapses to a host. Registered text must already be canonical here.
    let Some((_, rest)) = uri.split_once("://") else {
        return false;
    };
    if uri.contains('\\') || rest.starts_with(['/', '?']) {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    let scheme_ok = match url.scheme() {
        "https" => true,
        "http" => loopback_host(&url),
        _ => false,
    };
    scheme_ok
        && url.host_str().is_some()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        // a trailing "#" parses to no fragment on some inputs: refuse the character outright
        && !uri.contains('#')
}

/// Canonical `https` or `http` URI without fragment, userinfo, backslash, whitespace, or control
/// chars, at most 2048 bytes (RFC 8707 Section 2).
pub(crate) fn valid_resource_uri(uri: &str) -> bool {
    if uri.is_empty()
        || uri.len() > MAX_REDIRECT_URI_BYTES
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let Some((_, rest)) = uri.split_once("://") else {
        return false;
    };
    if uri.contains('\\') || uri.contains('#') || rest.starts_with(['/', '?']) {
        return false;
    }
    let Ok(url) = Url::parse(uri) else {
        return false;
    };
    matches!(url.scheme(), "https" | "http")
        && url.host_str().is_some()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
}

fn preview(secret: &str) -> String {
    format!("{}...", &secret[..4.min(secret.len())])
}

impl OAuthClientRecord {
    /// Exact string equality: no wildcard, no loopback port flexibility, no normalisation.
    pub fn allows_redirect_uri(&self, uri: &str) -> bool {
        self.redirect_uris.iter().any(|r| r == uri)
    }

    pub fn allows_grant(&self, grant: &str) -> bool {
        self.allowed_grants.iter().any(|g| g == grant)
    }

    /// A client may exchange its own tokens and those of the clients it lists.
    pub fn allows_exchange_from(&self, client_id: Uuid) -> bool {
        self.id == client_id || self.exchange_subject_clients.contains(&client_id)
    }

    /// Exact match against `allowed_scopes` (`*` is not a wildcard).
    pub fn allows_scope(&self, scope: &str) -> bool {
        self.allowed_scopes.iter().any(|s| s == scope)
    }
}

pub struct OAuthClientRepository {
    store: Arc<dyn OAuthClientStore>,
    hasher: Arc<SecretHasher>,
    events: Arc<dyn EventSink>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for OAuthClientRepository {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthClientRepository")
            .finish_non_exhaustive()
    }
}

impl OAuthClientRepository {
    pub fn new(
        store: Arc<dyn OAuthClientStore>,
        hasher: Arc<SecretHasher>,
        events: Arc<dyn EventSink>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            store,
            hasher,
            events,
            clock,
        }
    }

    fn validate(data: &OAuthClientData) -> SpJwtResult<OAuthClientRecordParts> {
        let name = data.name.trim_matches([' ', '\t', '\n', '\r']);
        if name.is_empty() || name.chars().count() > MAX_NAME_CHARS || has_control(name) {
            return Err(invalid("name"));
        }
        if data.redirect_uris.len() > MAX_REDIRECT_URIS
            || !data.redirect_uris.iter().all(|u| valid_redirect_uri(u))
        {
            return Err(invalid("redirect_uris"));
        }
        let mut grants: Vec<String> = Vec::new();
        if data.allowed_grants.len() > 2 * KNOWN_GRANTS.len() {
            return Err(invalid("allowed_grants"));
        }
        for grant in &data.allowed_grants {
            if !KNOWN_GRANTS.contains(&grant.as_str()) {
                return Err(invalid("allowed_grants"));
            }
            if !grants.contains(grant) {
                grants.push(grant.clone());
            }
        }
        if data.allowed_scopes.len() > MAX_SCOPES + 1 {
            return Err(invalid("allowed_scopes"));
        }
        let scopes = dedupe_scopes(data.allowed_scopes.iter().map(String::as_str))
            .ok_or_else(|| invalid("allowed_scopes"))?;
        if data.exchange_subject_clients.len() > MAX_EXCHANGE_CLIENTS {
            return Err(invalid("exchange_subject_clients"));
        }
        if data
            .owner_type
            .as_deref()
            .is_some_and(|t| t.len() > MAX_OWNER_TYPE_BYTES || has_control(t))
        {
            return Err(invalid("owner_type"));
        }
        if data
            .owner_id
            .as_deref()
            .is_some_and(|i| i.len() > MAX_OWNER_ID_BYTES || has_control(i))
        {
            return Err(invalid("owner_id"));
        }
        Ok(OAuthClientRecordParts {
            name: name.to_owned(),
            grants,
            scopes,
        })
    }

    /// Creates a client. A confidential one gets a secret returned here and never again.
    pub async fn create_client(&self, data: OAuthClientData) -> SpJwtResult<OAuthClientSecret> {
        let parts = Self::validate(&data)?;
        let secret = data.confidential.then(|| random_hex(32));
        let hashed = secret.as_deref().map(|s| self.hasher.hash(s));
        let client = OAuthClientRecord {
            id: Uuid::new_v4(),
            owner_type: data.owner_type,
            owner_id: data.owner_id,
            name: parts.name,
            confidential: data.confidential,
            first_party: data.first_party,
            redirect_uris: data.redirect_uris,
            allowed_grants: parts.grants,
            allowed_scopes: parts.scopes,
            exchange_subject_clients: data.exchange_subject_clients,
            secret_preview: secret.as_deref().map(preview),
            secret_hash: hashed.as_ref().map(|h| h.hash.clone()),
            hash_key_id: hashed.map(|h| h.hash_key_id),
            revoked_at: None,
            created_at: self.clock.now_unix(),
        };
        self.store.insert(client.clone()).await?;
        self.events.dispatch(SpJwtEvent::OAuthClientCreated {
            client_id: client.id,
        });
        Ok(OAuthClientSecret {
            client,
            secret: secret.map(Secret::new),
        })
    }

    /// Replaces the secret of an active client (a public client becomes confidential).
    pub async fn rotate_secret(&self, id: Uuid) -> SpJwtResult<OAuthClientSecret> {
        let secret = random_hex(32);
        let hashed = self.hasher.hash(&secret);
        let changed = self
            .store
            .update_secret(id, hashed.hash, hashed.hash_key_id, preview(&secret))
            .await?;
        if !changed {
            return Err(SpJwtError::InvalidInput { field: "client" });
        }
        let client = self
            .store
            .find(id)
            .await?
            .ok_or(SpJwtError::InvalidInput { field: "client" })?;
        self.events
            .dispatch(SpJwtEvent::OAuthClientSecretRotated { client_id: id });
        Ok(OAuthClientSecret {
            client,
            secret: Some(Secret::new(secret)),
        })
    }

    /// Revokes a client; its tokens stop validating. Quiet for an unknown or revoked client.
    pub async fn revoke_client(&self, id: Uuid) -> SpJwtResult<()> {
        if self.store.revoke(id, self.clock.now_unix()).await? {
            self.events
                .dispatch(SpJwtEvent::OAuthClientRevoked { client_id: id });
        }
        Ok(())
    }

    /// The client when it exists and is not revoked.
    pub async fn find_active(&self, id: Uuid) -> SpJwtResult<Option<OAuthClientRecord>> {
        Ok(self
            .store
            .find(id)
            .await?
            .filter(|client| client.revoked_at.is_none()))
    }

    /// A public client needs no secret. A confidential client needs the right one: constant
    /// time, and `None`, empty, oversized, wrong-length and wrong secrets each cost one HMAC.
    pub fn validate_secret(&self, client: &OAuthClientRecord, secret: Option<&Secret>) -> bool {
        if !client.confidential {
            return true;
        }
        let (Some(secret), Some(hash)) = (secret, client.secret_hash.as_deref()) else {
            return self.hasher.dummy_verify();
        };
        if secret.is_empty() || secret.len() > MAX_SECRET_BYTES {
            return self.hasher.dummy_verify();
        }
        self.hasher
            .verify(secret.expose(), hash, client.hash_key_id.as_deref())
    }
}

struct OAuthClientRecordParts {
    name: String,
    grants: Vec<String>,
    scopes: Vec<String>,
}
