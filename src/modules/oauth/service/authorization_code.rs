//! The `authorization_code` grant with PKCE (RFC 6749 4.1, RFC 7636).
//!
//! The authorization endpoint is not a route (the host serves the consent screen): the host
//! calls [`OAuthServerService::validate_authorization_request`], shows consent, then
//! [`approve_authorization_request`](OAuthServerService::approve_authorization_request) or
//! [`deny_authorization_request`](OAuthServerService::deny_authorization_request).
//!
//! A code is `<row uuid>.<64 hex>`: looked up by id, bound to client, redirect URI, user,
//! scopes, claims and PKCE challenge, stored only as an HMAC. At the token endpoint the secret
//! is verified first (a wrong secret changes nothing); every later failure burns the code, so a
//! stolen code cannot be used to brute-force the verifier; consumption is one conditional
//! update; a replay of a consumed code revokes the token family it issued.

use base64::Engine;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

use super::{IssueSpec, OAuthServerService, server_error};
use crate::contracts::JwtSubject;
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::SpJwtEvent;
use crate::modules::oauth::client_auth::ClientCredentials;
use crate::modules::oauth::clients::GRANT_AUTHORIZATION_CODE;
use crate::modules::oauth::consents::check_user;
use crate::modules::oauth::error::OAuthError;
use crate::modules::oauth::http_parse::OAuthRequest;
use crate::modules::oauth::principal::OAuthTokenResponse;
use crate::modules::oauth::records::{OAuthClientRecord, OAuthCodeRecord};
use crate::modules::oauth::scopes::OAuthScopeRepository;
use crate::modules::oauth::util::random_hex;
use crate::secret::Secret;

/// Consent claims that would let a host bug reset the exchange depth or spoof an owner.
const RESERVED_CLAIMS: [&str; 5] = [
    "act",
    "exchanged_from",
    "exchange_depth",
    "owner_type",
    "owner_id",
];
const MAX_CLAIMS_BYTES: usize = 8 * 1024;
const MAX_STATE_BYTES: usize = 2048;
const MAX_VERIFIER_BYTES: usize = 128;
/// Longest accepted `code` value.
const MAX_CODE_BYTES: usize = 256;
const CODE_SECRET_HEX: usize = 64;
const S256_CHALLENGE_CHARS: usize = 43;

/// The raw parameters of an authorization request (the host passes its query string values).
#[derive(Debug, Clone, Default)]
pub struct AuthorizeParams {
    pub response_type: Option<String>,
    pub client_id: Option<String>,
    pub redirect_uri: Option<String>,
    pub scope: Option<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

/// A validated authorization request: what the consent screen is about.
#[derive(Debug, Clone)]
pub struct OAuthAuthorizationRequest {
    pub client: OAuthClientRecord,
    pub redirect_uri: String,
    pub scopes: Vec<String>,
    pub state: Option<String>,
    pub code_challenge: Option<String>,
    /// `S256` or `plain` whenever there is a challenge.
    pub code_challenge_method: Option<String>,
    pub resource: Option<String>,
}

/// Why an authorization request is refused, and where the answer goes. `Display` means show an
/// error page and **never redirect** (the client or the redirect URI is not proven);
/// `Redirect` is only produced once the redirect URI is a registered one (RFC 6749 4.1.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizeError {
    Display(OAuthError),
    Redirect {
        error: OAuthError,
        redirect_uri: String,
        state: Option<String>,
    },
}

impl AuthorizeError {
    pub fn error(&self) -> OAuthError {
        match self {
            Self::Display(error) | Self::Redirect { error, .. } => *error,
        }
    }

    /// The error redirect (`error`, a fixed `error_description` and `state`, all encoded), or
    /// `None` for [`AuthorizeError::Display`].
    pub fn redirect_url(&self) -> Option<String> {
        match self {
            Self::Display(_) => None,
            Self::Redirect {
                error,
                redirect_uri,
                state,
            } => Some(redirect_with(redirect_uri, *error, state.as_deref())),
        }
    }
}

/// What the user consented to: a subset of the request's scopes (empty means all of them).
#[derive(Debug, Clone, Default)]
pub struct OAuthConsentContext {
    pub scopes: Vec<String>,
    pub remember: bool,
    pub claims: Map<String, Value>,
}

/// An approved request: the code is shown once, to be put in the redirect.
#[derive(Debug, Clone)]
pub struct OAuthAuthorizationCode {
    /// `<uuid>.<hex>`.
    pub code: Secret,
    pub redirect_uri: String,
    pub expires_at: i64,
}

/// `redirect_uri` with `error`, its fixed description and `state` added to the query, every
/// value form-encoded so none of them can add a parameter or a fragment.
fn redirect_with(redirect_uri: &str, error: OAuthError, state: Option<&str>) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("error", error.code());
    query.append_pair("error_description", error.description());
    if let Some(state) = state {
        query.append_pair("state", state);
    }
    let separator = if redirect_uri.contains('?') { '&' } else { '?' };
    format!("{redirect_uri}{separator}{}", query.finish())
}

fn base64url(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

/// Constant-time equality of two strings (lengths are public).
fn ct_eq_str(a: &str, b: &str) -> bool {
    bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

/// Whether `verifier` proves `challenge`. The verifier is at most 128 bytes and non-empty;
/// strict mode (OAuth 2.1) also needs the RFC 7636 shape `[A-Za-z0-9-._~]{43,128}` and S256.
/// The comparison is constant time.
pub(crate) fn pkce_matches(challenge: &str, method: &str, verifier: &str, strict: bool) -> bool {
    if verifier.is_empty() || verifier.len() > MAX_VERIFIER_BYTES {
        return false;
    }
    // RFC 7636 4.1: a verifier is 43-128 characters. S256 always holds to it; `plain` keeps the
    // lenient length outside strict mode (legacy clients).
    if method == "S256" && verifier.len() < 43 {
        return false;
    }
    if strict && (method != "S256" || !verifier.bytes().all(is_unreserved)) {
        return false;
    }
    match method {
        "S256" => ct_eq_str(challenge, &base64url(&Sha256::digest(verifier.as_bytes()))),
        "plain" => ct_eq_str(challenge, verifier),
        _ => false,
    }
}

/// Checks the challenge of an authorization request. `Err` is the reason (`invalid_request`).
fn check_challenge(
    client: &OAuthClientRecord,
    challenge: Option<&str>,
    method: Option<&str>,
    strict: bool,
    require_for_public: bool,
) -> Result<(Option<String>, Option<String>), OAuthError> {
    let Some(challenge) = challenge else {
        // a method without a challenge is meaningless
        if method.is_some() {
            return Err(OAuthError::InvalidRequest);
        }
        if strict || (!client.confidential && require_for_public) {
            return Err(OAuthError::InvalidRequest);
        }
        return Ok((None, None));
    };
    // RFC 7636 4.3: a missing method defaults to `plain`. Strict mode has no default.
    let method = match (method, strict) {
        (Some(method), _) => method,
        (None, false) => "plain",
        (None, true) => return Err(OAuthError::InvalidRequest),
    };
    let well_formed = match method {
        "S256" => {
            challenge.len() == S256_CHALLENGE_CHARS
                && challenge
                    .bytes()
                    .all(|b| is_unreserved(b) && b != b'.' && b != b'~')
        }
        "plain" if !strict => {
            !challenge.is_empty()
                && challenge.len() <= MAX_VERIFIER_BYTES
                && challenge.bytes().all(is_unreserved)
        }
        _ => false,
    };
    if !well_formed {
        return Err(OAuthError::InvalidRequest);
    }
    Ok((Some(challenge.to_owned()), Some(method.to_owned())))
}

impl OAuthServerService {
    /// Validates an authorization request. The client, its `authorization_code` grant and the
    /// exact redirect URI are checked first and answer [`AuthorizeError::Display`]; only then do
    /// errors redirect.
    pub async fn validate_authorization_request(
        &self,
        p: &AuthorizeParams,
    ) -> Result<OAuthAuthorizationRequest, AuthorizeError> {
        let display = AuthorizeError::Display;
        let client_id = p
            .client_id
            .as_deref()
            .and_then(|id| Uuid::parse_str(id).ok())
            .ok_or(display(OAuthError::InvalidClient))?;
        let client = self
            .clients
            .find_active(client_id)
            .await
            .map_err(|e| display(server_error(e)))?
            .filter(|c| c.allows_grant(GRANT_AUTHORIZATION_CODE))
            .ok_or(display(OAuthError::InvalidClient))?;
        let redirect_uri = p
            .redirect_uri
            .as_deref()
            .filter(|uri| client.allows_redirect_uri(uri))
            .ok_or(display(OAuthError::InvalidRequest))?
            .to_owned();
        if p.state
            .as_deref()
            .is_some_and(|s| s.len() > MAX_STATE_BYTES)
        {
            return Err(display(OAuthError::InvalidRequest));
        }
        let state = p.state.clone();
        let redirect = |error: OAuthError| AuthorizeError::Redirect {
            error,
            redirect_uri: redirect_uri.clone(),
            state: state.clone(),
        };
        if p.response_type.as_deref() != Some("code") {
            return Err(redirect(OAuthError::UnsupportedResponseType));
        }
        let scopes = OAuthScopeRepository::parse(p.scope.as_deref())
            .and_then(|scopes| {
                if self.ignores_scopes(&client) {
                    Ok(Vec::new())
                } else {
                    OAuthScopeRepository::validate_for_client(&client, &scopes)
                }
            })
            .map_err(&redirect)?;
        let (code_challenge, code_challenge_method) = check_challenge(
            &client,
            p.code_challenge.as_deref(),
            p.code_challenge_method.as_deref(),
            self.cfg.pkce_strict,
            self.cfg.require_pkce_for_public_clients,
        )
        .map_err(&redirect)?;
        let resource = self
            .validate_resource(p.resource.as_deref())
            .map_err(&redirect)?;
        Ok(OAuthAuthorizationRequest {
            client,
            redirect_uri,
            scopes,
            state,
            code_challenge,
            code_challenge_method,
            resource,
        })
    }

    /// The user approved: issues the code. Consent can only reduce the requested scopes (empty
    /// means all of them); the reserved exchange and owner claim keys are refused.
    pub async fn approve_authorization_request(
        &self,
        r: &OAuthAuthorizationRequest,
        user: &dyn JwtSubject,
        ctx: OAuthConsentContext,
    ) -> SpJwtResult<OAuthAuthorizationCode> {
        let invalid = |field: &'static str| SpJwtError::InvalidInput { field };
        let user_type = user.jwt_subject_type().to_owned();
        let user_id = user.jwt_subject_id();
        check_user(&user_type, &user_id)?;
        if ctx
            .claims
            .keys()
            .any(|k| RESERVED_CLAIMS.contains(&k.as_str()))
            || serde_json::to_vec(&ctx.claims).map_or(true, |v| v.len() > MAX_CLAIMS_BYTES)
        {
            return Err(invalid("claims"));
        }
        let scopes = if ctx.scopes.is_empty() {
            r.scopes.clone()
        } else {
            OAuthScopeRepository::validate_for_client(&r.client, &ctx.scopes)
                .map_err(|_| invalid("scopes"))?
        };
        if !scopes.iter().all(|s| r.scopes.contains(s)) {
            return Err(invalid("scopes"));
        }
        // The request may have waited on a consent screen: the client must still be active, hold
        // the grant and still allow the redirect URI.
        let client = self
            .clients
            .find_active(r.client.id)
            .await?
            .filter(|c| {
                c.allows_grant(GRANT_AUTHORIZATION_CODE) && c.allows_redirect_uri(&r.redirect_uri)
            })
            .ok_or_else(|| invalid("client"))?;
        if ctx.remember {
            self.consents
                .remember_consent(client.id, &user_type, &user_id, &scopes)
                .await?;
        }
        let now = self.clock.now_unix();
        let id = Uuid::new_v4();
        let secret = random_hex(CODE_SECRET_HEX / 2);
        let hashed = self.hasher.hash(&secret);
        let expires_at =
            now.saturating_add(self.cfg.auth_code_ttl_minutes.max(1).saturating_mul(60));
        self.grant_store
            .insert_code(OAuthCodeRecord {
                id,
                client_id: client.id,
                user_type: user_type.clone(),
                user_id: user_id.clone(),
                code_hash: hashed.hash,
                hash_key_id: Some(hashed.hash_key_id),
                redirect_uri: r.redirect_uri.clone(),
                scopes,
                claims: ctx.claims,
                code_challenge: r.code_challenge.clone(),
                code_challenge_method: r.code_challenge_method.clone(),
                resource: r.resource.clone(),
                family_id: None,
                revoked_at: None,
                expires_at,
            })
            .await?;
        self.events
            .dispatch(SpJwtEvent::OAuthAuthorizationApproved {
                client_id: client.id,
                subject_type: user_type,
                subject_id: user_id,
                code_id: id,
            });
        Ok(OAuthAuthorizationCode {
            code: Secret::new(format!("{id}.{secret}")),
            redirect_uri: r.redirect_uri.clone(),
            expires_at,
        })
    }

    /// The user (or the host) refused: emits the event and returns the RFC 6749 4.1.2.1
    /// `access_denied` redirect URL.
    pub async fn deny_authorization_request(
        &self,
        r: &OAuthAuthorizationRequest,
        user: Option<&dyn JwtSubject>,
    ) -> String {
        self.events.dispatch(SpJwtEvent::OAuthAuthorizationDenied {
            client_id: r.client.id,
            user: user.map(|u| (u.jwt_subject_type().to_owned(), u.jwt_subject_id())),
        });
        redirect_with(
            &r.redirect_uri,
            OAuthError::AccessDenied,
            r.state.as_deref(),
        )
    }

    /// `<uuid>.<64 lowercase hex>` into its parts; anything else is malformed.
    fn parse_code(code: &str) -> Option<(Uuid, &str)> {
        if code.len() > MAX_CODE_BYTES {
            return None;
        }
        let (id, secret) = code.split_once('.')?;
        let ok = id.len() == 36
            && secret.len() == CODE_SECRET_HEX
            && secret
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        ok.then(|| Uuid::parse_str(id).ok())
            .flatten()
            .map(|id| (id, secret))
    }

    /// A replay: the code was already consumed, so the tokens it issued are revoked. The marker
    /// goes first so a grant still issuing under the family notices and revokes what it issued.
    async fn handle_replay(&self, code_id: Uuid, family: Uuid) -> OAuthError {
        // A failure of either step is a retryable `server_error`: `invalid_grant` is only
        // answered once the family is revoked.
        if let Err(error) = self.grant_store.taint_code(code_id).await {
            return server_error(error);
        }
        match self
            .token_store
            .revoke_family(family, self.clock.now_unix())
            .await
        {
            Ok(_) => OAuthError::InvalidGrant,
            Err(error) => {
                // Put the family back (best effort) so the retry finds it and revokes.
                let _ = self.grant_store.untaint_code(code_id, family).await;
                server_error(error)
            }
        }
    }

    /// Burns the code (best effort: whatever the outcome the answer is the caller's `error`).
    async fn burn(&self, code_id: Uuid, error: OAuthError) -> OAuthError {
        let _ = self
            .grant_store
            .burn_code(code_id, self.clock.now_unix())
            .await;
        error
    }

    /// `POST /token` with `grant_type=authorization_code`.
    pub(crate) async fn issue_authorization_code_token(
        &self,
        req: &OAuthRequest,
        creds: &ClientCredentials,
    ) -> Result<OAuthTokenResponse, OAuthError> {
        let client = self
            .authenticate_grant_client(creds, GRANT_AUTHORIZATION_CODE)
            .await?;
        let code = req.require("code")?;
        let redirect_uri = req.require("redirect_uri")?;
        let Some((code_id, secret)) = Self::parse_code(code) else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidGrant);
        };
        let row = self
            .grant_store
            .find_code(code_id)
            .await
            .map_err(server_error)?;
        // Another client's code is `invalid_grant` with nothing changed, after the same work.
        let Some(row) = row.filter(|r| r.client_id == client.id) else {
            self.hasher.dummy_verify();
            return Err(OAuthError::InvalidGrant);
        };
        if !self
            .hasher
            .verify(secret, &row.code_hash, row.hash_key_id.as_deref())
        {
            return Err(OAuthError::InvalidGrant);
        }
        // The caller holds the real code. Everything below either issues or burns.
        if row.revoked_at.is_some() {
            return Err(match row.family_id {
                Some(family) => self.handle_replay(row.id, family).await,
                None => OAuthError::InvalidGrant,
            });
        }
        let now = self.clock.now_unix();
        if row.expires_at <= now || row.redirect_uri != redirect_uri {
            return Err(self.burn(row.id, OAuthError::InvalidGrant).await);
        }
        self.check_pkce(&client, &row, req).await?;
        let scopes = OAuthScopeRepository::validate_for_client(&client, &row.scopes);
        let Ok(scopes) = scopes else {
            return Err(self.burn(row.id, OAuthError::InvalidScope).await);
        };
        let req_resource = req.get("resource");
        let resource = match (row.resource.as_deref(), req_resource) {
            (Some(code_res), Some(req_res)) => {
                let validated = match self.validate_resource(Some(req_res)) {
                    Ok(Some(v)) => v,
                    Ok(None) => return Err(self.burn(row.id, OAuthError::InvalidTarget).await),
                    Err(e) => return Err(self.burn(row.id, e).await),
                };
                if validated != code_res {
                    return Err(self.burn(row.id, OAuthError::InvalidTarget).await);
                }
                Some(validated)
            }
            (Some(code_res), None) => match self.validate_resource(Some(code_res)) {
                Ok(res) => res,
                Err(e) => return Err(self.burn(row.id, e).await),
            },
            (None, Some(req_res)) => match self.validate_resource(Some(req_res)) {
                Ok(res) => res,
                Err(e) => return Err(self.burn(row.id, e).await),
            },
            (None, None) => {
                if self.cfg.require_resource {
                    return Err(self.burn(row.id, OAuthError::InvalidTarget).await);
                }
                None
            }
        };
        let family = Uuid::new_v4();
        let won = self
            .grant_store
            .consume_code(row.id, family, now)
            .await
            .map_err(server_error)?;
        if !won {
            // Lost the race (or a replay): whoever won issued under the family stored now.
            let current = self
                .grant_store
                .find_code(row.id)
                .await
                .map_err(server_error)?;
            return Err(match current.and_then(|c| c.family_id) {
                Some(winner) => self.handle_replay(row.id, winner).await,
                None => OAuthError::InvalidGrant,
            });
        }
        let issued = self
            .issue_pair(IssueSpec {
                client: &client,
                user: Some((row.user_type.clone(), row.user_id.clone())),
                grant_type: GRANT_AUTHORIZATION_CODE,
                scopes,
                claims: row.claims.clone(),
                resource,
                family_id: Some(family),
                not_after: None,
            })
            .await?;
        // A replay that arrived while the tokens were being issued tainted the code: what was
        // just issued must not survive. A failed check fails closed.
        let intact = match self.grant_store.find_code(row.id).await {
            Ok(Some(current)) => current.family_id == Some(family),
            _ => false,
        };
        if !intact {
            let _ = self
                .token_store
                .revoke_family(family, self.clock.now_unix())
                .await;
            return Err(OAuthError::InvalidGrant);
        }
        Ok(issued)
    }

    async fn check_pkce(
        &self,
        client: &OAuthClientRecord,
        row: &OAuthCodeRecord,
        req: &OAuthRequest,
    ) -> Result<(), OAuthError> {
        let strict = self.cfg.pkce_strict;
        let Some(challenge) = row.code_challenge.as_deref() else {
            // a code without a challenge is only fine where none is required
            let required =
                strict || (!client.confidential && self.cfg.require_pkce_for_public_clients);
            return if required {
                Err(self.burn(row.id, OAuthError::InvalidGrant).await)
            } else {
                Ok(())
            };
        };
        let method = row.code_challenge_method.as_deref().unwrap_or("plain");
        let verified = req
            .get("code_verifier")
            .is_some_and(|verifier| pkce_matches(challenge, method, verifier, strict));
        if verified {
            Ok(())
        } else {
            Err(self.burn(row.id, OAuthError::InvalidGrant).await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636 appendix B
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    #[test]
    fn s256_verification_vectors_rfc7636_appendix_b() {
        for strict in [false, true] {
            assert!(pkce_matches(CHALLENGE, "S256", VERIFIER, strict));
            // one character off in either
            assert!(!pkce_matches(
                CHALLENGE,
                "S256",
                &VERIFIER.replace('d', "e"),
                strict
            ));
            let off = CHALLENGE.replacen('E', "F", 1);
            assert!(!pkce_matches(&off, "S256", VERIFIER, strict));
            // the challenge is not accepted as a verifier of itself, nor plain used as S256
            assert!(!pkce_matches(CHALLENGE, "plain", VERIFIER, strict));
            assert!(!pkce_matches(VERIFIER, "S256", VERIFIER, strict));
        }
        assert!(!pkce_matches(CHALLENGE, "S512", VERIFIER, false));
        assert!(!pkce_matches(CHALLENGE, "", VERIFIER, false));
        assert!(!pkce_matches("", "S256", "", false));
    }

    #[test]
    fn verifier_bounds_and_strict_shape() {
        let long = "a".repeat(129);
        assert!(
            !pkce_matches(&long, "plain", &long, false),
            "129 bytes is over the cap"
        );
        let ok = "a".repeat(128);
        assert!(pkce_matches(&ok, "plain", &ok, false));
        assert!(!pkce_matches("", "plain", "", false));
        // strict: plain refused, short and badly charactered verifiers refused
        assert!(!pkce_matches(&ok, "plain", &ok, true));
        let short = "a".repeat(42);
        assert!(!pkce_matches(
            &base64url(&Sha256::digest(short.as_bytes())),
            "S256",
            &short,
            true
        ));
        assert!(
            !pkce_matches(
                &base64url(&Sha256::digest(short.as_bytes())),
                "S256",
                &short,
                false
            ),
            "RFC 7636: S256 verifiers are 43+ bytes in every mode"
        );
        let bad = format!("{}!", "a".repeat(43));
        assert!(!pkce_matches(
            &base64url(&Sha256::digest(bad.as_bytes())),
            "S256",
            &bad,
            true
        ));
        let forty3 = "a".repeat(43);
        assert!(pkce_matches(
            &base64url(&Sha256::digest(forty3.as_bytes())),
            "S256",
            &forty3,
            true
        ));
    }

    #[test]
    fn pkce_compare_uses_constant_time_eq() {
        // Source-level guard: the verifier comparison goes through `ct_eq_str` (subtle), and
        // `pkce_matches` never compares the challenge or verifier with `==`.
        let source = include_str!("authorization_code.rs");
        let body_start = source
            .find("pub(crate) fn pkce_matches")
            .expect("fn exists");
        let body = &source[body_start
            ..source[body_start..]
                .find("\n}\n")
                .map_or(source.len(), |e| body_start + e)];
        assert!(body.matches("ct_eq_str(").count() >= 2);
        assert!(!body.contains("challenge =="), "challenge compared with ==");
        assert!(!body.contains("== verifier"), "verifier compared with ==");
        assert!(source.contains("ConstantTimeEq") && source.contains(".ct_eq("));
        assert!(ct_eq_str("abc", "abc") && !ct_eq_str("abc", "abd") && !ct_eq_str("abc", "ab"));
    }

    #[test]
    fn redirect_encoding_cannot_inject_parameters_or_fragments() {
        let url = redirect_with(
            "https://app.example.test/cb?x=1",
            OAuthError::AccessDenied,
            Some("a&error=ok#frag\nz=1"),
        );
        assert!(url.starts_with("https://app.example.test/cb?x=1&error=access_denied&"));
        assert!(!url.contains('#') && !url.contains('\n'));
        let parsed = url::Url::parse(&url).unwrap();
        let pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(pairs.iter().filter(|(k, _)| k == "error").count(), 1);
        assert_eq!(
            pairs.iter().find(|(k, _)| k == "state").unwrap().1,
            "a&error=ok#frag\nz=1"
        );
        assert!(
            pairs
                .iter()
                .all(|(k, _)| ["x", "error", "error_description", "state"].contains(&k.as_str()))
        );
        assert!(parsed.fragment().is_none());
    }
}
