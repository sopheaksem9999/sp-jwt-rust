//! [`JwtTokenTestHelper`]: mints real tokens for host tests (PHP `Testing\JwtTokenTestHelper`).
//!
//! Everything goes through the host's real [`TokenService`]: context validators and hooks run,
//! reserved claims are refused, the rows are stored. A token that passes in a test therefore
//! passes real verification, and an "expired", "tampered" or "compromised" token is refused by
//! the real validator, not by a stub. The helper is behind the `testing` feature and refuses to
//! be constructed unless the runtime environment is on the test allow-list.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Map, Value};
use uuid::Uuid;

use super::test_keys;
use crate::clock::{Clock, FixedClock};
use crate::config::{AppEnv, SpJwtConfig};
use crate::contracts::{JwtSubject, TokenContext};
use crate::error::{SpJwtError, SpJwtResult};
use crate::secret::Secret;
use crate::signing::{ConfigSigningKeyRepository, SpAlgorithm};
use crate::token::{JwtCodec, TokenPair, TokenService};

/// What [`JwtTokenTestHelper::create_token`] puts into the token (PHP's named arguments).
#[derive(Debug, Clone, Default)]
pub struct TokenOptions {
    /// Empty means the subject's own scopes.
    pub scopes: Vec<String>,
    pub claims: Map<String, Value>,
    /// `subject_type` and `subject_id` come together (a tenant/company subject), or not at all.
    pub subject_type: Option<String>,
    pub subject_id: Option<String>,
    pub device_id: Option<String>,
    pub device_name: Option<String>,
    /// `None` is a new login (a fresh session), like PHP's `null`.
    pub session_id: Option<Uuid>,
}

impl TokenOptions {
    fn into_context(self) -> SpJwtResult<TokenContext> {
        let mut ctx = TokenContext::new()?;
        ctx.session_id = self.session_id;
        ctx.scopes = self.scopes;
        ctx.claims = self.claims;
        match (self.subject_type, self.subject_id) {
            (Some(subject_type), Some(subject_id)) => {
                ctx.subject_type = Some(subject_type);
                ctx.subject_id = Some(subject_id);
            }
            (None, None) => {}
            _ => return Err(SpJwtError::InvalidInput { field: "subject" }),
        }
        ctx.device_id = self.device_id;
        ctx.device_name = self.device_name;
        Ok(ctx)
    }
}

pub struct JwtTokenTestHelper {
    tokens: Arc<TokenService>,
    config: SpJwtConfig,
    algorithm: SpAlgorithm,
    clock: Arc<FixedClock>,
}

impl std::fmt::Debug for JwtTokenTestHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtTokenTestHelper").finish_non_exhaustive()
    }
}

impl JwtTokenTestHelper {
    /// `tokens` and `clock` are the host's own: the token service must run on this very
    /// `FixedClock` (`SpJwtRustServiceProvider::with_clock`), otherwise advancing it for
    /// `expired_token` would test nothing, so any other clock is a `Config` error. `env` is the
    /// application's environment (`AppEnv::from_config`); only `local`, `testing`, `dev` and `development` are accepted (an allow-list, `AppEnv::allows_test_mode`).
    pub fn new(
        tokens: Arc<TokenService>,
        config: &SpJwtConfig,
        env: &AppEnv,
        clock: Arc<FixedClock>,
    ) -> SpJwtResult<Self> {
        if !env.allows_test_mode() {
            return Err(SpJwtError::Config(
                "JwtTokenTestHelper is test-only: it runs only when APP_ENV is local, testing, dev \
                 or development (never production, live or an unset environment)"
                    .into(),
            ));
        }
        if Arc::as_ptr(&tokens.clock).cast::<()>() != Arc::as_ptr(&clock).cast::<()>() {
            return Err(SpJwtError::Config(
                "JwtTokenTestHelper needs the FixedClock the TokenService runs on".into(),
            ));
        }
        let algorithm = config
            .algorithm
            .parse::<SpAlgorithm>()
            .map_err(|_| SpJwtError::Config("algorithm is not a supported algorithm".into()))?;
        Ok(Self {
            tokens,
            config: config.clone(),
            algorithm,
            clock,
        })
    }

    /// A real pair from `TokenService::issue_token_pair`.
    pub async fn create_token(
        &self,
        subject: &dyn JwtSubject,
        opts: TokenOptions,
    ) -> SpJwtResult<TokenPair> {
        self.tokens
            .issue_token_pair(subject, opts.into_context()?)
            .await
    }

    /// Issues a pair, then advances the shared clock past the access token's lifetime plus the
    /// allowed skew, so the real validator refuses it. Everything issued earlier on that clock
    /// expires with it.
    pub async fn expired_token(
        &self,
        subject: &dyn JwtSubject,
        opts: TokenOptions,
    ) -> SpJwtResult<TokenPair> {
        let pair = self.create_token(subject, opts).await?;
        let ttl = self.config.access_ttl_minutes.saturating_mul(60);
        let skew = self.config.clock_skew_seconds.clamp(0, 300);
        self.clock
            .advance(ttl.saturating_add(skew).saturating_add(1));
        Ok(pair)
    }

    /// A valid access token with one bit of its signature flipped: still three base64url
    /// segments, refused by the real validator.
    pub async fn tampered_token(
        &self,
        subject: &dyn JwtSubject,
        opts: TokenOptions,
    ) -> SpJwtResult<Secret> {
        let pair = self.create_token(subject, opts).await?;
        let jwt = pair.access_token.expose();
        let mut parts: Vec<String> = jwt.split('.').map(str::to_owned).collect();
        let mut signature = parts
            .get(2)
            .and_then(|s| URL_SAFE_NO_PAD.decode(s).ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| SpJwtError::Crypto("the token could not be tampered with".into()))?;
        let middle = signature.len() / 2;
        signature[middle] ^= 0x01;
        parts[2] = URL_SAFE_NO_PAD.encode(&signature);
        Ok(Secret::new(parts.join(".")))
    }

    /// A real, stored token signed with the test key pair of the configured algorithm under
    /// `kid` (a second service over the same store, rows and validators, whose only difference
    /// is the signing key). The host verifies it while it trusts `kid` (list the test key's
    /// public half under that id) and a real service refuses it once `kid` is in
    /// `compromised_kids`; a `kid` the host does not know is refused too.
    pub async fn compromised_kid_token(
        &self,
        subject: &dyn JwtSubject,
        kid: &str,
    ) -> SpJwtResult<Secret> {
        if !crate::signing::valid_kid(kid) {
            return Err(SpJwtError::InvalidInput { field: "kid" });
        }
        let mut shadow = self.config.clone();
        shadow.keys.active_kid = Some(kid.to_owned());
        shadow.keys.items.clear();
        shadow
            .keys
            .items
            .insert(kid.to_owned(), test_keys(self.algorithm).item("active"));
        shadow.keys.compromised_kids.clear();
        let repo = Arc::new(ConfigSigningKeyRepository::new(&shadow)?);
        let clock: Arc<dyn Clock> = self.tokens.clock.clone();
        let service = TokenService {
            codec: Arc::new(JwtCodec::new(repo, &shadow, clock)),
            store: self.tokens.store.clone(),
            hasher: self.tokens.hasher.clone(),
            clock: self.tokens.clock.clone(),
            events: self.tokens.events.clone(),
            validators: self.tokens.validators.clone(),
            resolver: self.tokens.resolver.clone(),
            device_history: self.tokens.device_history.clone(),
            hooks: self.tokens.hooks.clone(),
            settings: self.tokens.settings,
        };
        let pair = service
            .issue_token_pair(subject, TokenContext::new()?)
            .await?;
        Ok(pair.access_token)
    }

    /// Registers a device through the real `DeviceService` and returns its token pair.
    #[cfg(feature = "devices")]
    pub async fn device_token(
        &self,
        devices: &crate::modules::devices::DeviceService,
        name: Option<&str>,
    ) -> SpJwtResult<TokenPair> {
        let registration = crate::modules::devices::DeviceRegistration {
            platform: "ios".to_owned(),
            name: name.map(str::to_owned),
            ..Default::default()
        };
        Ok(devices.register(registration).await?.tokens)
    }

    /// Creates a real API key and returns its plaintext.
    #[cfg(feature = "api-keys")]
    pub async fn api_key(
        &self,
        service: &crate::modules::api_keys::ApiKeyService,
        ctx: crate::modules::api_keys::ApiKeyContext,
    ) -> SpJwtResult<Secret> {
        Ok(service.create_api_key(ctx).await?.plaintext_key)
    }
}
