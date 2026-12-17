// projects/sp-jwt-rust/src/provider.rs
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::clock::{Clock, SystemClock};
use crate::config::{AppEnv, SpJwtConfig, StoreKind};
use crate::console::validate::{BoundServices, ValidationContext, validation_report_with_db};
use crate::contracts::{SubjectResolver, TokenContextValidator};
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, LaravelEventSink};
use crate::guards::{AccessTokenAuthenticator, JwtGuard};
use crate::hooks::HookRegistry;
use crate::http::{EnvelopeRegistry, NamedMiddleware, ResponseEnvelope};
#[cfg(feature = "account")]
use crate::modules::account::{
    AccountTokenStore, EmailVerificationBroker, EmailVerificationSender, MemoryAccountTokenStore,
    PasswordResetBroker, PasswordResetSender, SqlAccountTokenStore,
};
#[cfg(feature = "api-keys")]
use crate::modules::api_keys::{ApiKeyService, ApiKeyStore, MemoryApiKeyStore, SqlApiKeyStore};
#[cfg(feature = "devices")]
use crate::modules::devices::{
    AttestationVerifier, ChainedSubjectResolver, DeviceRateLimit, DeviceService, DeviceStore,
    DeviceSubjectResolver, MemoryDeviceStore, SqlDeviceStore,
};
#[cfg(feature = "external-identities")]
use crate::modules::external::{
    AppKeyCipher, ExternalIdentityService, ExternalIdentityStore, MemoryExternalIdentityStore,
    ProviderTokenCipher, SqlExternalIdentityStore,
};
#[cfg(feature = "first-factor-otp")]
use crate::modules::first_factor::{
    DefaultFirstFactorUserResolver, FirstFactorOtpBroker, FirstFactorOtpRatePolicy,
    FirstFactorOtpStore, FirstFactorParts, FirstFactorUserResolver, FirstFactorUserSerializer,
    MemoryFirstFactorOtpStore, SqlFirstFactorOtpStore, TestModePolicy,
};
#[cfg(feature = "mfa")]
use crate::modules::mfa::{
    MemoryMfaStore, MemoryTotpStore, MfaChallengeBroker, MfaServices, MfaStore, OtpChallengeBroker,
    SqlMfaStore, SqlTotpStore, TotpFactorBroker, TotpStore, TotpStoreLookup,
};
#[cfg(feature = "oauth-server")]
use crate::modules::oauth::{MemoryOAuthStore, OAuthServerService, OAuthStores, SqlOAuthStore};
#[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
use crate::modules::otp::{OtpChannelSender, OtpDeliveryAwareSender, OtpSenders};
#[cfg(feature = "sessions")]
use crate::modules::sessions::{SessionService, StoreDeviceHistory};
use crate::security::{HashKeyRepository, SecretHasher};
#[cfg(any(
    feature = "first-factor-otp",
    feature = "devices",
    feature = "oauth-server"
))]
use crate::security::{MemoryRateLimitStore, RateLimitStore};
use crate::signing::{ConfigSigningKeyRepository, SigningKey, SigningKeyRepository};
#[cfg(feature = "sessions")]
use crate::store::session::SessionStore;
use crate::store::{MemoryTokenStore, SqlTokenStore, TokenStore};
use crate::token::{JwtCodec, TokenService};

/// What a host injects into the provider (builder methods on [`SpJwtRustServiceProvider`]).
#[derive(Clone, Default)]
pub struct SpJwtRegistry {
    token_store: Option<Arc<dyn TokenStore>>,
    resolver: Option<Arc<dyn SubjectResolver>>,
    validators: Vec<Arc<dyn TokenContextValidator>>,
    clock: Option<Arc<dyn Clock>>,
    authenticator: Option<Arc<dyn AccessTokenAuthenticator>>,
    event_sink: Option<Arc<dyn EventSink>>,
    hooks: Option<Arc<HookRegistry>>,
    envelopes: EnvelopeRegistry,
    invocation: Option<Vec<OsString>>,
    named_middleware: std::collections::BTreeMap<String, Arc<dyn NamedMiddleware>>,
    #[cfg(feature = "sessions")]
    session_store: Option<Arc<dyn SessionStore>>,
    #[cfg(feature = "mfa")]
    mfa_store: Option<Arc<dyn MfaStore>>,
    #[cfg(feature = "mfa")]
    totp_store: Option<Arc<dyn TotpStore>>,
    #[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
    otp_sender: Option<Arc<dyn OtpChannelSender>>,
    #[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
    otp_delivery_sender: Option<Arc<dyn OtpDeliveryAwareSender>>,
    #[cfg(feature = "first-factor-otp")]
    first_factor_store: Option<Arc<dyn FirstFactorOtpStore>>,
    #[cfg(feature = "first-factor-otp")]
    first_factor_resolver: Option<Arc<dyn FirstFactorUserResolver>>,
    #[cfg(feature = "first-factor-otp")]
    first_factor_serializer: Option<Arc<dyn FirstFactorUserSerializer>>,
    #[cfg(any(
        feature = "first-factor-otp",
        feature = "devices",
        feature = "oauth-server"
    ))]
    rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    #[cfg(feature = "devices")]
    device_store: Option<Arc<dyn DeviceStore>>,
    #[cfg(feature = "devices")]
    attestation_verifier: Option<Arc<dyn AttestationVerifier>>,
    #[cfg(feature = "api-keys")]
    api_key_store: Option<Arc<dyn ApiKeyStore>>,
    #[cfg(feature = "oauth-server")]
    oauth_stores: Option<OAuthStores>,
    #[cfg(feature = "account")]
    account_store: Option<Arc<dyn AccountTokenStore>>,
    #[cfg(feature = "account")]
    email_sender: Option<Arc<dyn EmailVerificationSender>>,
    #[cfg(feature = "account")]
    reset_sender: Option<Arc<dyn PasswordResetSender>>,
    #[cfg(feature = "external-identities")]
    external_store: Option<Arc<dyn ExternalIdentityStore>>,
    #[cfg(feature = "external-identities")]
    provider_cipher: Option<Arc<dyn ProviderTokenCipher>>,
}

impl std::fmt::Debug for SpJwtRegistry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpJwtRegistry")
            .field("token_store", &self.token_store.is_some())
            .field("resolver", &self.resolver.is_some())
            .field("validators", &self.validators.len())
            .field("clock", &self.clock.is_some())
            .field("authenticator", &self.authenticator.is_some())
            .field("event_sink", &self.event_sink.is_some())
            .field("envelopes", &self.envelopes)
            .finish()
    }
}

/// The services of the package, resolved from the container.
pub struct SpJwtServices {
    pub config: SpJwtConfig,
    pub clock: Arc<dyn Clock>,
    pub store: Arc<dyn TokenStore>,
    pub resolver: Option<Arc<dyn SubjectResolver>>,
    pub validators: Vec<Arc<dyn TokenContextValidator>>,
    pub authenticator: Option<Arc<dyn AccessTokenAuthenticator>>,
    /// Host-registered response envelopes by name (`token_endpoints.response_envelope`).
    pub envelopes: EnvelopeRegistry,
    /// Session queries and ownership-scoped revocation: the token store itself by default
    /// (memory and database), or the host's `with_session_store`.
    #[cfg(feature = "sessions")]
    pub session_store: Option<Arc<dyn SessionStore>>,
    /// The session service, when `session_routes.enabled` and everything it needs is wired.
    #[cfg(feature = "sessions")]
    pub sessions: Option<Arc<SessionService>>,
    /// The MFA brokers, when any part of `mfa` is switched on.
    #[cfg(feature = "mfa")]
    pub mfa: Option<Arc<MfaServices>>,
    /// The first-factor OTP broker, when `first_factor_otp.enabled` and the module is fully
    /// wired (a store, a user resolver and an OTP sender, or `test_mode` outside production).
    #[cfg(feature = "first-factor-otp")]
    pub first_factor: Option<Arc<FirstFactorOtpBroker>>,
    /// The device service, when `devices.enabled` and the session store is available.
    #[cfg(feature = "devices")]
    pub devices: Option<Arc<DeviceService>>,
    /// Subject types a user-facing guard refuses (devices add `device`, so a device token can
    /// never pass as a user).
    pub reject_subject_types: Vec<String>,
    /// The API key service, when `api_keys.enabled` and a store is available (the host's
    /// `with_api_key_store`, or the memory store for `SP_JWT_STORE=memory`).
    #[cfg(feature = "api-keys")]
    pub api_keys: Option<Arc<ApiKeyService>>,
    /// The OAuth server, when `oauth_server.enabled`, the hash keys are valid and a store is
    /// available (the host's `with_oauth_store`, the memory store for `SP_JWT_STORE=memory`, or
    /// the SQL store with `database`).
    #[cfg(feature = "oauth-server")]
    pub oauth: Option<Arc<OAuthServerService>>,
    /// The email-verification broker, when `email_verification.enabled`, a subject resolver is
    /// registered and the hash keys are valid.
    #[cfg(feature = "account")]
    pub email_verification: Option<Arc<EmailVerificationBroker>>,
    /// The password-reset broker, under the same conditions as `email_verification`.
    #[cfg(feature = "account")]
    pub password_reset: Option<Arc<PasswordResetBroker>>,
    /// The external identity service, when `external_identities.enabled`. The store is the
    /// host's (`with_external_identity_store`), the memory store for `SP_JWT_STORE=memory` or
    /// the SQL store; the cipher is the host's (`with_provider_token_cipher`) or one over
    /// `APP_KEY` (absent when there is no usable key: storing encrypted tokens then fails
    /// closed and `sp-jwt:validate` reports it).
    #[cfg(feature = "external-identities")]
    pub external_identities: Option<Arc<ExternalIdentityService>>,
}

impl std::fmt::Debug for SpJwtServices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpJwtServices")
            .field("config", &self.config)
            .field("resolver", &self.resolver.is_some())
            .field("validators", &self.validators.len())
            .field("authenticator", &self.authenticator.is_some())
            .field("envelopes", &self.envelopes)
            .finish_non_exhaustive()
    }
}

/// Registers config, services, migrations and commands. Host wiring:
/// `.with_providers(|p| p.add(SpJwtRustServiceProvider::new()))`.
#[derive(Debug, Clone, Default)]
pub struct SpJwtRustServiceProvider {
    registry: SpJwtRegistry,
}

impl SpJwtRustServiceProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// The persistent store. Defaults to the SQL store over the application's database
    /// connection when `SP_JWT_STORE=database` (the default), and to the in-memory store when
    /// `memory`.
    #[must_use]
    pub fn with_token_store(mut self, store: Arc<dyn TokenStore>) -> Self {
        self.registry.token_store = Some(store);
        self
    }

    // Only the test harness (`testing.rs`) calls it, so it exists only where that module does.
    #[cfg(any(test, feature = "testing"))]
    pub(crate) fn has_subject_resolver(&self) -> bool {
        self.registry.resolver.is_some()
    }

    #[must_use]
    pub fn with_subject_resolver(mut self, resolver: Arc<dyn SubjectResolver>) -> Self {
        self.registry.resolver = Some(resolver);
        self
    }

    /// Adds a validator that runs before every token issue.
    #[must_use]
    pub fn with_context_validator(mut self, validator: Arc<dyn TokenContextValidator>) -> Self {
        self.registry.validators.push(validator);
        self
    }

    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.registry.clock = Some(clock);
        self
    }

    /// Overrides the component that validates a bearer token. By default the provider binds its
    /// own `TokenService` (when the hash key configuration is valid); a stub is for tests.
    /// With no authenticator at all the request guard fails closed.
    #[must_use]
    pub fn with_authenticator(mut self, authenticator: Arc<dyn AccessTokenAuthenticator>) -> Self {
        self.registry.authenticator = Some(authenticator);
        self
    }

    /// Where token events go. Defaults to [`LaravelEventSink`] (the application's event
    /// dispatcher).
    #[must_use]
    pub fn with_event_sink(mut self, sink: Arc<dyn EventSink>) -> Self {
        self.registry.event_sink = Some(sink);
        self
    }

    /// The hook registry (validators, `before_token_issue`, `after_token_issue`) wired into the
    /// container's `TokenService`; see [`HookRegistry`].
    #[must_use]
    pub fn with_hooks(mut self, hooks: HookRegistry) -> Self {
        self.registry.hooks = Some(Arc::new(hooks));
        self
    }

    /// Registers a response envelope under `name`, for `SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE=<name>`
    /// (PHP resolves a class name from the container; here the host registers an implementation).
    /// A configured name with no registered envelope fails `sp-jwt:validate` and boot closed.
    #[must_use]
    pub fn with_response_envelope(
        mut self,
        name: impl Into<String>,
        envelope: Arc<dyn ResponseEnvelope>,
    ) -> Self {
        self.registry.envelopes.register(name, envelope);
        self
    }

    /// The session store (listing and ownership-scoped revocation). Defaults to the token store
    /// itself when the provider builds it (`SP_JWT_STORE=memory` or `database`); a host that
    /// supplies its own `with_token_store` supplies this one too.
    #[cfg(feature = "sessions")]
    #[must_use]
    pub fn with_session_store(mut self, store: Arc<dyn SessionStore>) -> Self {
        self.registry.session_store = Some(store);
        self
    }

    /// Registers a middleware under `name`, for `session_routes.middleware` (PHP lists Laravel
    /// middleware strings; here the host registers the implementation). It runs after the JWT
    /// guard. A configured name that is not registered fails `sp-jwt:validate` and boot closed.
    #[must_use]
    pub fn with_named_middleware(
        mut self,
        name: impl Into<String>,
        middleware: Arc<dyn NamedMiddleware>,
    ) -> Self {
        self.registry
            .named_middleware
            .insert(name.into(), middleware);
        self
    }

    /// The MFA challenge and OTP store. Defaults to the SQL store when `SP_JWT_STORE=database`
    /// and to the in-memory store when `memory`.
    #[cfg(feature = "mfa")]
    #[must_use]
    pub fn with_mfa_store(mut self, store: Arc<dyn MfaStore>) -> Self {
        self.registry.mfa_store = Some(store);
        self
    }

    /// The TOTP factor and recovery-code store; defaults like [`with_mfa_store`](Self::with_mfa_store).
    #[cfg(feature = "mfa")]
    #[must_use]
    pub fn with_totp_store(mut self, store: Arc<dyn TotpStore>) -> Self {
        self.registry.totp_store = Some(store);
        self
    }

    /// Delivers one-time codes (MFA and first-factor). A host that delivers out of band registers
    /// a no-op sender explicitly: with `mfa.otp.enabled` or `first_factor_otp.enabled` and no
    /// sender the application refuses to boot.
    #[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
    #[must_use]
    pub fn with_otp_sender(mut self, sender: Arc<dyn OtpChannelSender>) -> Self {
        self.registry.otp_sender = Some(sender);
        self
    }

    /// Like [`with_otp_sender`](Self::with_otp_sender) for a sender that reports delivery
    /// success (a failed delivery removes the code and fails the request with 502).
    #[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
    #[must_use]
    pub fn with_otp_delivery_sender(mut self, sender: Arc<dyn OtpDeliveryAwareSender>) -> Self {
        self.registry.otp_delivery_sender = Some(sender);
        self
    }

    /// Where first-factor OTP codes are stored. Defaults to `MemoryFirstFactorOtpStore` when
    /// `SP_JWT_STORE=memory`, `SqlFirstFactorOtpStore` with `database`.
    #[cfg(feature = "first-factor-otp")]
    #[must_use]
    pub fn with_first_factor_otp_store(mut self, store: Arc<dyn FirstFactorOtpStore>) -> Self {
        self.registry.first_factor_store = Some(store);
        self
    }

    /// Finds or creates the user behind a proven destination. Without one the SQL
    /// `DefaultFirstFactorUserResolver` is used when `first_factor_otp.user_model` (a table
    /// name) is set.
    #[cfg(feature = "first-factor-otp")]
    #[must_use]
    pub fn with_first_factor_user_resolver(
        mut self,
        resolver: Arc<dyn FirstFactorUserResolver>,
    ) -> Self {
        self.registry.first_factor_resolver = Some(resolver);
        self
    }

    /// Shapes the `user` member of a non-raw `verify` response (default: `{ "id": .. }`).
    #[cfg(feature = "first-factor-otp")]
    #[must_use]
    pub fn with_first_factor_user_serializer(
        mut self,
        serializer: Arc<dyn FirstFactorUserSerializer>,
    ) -> Self {
        self.registry.first_factor_serializer = Some(serializer);
        self
    }

    /// The crate-wide rate-limit store (default: a bounded in-memory one, which is per process:
    /// a deployment with several instances supplies a shared implementation).
    #[cfg(any(
        feature = "first-factor-otp",
        feature = "devices",
        feature = "oauth-server"
    ))]
    #[must_use]
    pub fn with_rate_limit_store(mut self, store: Arc<dyn RateLimitStore>) -> Self {
        self.registry.rate_limit_store = Some(store);
        self
    }

    /// Where OAuth clients, tokens and codes are stored (one object implementing the three
    /// OAuth store traits, e.g. `MemoryOAuthStore`). Defaults to `MemoryOAuthStore` when
    /// `SP_JWT_STORE=memory`, `SqlOAuthStore` with `database`.
    #[cfg(feature = "oauth-server")]
    #[must_use]
    pub fn with_oauth_store<S>(mut self, store: Arc<S>) -> Self
    where
        S: crate::modules::oauth::OAuthClientStore
            + crate::modules::oauth::OAuthTokenStore
            + crate::modules::oauth::OAuthGrantStore
            + 'static,
    {
        self.registry.oauth_stores = Some(OAuthStores::from_single(store));
        self
    }

    /// Where devices are stored. Defaults to `MemoryDeviceStore` when `SP_JWT_STORE=memory`,
    /// `SqlDeviceStore` with `database`.
    #[cfg(feature = "devices")]
    #[must_use]
    pub fn with_device_store(mut self, store: Arc<dyn DeviceStore>) -> Self {
        self.registry.device_store = Some(store);
        self
    }

    /// The host's attestation verifier. Without one, `devices.attestation.required` fails
    /// closed (boot refuses to start).
    #[cfg(feature = "devices")]
    #[must_use]
    pub fn with_attestation_verifier(mut self, verifier: Arc<dyn AttestationVerifier>) -> Self {
        self.registry.attestation_verifier = Some(verifier);
        self
    }

    /// Where email-verification and password-reset tokens are stored. Defaults to the SQL store
    /// when `SP_JWT_STORE=database` and to the in-memory store when `memory` (tests and local use
    /// only).
    #[cfg(feature = "account")]
    #[must_use]
    pub fn with_account_token_store(mut self, store: Arc<dyn AccountTokenStore>) -> Self {
        self.registry.account_store = Some(store);
        self
    }

    /// Delivers email-verification links. Without one the broker returns the dispatch (token
    /// included) to the caller, which delivers it.
    #[cfg(feature = "account")]
    #[must_use]
    pub fn with_email_verification_sender(
        mut self,
        sender: Arc<dyn EmailVerificationSender>,
    ) -> Self {
        self.registry.email_sender = Some(sender);
        self
    }

    /// Delivers password-reset links; like [`with_email_verification_sender`](Self::with_email_verification_sender).
    #[cfg(feature = "account")]
    #[must_use]
    pub fn with_password_reset_sender(mut self, sender: Arc<dyn PasswordResetSender>) -> Self {
        self.registry.reset_sender = Some(sender);
        self
    }

    /// Where API keys are stored. Defaults to the SQL store when `SP_JWT_STORE=database` and
    /// to the in-memory store when `memory` (tests and local use only).
    #[cfg(feature = "api-keys")]
    #[must_use]
    pub fn with_api_key_store(mut self, store: Arc<dyn ApiKeyStore>) -> Self {
        self.registry.api_key_store = Some(store);
        self
    }

    /// The external identity store. Defaults to the memory store for `SP_JWT_STORE=memory` and
    /// to the SQL store otherwise.
    #[cfg(feature = "external-identities")]
    #[must_use]
    pub fn with_external_identity_store(mut self, store: Arc<dyn ExternalIdentityStore>) -> Self {
        self.registry.external_store = Some(store);
        self
    }

    /// The cipher for stored provider tokens. Defaults to one over the application's `APP_KEY`.
    #[cfg(feature = "external-identities")]
    #[must_use]
    pub fn with_provider_token_cipher(mut self, cipher: Arc<dyn ProviderTokenCipher>) -> Self {
        self.registry.provider_cipher = Some(cipher);
        self
    }

    /// The command line this process was started with (program name first). Defaults to
    /// `std::env::args_os()`. `sp-jwt:keys` and `sp-jwt:validate` skip the fail-closed boot
    /// check so they run on a fresh install; every other invocation still refuses to boot
    /// with an invalid configuration. A host with its own CLI entry point, or a test, can
    /// override the detected command line.
    #[must_use]
    pub fn with_invocation(mut self, args: Vec<OsString>) -> Self {
        self.registry.invocation = Some(args);
        self
    }
}

#[cfg(feature = "mfa")]
impl SpJwtRustServiceProvider {
    /// The MFA brokers, when any part of `mfa` is switched on. Stores default by `SP_JWT_STORE`
    /// (same rule as the token store).
    fn build_mfa(
        &self,
        config: &SpJwtConfig,
        hasher: &Arc<SecretHasher>,
        clock: &Arc<dyn Clock>,
        events: &Arc<dyn EventSink>,
    ) -> Option<Arc<MfaServices>> {
        let mfa = &config.mfa;
        if !(mfa.enabled || mfa.otp.enabled || mfa.totp.enabled) {
            return None;
        }
        let database = config.store == StoreKind::Database;
        let mfa_store: Arc<dyn MfaStore> = match &self.registry.mfa_store {
            Some(store) => store.clone(),
            None if database => Arc::new(SqlMfaStore::new(None)),
            None => Arc::new(MemoryMfaStore::default()),
        };
        let totp_store: Arc<dyn TotpStore> = match &self.registry.totp_store {
            Some(store) => store.clone(),
            None if database => Arc::new(SqlTotpStore::new(None)),
            None => Arc::new(MemoryTotpStore::default()),
        };
        let mut challenges = MfaChallengeBroker::new(
            mfa_store.clone(),
            clock.clone(),
            events.clone(),
            mfa.clone(),
        );
        if mfa.totp.enabled {
            challenges =
                challenges.with_totp_lookup(Arc::new(TotpStoreLookup::new(totp_store.clone())));
        }
        let challenges = Arc::new(challenges);
        let senders = OtpSenders::new(
            self.registry.otp_delivery_sender.clone(),
            self.registry.otp_sender.clone(),
        );
        let otp = (mfa.otp.enabled && !senders.is_empty()).then(|| {
            Arc::new(OtpChallengeBroker::new(
                challenges.clone(),
                mfa_store,
                hasher.clone(),
                senders,
                clock.clone(),
                events.clone(),
                mfa.otp.clone(),
            ))
        });
        let totp = mfa.totp.enabled.then(|| {
            Arc::new(TotpFactorBroker::new(
                totp_store,
                hasher.clone(),
                challenges.clone(),
                clock.clone(),
                events.clone(),
                mfa.totp.clone(),
            ))
        });
        Some(Arc::new(MfaServices {
            challenges,
            otp,
            totp,
        }))
    }
}

#[cfg(feature = "first-factor-otp")]
impl SpJwtRustServiceProvider {
    /// The first-factor OTP broker, when the module is enabled and fully wired. Anything missing
    /// builds nothing (the routes are not mounted) and `sp-jwt:validate` / `boot()` name the
    /// missing piece.
    fn build_first_factor(
        &self,
        config: &SpJwtConfig,
        env: &AppEnv,
        hasher: &Arc<SecretHasher>,
        clock: &Arc<dyn Clock>,
        events: &Arc<dyn EventSink>,
        tokens: &Arc<TokenService>,
    ) -> Option<Arc<FirstFactorOtpBroker>> {
        let cfg = &config.first_factor_otp;
        if !cfg.enabled {
            return None;
        }
        let store: Arc<dyn FirstFactorOtpStore> =
            match (&self.registry.first_factor_store, config.store) {
                (Some(store), _) => store.clone(),
                (None, StoreKind::Memory) => Arc::new(MemoryFirstFactorOtpStore::default()),
                (None, StoreKind::Database) => Arc::new(SqlFirstFactorOtpStore::new(None)),
            };
        let resolver: Arc<dyn FirstFactorUserResolver> = match &self.registry.first_factor_resolver
        {
            Some(resolver) => resolver.clone(),
            None => Arc::new(
                DefaultFirstFactorUserResolver::new(cfg, None)
                    .ok()?
                    .with_clock(clock.clone()),
            ),
        };
        let rate_store: Arc<dyn RateLimitStore> = self
            .registry
            .rate_limit_store
            .clone()
            .unwrap_or_else(|| Arc::new(MemoryRateLimitStore::default()));
        let policy = Arc::new(FirstFactorOtpRatePolicy::new(
            rate_store,
            hasher.clone(),
            cfg.clone(),
            clock.clone(),
        ));
        let testmode = TestModePolicy::new(cfg, env);
        let senders = OtpSenders::new(
            self.registry.otp_delivery_sender.clone(),
            self.registry.otp_sender.clone(),
        );
        if senders.is_empty() && !testmode.active() {
            return None;
        }
        let mut broker = FirstFactorOtpBroker::new(FirstFactorParts {
            store,
            policy,
            hasher: hasher.clone(),
            senders,
            testmode,
            resolver,
            tokens: tokens.clone(),
            clock: clock.clone(),
            events: events.clone(),
            cfg: cfg.clone(),
        });
        if let Some(serializer) = &self.registry.first_factor_serializer {
            broker = broker.with_serializer(serializer.clone());
        }
        Some(Arc::new(broker))
    }
}

/// Commands that must work before anything is configured: they create the first key pair or
/// report what is missing, so `boot()` does not refuse to start for them.
const BOOTSTRAP_COMMANDS: [&str; 12] = [
    "sp-jwt:keys",
    "sp-jwt:validate",
    "sp-jwt:install",
    "sp-jwt:setup",
    "sp-jwt:mcp",
    "sp-jwt-auth:keys",
    "sp-jwt-auth:validate",
    "sp-jwt-auth:install",
    "sp-jwt-auth:setup",
    "sp-jwt-auth:mcp",
    "sp-jwt:boost",
    "sp-jwt:agent",
];

/// Whether `args` (program name first) invoke one of [`BOOTSTRAP_COMMANDS`]: the first
/// argument after the program that is not an option.
fn is_bootstrap_invocation(args: &[OsString]) -> bool {
    args.iter()
        .skip(1)
        .find(|a| !a.to_string_lossy().starts_with('-'))
        .is_some_and(|a| BOOTSTRAP_COMMANDS.iter().any(|c| a == c))
}

/// Shared by every provider instance of one application (it lives in the config), so only the
/// first `register` call does any work.
#[derive(Debug, Default)]
struct RegistrationClaim(AtomicBool);

/// Stands in when the key configuration is invalid; `boot()` refuses to start in that case, so
/// these errors only surface if boot was skipped (fail closed: nothing signs or verifies).
struct UnavailableKeys(SpJwtError);

impl SigningKeyRepository for UnavailableKeys {
    fn active(&self) -> SpJwtResult<SigningKey> {
        Err(self.0.clone())
    }
    fn for_verification(&self, _kid: &str) -> SpJwtResult<SigningKey> {
        Err(SpJwtError::Unauthenticated)
    }
    fn public_keys(&self, _active_only: bool) -> SpJwtResult<Vec<SigningKey>> {
        Err(self.0.clone())
    }
    fn flush(&self) {}
}

impl ServiceProvider for SpJwtRustServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
        if config.get::<RegistrationClaim>().is_none() {
            config.set(RegistrationClaim::default());
        }
    }

    fn register(&self, app: &mut Registrar) {
        // A provider added twice registers once: a second pass would duplicate the migrations
        // (a startup error) and override the first provider's services.
        let claimed = app
            .config()
            .get::<RegistrationClaim>()
            .is_some_and(|claim| claim.0.swap(true, Ordering::SeqCst));
        if claimed {
            return;
        }
        // The package's migrations, run by `migrate` with the host's.
        laravel::db::migrations!(fn migrations = "database/migrations");
        let package_migrations = migrations();
        app.instance(crate::console::PackageMigrations(vec![
            "2026_12_03_000001_create_sp_jwt_access_tokens_table",
            "2026_12_03_000002_create_sp_jwt_refresh_tokens_table",
            "2026_12_03_000010_create_sp_jwt_mfa_tables",
            "2026_12_03_000011_create_sp_jwt_totp_tables",
            "2026_12_03_000020_create_sp_jwt_first_factor_otp_codes_table",
            "2026_12_03_000030_create_sp_jwt_account_tokens_tables",
            "2026_12_03_000031_create_sp_jwt_api_keys_table",
            "2026_12_03_000040_create_sp_jwt_devices_tables",
            "2026_12_03_000050_create_sp_oauth_tables",
            "2026_12_03_000051_add_sp_oauth_family_columns",
            "2026_12_03_000052_add_sp_oauth_device_pending_index",
            "2026_12_17_000053_add_sp_oauth_resource_columns",
            "2026_12_03_000060_create_sp_jwt_external_identities_table",
        ]));
        app.migrations().add(package_migrations);

        let config = app.config().section::<SpJwtConfig>().clone();
        let clock: Arc<dyn Clock> = self
            .registry
            .clock
            .clone()
            .unwrap_or_else(|| Arc::new(SystemClock));
        let keys: Arc<dyn SigningKeyRepository> = match ConfigSigningKeyRepository::new(&config) {
            Ok(repo) => Arc::new(repo),
            Err(error) => Arc::new(UnavailableKeys(error)),
        };
        #[cfg(feature = "jwks")]
        {
            let (repo, keys_cfg) = (keys.clone(), config.keys.clone());
            app.routing().routes(move |route| {
                crate::http::register_jwks_route(route, repo, &keys_cfg);
            });
        }
        let codec = Arc::new(JwtCodec::new(keys.clone(), &config, clock.clone()));
        app.instance_as(codec.clone());
        app.instance_as(keys);
        let env = AppEnv::from_config(app.config());
        let mut bound = BoundServices::default();
        // The session store defaults to the token store the provider builds itself; a host that
        // brings its own token store brings its own session store.
        #[cfg(feature = "sessions")]
        let mut default_sessions: Option<Arc<dyn SessionStore>> = None;
        let store: Arc<dyn TokenStore> = match (&self.registry.token_store, config.store) {
            (Some(store), _) => {
                bound.insert("token_store");
                store.clone()
            }
            (None, StoreKind::Memory) => {
                bound.insert("token_store");
                let memory = Arc::new(MemoryTokenStore::default());
                #[cfg(feature = "sessions")]
                {
                    default_sessions = Some(memory.clone());
                }
                memory
            }
            (None, StoreKind::Database) => {
                bound.insert("token_store");
                #[cfg(feature = "sessions")]
                {
                    default_sessions = Some(Arc::new(SqlTokenStore::new(None)));
                }
                Arc::new(SqlTokenStore::new(None))
            }
        };
        #[cfg(feature = "sessions")]
        let session_store: Option<Arc<dyn SessionStore>> =
            self.registry.session_store.clone().or(default_sessions);
        #[cfg(feature = "sessions")]
        if session_store.is_some() {
            bound.insert("session_store");
        }
        for name in self.registry.named_middleware.keys() {
            bound.insert(format!("middleware:{name}"));
        }
        // The token service needs a usable hash key; with an invalid hash key configuration
        // nothing is bound (and `boot()` refuses to start, see `console::validate`).
        if self.registry.resolver.is_some() {
            bound.insert("subject_resolver");
        }
        for name in self.registry.envelopes.names() {
            bound.insert(format!("response_envelope:{name}"));
        }
        #[cfg(feature = "mfa")]
        let mut mfa_services: Option<Arc<MfaServices>> = None;
        #[cfg(any(feature = "mfa", feature = "first-factor-otp"))]
        if self.registry.otp_sender.is_some() || self.registry.otp_delivery_sender.is_some() {
            bound.insert("otp_sender");
        }
        #[cfg(feature = "first-factor-otp")]
        let mut first_factor: Option<Arc<FirstFactorOtpBroker>> = None;
        #[cfg(feature = "first-factor-otp")]
        {
            if self.registry.first_factor_store.is_some() {
                bound.insert("first_factor_store");
            }
            if self.registry.first_factor_resolver.is_some() {
                bound.insert("first_factor_resolver");
            }
            if self.registry.rate_limit_store.is_some() {
                bound.insert("rate_limit_store");
            }
        }
        #[cfg(feature = "devices")]
        {
            if self.registry.rate_limit_store.is_some() {
                bound.insert("rate_limit_store");
            }
            if self.registry.device_store.is_some() {
                bound.insert("device_store");
            }
            if self.registry.attestation_verifier.is_some() {
                bound.insert("attestation_verifier");
            }
        }
        #[cfg(feature = "devices")]
        let mut devices: Option<Arc<DeviceService>> = None;
        #[cfg(feature = "api-keys")]
        if self.registry.api_key_store.is_some() {
            bound.insert("api_key_store");
        }
        #[cfg(feature = "api-keys")]
        let mut api_keys: Option<Arc<ApiKeyService>> = None;
        #[cfg(feature = "oauth-server")]
        let mut oauth: Option<Arc<OAuthServerService>> = None;
        #[cfg(feature = "oauth-server")]
        if self.registry.oauth_stores.is_some() {
            bound.insert("oauth_store");
        }
        #[cfg(feature = "account")]
        let mut email_verification: Option<Arc<EmailVerificationBroker>> = None;
        #[cfg(feature = "account")]
        let mut password_reset: Option<Arc<PasswordResetBroker>> = None;
        #[cfg(feature = "account")]
        if self.registry.account_store.is_some() {
            bound.insert("account_token_store");
        }
        let events: Arc<dyn EventSink> = self
            .registry
            .event_sink
            .clone()
            .unwrap_or_else(|| Arc::new(LaravelEventSink));
        let token_service = HashKeyRepository::new(&config.hash_keys)
            .ok()
            .map(Arc::new)
            .map(|hash_keys| {
                app.instance_as(hash_keys.clone());
                let hasher = Arc::new(SecretHasher::new(hash_keys));
                app.instance_as(hasher.clone());
                let events = events.clone();
                #[cfg(feature = "api-keys")]
                if config.api_keys.enabled {
                    let api_store: Option<Arc<dyn ApiKeyStore>> =
                        match (&self.registry.api_key_store, config.store) {
                            (Some(store), _) => Some(store.clone()),
                            (None, StoreKind::Memory) => {
                                bound.insert("api_key_store");
                                Some(Arc::new(MemoryApiKeyStore::new(10_000)))
                            }
                            (None, StoreKind::Database) => {
                                bound.insert("api_key_store");
                                Some(Arc::new(SqlApiKeyStore::new(None)))
                            }
                        };
                    if let Some(api_store) = api_store {
                        let service = Arc::new(ApiKeyService::new(
                            api_store,
                            hasher.clone(),
                            clock.clone(),
                            events.clone(),
                            config.api_keys.clone(),
                            config.last_used_interval_minutes,
                        ));
                        app.instance_as(service.clone());
                        api_keys = Some(service);
                    }
                }
                #[cfg(feature = "oauth-server")]
                if config.oauth_server.enabled {
                    let stores: Option<OAuthStores> =
                        match (&self.registry.oauth_stores, config.store) {
                            (Some(stores), _) => Some(stores.clone()),
                            (None, StoreKind::Memory) => {
                                bound.insert("oauth_store");
                                Some(OAuthStores::from_single(Arc::new(
                                    MemoryOAuthStore::default(),
                                )))
                            }
                            (None, StoreKind::Database) => {
                                Some(OAuthStores::from_single(Arc::new(SqlOAuthStore::new(None))))
                            }
                        };
                    if let Some(stores) = stores {
                        let limits: Arc<dyn RateLimitStore> = self
                            .registry
                            .rate_limit_store
                            .clone()
                            .unwrap_or_else(|| Arc::new(MemoryRateLimitStore::default()));
                        let service = Arc::new(OAuthServerService::new(
                            stores.clients,
                            stores.tokens,
                            stores.grants,
                            hasher.clone(),
                            limits,
                            clock.clone(),
                            events.clone(),
                            config.oauth_server.clone(),
                            config.last_used_interval_minutes,
                        ));
                        app.instance_as(service.clone());
                        oauth = Some(service);
                    }
                }
                #[cfg(feature = "account")]
                if config.email_verification.enabled || config.password_reset.enabled {
                    let account_store: Arc<dyn AccountTokenStore> =
                        match (&self.registry.account_store, config.store) {
                            (Some(store), _) => store.clone(),
                            (None, StoreKind::Memory) => {
                                Arc::new(MemoryAccountTokenStore::new(10_000))
                            }
                            (None, StoreKind::Database) => {
                                Arc::new(SqlAccountTokenStore::new(None))
                            }
                        };
                    bound.insert("account_token_store");
                    if let Some(resolver) = &self.registry.resolver {
                        if config.email_verification.enabled {
                            let mut broker = EmailVerificationBroker::new(
                                account_store.clone(),
                                hasher.clone(),
                                resolver.clone(),
                                clock.clone(),
                                events.clone(),
                                config.email_verification.clone(),
                            );
                            if let Some(sender) = &self.registry.email_sender {
                                broker = broker.with_sender(sender.clone());
                            }
                            let broker = Arc::new(broker);
                            app.instance_as(broker.clone());
                            email_verification = Some(broker);
                        }
                        if config.password_reset.enabled {
                            let mut broker = PasswordResetBroker::new(
                                account_store.clone(),
                                hasher.clone(),
                                resolver.clone(),
                                clock.clone(),
                                events.clone(),
                                config.password_reset.clone(),
                            );
                            if let Some(sender) = &self.registry.reset_sender {
                                broker = broker.with_sender(sender.clone());
                            }
                            let broker = Arc::new(broker);
                            app.instance_as(broker.clone());
                            password_reset = Some(broker);
                        }
                    }
                }
                #[cfg(feature = "mfa")]
                {
                    mfa_services = self.build_mfa(&config, &hasher, &clock, &events);
                    if let Some(mfa) = &mfa_services {
                        app.instance_as(mfa.clone());
                    }
                }
                #[cfg(feature = "first-factor-otp")]
                let (ff_hasher, ff_events) = (hasher.clone(), events.clone());
                #[cfg(feature = "devices")]
                let (dev_hasher, dev_events) = (hasher.clone(), events.clone());
                let mut service =
                    TokenService::new(codec, store.clone(), hasher, clock.clone(), events, &config)
                        .with_validators(self.registry.validators.clone());
                #[cfg(feature = "devices")]
                let device_store: Option<Arc<dyn DeviceStore>> =
                    config.devices.enabled.then(|| {
                        self.registry.device_store.clone().unwrap_or_else(|| {
                            if config.store == StoreKind::Memory {
                                Arc::new(MemoryDeviceStore::new(100_000)) as Arc<dyn DeviceStore>
                            } else {
                                Arc::new(SqlDeviceStore::new(None))
                            }
                        })
                    });
                #[cfg(feature = "devices")]
                if let Some(device_store) = &device_store {
                    let device_resolver: Arc<dyn SubjectResolver> =
                        Arc::new(DeviceSubjectResolver::new(
                            device_store.clone(),
                            config.devices.default_scopes.clone(),
                        ));
                    service = service.with_resolver(Arc::new(ChainedSubjectResolver::new(
                        Some(device_resolver),
                        self.registry.resolver.clone(),
                    )));
                } else if let Some(resolver) = &self.registry.resolver {
                    service = service.with_resolver(resolver.clone());
                }
                #[cfg(not(feature = "devices"))]
                if let Some(resolver) = &self.registry.resolver {
                    service = service.with_resolver(resolver.clone());
                }
                #[cfg(feature = "sessions")]
                if config.new_device_event
                    && let Some(store) = &session_store
                {
                    service = service
                        .with_device_history(Arc::new(StoreDeviceHistory::new(store.clone())));
                }
                if let Some(hooks) = &self.registry.hooks {
                    service = service.with_hooks(hooks.clone());
                }
                let service = Arc::new(service);
                app.instance_as(service.clone());
                #[cfg(feature = "devices")]
                if let (Some(device_store), Some(sessions)) = (device_store, &session_store) {
                    let mut device_service = DeviceService::new(
                        config.devices.clone(),
                        device_store,
                        service.clone(),
                        sessions.clone(),
                        dev_hasher,
                        clock.clone(),
                        dev_events,
                    );
                    if let Some(verifier) = &self.registry.attestation_verifier {
                        device_service = device_service.with_attestation(verifier.clone());
                    }
                    let device_service = Arc::new(device_service);
                    app.instance_as(device_service.clone());
                    devices = Some(device_service);
                }
                #[cfg(feature = "first-factor-otp")]
                {
                    first_factor = self.build_first_factor(
                        &config, &env, &ff_hasher, &clock, &ff_events, &service,
                    );
                    if let Some(broker) = &first_factor {
                        app.instance_as(broker.clone());
                    }
                }
                service
            });
        #[cfg(feature = "external-identities")]
        let external_identities: Option<Arc<ExternalIdentityService>> = if config
            .external_identities
            .enabled
        {
            let store: Arc<dyn ExternalIdentityStore> =
                match (&self.registry.external_store, config.store) {
                    (Some(store), _) => {
                        bound.insert("external_identity_store");
                        store.clone()
                    }
                    (None, StoreKind::Memory) => Arc::new(MemoryExternalIdentityStore::new(10_000)),
                    (None, StoreKind::Database) => Arc::new(SqlExternalIdentityStore::new(None)),
                };
            let cipher: Option<Arc<dyn ProviderTokenCipher>> =
                self.registry.provider_cipher.clone().or_else(|| {
                    AppKeyCipher::from_config(app.config())
                        .ok()
                        .map(|c| Arc::new(c) as Arc<dyn ProviderTokenCipher>)
                });
            if cipher.is_some() {
                bound.insert("provider_token_cipher");
            }
            let service = Arc::new(ExternalIdentityService::new(
                &config.external_identities,
                store,
                cipher,
                events.clone(),
                clock.clone(),
            ));
            app.instance_as(service.clone());
            Some(service)
        } else {
            None
        };
        let authenticator: Option<Arc<dyn AccessTokenAuthenticator>> =
            self.registry.authenticator.clone().or_else(|| {
                token_service
                    .clone()
                    .map(|s| s as Arc<dyn AccessTokenAuthenticator>)
            });
        if authenticator.is_some() {
            bound.insert("authenticator");
        }
        #[cfg(feature = "sessions")]
        let sessions: Option<Arc<SessionService>> = match (
            config.session_routes.enabled,
            &session_store,
            &token_service,
        ) {
            (true, Some(store), Some(tokens)) => {
                let service = Arc::new(SessionService::new(
                    store.clone(),
                    tokens.clone(),
                    clock.clone(),
                    events.clone(),
                ));
                app.instance_as(service.clone());
                Some(service)
            }
            _ => None,
        };
        #[cfg(feature = "devices")]
        let config_devices_enabled = config.devices.enabled;
        let services = Arc::new(SpJwtServices {
            config,
            clock,
            store,
            resolver: self.registry.resolver.clone(),
            validators: self.registry.validators.clone(),
            authenticator,
            envelopes: self.registry.envelopes.clone(),
            #[cfg(feature = "sessions")]
            session_store,
            #[cfg(feature = "sessions")]
            sessions,
            #[cfg(feature = "mfa")]
            mfa: mfa_services,
            #[cfg(feature = "first-factor-otp")]
            first_factor,
            #[cfg(feature = "devices")]
            devices: devices.clone(),
            reject_subject_types: {
                #[allow(unused_mut)]
                let mut types: Vec<String> = Vec::new();
                #[cfg(feature = "devices")]
                if devices.is_some() || config_devices_enabled {
                    types.push(crate::modules::devices::DEVICE_SUBJECT_TYPE.to_owned());
                }
                types
            },
            #[cfg(feature = "api-keys")]
            api_keys,
            #[cfg(feature = "oauth-server")]
            oauth,
            #[cfg(feature = "account")]
            email_verification,
            #[cfg(feature = "account")]
            password_reset,
            #[cfg(feature = "external-identities")]
            external_identities,
        });

        #[cfg(feature = "first-factor-otp")]
        if let Some(broker) = services.first_factor.clone() {
            let services = services.clone();
            app.routing().routes(move |route| {
                crate::http::register_first_factor_routes(route, services, broker);
            });
        }

        #[cfg(feature = "devices")]
        if let Some(device_service) = services.devices.clone() {
            let rate_store: Arc<dyn RateLimitStore> = self
                .registry
                .rate_limit_store
                .clone()
                .unwrap_or_else(|| Arc::new(MemoryRateLimitStore::default()));
            let limit = Arc::new(DeviceRateLimit::new(
                rate_store,
                services.config.devices.rate_limit_per_minute,
                services.clock.clone(),
            ));
            let services = services.clone();
            app.routing().routes(move |route| {
                crate::http::register_device_routes(route, services, device_service, limit);
            });
        }

        #[cfg(feature = "oauth-server")]
        if let Some(service) = services.oauth.clone() {
            let cfg = services.config.oauth_server.clone();
            app.routing().routes(move |route| {
                crate::modules::oauth::register_oauth_routes(route, service, &cfg);
            });
        }

        #[cfg(feature = "sessions")]
        if let Some(service) = services.sessions.clone() {
            let services = services.clone();
            let named = self.registry.named_middleware.clone();
            app.routing().routes(move |route| {
                crate::http::register_session_routes(route, services, service, &named);
            });
        }

        if let Some(tokens) = token_service {
            let services = services.clone();
            app.routing().routes(move |route| {
                crate::http::register_token_routes(route, services, tokens);
            });
        }
        app.instance_as(services.clone());
        app.instance(crate::console::ProjectRoot(
            app.config()
                .section::<laravel::config::app::App>()
                .base_path
                .clone(),
        ));
        app.instance(env);
        app.instance(bound);
        let guard = JwtGuard::new(services);
        app.instance(guard);
        crate::console::register_commands(app.commands());
    }

    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let args: Vec<OsString> = self
            .registry
            .invocation
            .clone()
            .unwrap_or_else(|| std::env::args_os().collect());
        if is_bootstrap_invocation(&args) {
            return Ok(());
        }
        let services = app.resolve::<SpJwtServices>().await?;
        let env = app.resolve::<AppEnv>().await?;
        let bound = app.resolve::<BoundServices>().await?;
        let report = validation_report_with_db(&ValidationContext {
            cfg: &services.config,
            env: &env,
            store_kind: services.config.store,
            bound: &bound,
        })
        .await;
        if report.errors.is_empty() {
            return Ok(());
        }
        let keys: Vec<String> = report
            .errors
            .iter()
            .map(|e| format!("{} ({})", e.key, e.message))
            .collect();
        Err(laravel::abort_with(
            500,
            format!(
                "SpJwtRustServiceProvider: invalid configuration: {}",
                keys.join("; ")
            ),
        ))
    }
}
