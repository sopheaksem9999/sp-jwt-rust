// projects/sp-jwt-rust/src/provider.rs
use std::ffi::OsString;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::clock::{Clock, SystemClock};
use crate::config::{AppEnv, SpJwtConfig, StoreKind};
use crate::console::validate::{BoundServices, ValidationContext, validation_report};
use crate::contracts::{SubjectResolver, TokenContextValidator};
use crate::error::{SpJwtError, SpJwtResult};
use crate::events::{EventSink, LaravelEventSink};
use crate::guards::{AccessTokenAuthenticator, JwtGuard};
use crate::http::{EnvelopeRegistry, ResponseEnvelope};
#[cfg(feature = "mfa")]
use crate::modules::mfa::{
    MemoryMfaStore, MemoryTotpStore, MfaChallengeBroker, MfaServices, MfaStore, OtpChallengeBroker,
    SqlMfaStore, SqlTotpStore, TotpFactorBroker, TotpStore, TotpStoreLookup,
};
#[cfg(feature = "mfa")]
use crate::modules::otp::{OtpChannelSender, OtpDeliveryAwareSender, OtpSenders};
use crate::security::{HashKeyRepository, SecretHasher};
use crate::signing::{ConfigSigningKeyRepository, SigningKey, SigningKeyRepository};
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
    envelopes: EnvelopeRegistry,
    invocation: Option<Vec<OsString>>,
    #[cfg(feature = "mfa")]
    mfa_store: Option<Arc<dyn MfaStore>>,
    #[cfg(feature = "mfa")]
    totp_store: Option<Arc<dyn TotpStore>>,
    #[cfg(feature = "mfa")]
    otp_sender: Option<Arc<dyn OtpChannelSender>>,
    #[cfg(feature = "mfa")]
    otp_delivery_sender: Option<Arc<dyn OtpDeliveryAwareSender>>,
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
    /// The MFA brokers, when any part of `mfa` is switched on.
    #[cfg(feature = "mfa")]
    pub mfa: Option<Arc<MfaServices>>,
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

    /// Delivers one-time codes. A host that delivers out of band registers a no-op sender
    /// explicitly: with `mfa.otp.enabled` and no sender the application refuses to boot.
    #[cfg(feature = "mfa")]
    #[must_use]
    pub fn with_otp_sender(mut self, sender: Arc<dyn OtpChannelSender>) -> Self {
        self.registry.otp_sender = Some(sender);
        self
    }

    /// Like [`with_otp_sender`](Self::with_otp_sender) for a sender that reports delivery
    /// success (a failed delivery removes the code and fails the request with 502).
    #[cfg(feature = "mfa")]
    #[must_use]
    pub fn with_otp_delivery_sender(mut self, sender: Arc<dyn OtpDeliveryAwareSender>) -> Self {
        self.registry.otp_delivery_sender = Some(sender);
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

/// Commands that must work before anything is configured: they create the first key pair or
/// report what is missing, so `boot()` does not refuse to start for them.
const BOOTSTRAP_COMMANDS: [&str; 2] = ["sp-jwt:keys", "sp-jwt:validate"];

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
        app.migrations()
            .add(laravel::db::migrations!("database/migrations"));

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
        let store: Arc<dyn TokenStore> = match (&self.registry.token_store, config.store) {
            (Some(store), _) => {
                bound.insert("token_store");
                store.clone()
            }
            (None, StoreKind::Memory) => {
                bound.insert("token_store");
                Arc::new(MemoryTokenStore::default())
            }
            (None, StoreKind::Database) => {
                bound.insert("token_store");
                Arc::new(SqlTokenStore::new(None))
            }
        };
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
        #[cfg(feature = "mfa")]
        if self.registry.otp_sender.is_some() || self.registry.otp_delivery_sender.is_some() {
            bound.insert("otp_sender");
        }
        let token_service = HashKeyRepository::new(&config.hash_keys)
            .ok()
            .map(Arc::new)
            .map(|hash_keys| {
                app.instance_as(hash_keys.clone());
                let hasher = Arc::new(SecretHasher::new(hash_keys));
                app.instance_as(hasher.clone());
                let events: Arc<dyn EventSink> = self
                    .registry
                    .event_sink
                    .clone()
                    .unwrap_or_else(|| Arc::new(LaravelEventSink));
                #[cfg(feature = "mfa")]
                {
                    mfa_services = self.build_mfa(&config, &hasher, &clock, &events);
                    if let Some(mfa) = &mfa_services {
                        app.instance_as(mfa.clone());
                    }
                }
                let mut service =
                    TokenService::new(codec, store.clone(), hasher, clock.clone(), events, &config)
                        .with_validators(self.registry.validators.clone());
                if let Some(resolver) = &self.registry.resolver {
                    service = service.with_resolver(resolver.clone());
                }
                let service = Arc::new(service);
                app.instance_as(service.clone());
                service
            });
        let authenticator: Option<Arc<dyn AccessTokenAuthenticator>> =
            self.registry.authenticator.clone().or_else(|| {
                token_service
                    .clone()
                    .map(|s| s as Arc<dyn AccessTokenAuthenticator>)
            });
        if authenticator.is_some() {
            bound.insert("authenticator");
        }
        let services = Arc::new(SpJwtServices {
            config,
            clock,
            store,
            resolver: self.registry.resolver.clone(),
            validators: self.registry.validators.clone(),
            authenticator,
            envelopes: self.registry.envelopes.clone(),
            #[cfg(feature = "mfa")]
            mfa: mfa_services,
        });

        if let Some(tokens) = token_service {
            let services = services.clone();
            app.routing().routes(move |route| {
                crate::http::register_token_routes(route, services, tokens);
            });
        }
        app.instance_as(services.clone());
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
        let report = validation_report(&ValidationContext {
            cfg: &services.config,
            env: &env,
            store_kind: services.config.store,
            bound: &bound,
        });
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
