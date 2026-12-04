// projects/sp-jwt-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod clock;
pub mod config;
pub mod console;
pub mod contracts;
pub mod error;
pub mod events;
pub mod guards;
pub mod hooks;
pub mod http;
pub mod modules;
pub mod provider;
pub mod secret;
pub mod security;
pub mod signing;
pub mod store;
#[cfg(any(test, feature = "testing"))]
pub mod testing;
pub mod token;

pub use clock::{Clock, FixedClock, SystemClock};
pub use config::{
    AppEnv, ConfigIssue, RefreshTransport, ResponseEnvelopeMode, ReuseDetection, Severity,
    SpApiKeysConfig, SpCsrfConfig, SpDevicesConfig, SpEmailVerificationConfig,
    SpExternalIdentitiesConfig, SpFirstFactorLimitsConfig, SpFirstFactorOtpConfig,
    SpFirstFactorTemplatesConfig, SpHashKeyItemConfig, SpHashKeysConfig, SpJwtConfig,
    SpKeyItemConfig, SpKeysConfig, SpLimitPolicy, SpMfaConfig, SpMfaOtpConfig, SpMfaTotpConfig,
    SpOauthDeviceConfig, SpOauthServerConfig, SpOauthTokenExchangeConfig, SpPasswordResetConfig,
    SpRefreshCookieConfig, SpSessionRoutesConfig, SpTokenEndpointsConfig, StoreKind,
};
pub use console::validate::{
    BoundServices, ValidationContext, ValidationReport, validation_report,
};
pub use contracts::{
    JwtPrincipal, JwtSubject, RESERVED_CLAIMS, SubjectResolver, TokenContext,
    TokenContextValidator, validate_scopes,
};
pub use error::{BoxFuture, SpJwtError, SpJwtResult};
#[cfg(any(test, feature = "testing"))]
pub use events::RecordingEventSink;
pub use events::{EventSink, LaravelEventSink, NullEventSink, SpJwtEvent};
pub use guards::{
    AccessTokenAuthenticator, AuthenticateJwt, JwtGuard, RequireAnyJwtScope, RequireJwtScope,
    bearer_token, jwt_request_guard,
};
pub use hooks::HookRegistry;
#[cfg(feature = "jwks")]
pub use http::register_jwks_route;
#[cfg(feature = "sessions")]
pub use modules::sessions::{SessionService, SessionView};
pub use provider::{SpJwtRegistry, SpJwtRustServiceProvider, SpJwtServices};
pub use secret::Secret;
pub use security::{HashKey, HashKeyRepository, HashKeyState, HashedSecret, SecretHasher};
#[cfg(feature = "jwks")]
pub use signing::JwksFormatter;
pub use signing::{
    ConfigSigningKeyRepository, GeneratedKeyPair, KeyState, SigningKey, SigningKeyRepository,
    SpAlgorithm, generate_pair,
};
pub use token::{
    AccessClaims, DeviceHistory, JwtCodec, LastUsedThrottle, NewAccessClaims, RefreshTokenString,
    TokenPair, TokenService, TokenSubject,
};

#[cfg(feature = "sessions")]
pub use store::session::{SessionRow, SessionStore};
pub use store::{
    AccessTokenRecord, Dialect, IssuedRows, MemoryTokenStore, PruneParams, PruneReport,
    RefreshTokenRecord, RotateOutcome, SqlTokenStore, TokenStore,
};
