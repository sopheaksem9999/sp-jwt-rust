// projects/sp-jwt-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod clock;
pub mod config;
pub mod contracts;
pub mod error;
pub mod secret;
pub mod store;

pub use clock::{Clock, FixedClock, SystemClock};
pub use config::{
    AppEnv, ConfigIssue, RefreshTransport, ResponseEnvelopeMode, ReuseDetection, Severity,
    SpApiKeysConfig, SpCsrfConfig, SpDevicesConfig, SpEmailVerificationConfig,
    SpExternalIdentitiesConfig, SpFirstFactorLimitsConfig, SpFirstFactorOtpConfig,
    SpFirstFactorTemplatesConfig, SpHashKeysConfig, SpJwtConfig, SpKeysConfig, SpLimitPolicy,
    SpMfaConfig, SpMfaOtpConfig, SpMfaTotpConfig, SpOauthDeviceConfig, SpOauthServerConfig,
    SpOauthTokenExchangeConfig, SpPasswordResetConfig, SpRefreshCookieConfig,
    SpSessionRoutesConfig, SpTokenEndpointsConfig, StoreKind,
};
pub use contracts::{
    JwtPrincipal, JwtSubject, RESERVED_CLAIMS, SubjectResolver, TokenContext,
    TokenContextValidator, validate_scopes,
};
pub use error::{BoxFuture, SpJwtError, SpJwtResult};
pub use secret::Secret;
pub use store::{
    AccessTokenRecord, IssuedRows, MemoryTokenStore, RefreshTokenRecord, RotateOutcome, TokenStore,
};
