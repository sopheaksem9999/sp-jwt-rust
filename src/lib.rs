// projects/sp-jwt-rust/src/lib.rs
pub const CRATE_VERSION: &str = env!("CARGO_PKG_VERSION");

pub mod clock;
pub mod config;
pub mod error;
pub mod secret;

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
pub use error::{BoxFuture, SpJwtError, SpJwtResult};
pub use secret::Secret;
