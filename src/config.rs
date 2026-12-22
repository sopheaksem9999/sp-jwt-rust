//! `SpJwtConfig` and one [`Section`] per section of the PHP `config/sp-jwt-auth.php`.
//!
//! Env keys, names and defaults mirror PHP verbatim; Rust-only keys use the same `SP_JWT_`
//! prefix (`SP_JWT_STORE`, `SP_JWT_ALLOW_MEMORY_STORE`). Secrets (hash keys, TOTP encryption
//! key, test OTP codes) are [`Secret`]s, so no `Debug` output of a config prints them.
//!
//! Unknown enum-like strings fall back (`refresh_transport` -> `body`, `same_site` -> `strict`,
//! as PHP does; `reuse_detection` -> `revoke_session`, which PHP does NOT do: PHP matches only
//! `revoke_user` / `revoke_session` and silently revokes nothing for any other value). The
//! original text is kept in a `*_raw` field so [`SpJwtConfig::issues`] can report it (key name
//! only, never a value); an unknown `reuse_detection` or `store` is an error there, so boot
//! fails instead of falling back. Invalid booleans and integers fail at application start
//! (laravel-rust env validation); that message may echo the offending value, so keep secrets
//! out of int/bool variables (all secret-bearing keys here are strings, wrapped in [`Secret`]).

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::str::FromStr;

use laravel::config::{Config, Env, Section};

use crate::secret::Secret;

// ---------------------------------------------------------------------------
// Enums
// ---------------------------------------------------------------------------

/// Where tokens are persisted (`SP_JWT_STORE`): `database` (default) or `memory`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreKind {
    #[default]
    Database,
    Memory,
}

impl StoreKind {
    pub fn parse_strict(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "database" => Some(Self::Database),
            "memory" => Some(Self::Memory),
            _ => None,
        }
    }
}

impl FromStr for StoreKind {
    type Err = Infallible;

    /// Unknown values fall back to `Database` (the safe, persistent choice); the raw text is
    /// reported by [`SpJwtConfig::issues`].
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse_strict(value).unwrap_or_default())
    }
}

/// What happens when a rotated refresh token is replayed (`SP_JWT_REUSE_DETECTION`).
/// `revoke_all` is a Rust-only alias of `revoke_user` (the wire spec's name; PHP matches only
/// `revoke_user` and `revoke_session` and does nothing for any other value, including
/// `revoke_all`). Rust rejects unknown values through [`SpJwtConfig::issues`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ReuseDetection {
    #[default]
    RevokeSession,
    RevokeUser,
}

impl ReuseDetection {
    pub fn parse_strict(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "revoke_session" => Some(Self::RevokeSession),
            "revoke_user" | "revoke_all" => Some(Self::RevokeUser),
            _ => None,
        }
    }
}

impl FromStr for ReuseDetection {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse_strict(value).unwrap_or_default())
    }
}

/// How the refresh token travels (`SP_JWT_REFRESH_TRANSPORT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RefreshTransport {
    #[default]
    Body,
    Cookie,
    Both,
}

impl RefreshTransport {
    pub fn parse_strict(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "body" => Some(Self::Body),
            "cookie" => Some(Self::Cookie),
            "both" => Some(Self::Both),
            _ => None,
        }
    }
}

impl FromStr for RefreshTransport {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Ok(Self::parse_strict(value).unwrap_or_default())
    }
}

/// Success-body envelope of the token routes (`raw`, `laravel`, `sp-laravel-api`, or the name of
/// a host-registered envelope, resolved by the token endpoints).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ResponseEnvelopeMode {
    #[default]
    Raw,
    Laravel,
    SpApi,
    Custom(String),
}

impl FromStr for ResponseEnvelopeMode {
    type Err = Infallible;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let v = value.trim();
        Ok(match v.to_ascii_lowercase().as_str() {
            "" | "raw" => Self::Raw,
            "laravel" => Self::Laravel,
            "sp-laravel-api" => Self::SpApi,
            _ => Self::Custom(v.to_owned()),
        })
    }
}

// ---------------------------------------------------------------------------
// Issues (pure range/enum checks; key-name-only messages)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

/// One finding. `key` is a config key name, `message` a fixed string: never a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigIssue {
    pub key: &'static str,
    pub message: &'static str,
    pub severity: Severity,
}

impl ConfigIssue {
    pub const fn error(key: &'static str, message: &'static str) -> Self {
        Self {
            key,
            message,
            severity: Severity::Error,
        }
    }

    pub const fn warning(key: &'static str, message: &'static str) -> Self {
        Self {
            key,
            message,
            severity: Severity::Warning,
        }
    }
}

// ---------------------------------------------------------------------------
// Runtime environment
// ---------------------------------------------------------------------------

/// The one place `APP_ENV` is interpreted. Every later check asks this instead of reading the
/// environment itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppEnv {
    name: String,
    allow_memory_store: bool,
}

impl AppEnv {
    pub fn new(name: impl Into<String>, allow_memory_store: bool) -> Self {
        Self {
            name: name.into(),
            allow_memory_store,
        }
    }

    /// From the application's config (`APP_ENV`) and `SP_JWT_ALLOW_MEMORY_STORE`.
    pub fn from_config(config: &Config) -> Self {
        let allow = config
            .get::<SpJwtConfig>()
            .is_some_and(|c| c.allow_memory_store);
        Self::new(
            config.section::<laravel::config::app::App>().env.as_str(),
            allow,
        )
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn name_is(&self, names: &[&str]) -> bool {
        let n = self.name.trim();
        names.iter().any(|x| n.eq_ignore_ascii_case(x))
    }

    /// `APP_ENV` is `production` or `prod` (any letter case, surrounding whitespace ignored).
    pub fn is_production(&self) -> bool {
        self.name_is(&["production", "prod"])
    }

    /// Fixed one-time test codes may run: only `local`, `testing`, `dev` or `development`
    /// (an allow-list: `live`, `prd`, `staging`, a typo or an empty name all refuse).
    pub fn allows_test_mode(&self) -> bool {
        self.name_is(&["local", "testing", "dev", "development"])
    }

    /// The in-memory store may run: `local`/`testing`, or `SP_JWT_ALLOW_MEMORY_STORE=true`.
    pub fn allows_memory_store(&self) -> bool {
        self.allow_memory_store || self.name_is(&["local", "testing"])
    }
}

// ---------------------------------------------------------------------------
// Sections
// ---------------------------------------------------------------------------

fn items_of<T>(pairs: impl IntoIterator<Item = (String, T)>) -> BTreeMap<String, T> {
    pairs.into_iter().collect()
}

/// One signing key (`keys.items.<kid>`): state, key file paths or inline PEM (`Secret`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpKeyItemConfig {
    pub state: String,
    pub private_key_path: Option<String>,
    pub public_key_path: Option<String>,
    /// Inline PEM (PHP `private_key`); never printed (`Secret`).
    pub private_key: Option<Secret>,
    /// Inline PEM (PHP `public_key`).
    pub public_key: Option<String>,
}

/// One refresh-token HMAC key (`hash_keys.items.<id>.key`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpHashKeyItemConfig {
    pub state: String,
    pub key: Option<Secret>,
}

/// `keys`: signing key ids, JWKS route.
#[derive(Debug, Clone, Section)]
pub struct SpKeysConfig {
    #[env("SP_JWT_ACTIVE_KID", "SP_JWT_KEY_ID")]
    pub active_kid: Option<String>,
    #[env("SP_JWT_PREVIOUS_KIDS", separator = ",")]
    pub previous_kids: Vec<String>,
    #[env("SP_JWT_COMPROMISED_KIDS", separator = ",")]
    pub compromised_kids: Vec<String>,
    #[env("SP_JWT_JWKS_ENABLED", default = true)]
    pub jwks_enabled: bool,
    #[env("SP_JWT_JWKS_ROUTE", default = "/.well-known/sp-jwt-auth/jwks.json")]
    pub jwks_route: String,
    /// Rust-only: seconds the JWKS response may be cached (`SP_JWT_JWKS_CACHE_SECONDS`).
    #[env("SP_JWT_JWKS_CACHE_SECONDS", default = 300)]
    pub jwks_cache_seconds: i64,
    /// PHP `keys.items`: the active kid with its key paths, as PHP builds it from the env.
    #[env(with = read_key_items)]
    pub items: BTreeMap<String, SpKeyItemConfig>,
}

fn read_key_items(env: &Env) -> Option<BTreeMap<String, SpKeyItemConfig>> {
    let kid = env
        .get::<String>("SP_JWT_ACTIVE_KID")
        .or_else(|| env.get::<String>("SP_JWT_KEY_ID"))
        .filter(|k| !k.trim().is_empty());
    Some(match kid {
        Some(kid) => items_of([(
            kid,
            SpKeyItemConfig {
                state: "active".to_owned(),
                private_key_path: env.get("SP_JWT_PRIVATE_KEY_PATH"),
                public_key_path: env.get("SP_JWT_PUBLIC_KEY_PATH"),
                ..SpKeyItemConfig::default()
            },
        )]),
        None => BTreeMap::new(),
    })
}

/// `hash_keys`: the HMAC keys that hash refresh-token secrets.
#[derive(Debug, Clone, Section)]
pub struct SpHashKeysConfig {
    #[env("SP_JWT_HASH_KEY_ID", default = "default")]
    pub active_id: String,
    /// PHP `hash_keys.items`: always has `default` (key from `SP_JWT_REFRESH_HASH_KEY`).
    #[env(with = read_hash_items)]
    pub items: BTreeMap<String, SpHashKeyItemConfig>,
}

fn read_hash_items(env: &Env) -> Option<BTreeMap<String, SpHashKeyItemConfig>> {
    Some(items_of([(
        "default".to_owned(),
        SpHashKeyItemConfig {
            state: "active".to_owned(),
            key: env.get::<Secret>("SP_JWT_REFRESH_HASH_KEY"),
        },
    )]))
}

#[derive(Debug, Clone, Section)]
pub struct SpMfaOtpConfig {
    #[env("SP_JWT_OTP_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_OTP_TTL_MINUTES", default = 5)]
    pub ttl_minutes: i64,
    #[env("SP_JWT_OTP_DIGITS", default = 6)]
    pub digits: i64,
    #[env("SP_JWT_OTP_MAX_ATTEMPTS", default = 5)]
    pub max_attempts: i64,
    #[env("SP_JWT_OTP_RESEND_COOLDOWN_SECONDS", default = 60)]
    pub resend_cooldown_seconds: i64,
}

#[derive(Debug, Clone, Section)]
pub struct SpMfaTotpConfig {
    #[env("SP_JWT_TOTP_ENABLED", default = false)]
    pub enabled: bool,
    /// Its own key, never `APP_KEY`.
    #[env("SP_JWT_TOTP_ENCRYPTION_KEY")]
    pub encryption_key: Option<Secret>,
    #[env("SP_JWT_TOTP_ISSUER", "APP_NAME", default = "Laravel")]
    pub issuer: String,
    #[env("SP_JWT_TOTP_DIGITS", default = 6)]
    pub digits: i64,
    #[env("SP_JWT_TOTP_PERIOD", default = 30)]
    pub period: i64,
    #[env("SP_JWT_TOTP_WINDOW", default = 1)]
    pub window: i64,
    #[env("SP_JWT_TOTP_MAX_ATTEMPTS", default = 5)]
    pub max_attempts: i64,
    #[env("SP_JWT_TOTP_LOCKOUT_MINUTES", default = 15)]
    pub lockout_minutes: i64,
    #[env("SP_JWT_TOTP_RECOVERY_CODES", default = 10)]
    pub recovery_codes: i64,
}

/// `mfa`.
#[derive(Debug, Clone, Section)]
pub struct SpMfaConfig {
    #[env("SP_JWT_MFA_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_MFA_CHALLENGE_TTL_MINUTES", default = 5)]
    pub challenge_ttl_minutes: i64,
    #[env(with = read_mfa_otp)]
    pub otp: SpMfaOtpConfig,
    #[env(with = read_mfa_totp)]
    pub totp: SpMfaTotpConfig,
}

fn read_mfa_otp(env: &Env) -> Option<SpMfaOtpConfig> {
    Some(SpMfaOtpConfig::from_env(env))
}

fn read_mfa_totp(env: &Env) -> Option<SpMfaTotpConfig> {
    Some(SpMfaTotpConfig::from_env(env))
}

/// A `max_attempts` per `decay_seconds` rate policy (PHP `['max_attempts' => .., 'decay_seconds' => ..]`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SpLimitPolicy {
    pub max_attempts: i64,
    pub decay_seconds: i64,
}

/// `first_factor_otp.limits`.
#[derive(Debug, Clone, Section)]
pub struct SpFirstFactorLimitsConfig {
    #[env("SP_JWT_FFOTP_LIMIT_REQUEST_DESTINATION", default = 5)]
    pub request_per_destination: i64,
    #[env("SP_JWT_FFOTP_LIMIT_REQUEST_IP", default = 20)]
    pub request_per_ip: i64,
    #[env("SP_JWT_FFOTP_LIMIT_VERIFY_IP", default = 30)]
    pub verify_per_ip: i64,
    #[env("SP_JWT_FFOTP_LIMIT_DECAY_MINUTES", default = 60)]
    pub decay_minutes: i64,
    /// `None` keeps the legacy count and shared decay window above.
    pub send_per_destination: Option<SpLimitPolicy>,
    pub send_per_ip: Option<SpLimitPolicy>,
    pub sms_per_project: Option<SpLimitPolicy>,
}

/// `first_factor_otp.message_template`.
#[derive(Debug, Clone, Section)]
pub struct SpFirstFactorTemplatesConfig {
    #[env(
        "SP_JWT_FFOTP_SMS_TEMPLATE",
        default = "Your {app} verification code is {code}. Valid for {ttl} minutes."
    )]
    pub sms: String,
    #[env(
        "SP_JWT_FFOTP_EMAIL_TEMPLATE",
        default = "Your {app} verification code is {code}. Valid for {ttl} minutes."
    )]
    pub email: String,
}

/// `first_factor_otp`.
#[derive(Debug, Clone, Section)]
pub struct SpFirstFactorOtpConfig {
    #[env("SP_JWT_FFOTP_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_FFOTP_ROUTE_PREFIX", default = "otp")]
    pub route_prefix: String,
    #[env("SP_JWT_FFOTP_DIGITS", default = 6)]
    pub digits: i64,
    #[env("SP_JWT_FFOTP_TTL_MINUTES", default = 5)]
    pub ttl_minutes: i64,
    #[env("SP_JWT_FFOTP_MAX_ATTEMPTS", default = 5)]
    pub max_attempts: i64,
    #[env("SP_JWT_FFOTP_RESEND_COOLDOWN_SECONDS", default = 60)]
    pub resend_cooldown_seconds: i64,
    #[section(default = vec!["*".to_owned()])]
    pub default_scopes: Vec<String>,
    pub purposes: Vec<String>,
    pub requested_types: Vec<String>,
    #[env("SP_JWT_FFOTP_TEST_MODE", default = false)]
    pub test_mode: bool,
    #[env("SP_JWT_FFOTP_TEST_CODE")]
    pub test_code: Option<Secret>,
    #[env("SP_JWT_FFOTP_TEST_CODES")]
    pub test_codes: Option<Secret>,
    #[env(with = read_ffotp_limits)]
    pub limits: SpFirstFactorLimitsConfig,
    #[env(with = read_ffotp_templates)]
    pub message_template: SpFirstFactorTemplatesConfig,
    #[env("SP_JWT_FFOTP_USER_MODEL")]
    pub user_model: Option<String>,
    #[section(default = BTreeMap::from([
        ("phone".to_owned(), "phone".to_owned()),
        ("email".to_owned(), "email".to_owned()),
    ]))]
    pub destination_columns: BTreeMap<String, String>,
    #[env("SP_JWT_FFOTP_REQUESTED_TYPE_COLUMN", default = "type")]
    pub requested_type_column: String,
    #[env("SP_JWT_FFOTP_RESPONSE_ENVELOPE", default = ResponseEnvelopeMode::Raw)]
    pub response_envelope: ResponseEnvelopeMode,
    #[env("SP_JWT_FFOTP_USER_RESOURCE")]
    pub user_resource: Option<String>,
}

fn read_ffotp_limits(env: &Env) -> Option<SpFirstFactorLimitsConfig> {
    Some(SpFirstFactorLimitsConfig::from_env(env))
}

fn read_ffotp_templates(env: &Env) -> Option<SpFirstFactorTemplatesConfig> {
    Some(SpFirstFactorTemplatesConfig::from_env(env))
}

/// `token_endpoints.refresh_cookie`.
#[derive(Debug, Clone, Section)]
pub struct SpRefreshCookieConfig {
    #[env("SP_JWT_REFRESH_COOKIE_NAME", default = "sp_refresh_token")]
    pub name: String,
    /// Default (`None`): `/{route_prefix}/token`.
    #[env("SP_JWT_REFRESH_COOKIE_PATH")]
    pub path: Option<String>,
    #[env("SP_JWT_REFRESH_COOKIE_DOMAIN")]
    pub domain: Option<String>,
    /// `strict` | `lax` | `none` (unknown => `strict`).
    #[env("SP_JWT_REFRESH_COOKIE_SAME_SITE", default = "strict")]
    pub same_site: String,
    #[env("SP_JWT_REFRESH_COOKIE_SECURE", default = true)]
    pub secure: bool,
}

impl SpRefreshCookieConfig {
    /// `Some("Strict" | "Lax" | "None")` for a valid `same_site`, `None` for an unknown one.
    pub fn same_site_strict(&self) -> Option<&'static str> {
        match self.same_site.trim().to_ascii_lowercase().as_str() {
            "strict" => Some("Strict"),
            "lax" => Some("Lax"),
            "none" => Some("None"),
            _ => None,
        }
    }

    /// Whether the cookie is actually sent `Secure`: `same_site=none` forces it (PHP
    /// `RefreshCookie::make`), otherwise the configured `secure`.
    pub fn secure_effective(&self) -> bool {
        self.secure || self.same_site_strict() == Some("None")
    }

    /// The attribute value actually sent: an unknown `same_site` falls back to `Strict`.
    pub fn same_site_effective(&self) -> &'static str {
        self.same_site_strict().unwrap_or("Strict")
    }
}

/// `token_endpoints.csrf` (double-submit for cookie-borne refresh/revoke).
#[derive(Debug, Clone, Section)]
pub struct SpCsrfConfig {
    #[env("SP_JWT_REFRESH_CSRF_ENABLED", default = true)]
    pub enabled: bool,
    #[env("SP_JWT_REFRESH_CSRF_HEADER", default = "X-SP-CSRF")]
    pub header: String,
    #[env("SP_JWT_REFRESH_CSRF_COOKIE", default = "sp_csrf")]
    pub cookie: String,
}

/// `token_endpoints`.
#[derive(Debug, Clone, Section)]
pub struct SpTokenEndpointsConfig {
    #[env("SP_JWT_TOKEN_ENDPOINTS_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX", default = "auth")]
    pub route_prefix: String,
    #[env("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", default = ResponseEnvelopeMode::Raw)]
    pub response_envelope: ResponseEnvelopeMode,
    #[env("SP_JWT_REFRESH_TRANSPORT", default = RefreshTransport::Body)]
    pub refresh_transport: RefreshTransport,
    /// The text as configured, for [`SpJwtConfig::issues`].
    #[env("SP_JWT_REFRESH_TRANSPORT", default = "body")]
    pub refresh_transport_raw: String,
    #[env(with = read_refresh_cookie)]
    pub refresh_cookie: SpRefreshCookieConfig,
    #[env(with = read_csrf)]
    pub csrf: SpCsrfConfig,
}

fn read_refresh_cookie(env: &Env) -> Option<SpRefreshCookieConfig> {
    Some(SpRefreshCookieConfig::from_env(env))
}

fn read_csrf(env: &Env) -> Option<SpCsrfConfig> {
    Some(SpCsrfConfig::from_env(env))
}

/// `devices`.
#[derive(Debug, Clone, Section)]
pub struct SpDevicesConfig {
    #[env("SP_JWT_DEVICES_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_DEVICES_ROUTE_PREFIX", default = "auth")]
    pub route_prefix: String,
    /// PHP `devices.rate_limit.per_minute`.
    #[env("SP_JWT_DEVICES_RATE_LIMIT", default = 10)]
    pub rate_limit_per_minute: i64,
    /// PHP `devices.attestation.required`.
    #[env("SP_JWT_DEVICES_ATTESTATION_REQUIRED", default = false)]
    pub attestation_required: bool,
    /// PHP `devices.attestation.on_authenticate` (no env key in PHP).
    pub attestation_on_authenticate: bool,
    #[env("SP_JWT_DEVICES_PRUNE_INACTIVE_DAYS", default = 180)]
    pub prune_inactive_days: i64,
    #[section(default = ["web", "ios", "android", "desktop"].map(str::to_owned).to_vec())]
    pub platforms: Vec<String>,
    #[section(default = vec!["device".to_owned()])]
    pub default_scopes: Vec<String>,
}

#[derive(Debug, Clone, Section)]
pub struct SpEmailVerificationConfig {
    #[env("SP_JWT_EMAIL_VERIFICATION_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_EMAIL_VERIFICATION_TTL_MINUTES", default = 60)]
    pub ttl_minutes: i64,
}

#[derive(Debug, Clone, Section)]
pub struct SpPasswordResetConfig {
    #[env("SP_JWT_PASSWORD_RESET_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_PASSWORD_RESET_TTL_MINUTES", default = 60)]
    pub ttl_minutes: i64,
    #[env("SP_JWT_PASSWORD_RESET_MAX_ATTEMPTS", default = 5)]
    pub max_attempts: i64,
}

/// `api_keys`.
#[derive(Debug, Clone, Section)]
pub struct SpApiKeysConfig {
    #[env("SP_JWT_API_KEYS_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_API_KEY_PREFIX", default = "spak")]
    pub prefix: String,
    #[env("SP_JWT_API_KEY_ENVIRONMENT", default = "live")]
    pub environment: String,
    #[env("SP_JWT_API_KEY_DEFAULT_TTL_DAYS")]
    pub default_ttl_days: Option<i64>,
    #[env("SP_JWT_API_KEY_MAX_TTL_DAYS", default = 365)]
    pub max_ttl_days: i64,
    #[env("SP_JWT_API_KEY_ALLOW_NEVER_EXPIRES", default = false)]
    pub allow_never_expires: bool,
    #[section(default = 16)]
    pub public_id_length: i64,
    #[section(default = 32)]
    pub secret_bytes: i64,
}

/// `external_identities`.
#[derive(Debug, Clone, Section)]
pub struct SpExternalIdentitiesConfig {
    #[env("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_EXTERNAL_STORE_PROVIDER_TOKENS", default = false)]
    pub store_provider_tokens: bool,
    #[env("SP_JWT_EXTERNAL_ENCRYPT_PROVIDER_TOKENS", default = true)]
    pub encrypt_provider_tokens: bool,
    pub providers: Vec<String>,
}

/// `session_routes`.
#[derive(Debug, Clone, Section)]
pub struct SpSessionRoutesConfig {
    #[env("SP_JWT_SESSION_ROUTES_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_SESSION_ROUTES_PREFIX", default = "auth/sessions")]
    pub route_prefix: String,
    /// Extra middleware names after the JWT guard.
    pub middleware: Vec<String>,
}

/// `oauth_server.token_exchange` (RFC 8693).
#[derive(Debug, Clone, Section)]
pub struct SpOauthTokenExchangeConfig {
    #[env("SP_JWT_OAUTH_TOKEN_EXCHANGE_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_OAUTH_TOKEN_EXCHANGE_MAX_DEPTH", default = 2)]
    pub max_depth: i64,
}

/// `oauth_server.device` (RFC 8628).
#[derive(Debug, Clone, Section)]
pub struct SpOauthDeviceConfig {
    #[env("SP_JWT_OAUTH_DEVICE_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_OAUTH_DEVICE_TTL_MINUTES", default = 15)]
    pub ttl_minutes: i64,
    #[env("SP_JWT_OAUTH_DEVICE_INTERVAL_SECONDS", default = 5)]
    pub interval_seconds: i64,
    #[env("SP_JWT_OAUTH_DEVICE_VERIFICATION_URI")]
    pub verification_uri: Option<String>,
    #[env("SP_JWT_OAUTH_DEVICE_MAX_USER_CODE_ATTEMPTS", default = 5)]
    pub max_user_code_attempts: i64,
}

/// `oauth_server`.
#[derive(Debug, Clone, Section)]
pub struct SpOauthServerConfig {
    #[env("SP_JWT_OAUTH_SERVER_ENABLED", default = false)]
    pub enabled: bool,
    #[env("SP_JWT_OAUTH_ROUTE_PREFIX", default = "oauth")]
    pub route_prefix: String,
    #[env("SP_JWT_OAUTH_ACCESS_TOKEN_TTL_MINUTES", default = 60)]
    pub access_token_ttl_minutes: i64,
    #[env("SP_JWT_OAUTH_REFRESH_TOKEN_TTL_DAYS", default = 30)]
    pub refresh_token_ttl_days: i64,
    #[env("SP_JWT_OAUTH_AUTH_CODE_TTL_MINUTES", default = 10)]
    pub auth_code_ttl_minutes: i64,
    #[env("SP_JWT_OAUTH_REQUIRE_PKCE_FOR_PUBLIC_CLIENTS", default = true)]
    pub require_pkce_for_public_clients: bool,
    #[env("SP_JWT_OAUTH_PKCE_STRICT", default = false)]
    pub pkce_strict: bool,
    #[env("SP_JWT_OAUTH_ISSUER", "SP_JWT_ISSUER", "APP_URL")]
    pub issuer: Option<String>,
    #[env("SP_JWT_OAUTH_LEGACY_RESPONSES", default = false)]
    pub legacy_responses: bool,
    #[env("SP_JWT_OAUTH_OWNER_CLAIMS", default = false)]
    pub owner_claims: bool,
    #[env(with = read_oauth_exchange)]
    pub token_exchange: SpOauthTokenExchangeConfig,
    #[env(with = read_oauth_device)]
    pub device: SpOauthDeviceConfig,
    #[env(with = read_oauth_scopes)]
    pub scopes: Vec<String>,
    /// With no server `scopes`, ignore (never grant) the scopes a client that has none asks
    /// for on `/authorize` and refresh, instead of answering `invalid_scope`.
    #[env("SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES", default = false)]
    pub accept_unlisted_scopes: bool,
    /// Host consent URL for RFC 8414 metadata (`authorization_endpoint`).
    #[env("SP_JWT_OAUTH_AUTHORIZATION_ENDPOINT")]
    pub authorization_endpoint: Option<String>,
    /// RFC 7591 Dynamic Client Registration (`POST /{prefix}/register`), opt-in.
    #[env("SP_JWT_OAUTH_DCR_ENABLED", default = false)]
    pub dcr_enabled: bool,
    /// Optional host allowlist for DCR `redirect_uris`.
    #[env(with = read_dcr_allowed_redirect_hosts)]
    pub dcr_allowed_redirect_hosts: Vec<String>,
    /// Scopes a dynamically registered client is capped to.
    #[env(with = read_dcr_allowed_scopes)]
    pub dcr_allowed_scopes: Vec<String>,
    /// Maximum DCR requests per IP per window.
    #[env("SP_JWT_OAUTH_DCR_RATE_LIMIT_MAX", default = 10)]
    pub dcr_rate_limit_max: u32,
    /// Window length in seconds for DCR IP rate limiting.
    #[env("SP_JWT_OAUTH_DCR_RATE_LIMIT_WINDOW_SECONDS", default = 60)]
    pub dcr_rate_limit_window_seconds: u64,
    /// Require RFC 8707 `resource` parameter on `/authorize` and `/token`.
    #[env("SP_JWT_OAUTH_REQUIRE_RESOURCE", default = false)]
    pub require_resource: bool,
    /// Allowed RFC 8707 `resource` URIs (empty = any canonical URI allowed).
    #[env(with = read_allowed_resources)]
    pub allowed_resources: Vec<String>,
}

fn read_csv(env: &Env, key: &str) -> Option<Vec<String>> {
    let raw = env.get::<String>(key)?;
    Some(
        raw.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

fn read_oauth_scopes(env: &Env) -> Option<Vec<String>> {
    read_csv(env, "SP_JWT_OAUTH_SCOPES")
}

fn read_dcr_allowed_redirect_hosts(env: &Env) -> Option<Vec<String>> {
    read_csv(env, "SP_JWT_OAUTH_DCR_ALLOWED_REDIRECT_HOSTS")
}

fn read_dcr_allowed_scopes(env: &Env) -> Option<Vec<String>> {
    read_csv(env, "SP_JWT_OAUTH_DCR_ALLOWED_SCOPES")
}

fn read_allowed_resources(env: &Env) -> Option<Vec<String>> {
    read_csv(env, "SP_JWT_OAUTH_ALLOWED_RESOURCES")
}

fn read_oauth_exchange(env: &Env) -> Option<SpOauthTokenExchangeConfig> {
    Some(SpOauthTokenExchangeConfig::from_env(env))
}

fn read_oauth_device(env: &Env) -> Option<SpOauthDeviceConfig> {
    Some(SpOauthDeviceConfig::from_env(env))
}

// ---------------------------------------------------------------------------
// SpJwtConfig
// ---------------------------------------------------------------------------

/// The whole package configuration: the top-level scalars of `config/sp-jwt-auth.php` and one
/// field per section. Read as a unit with `config.section::<SpJwtConfig>()`.
#[derive(Debug, Clone, Section)]
pub struct SpJwtConfig {
    #[env("SP_JWT_GUARD", default = "api")]
    pub guard: String,
    #[env("SP_JWT_ISSUER", "APP_URL")]
    pub issuer: Option<String>,
    #[env("SP_JWT_AUDIENCE")]
    pub audience: Option<String>,
    #[env("SP_JWT_ALGORITHM", default = "RS256")]
    pub algorithm: String,
    #[env("SP_JWT_ACCESS_TTL_MINUTES", default = 15)]
    pub access_ttl_minutes: i64,
    #[env("SP_JWT_REFRESH_TTL_DAYS", default = 60)]
    pub refresh_ttl_days: i64,
    /// Minimum minutes between `last_used_at` writes per token (0 = every request).
    #[env("SP_JWT_LAST_USED_INTERVAL_MINUTES", default = 0)]
    pub last_used_interval_minutes: i64,
    #[env("SP_JWT_CLOCK_SKEW_SECONDS", default = 60)]
    pub clock_skew_seconds: i64,
    #[env("SP_JWT_REUSE_DETECTION", default = ReuseDetection::RevokeSession)]
    pub reuse_detection: ReuseDetection,
    /// The text as configured, for [`SpJwtConfig::issues`].
    #[env("SP_JWT_REUSE_DETECTION", default = "revoke_session")]
    pub reuse_detection_raw: String,
    #[env("SP_JWT_NEW_DEVICE_EVENT", default = false)]
    pub new_device_event: bool,
    /// Rust-only (`SP_JWT_STORE`): `database` (default) or `memory`.
    #[env("SP_JWT_STORE", default = StoreKind::Database)]
    pub store: StoreKind,
    #[env("SP_JWT_STORE", default = "database")]
    pub store_raw: String,
    /// Rust-only: lets the in-memory store run outside `local`/`testing`.
    #[env("SP_JWT_ALLOW_MEMORY_STORE", default = false)]
    pub allow_memory_store: bool,
    #[env(with = read_keys)]
    pub keys: SpKeysConfig,
    #[env(with = read_hash_keys)]
    pub hash_keys: SpHashKeysConfig,
    #[env(with = read_mfa)]
    pub mfa: SpMfaConfig,
    #[env(with = read_first_factor_otp)]
    pub first_factor_otp: SpFirstFactorOtpConfig,
    #[env(with = read_token_endpoints)]
    pub token_endpoints: SpTokenEndpointsConfig,
    #[env(with = read_devices)]
    pub devices: SpDevicesConfig,
    #[env(with = read_email_verification)]
    pub email_verification: SpEmailVerificationConfig,
    #[env(with = read_password_reset)]
    pub password_reset: SpPasswordResetConfig,
    #[env(with = read_api_keys)]
    pub api_keys: SpApiKeysConfig,
    #[env(with = read_external_identities)]
    pub external_identities: SpExternalIdentitiesConfig,
    #[env(with = read_session_routes)]
    pub session_routes: SpSessionRoutesConfig,
    #[env(with = read_oauth_server)]
    pub oauth_server: SpOauthServerConfig,
}

macro_rules! section_reader {
    ($($name:ident => $ty:ty),* $(,)?) => {$(
        fn $name(env: &Env) -> Option<$ty> {
            Some(<$ty>::from_env(env))
        }
    )*};
}

section_reader! {
    read_keys => SpKeysConfig,
    read_hash_keys => SpHashKeysConfig,
    read_mfa => SpMfaConfig,
    read_first_factor_otp => SpFirstFactorOtpConfig,
    read_token_endpoints => SpTokenEndpointsConfig,
    read_devices => SpDevicesConfig,
    read_email_verification => SpEmailVerificationConfig,
    read_password_reset => SpPasswordResetConfig,
    read_api_keys => SpApiKeysConfig,
    read_external_identities => SpExternalIdentitiesConfig,
    read_session_routes => SpSessionRoutesConfig,
    read_oauth_server => SpOauthServerConfig,
}

impl SpJwtConfig {
    /// Range and enum checks that need no runtime context. Messages are fixed strings naming
    /// the config key; no configured value is ever echoed. Key presence, store and module
    /// checks live in `console::validate` (`validation_report`), which includes these.
    pub fn issues(&self) -> Vec<ConfigIssue> {
        let mut out = Vec::new();
        if self.access_ttl_minutes <= 0 {
            out.push(ConfigIssue::error(
                "access_ttl_minutes",
                "must be a positive number of minutes",
            ));
        }
        if self.refresh_ttl_days <= 0 {
            out.push(ConfigIssue::error(
                "refresh_ttl_days",
                "must be a positive number of days",
            ));
        }
        if self.last_used_interval_minutes < 0 {
            out.push(ConfigIssue::error(
                "last_used_interval_minutes",
                "must not be negative",
            ));
        }
        if !(0..=300).contains(&self.clock_skew_seconds) {
            out.push(ConfigIssue::error(
                "clock_skew_seconds",
                "must be between 0 and 300 seconds",
            ));
        }
        if ReuseDetection::parse_strict(&self.reuse_detection_raw).is_none() {
            out.push(ConfigIssue::error(
                "reuse_detection",
                "must be revoke_session, revoke_user or revoke_all",
            ));
        }
        if StoreKind::parse_strict(&self.store_raw).is_none() {
            out.push(ConfigIssue::error("store", "must be database or memory"));
        }
        let te = &self.token_endpoints;
        if RefreshTransport::parse_strict(&te.refresh_transport_raw).is_none() {
            out.push(ConfigIssue::warning(
                "token_endpoints.refresh_transport",
                "unknown value, falling back to body",
            ));
        }
        if te.refresh_cookie.same_site_strict().is_none() {
            out.push(ConfigIssue::warning(
                "token_endpoints.refresh_cookie.same_site",
                "unknown value, falling back to strict",
            ));
        }
        if te.refresh_cookie.name.trim().is_empty() {
            out.push(ConfigIssue::error(
                "token_endpoints.refresh_cookie.name",
                "must not be empty",
            ));
        }
        if te.csrf.header.trim().is_empty() {
            out.push(ConfigIssue::error(
                "token_endpoints.csrf.header",
                "must not be empty",
            ));
        }
        if te.csrf.cookie.trim().is_empty() {
            out.push(ConfigIssue::error(
                "token_endpoints.csrf.cookie",
                "must not be empty",
            ));
        }
        out
    }
}
