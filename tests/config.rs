//! SPAPI-38 Task 2: `SpJwtConfig` sections, PHP-parity defaults and env keys.
#![allow(clippy::field_reassign_with_default)]

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_jwt_rust::Secret;
use sp_jwt_rust::config::{
    AppEnv, RefreshTransport, ResponseEnvelopeMode, ReuseDetection, Severity, SpHashKeyItemConfig,
    SpJwtConfig, StoreKind,
};

fn base() -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_config(|config, env| {
            config.discover("sp_jwt_rust", env);
        })
}

fn create() -> Application {
    base().create()
}

fn create_with_env() -> Application {
    base()
        .with_envs([
            ("SP_JWT_PREVIOUS_KIDS", "a,,b "),
            ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
            ("SP_JWT_ACCESS_TTL_MINUTES", "5"),
            ("SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE", "sp-laravel-api"),
            ("SP_JWT_ACTIVE_KID", "k1"),
            ("SP_JWT_PRIVATE_KEY_PATH", "keys/k1.key"),
            (
                "SP_JWT_REFRESH_HASH_KEY",
                "SUPERSECRET-123456789012345678901234",
            ),
            ("SP_JWT_STORE", "memory"),
        ])
        .create()
}

#[laravel::test(app = create)]
async fn defaults_match_php_config(app: Application) {
    let c = app.config().section::<SpJwtConfig>();
    assert_eq!(c.guard, "api");
    assert_eq!(c.algorithm, "RS256");
    assert_eq!(c.access_ttl_minutes, 15);
    assert_eq!(c.refresh_ttl_days, 60);
    assert_eq!(c.clock_skew_seconds, 60);
    assert_eq!(c.last_used_interval_minutes, 0);
    assert_eq!(c.reuse_detection, ReuseDetection::RevokeSession);
    assert!(!c.new_device_event);
    assert_eq!(c.store, StoreKind::Database);
    assert_eq!(c.token_endpoints.route_prefix, "auth");
    assert_eq!(c.token_endpoints.refresh_transport, RefreshTransport::Body);
    assert_eq!(
        c.token_endpoints.response_envelope,
        ResponseEnvelopeMode::Raw
    );
    assert_eq!(c.token_endpoints.refresh_cookie.name, "sp_refresh_token");
    assert!(c.token_endpoints.refresh_cookie.secure);
    assert_eq!(c.token_endpoints.refresh_cookie.same_site, "strict");
    assert_eq!(c.token_endpoints.csrf.header, "X-SP-CSRF");
    assert_eq!(c.token_endpoints.csrf.cookie, "sp_csrf");
    assert!(c.token_endpoints.csrf.enabled);
    assert!(!c.token_endpoints.enabled); // PHP default: off
    assert_eq!(c.keys.jwks_route, "/.well-known/sp-jwt-auth/jwks.json");
    assert!(c.keys.jwks_enabled);
    assert!(c.keys.items.is_empty());
    assert_eq!(c.hash_keys.active_id, "default");
    assert!(c.hash_keys.items["default"].key.is_none());
    assert_eq!(c.mfa.challenge_ttl_minutes, 5);
    assert_eq!(c.mfa.totp.period, 30);
    assert_eq!(c.first_factor_otp.route_prefix, "otp");
    assert_eq!(c.first_factor_otp.limits.request_per_destination, 5);
    assert_eq!(c.first_factor_otp.limits.request_per_ip, 20);
    assert!(c.first_factor_otp.limits.send_per_ip.is_none());
    assert_eq!(c.first_factor_otp.default_scopes, vec!["*"]);
    assert_eq!(c.devices.rate_limit_per_minute, 10);
    assert_eq!(
        c.devices.platforms,
        vec!["web", "ios", "android", "desktop"]
    );
    assert_eq!(c.devices.default_scopes, vec!["device"]);
    assert_eq!(c.devices.prune_inactive_days, 180);
    assert_eq!(c.email_verification.ttl_minutes, 60);
    assert_eq!(c.password_reset.max_attempts, 5);
    assert_eq!(c.oauth_server.access_token_ttl_minutes, 60);
    assert_eq!(c.oauth_server.token_exchange.max_depth, 2);
    assert_eq!(c.oauth_server.device.interval_seconds, 5);
    assert_eq!(c.api_keys.max_ttl_days, 365);
    assert_eq!(c.api_keys.prefix, "spak");
    assert!(c.external_identities.encrypt_provider_tokens);
    assert_eq!(c.session_routes.route_prefix, "auth/sessions");
    assert!(
        c.issues().is_empty(),
        "defaults must be valid: {:?}",
        c.issues()
    );
}

#[laravel::test(app = create_with_env)]
async fn env_overrides_parse(app: Application) {
    let c = app.config().section::<SpJwtConfig>();
    assert_eq!(c.keys.previous_kids, vec!["a", "b"]); // trimmed, empties dropped
    assert_eq!(
        c.token_endpoints.refresh_transport,
        RefreshTransport::Cookie
    );
    assert_eq!(c.access_ttl_minutes, 5);
    assert_eq!(
        c.token_endpoints.response_envelope,
        ResponseEnvelopeMode::SpApi
    );
    assert_eq!(c.keys.active_kid.as_deref(), Some("k1"));
    assert_eq!(
        c.keys.items["k1"].private_key_path.as_deref(),
        Some("keys/k1.key")
    );
    assert_eq!(c.store, StoreKind::Memory);
    let key = c.hash_keys.items["default"]
        .key
        .as_ref()
        .map(Secret::expose);
    assert_eq!(key, Some("SUPERSECRET-123456789012345678901234"));
}

#[test]
fn validate_rejects_bad_values() {
    let has = |c: &SpJwtConfig, key: &str, sev: Severity| {
        c.issues().iter().any(|i| i.key == key && i.severity == sev)
    };
    let ok = SpJwtConfig::default();
    assert!(ok.issues().is_empty());

    let mut c = SpJwtConfig::default();
    c.access_ttl_minutes = 0;
    assert!(has(&c, "access_ttl_minutes", Severity::Error));
    c.access_ttl_minutes = -3;
    assert!(has(&c, "access_ttl_minutes", Severity::Error));

    let mut c = SpJwtConfig::default();
    c.refresh_ttl_days = 0;
    assert!(has(&c, "refresh_ttl_days", Severity::Error));

    let mut c = SpJwtConfig::default();
    c.clock_skew_seconds = -1;
    assert!(has(&c, "clock_skew_seconds", Severity::Error));
    c.clock_skew_seconds = 301;
    assert!(has(&c, "clock_skew_seconds", Severity::Error));
    c.clock_skew_seconds = 300;
    assert!(!has(&c, "clock_skew_seconds", Severity::Error));

    let mut c = SpJwtConfig::default();
    c.token_endpoints.refresh_transport_raw = "carrier-pigeon".into();
    assert!(has(
        &c,
        "token_endpoints.refresh_transport",
        Severity::Warning
    ));

    let mut c = SpJwtConfig::default();
    c.reuse_detection_raw = "bogus".into();
    assert!(has(&c, "reuse_detection", Severity::Error));
    c.reuse_detection_raw = "revoke_all".into();
    assert!(!has(&c, "reuse_detection", Severity::Error));

    let mut c = SpJwtConfig::default();
    c.token_endpoints.refresh_cookie.same_site = "weird".into();
    assert!(has(
        &c,
        "token_endpoints.refresh_cookie.same_site",
        Severity::Warning
    ));

    let mut c = SpJwtConfig::default();
    c.token_endpoints.csrf.header = " ".into();
    assert!(has(&c, "token_endpoints.csrf.header", Severity::Error));
}

#[test]
fn reuse_detection_parses_aliases_and_falls_back() {
    assert_eq!(
        "revoke_all".parse::<ReuseDetection>(),
        Ok(ReuseDetection::RevokeUser)
    );
    assert_eq!(
        "revoke_user".parse::<ReuseDetection>(),
        Ok(ReuseDetection::RevokeUser)
    );
    assert_eq!(
        "revoke_session".parse::<ReuseDetection>(),
        Ok(ReuseDetection::RevokeSession)
    );
    assert!(ReuseDetection::parse_strict("nope").is_none());
    assert_eq!(
        RefreshTransport::parse_strict("both"),
        Some(RefreshTransport::Both)
    );
    assert_eq!(RefreshTransport::parse_strict("x"), None);
}

#[test]
fn debug_output_never_contains_hash_key() {
    let mut cfg = SpJwtConfig::default();
    cfg.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(Secret::new("SUPERSECRET-123456789012345678901234")),
        },
    );
    cfg.mfa.totp.encryption_key = Some(Secret::new("TOTPSECRET-abc"));
    cfg.first_factor_otp.test_code = Some(Secret::new("123456-TESTCODE"));
    let dump = format!("{cfg:?}");
    assert!(!dump.contains("SUPERSECRET"));
    assert!(!dump.contains("TOTPSECRET"));
    assert!(!dump.contains("TESTCODE"));
    assert!(dump.contains("[redacted]"));
}

#[test]
fn app_env_is_the_single_place_that_decides_production_and_memory_store() {
    assert!(AppEnv::new("production", false).is_production());
    assert!(AppEnv::new("prod", false).is_production());
    assert!(!AppEnv::new("staging", false).is_production());
    assert!(AppEnv::new("local", false).allows_memory_store());
    assert!(AppEnv::new("testing", false).allows_memory_store());
    assert!(!AppEnv::new("production", false).allows_memory_store());
    assert!(!AppEnv::new("staging", false).allows_memory_store());
    assert!(AppEnv::new("production", true).allows_memory_store());
}

fn create_with_bad_env() -> Application {
    base()
        .with_envs([
            ("SP_JWT_ACCESS_TTL_MINUTES", "-5"),
            ("SP_JWT_REFRESH_TTL_DAYS", "0"),
            ("SP_JWT_STORE", "bogus"),
            ("SP_JWT_REUSE_DETECTION", "revoke_all"),
            ("APP_ENV", "staging"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
        ])
        .create()
}

#[laravel::test(app = create_with_bad_env)]
async fn zero_negative_and_unknown_env_values_parse_and_are_reported(app: Application) {
    let c = app.config().section::<SpJwtConfig>();
    assert_eq!(c.access_ttl_minutes, -5);
    assert_eq!(c.reuse_detection, ReuseDetection::RevokeUser);
    assert_eq!(c.store, StoreKind::Database); // unknown falls back to the persistent store
    let keys: Vec<_> = c.issues().iter().map(|i| i.key).collect();
    assert!(keys.contains(&"access_ttl_minutes"));
    assert!(keys.contains(&"refresh_ttl_days"));
    assert!(keys.contains(&"store"));
    assert!(!keys.contains(&"reuse_detection"));
    let env = AppEnv::from_config(app.config());
    assert_eq!(env.name(), "staging");
    assert!(env.allows_memory_store()); // SP_JWT_ALLOW_MEMORY_STORE=true
    assert!(!env.is_production());
}

#[test]
fn app_env_comparison_is_case_insensitive_and_trimmed() {
    assert!(AppEnv::new("Production", false).is_production());
    assert!(AppEnv::new(" PROD ", false).is_production());
    assert!(!AppEnv::new("Staging", false).is_production());
    assert!(AppEnv::new("Local", false).allows_memory_store());
    assert!(AppEnv::new(" TESTING\n", false).allows_memory_store());
    assert!(!AppEnv::new("PRODUCTION", false).allows_memory_store());
}

#[test]
fn secure_effective_forces_secure_when_same_site_is_none() {
    let mut c = SpJwtConfig::default().token_endpoints.refresh_cookie;
    assert!(c.secure_effective());
    c.secure = false;
    c.same_site = "lax".into();
    assert!(!c.secure_effective());
    c.same_site = "None".into();
    assert!(c.secure_effective());
    c.same_site = "weird".into(); // falls back to strict: no forced Secure
    assert!(!c.secure_effective());
}
