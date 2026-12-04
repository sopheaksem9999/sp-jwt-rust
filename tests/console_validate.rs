//! SPAPI-48 Task 8: `sp-jwt:validate` completion, the insecure-config matrix and the
//! external-identity checks.
#![cfg(unix)]

mod console_common;

use console_common::Rig;
use laravel::testing::prelude::*;
use serde_json::Value;
use sp_jwt_rust::testing::TEST_HASH_KEY;

const PRIVATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_private.pem"
);
const PUBLIC: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_public.pem"
);

/// Recognizable value texts: none may ever appear in the output.
const CANARY_DOMAIN: &str = "leak-canary-domain.example";
const CANARY_PATH: &str = "/leak-canary-path";

fn base_env() -> Vec<(&'static str, &'static str)> {
    vec![
        ("SP_JWT_STORE", "memory"),
        ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
        ("SP_JWT_REFRESH_HASH_KEY", TEST_HASH_KEY),
        ("SP_JWT_ACTIVE_KID", "test-key"),
        ("SP_JWT_PRIVATE_KEY_PATH", PRIVATE),
        ("SP_JWT_PUBLIC_KEY_PATH", PUBLIC),
        ("SP_JWT_ISSUER", "https://issuer.test"),
        ("SP_JWT_REFRESH_COOKIE_DOMAIN", CANARY_DOMAIN),
        ("SP_JWT_REFRESH_COOKIE_PATH", CANARY_PATH),
    ]
}

fn rig(overrides: &[(&'static str, &'static str)]) -> Rig {
    let mut envs = base_env();
    for (k, v) in overrides {
        envs.retain(|(existing, _)| existing != k);
        envs.push((*k, *v));
    }
    Rig::fresh_with_resolver("sp-jwt:validate", &envs)
}

fn all_output(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

struct Row {
    name: &'static str,
    envs: Vec<(&'static str, &'static str)>,
    key: &'static str,
}

fn matrix() -> Vec<Row> {
    #[allow(unused_mut)]
    let mut rows = vec![
        Row {
            name: "memory store in production",
            envs: vec![
                ("APP_ENV", "production"),
                ("SP_JWT_ALLOW_MEMORY_STORE", "false"),
            ],
            key: "store",
        },
        Row {
            name: "hash key under 32 bytes",
            envs: vec![("SP_JWT_REFRESH_HASH_KEY", "SUPERSECRET-short")],
            key: "hash_keys",
        },
        Row {
            name: "cookie not Secure in production",
            envs: vec![
                ("APP_ENV", "production"),
                ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
                ("SP_JWT_REFRESH_COOKIE_SECURE", "false"),
            ],
            key: "token_endpoints.refresh_cookie.secure",
        },
        Row {
            name: "cookie not Secure in staging",
            envs: vec![
                ("APP_ENV", "staging"),
                ("SP_JWT_REFRESH_TRANSPORT", "both"),
                ("SP_JWT_REFRESH_COOKIE_SECURE", "false"),
            ],
            key: "token_endpoints.refresh_cookie.secure",
        },
        Row {
            name: "SameSite=None without Secure",
            envs: vec![
                ("SP_JWT_REFRESH_COOKIE_SAME_SITE", "none"),
                ("SP_JWT_REFRESH_COOKIE_SECURE", "false"),
            ],
            key: "token_endpoints.refresh_cookie.secure",
        },
        Row {
            name: "csrf off with cookie transport in production",
            envs: vec![
                ("APP_ENV", "production"),
                ("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true"),
                ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
                ("SP_JWT_REFRESH_CSRF_ENABLED", "false"),
            ],
            key: "token_endpoints.csrf.enabled",
        },
        Row {
            name: "csrf off with both transports in staging",
            envs: vec![
                ("APP_ENV", "staging"),
                ("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true"),
                ("SP_JWT_REFRESH_TRANSPORT", "both"),
                ("SP_JWT_REFRESH_CSRF_ENABLED", "false"),
            ],
            key: "token_endpoints.csrf.enabled",
        },
    ];
    #[cfg(feature = "devices")]
    rows.push(Row {
        name: "attestation required without a verifier",
        envs: vec![
            ("SP_JWT_DEVICES_ENABLED", "true"),
            ("SP_JWT_DEVICES_ATTESTATION_REQUIRED", "true"),
        ],
        key: "devices.attestation.required",
    });
    #[cfg(feature = "oauth-server")]
    rows.push(Row {
        name: "oauth device flow without verification_uri",
        envs: vec![
            ("SP_JWT_OAUTH_SERVER_ENABLED", "true"),
            ("SP_JWT_OAUTH_DEVICE_ENABLED", "true"),
        ],
        key: "oauth_server.device.verification_uri",
    });
    rows
}

#[laravel::test]
async fn each_insecure_setting_in_the_matrix_exits_1_and_names_only_the_config_key() {
    for row in matrix() {
        let rig = rig(&row.envs);
        let json = rig.app.command("sp-jwt:validate --json").await;
        assert!(
            json.output().contains("\"status\":\"error\""),
            "{}: validate must fail: {}",
            row.name,
            json.output()
        );
        json.assert_failed();
        let out = all_output(&json);
        let parsed: Value = serde_json::from_str(json.output().trim())
            .unwrap_or_else(|e| panic!("{}: stdout is not JSON ({e}): {out}", row.name));
        let keys: Vec<&str> = parsed["errors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["key"].as_str())
            .collect();
        assert!(
            keys.iter().any(|k| k.starts_with(row.key)),
            "{}: expected an error on {} but got {keys:?}",
            row.name,
            row.key
        );
        for leaked in [
            CANARY_DOMAIN,
            CANARY_PATH,
            "SUPERSECRET",
            TEST_HASH_KEY,
            PRIVATE,
        ] {
            assert!(!out.contains(leaked), "{}: output leaks a value", row.name);
        }
        // the plain form fails too
        let rig2 = self::rig(&row.envs);
        rig2.app.command("sp-jwt:validate").await.assert_failed();
    }
}

#[laravel::test]
async fn clean_config_exits_0_and_warnings_do_not_change_the_exit_code() {
    // fully clean in testing
    let r = rig(&[]);
    r.app
        .command("sp-jwt:validate --json")
        .await
        .assert_successful()
        .assert_output_contains("\"status\":\"ok\"");
    // a warning only (no issuer) still exits 0
    let r = rig(&[("SP_JWT_ISSUER", "")]);
    let cmd = r.app.command("sp-jwt:validate --json").await;
    cmd.assert_successful();
    let parsed: Value = serde_json::from_str(cmd.output().trim()).unwrap();
    assert_eq!(parsed["status"], "ok");
    assert!(!parsed["warnings"].as_array().unwrap().is_empty());
}

#[laravel::test]
async fn an_insecure_cookie_setting_is_ignored_when_the_refresh_token_never_travels_in_a_cookie() {
    // body transport (the default): the cookie is never sent, so the setting is inert
    for env in ["production", "staging", "test"] {
        let r = rig(&[("APP_ENV", env), ("SP_JWT_REFRESH_COOKIE_SECURE", "false")]);
        let cmd = r.app.command("sp-jwt:validate --json").await;
        let parsed: Value = serde_json::from_str(cmd.output().trim()).unwrap();
        let keys: Vec<&str> = parsed["errors"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|e| e["key"].as_str())
            .collect();
        assert!(
            !keys.contains(&"token_endpoints.refresh_cookie.secure"),
            "{env}: {keys:?}"
        );
    }
}

#[laravel::test]
async fn csrf_off_is_only_a_warning_in_test_environments() {
    let r = rig(&[
        ("APP_ENV", "local"),
        ("SP_JWT_TOKEN_ENDPOINTS_ENABLED", "true"),
        ("SP_JWT_REFRESH_TRANSPORT", "cookie"),
        ("SP_JWT_REFRESH_CSRF_ENABLED", "false"),
    ]);
    let cmd = r.app.command("sp-jwt:validate --json").await;
    cmd.assert_successful();
    assert!(cmd.output().contains("token_endpoints.csrf.enabled"));
}

#[laravel::test]
async fn json_shape_is_status_errors_warnings_and_stable() {
    let r = rig(&[("SP_JWT_REFRESH_HASH_KEY", "SUPERSECRET-short")]);
    let cmd = r.app.command("sp-jwt:validate --json").await;
    let parsed: Value = serde_json::from_str(cmd.output().trim()).unwrap();
    let obj = parsed.as_object().unwrap();
    let mut names: Vec<&str> = obj.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(names, ["errors", "status", "warnings"]);
    assert_eq!(parsed["status"], "error");
    for issue in parsed["errors"].as_array().unwrap() {
        let mut fields: Vec<&str> = issue
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        fields.sort_unstable();
        assert_eq!(fields, ["key", "message", "severity"]);
    }
    // stable: the same input prints the same bytes
    let again = rig(&[("SP_JWT_REFRESH_HASH_KEY", "SUPERSECRET-short")])
        .app
        .command("sp-jwt:validate --json")
        .await;
    assert_eq!(cmd.output(), again.output());
}

#[test]
fn boot_refuses_to_start_on_the_same_errors() {
    use sp_jwt_rust::SpJwtRustServiceProvider;
    use sp_jwt_rust::testing::test_builder;
    // the insecure cookie in production is a boot error now, not only a validate error
    let app = test_builder(SpJwtRustServiceProvider::new())
        .with_env("APP_ENV", "production")
        .with_env("SP_JWT_ALLOW_MEMORY_STORE", "true")
        .with_env("SP_JWT_REFRESH_TRANSPORT", "cookie")
        .with_env("SP_JWT_REFRESH_COOKIE_SECURE", "false")
        .with_env("SP_JWT_REFRESH_COOKIE_DOMAIN", CANARY_DOMAIN)
        .create();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(app.boot())
        .expect_err("boot must refuse")
        .to_string();
    assert!(
        err.contains("token_endpoints.refresh_cookie.secure"),
        "{err}"
    );
    assert!(!err.contains(CANARY_DOMAIN));
}

#[cfg(feature = "external-identities")]
mod external {
    use sp_jwt_rust::console::validate::{
        BoundServices, ValidationContext, ValidationReport, validation_report,
    };
    use sp_jwt_rust::testing::test_config;
    use sp_jwt_rust::{AppEnv, Secret, SpAlgorithm, SpHashKeyItemConfig, SpJwtConfig, StoreKind};

    const KEY: &str = "external_identities";

    fn base() -> SpJwtConfig {
        let mut c = test_config(SpAlgorithm::Rs256);
        c.keys.items.insert(
            "k1".into(),
            sp_jwt_rust::testing::test_keys(SpAlgorithm::Rs256).item("active"),
        );
        c.keys.active_kid = Some("k1".into());
        c.hash_keys.items.insert(
            "default".into(),
            SpHashKeyItemConfig {
                state: "active".into(),
                key: Some(Secret::new(super::TEST_HASH_KEY)),
            },
        );
        c.store = StoreKind::Memory;
        c.issuer = Some("https://issuer.test".into());
        c.external_identities.enabled = true;
        c
    }

    fn report(c: &SpJwtConfig, env: &str, bound: &[&str]) -> ValidationReport {
        let mut b = BoundServices::default();
        b.insert("token_store");
        b.insert("subject_resolver");
        for name in bound {
            b.insert(*name);
        }
        validation_report(&ValidationContext {
            cfg: c,
            env: &AppEnv::new(env, true),
            store_kind: c.store,
            bound: &b,
        })
    }

    fn hits(r: &ValidationReport, errors: bool) -> Vec<&'static str> {
        let list = if errors { &r.errors } else { &r.warnings };
        list.iter()
            .filter(|i| i.key.starts_with(KEY))
            .map(|i| i.key)
            .collect()
    }

    #[test]
    fn external_identity_checks_by_environment() {
        let mut c = base();
        c.external_identities.store_provider_tokens = true;
        c.external_identities.encrypt_provider_tokens = false;
        for env in [
            "local",
            "testing",
            "dev",
            "development",
            "LOCAL",
            " testing ",
        ] {
            let r = report(&c, env, &[]);
            assert!(hits(&r, true).is_empty(), "{env}: {:?}", r.errors);
            assert!(!hits(&r, false).is_empty(), "{env} must warn");
        }
        for env in [
            "production",
            "prod",
            "staging",
            "",
            "live",
            "production-1",
            "prd",
        ] {
            let r = report(&c, env, &[]);
            assert!(
                hits(&r, true).contains(&"external_identities.encrypt_provider_tokens"),
                "{env:?} must error: {:?}",
                r.errors
            );
        }
        // encrypted storage with no cipher is an error everywhere; a bound cipher clears it
        c.external_identities.encrypt_provider_tokens = true;
        let r = report(&c, "testing", &[]);
        assert!(hits(&r, true).contains(&"external_identities.encrypt_provider_tokens"));
        let r = report(&c, "production", &["provider_token_cipher"]);
        assert!(hits(&r, true).is_empty(), "{:?}", r.errors);
        // tokens not stored: nothing to say
        c.external_identities.store_provider_tokens = false;
        assert!(hits(&report(&c, "production", &[]), true).is_empty());
        // disabled: no checks at all
        c.external_identities.enabled = false;
        c.external_identities.providers = vec!["Bad Name".into()];
        let r = report(&c, "production", &[]);
        assert!(hits(&r, true).is_empty() && hits(&r, false).is_empty());
    }

    #[test]
    fn provider_names_and_memory_store_are_checked() {
        let mut c = base();
        c.external_identities.providers = vec!["google".into(), "Bad Name".into()];
        let r = report(&c, "testing", &[]);
        assert!(hits(&r, true).contains(&"external_identities.providers"));
        assert!(!format!("{r:?}").contains("Bad Name"));
        c.external_identities.providers = vec!["google".into(), "my-idp.1".into()];
        assert!(hits(&report(&c, "testing", &[]), true).is_empty());
        // memory store, production, acknowledged: allowed (warns elsewhere); a host store too
        let r = report(&c, "production", &[]);
        assert!(hits(&r, true).is_empty(), "{:?}", r.errors);
        // memory store, production, not acknowledged
        let mut b = BoundServices::default();
        b.insert("token_store");
        let r = validation_report(&ValidationContext {
            cfg: &c,
            env: &AppEnv::new("production", false),
            store_kind: StoreKind::Memory,
            bound: &b,
        });
        assert!(hits(&r, true).contains(&"external_identities.store"));
        b.insert("external_identity_store");
        let r = validation_report(&ValidationContext {
            cfg: &c,
            env: &AppEnv::new("production", false),
            store_kind: StoreKind::Memory,
            bound: &b,
        });
        assert!(!hits(&r, true).contains(&"external_identities.store"));
    }
}

#[cfg(not(feature = "external-identities"))]
#[laravel::test]
async fn enabling_external_identities_without_the_feature_is_an_error() {
    let r = rig(&[("SP_JWT_EXTERNAL_IDENTITIES_ENABLED", "true")]);
    r.app
        .command("sp-jwt:validate --json")
        .await
        .assert_failed()
        .assert_output_contains("external_identities");
}
