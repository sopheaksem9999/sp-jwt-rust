//! SPAPI-39 Task 5: `sp-jwt:keys`, `sp-jwt:jwks`, provider key bindings, key validation.

use std::path::PathBuf;
use std::sync::Arc;

use laravel::testing::prelude::*;
use serde_json::Value;
use sp_jwt_rust::console::validate::{BoundServices, ValidationContext, validation_report};
use sp_jwt_rust::testing::{second_rsa_test_keys, test_builder, test_config, test_keys};
use sp_jwt_rust::token::{JwtCodec, NewAccessClaims};
use sp_jwt_rust::{
    AppEnv, ConfigSigningKeyRepository, FixedClock, SigningKeyRepository, SpAlgorithm, SpJwtConfig,
    SpJwtRustServiceProvider, StoreKind,
};
use uuid::Uuid;

fn app() -> Application {
    test_builder(SpJwtRustServiceProvider::new()).create()
}

fn tmp(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("spjwt-keys-{}-{name}", std::process::id()));
    std::fs::remove_dir_all(&dir).ok();
    dir
}

// ---- sp-jwt:jwks --------------------------------------------------------------------------

#[laravel::test(app = app)]
async fn jwks_command_prints_same_json_as_route(app: Application) {
    let cmd = app.command("sp-jwt:jwks").await;
    cmd.assert_successful();
    let printed: Value = serde_json::from_str(cmd.output().trim()).unwrap();
    let served: Value = app.get("/.well-known/sp-jwt-auth/jwks.json").await.json();
    assert_eq!(printed, served);
    assert!(!cmd.output().contains("PRIVATE"));
}

#[laravel::test(app = app)]
async fn jwks_command_pretty_and_output_file(app: Application) {
    let pretty = app.command("sp-jwt:jwks --pretty").await;
    pretty.assert_successful();
    assert!(pretty.output().trim().lines().count() > 3);

    let dir = tmp("jwks-out");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("jwks.json");
    let cmd = app
        .command(&format!("sp-jwt:jwks --output={}", file.display()))
        .await;
    cmd.assert_successful();
    let written: Value = serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    assert_eq!(written["keys"][0]["kid"], "test-key");
    std::fs::remove_dir_all(&dir).ok();
}

fn rotated_app() -> Application {
    // active test-key + a previous key published through config (host-supplied item)
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_PREVIOUS_KIDS", "old-key")
        .with_config(|config, _| {
            let cfg = config.section::<SpJwtConfig>().clone();
            let mut cfg = cfg;
            cfg.keys
                .items
                .insert("old-key".into(), second_rsa_test_keys().item("active"));
            config.set(cfg);
        })
        .create()
}

#[laravel::test(app = rotated_app)]
async fn jwks_command_active_only_excludes_previous(app: Application) {
    let all: Value =
        serde_json::from_str(app.command("sp-jwt:jwks").await.output().trim()).unwrap();
    assert_eq!(all["keys"].as_array().unwrap().len(), 2);
    let only: Value = serde_json::from_str(
        app.command("sp-jwt:jwks --active-only")
            .await
            .output()
            .trim(),
    )
    .unwrap();
    assert_eq!(only["keys"].as_array().unwrap().len(), 1);
    assert_eq!(only["keys"][0]["kid"], "test-key");
}

// ---- sp-jwt:keys --------------------------------------------------------------------------

#[laravel::test(app = app)]
async fn keys_command_writes_pair_with_0600_perms_and_never_prints_private_pem(app: Application) {
    let dir = tmp("gen");
    let cmd = app
        .command(&format!(
            "sp-jwt:keys --algorithm=ES256 --kid=gen-1 --path={}",
            dir.display()
        ))
        .await;
    cmd.assert_successful();
    let (private, public) = (
        dir.join("jwt-private-gen-1.key"),
        dir.join("jwt-public-gen-1.key"),
    );
    assert!(private.exists() && public.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let pem = std::fs::read_to_string(&private).unwrap();
    let body: Vec<&str> = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    assert!(!body.is_empty());
    for line in body {
        assert!(
            !cmd.output().contains(line.trim()),
            "private key text printed"
        );
        assert!(!cmd.error_output().contains(line.trim()));
    }
    assert!(!cmd.output().contains("PRIVATE KEY"));
    cmd.assert_output_contains("SP_JWT_ACTIVE_KID=gen-1");
    cmd.assert_output_contains("SP_JWT_ALGORITHM=ES256");

    // the generated pair is a working key pair for that algorithm
    let mut cfg = test_config(SpAlgorithm::Es256);
    let mut item = test_keys(SpAlgorithm::Es256).item("active");
    item.private_key_path = Some(private.to_string_lossy().into_owned());
    item.public_key_path = Some(public.to_string_lossy().into_owned());
    cfg.keys.items.insert("test-key".into(), item);
    let repo = Arc::new(ConfigSigningKeyRepository::new(&cfg).unwrap());
    let codec = JwtCodec::new(repo, &cfg, Arc::new(FixedClock::new(1_800_000_000)));
    let claims = codec
        .claims_for(NewAccessClaims {
            sub: "1".into(),
            jti: Uuid::nil(),
            sid: Uuid::nil(),
            scopes: vec![],
            subject: None,
            audience: None,
            custom: Default::default(),
        })
        .unwrap();
    assert!(codec.verify(&codec.sign(&claims).unwrap().0).is_ok());

    // never overwrites
    app.command(&format!(
        "sp-jwt:keys --algorithm=ES256 --kid=gen-1 --path={}",
        dir.display()
    ))
    .await
    .assert_failed();
    std::fs::remove_dir_all(&dir).ok();
}

#[laravel::test(app = app)]
async fn keys_command_rejects_bad_algorithm_and_kid(app: Application) {
    let dir = tmp("bad");
    for args in [
        "--algorithm=HS256",
        "--algorithm=none",
        "--kid=../evil",
        "--kid=a%20b",
    ] {
        app.command(&format!("sp-jwt:keys {args} --path={}", dir.display()))
            .await
            .assert_failed();
    }
    assert!(!dir.exists() || std::fs::read_dir(&dir).unwrap().next().is_none());
    // control: the same invocation with valid arguments works, so the failures above are the
    // argument checks and not an unknown command
    app.command(&format!(
        "sp-jwt:keys --algorithm=EdDSA --kid=ok-1 --path={}",
        dir.display()
    ))
    .await
    .assert_successful();
    std::fs::remove_dir_all(&dir).ok();
}

#[laravel::test(app = app)]
async fn keys_rotate_prints_new_active_and_demoted_previous_env_lines(app: Application) {
    let dir = tmp("rot");
    let cmd = app
        .command(&format!(
            "sp-jwt:keys --rotate --kid=next-1 --path={}",
            dir.display()
        ))
        .await;
    cmd.assert_successful();
    cmd.assert_output_contains("SP_JWT_ACTIVE_KID=next-1");
    cmd.assert_output_contains("SP_JWT_PREVIOUS_KIDS=test-key");
    assert!(!cmd.output().contains("PRIVATE KEY"));
    std::fs::remove_dir_all(&dir).ok();
}

// ---- validation and boot ------------------------------------------------------------------

fn report_errors(cfg: &SpJwtConfig) -> Vec<(&'static str, &'static str)> {
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    let mut cfg = cfg.clone();
    cfg.store = StoreKind::Memory;
    validation_report(&ValidationContext {
        cfg: &cfg,
        env: &AppEnv::new("testing", false),
        store_kind: StoreKind::Memory,
        bound: &bound,
    })
    .errors
    .into_iter()
    .filter(|e| e.key.starts_with("keys"))
    .map(|e| (e.key, e.message))
    .collect()
}

#[test]
fn validate_flags_active_kid_not_signing_capable_and_algorithm_key_mismatch_without_key_text() {
    assert!(report_errors(&test_config(SpAlgorithm::Rs256)).is_empty());

    let mut public_only = test_config(SpAlgorithm::Rs256);
    public_only.keys.items.insert(
        "test-key".into(),
        test_keys(SpAlgorithm::Rs256).public_item("active"),
    );
    let errs = report_errors(&public_only);
    assert!(
        errs.iter().any(|(k, _)| *k == "keys.active_kid"),
        "{errs:?}"
    );

    let mut mismatch = test_config(SpAlgorithm::Rs256);
    mismatch.algorithm = "ES256".into();
    assert!(!report_errors(&mismatch).is_empty());

    let mut compromised = test_config(SpAlgorithm::Rs256);
    compromised.keys.compromised_kids = vec!["test-key".into()];
    assert!(
        report_errors(&compromised)
            .iter()
            .any(|(k, _)| *k == "keys.active_kid")
    );

    let mut route = test_config(SpAlgorithm::Rs256);
    route.keys.jwks_route = "no-leading-slash".into();
    assert!(
        report_errors(&route)
            .iter()
            .any(|(k, _)| *k == "keys.jwks_route")
    );

    let mut missing = test_config(SpAlgorithm::Rs256);
    missing
        .keys
        .items
        .get_mut("test-key")
        .unwrap()
        .private_key_path = Some("/nonexistent/secret-dir/key.pem".into());
    let errs = report_errors(&missing);
    assert!(!errs.is_empty());
    for (k, m) in errs {
        assert!(!format!("{k} {m}").contains("secret-dir"), "path leaked");
    }
}

#[test]
fn validate_warns_when_previous_kid_has_no_key() {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.previous_kids = vec!["ghost".into()];
    let mut bound = BoundServices::default();
    bound.insert("token_store");
    cfg.store = StoreKind::Memory;
    let r = validation_report(&ValidationContext {
        cfg: &cfg,
        env: &AppEnv::new("testing", false),
        store_kind: StoreKind::Memory,
        bound: &bound,
    });
    let key_errors: Vec<_> = r
        .errors
        .iter()
        .filter(|e| e.key.starts_with("keys"))
        .collect();
    assert!(key_errors.is_empty(), "{key_errors:?}");
    assert!(r.warnings.iter().any(|w| w.key == "keys.previous_kids"));
}

fn compromised_active_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_COMPROMISED_KIDS", "test-key")
        .create()
}

#[laravel::test]
async fn app_boot_fails_closed_when_active_kid_is_compromised() {
    let err = compromised_active_app()
        .boot()
        .await
        .expect_err("must fail closed")
        .to_string();
    assert!(err.contains("keys.active_kid"));
    assert!(!err.contains("BEGIN"));
}

fn missing_key_app() -> Application {
    test_builder(SpJwtRustServiceProvider::new())
        .with_env("SP_JWT_PRIVATE_KEY_PATH", "/nonexistent/secret-dir/k.pem")
        .create()
}

#[laravel::test]
async fn app_boot_fails_closed_when_key_file_is_missing() {
    let err = missing_key_app()
        .boot()
        .await
        .expect_err("must fail closed")
        .to_string();
    assert!(err.contains("keys.items"));
    assert!(!err.contains("secret-dir"));
}

#[laravel::test(app = app)]
async fn provider_binds_repository_and_codec(app: Application) {
    let repo = app.resolve::<dyn SigningKeyRepository>().await;
    assert_eq!(repo.active().unwrap().kid, "test-key");
    let codec = app.resolve::<JwtCodec>().await;
    let claims = codec
        .claims_for(NewAccessClaims {
            sub: "7".into(),
            jti: Uuid::nil(),
            sid: Uuid::nil(),
            scopes: vec!["*".into()],
            subject: None,
            audience: None,
            custom: Default::default(),
        })
        .unwrap();
    let (jwt, kid) = codec.sign(&claims).unwrap();
    assert_eq!(kid, "test-key");
    assert_eq!(codec.verify(&jwt).unwrap().sub, "7");
}

#[cfg(unix)]
#[laravel::test(app = app)]
async fn public_key_write_failure_removes_the_private_file_it_created(app: Application) {
    let dir = tmp("cleanup");
    std::fs::create_dir_all(&dir).unwrap();
    // a dangling symlink passes the `exists()` pre-check but O_EXCL creation fails
    let public = dir.join("jwt-public-c-1.key");
    std::os::unix::fs::symlink(dir.join("nowhere"), &public).unwrap();
    app.command(&format!(
        "sp-jwt:keys --algorithm=ES256 --kid=c-1 --path={}",
        dir.display()
    ))
    .await
    .assert_failed();
    assert!(
        !dir.join("jwt-private-c-1.key").exists(),
        "private key left behind"
    );
    assert!(
        public.symlink_metadata().is_ok(),
        "pre-existing entry must be untouched"
    );

    // a pre-existing private file is never removed
    std::fs::remove_file(&public).unwrap();
    std::fs::write(dir.join("jwt-private-c-2.key"), "mine").unwrap();
    app.command(&format!(
        "sp-jwt:keys --algorithm=ES256 --kid=c-2 --path={}",
        dir.display()
    ))
    .await
    .assert_failed();
    assert_eq!(
        std::fs::read_to_string(dir.join("jwt-private-c-2.key")).unwrap(),
        "mine"
    );
    std::fs::remove_dir_all(&dir).ok();
}
