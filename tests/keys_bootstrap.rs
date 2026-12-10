//! Review I1 / M5 / M6: `sp-jwt:keys` and `sp-jwt:validate` run on a fresh install, everything
//! else still fails closed.

use std::ffi::OsString;

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use sp_jwt_rust::SpJwtRustServiceProvider;

fn bare(provider: SpJwtRustServiceProvider) -> ApplicationBuilder {
    // no SP_JWT_* variables at all: nothing configured
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(move |providers| {
            providers.add(provider);
        })
}

fn invoked(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

fn fresh_root() -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("spjwt-fresh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.canonicalize().unwrap()
}

fn fresh_keys() -> Application {
    bare(SpJwtRustServiceProvider::new().with_invocation(invoked(&["app", "sp-jwt:keys"])))
        .with_env("APP_BASE_PATH", fresh_root().to_string_lossy().into_owned())
        .create()
}

fn fresh_validate() -> Application {
    bare(SpJwtRustServiceProvider::new().with_invocation(invoked(&["app", "sp-jwt:validate"])))
        .create()
}

fn fresh_serve() -> Application {
    bare(SpJwtRustServiceProvider::new().with_invocation(invoked(&["app", "serve"]))).create()
}

fn fresh_other_command() -> Application {
    bare(SpJwtRustServiceProvider::new().with_invocation(invoked(&["app", "sp-jwt:jwks"]))).create()
}

fn fresh_default() -> Application {
    // no invocation override: the test process arguments are not a bypass command
    bare(SpJwtRustServiceProvider::new()).create()
}

#[laravel::test(app = fresh_keys)]
async fn keys_command_runs_with_an_empty_environment(app: Application) {
    let dir = fresh_root();
    std::fs::remove_dir_all(dir.join("storage")).ok();
    app.command("sp-jwt:keys --generate --kid=fresh-1")
        .await
        .assert_successful()
        .assert_output_contains("SP_JWT_ACTIVE_KID=fresh-1");
    assert!(dir.join("storage/jwt-private-fresh-1.key").exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[laravel::test(app = fresh_validate)]
async fn validate_command_reports_problems_instead_of_failing_to_boot(app: Application) {
    app.command("sp-jwt:validate")
        .await
        .assert_failed()
        .assert_error_output_contains("keys.active_kid");
}

#[laravel::test]
async fn normal_boot_and_other_invocations_still_fail_closed() {
    for build in [fresh_serve, fresh_other_command, fresh_default] {
        let err = build()
            .boot()
            .await
            .expect_err("must fail closed")
            .to_string();
        assert!(err.contains("keys.active_kid"), "{err}");
    }
}

#[laravel::test]
#[should_panic(expected = "SpJwtRustServiceProvider: invalid configuration")]
async fn a_request_to_an_unconfigured_app_is_never_answered_with_success() {
    let app = fresh_serve();
    let status = app
        .get("/.well-known/sp-jwt-auth/jwks.json")
        .await
        .status()
        .as_u16();
    assert!(status >= 500, "{status}");
}
