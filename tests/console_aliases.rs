//! SPAPI-164: every `sp-jwt:*` command also answers to its PHP aliases (`sp-jwt-auth:<name>`; `agent` and `boost` are PHP/Laravel Boost only and stay as they are) with the same exit code and
//! output, and accepts the PHP flags that are harmless no-ops here.
#![cfg(unix)]

mod console_common;

use console_common::Rig;
use laravel::testing::prelude::*;
use sp_jwt_rust::testing::TEST_HASH_KEY;

const PRIVATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_private.pem"
);
const PUBLIC: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_public.pem"
);

fn configured() -> Vec<(&'static str, &'static str)> {
    vec![
        ("SP_JWT_STORE", "memory"),
        ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
        ("SP_JWT_REFRESH_HASH_KEY", TEST_HASH_KEY),
        ("SP_JWT_ACTIVE_KID", "test-key"),
        ("SP_JWT_PRIVATE_KEY_PATH", PRIVATE),
        ("SP_JWT_PUBLIC_KEY_PATH", PUBLIC),
        ("SP_JWT_ISSUER", "https://issuer.test"),
    ]
}

/// Runs `line` (its first word is the command name) on a new rig and returns the exit code and
/// the output with the temp root replaced.
async fn run(line: &str, envs: &[(&str, &str)]) -> (u8, String) {
    let name = line.split_whitespace().next().unwrap().to_owned();
    let rig = Rig::fresh_with_resolver(&name, envs);
    let cmd = rig.app.command(line).await;
    let root = rig.root().to_string_lossy().into_owned();
    let text = format!("{}\n--\n{}", cmd.output(), cmd.error_output()).replace(&root, "<root>");
    (cmd.exit_code(), text)
}

async fn same_as_canonical(canonical: &str, alias: &str, args: &str, envs: &[(&str, &str)]) {
    let want = run(&format!("{canonical} {args}"), envs).await;
    let got = run(&format!("{alias} {args}"), envs).await;
    assert_eq!(want, got, "{alias} {args} must behave as {canonical}");
    assert_ne!(
        got.0, 2,
        "{alias} must be a known command, not a usage error: {}",
        got.1
    );
}

#[laravel::test]
async fn every_command_runs_under_its_sp_jwt_auth_alias() {
    let env = configured();
    let cases = [
        ("validate", "--json"),
        ("keys", ""),
        ("keys", "--generate --algorithm=ES256 --kid=alias-1"),
        ("install", ""),
        ("setup", ""),
        ("prune", "--dry-run"),
        ("prune", ""),
        ("prune-devices", "--dry-run"),
        ("jwks", "--pretty"),
        ("mcp", ""),
    ];
    for (name, args) in cases {
        same_as_canonical(
            &format!("sp-jwt:{name}"),
            &format!("sp-jwt-auth:{name}"),
            args,
            &env,
        )
        .await;
    }
}

#[laravel::test]
async fn bootstrap_commands_run_on_an_unconfigured_host_under_their_aliases() {
    // `boot()` refuses to start an unconfigured host except for the bootstrap commands; their
    // aliases must be let through too.
    for name in ["keys", "validate", "install", "setup", "mcp"] {
        let alias = format!("sp-jwt-auth:{name}");
        let want = run(&format!("sp-jwt:{name}"), &[]).await;
        let got = run(&alias, &[]).await;
        assert_eq!(want, got, "{alias} on a fresh host");
        assert!(
            !got.1.contains("refus") || want.1.contains("refus"),
            "{alias}: {}",
            got.1
        );
    }
}

#[laravel::test]
async fn keys_accepts_no_write_env_and_never_touches_env() {
    for flags in ["--no-write-env", "--write-env --no-write-env"] {
        let rig = Rig::fresh("sp-jwt:keys", &[]);
        let cmd = rig
            .app
            .command(&format!(
                "sp-jwt:keys --generate --algorithm=ES256 --kid=nw-1 {flags}"
            ))
            .await;
        cmd.assert_successful();
        assert!(!rig.path(".env").exists(), "{flags}: .env must not exist");
    }
}

#[laravel::test]
async fn setup_accepts_skip_migrations_and_skip_auth_guard() {
    let rig = Rig::fresh_with_resolver("sp-jwt:setup", &configured());
    let plain = rig.app.command("sp-jwt:setup").await;
    let plain_out = format!("{}{}", plain.output(), plain.error_output());
    assert!(plain_out.contains("package migrations"), "{plain_out}");
    assert!(plain_out.contains("request guard"), "{plain_out}");

    let rig = Rig::fresh_with_resolver("sp-jwt:setup", &configured());
    let cmd = rig
        .app
        .command("sp-jwt:setup --skip-migrations --skip-auth-guard")
        .await;
    assert_ne!(cmd.exit_code(), 2, "flags must be known");
    assert_eq!(cmd.exit_code(), plain.exit_code());
    let out = format!("{}{}", cmd.output(), cmd.error_output());
    assert!(!out.contains("package migrations"), "{out}");
    assert!(!out.contains("request guard"), "{out}");
    assert!(out.contains("Validating"), "validation still runs: {out}");
}

#[laravel::test]
async fn validate_accepts_fix_as_a_no_op_with_the_same_verdict() {
    let rig = Rig::fresh_with_resolver("sp-jwt:validate", &configured());
    let plain = rig.app.command("sp-jwt:validate").await;
    let rig = Rig::fresh_with_resolver("sp-jwt:validate", &configured());
    let fixed = rig.app.command("sp-jwt:validate --fix").await;
    assert_eq!(fixed.exit_code(), plain.exit_code());
    assert!(
        fixed.output().contains("nothing to publish")
            || fixed.error_output().contains("nothing to publish"),
        "the no-op is explained"
    );
    // JSON stays pure JSON.
    let rig = Rig::fresh_with_resolver("sp-jwt:validate", &configured());
    let json = rig.app.command("sp-jwt:validate --fix --json").await;
    serde_json::from_str::<serde_json::Value>(json.output().trim()).expect("pure JSON");
    assert!(!rig.path("config").exists() && !rig.path("database").exists());
}
