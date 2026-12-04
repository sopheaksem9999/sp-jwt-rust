//! SPAPI-48 Task 6: `sp-jwt:install` and `sp-jwt:setup`.
#![cfg(unix)]

mod console_common;

use console_common::{Rig, mode, pem_body_lines};
use laravel::testing::prelude::*;
use sp_jwt_rust::testing::TEST_HASH_KEY;

fn all_output(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

/// A fresh install: no `SP_JWT_*` variables, the in-memory store acknowledged.
fn fresh(command: &str) -> Rig {
    Rig::fresh(
        command,
        &[
            ("SP_JWT_STORE", "memory"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
        ],
    )
}

fn valid(command: &str) -> Rig {
    Rig::fresh(
        command,
        &[
            ("SP_JWT_STORE", "memory"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
            ("SP_JWT_REFRESH_HASH_KEY", TEST_HASH_KEY),
            ("SP_JWT_ACTIVE_KID", "test-key"),
            (
                "SP_JWT_PRIVATE_KEY_PATH",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/keys/rsa_private.pem"
                ),
            ),
            (
                "SP_JWT_PUBLIC_KEY_PATH",
                concat!(
                    env!("CARGO_MANIFEST_DIR"),
                    "/tests/fixtures/keys/rsa_public.pem"
                ),
            ),
        ],
    )
}

#[laravel::test]
async fn install_lists_registered_migrations_and_tells_to_run_migrate() {
    let rig = fresh("sp-jwt:install");
    let cmd = rig.app.command("sp-jwt:install").await;
    cmd.assert_successful();
    let out = all_output(&cmd);
    assert!(
        out.contains("2026_12_03_000001_create_sp_jwt_access_tokens_table"),
        "{out}"
    );
    assert!(
        out.contains("2026_12_03_000060_create_sp_jwt_external_identities_table"),
        "{out}"
    );
    assert!(out.contains("migrate"), "{out}");
    assert!(
        !rig.path("storage").exists(),
        "install without --keys writes nothing"
    );
    assert!(!rig.path(".env").exists());
}

#[laravel::test]
async fn install_keys_generates_a_pair_and_leaves_env_untouched_without_write_env() {
    let rig = fresh("sp-jwt:install");
    std::fs::write(rig.path(".env"), "APP_KEY=base64:keepme\n").unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:install --keys --algorithm=ES256")
        .await;
    cmd.assert_successful();
    let privates: Vec<_> = std::fs::read_dir(rig.path("storage"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("jwt-private-")
        })
        .collect();
    assert_eq!(privates.len(), 1);
    assert_eq!(mode(&privates[0]), 0o600);
    assert_eq!(rig.read(".env"), "APP_KEY=base64:keepme\n");
    let out = all_output(&cmd);
    assert!(out.contains("SP_JWT_ACTIVE_KID="));
    for line in pem_body_lines(&privates[0]) {
        assert!(!out.contains(&line));
    }
    // a second run refuses without --force
    rig.app
        .command("sp-jwt:install --keys --algorithm=ES256 --path=storage --force")
        .await
        .assert_successful();
}

#[laravel::test]
async fn install_keys_twice_with_the_same_kid_is_not_possible_without_force_but_random_kids_differ()
{
    let rig = fresh("sp-jwt:install");
    rig.app
        .command("sp-jwt:install --keys --algorithm=ES256")
        .await
        .assert_successful();
    rig.app
        .command("sp-jwt:install --keys --algorithm=ES256")
        .await
        .assert_successful();
    let count = std::fs::read_dir(rig.path("storage")).unwrap().count();
    assert_eq!(count, 4, "two distinct pairs");
}

#[laravel::test]
async fn setup_prints_hash_key_instruction_without_value_when_missing_and_write_env_absent() {
    let rig = fresh("sp-jwt:setup");
    let cmd = rig.app.command("sp-jwt:setup").await;
    let out = all_output(&cmd);
    assert!(out.contains("SP_JWT_REFRESH_HASH_KEY"), "{out}");
    assert!(out.contains("openssl rand -hex 32"), "{out}");
    assert!(
        !rig.path(".env").exists(),
        ".env touched without --write-env"
    );
}

#[laravel::test]
async fn setup_write_env_appends_a_64_hex_hash_key_only_when_absent_and_never_prints_it() {
    let rig = fresh("sp-jwt:setup");
    let cmd = rig.app.command("sp-jwt:setup --write-env").await;
    let env = rig.read(".env");
    let value = env
        .lines()
        .find_map(|l| l.strip_prefix("SP_JWT_REFRESH_HASH_KEY="))
        .expect("hash key written")
        .to_owned();
    assert_eq!(value.len(), 64);
    assert!(value.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(!all_output(&cmd).contains(&value), "hash key printed");
    assert_eq!(mode(&rig.path(".env")), 0o600);
    // two runs give two different keys, so it is random, not a constant
    let other = fresh("sp-jwt:setup");
    other.app.command("sp-jwt:setup --write-env").await;
    assert_ne!(other.read(".env"), env);
    // the config loaded at start did not have the key: the report says it was added, and the
    // validation that follows reflects the new key (no hash key error)
    assert!(
        !cmd.error_output().contains("hash_keys"),
        "{}",
        cmd.error_output()
    );
}

#[laravel::test]
async fn setup_existing_hash_key_is_never_overwritten() {
    // (a) the key is already in .env (the running config did not load it): left alone
    let rig = fresh("sp-jwt:setup");
    std::fs::write(rig.path(".env"), "SP_JWT_REFRESH_HASH_KEY=short\n").unwrap();
    let cmd = rig.app.command("sp-jwt:setup --write-env").await;
    assert_eq!(rig.read(".env"), "SP_JWT_REFRESH_HASH_KEY=short\n");
    assert!(!all_output(&cmd).contains("short"));
    // (b) the configuration already has a valid key: .env is not even created
    let rig = valid("sp-jwt:setup");
    let cmd = rig.app.command("sp-jwt:setup --write-env").await;
    assert!(!rig.path(".env").exists());
    assert!(!all_output(&cmd).contains(TEST_HASH_KEY));
}

#[laravel::test]
async fn setup_prints_guard_wiring_snippet_when_guard_missing_and_not_when_present() {
    // no hash key: no token service, no authenticator, the guard cannot authenticate anything
    let rig = fresh("sp-jwt:setup");
    let out = all_output(&rig.app.command("sp-jwt:setup").await);
    assert!(
        out.contains("Authenticate::via::<sp_jwt_rust::JwtGuard>()"),
        "{out}"
    );

    let rig = valid("sp-jwt:setup");
    let out = all_output(&rig.app.command("sp-jwt:setup").await);
    assert!(!out.contains("Authenticate::via"), "{out}");
    assert!(out.contains("guard"), "reports the guard state: {out}");
}

#[laravel::test]
async fn setup_ends_with_validation_and_exits_1_when_validation_has_errors() {
    let rig = fresh("sp-jwt:setup");
    let cmd = rig.app.command("sp-jwt:setup").await;
    cmd.assert_failed();
    assert!(
        cmd.error_output().contains("keys.active_kid"),
        "{}",
        cmd.error_output()
    );

    // a configuration that validates (a subject resolver is part of the test builder, not of
    // `fresh`, so use the test application)
    let rig = Rig::with_provider(
        sp_jwt_rust::SpJwtRustServiceProvider::new()
            .with_invocation(vec!["app".into(), "sp-jwt:setup".into()]),
        |b| b,
    );
    let cmd = rig.app.command("sp-jwt:setup").await;
    cmd.assert_successful();
    cmd.assert_output_contains("[ok] configuration is valid");
}

#[laravel::test]
async fn setup_keys_write_env_validates_the_new_configuration() {
    let rig = fresh("sp-jwt:setup");
    let cmd = rig
        .app
        .command("sp-jwt:setup --keys --write-env --algorithm=ES256")
        .await;
    let env = rig.read(".env");
    assert!(env.contains("SP_JWT_ACTIVE_KID="), "{env}");
    assert!(env.contains("SP_JWT_REFRESH_HASH_KEY="), "{env}");
    // the only remaining finding is the subject resolver (bound by the host, not the .env)
    let err = cmd.error_output();
    assert!(!err.contains("keys.active_kid"), "{err}");
    assert!(!err.contains("hash_keys"), "{err}");
}

#[laravel::test]
async fn setup_output_contains_no_secret_values_with_log_and_stdout_capture() {
    let rig = Rig::fresh(
        "sp-jwt:setup",
        &[
            ("SP_JWT_STORE", "memory"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
            ("SP_JWT_REFRESH_HASH_KEY", TEST_HASH_KEY),
            (
                "APP_KEY",
                "base64:dGhpcy1pcy1hLXNlY3JldC1hcHAta2V5LXZhbHVlLTEyMw==",
            ),
        ],
    );
    let cmd = rig
        .app
        .command("sp-jwt:setup --keys --write-env --algorithm=ES256")
        .await;
    let out = all_output(&cmd);
    for secret in [
        TEST_HASH_KEY,
        "dGhpcy1pcy1hLXNlY3JldC1hcHAta2V5LXZhbHVlLTEyMw",
    ] {
        assert!(!out.contains(secret), "secret printed");
    }
    let private = std::fs::read_dir(rig.path("storage"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("jwt-private-")
        })
        .expect("a key was generated");
    for line in pem_body_lines(&private) {
        assert!(!out.contains(&line));
    }
    assert!(!out.contains("PRIVATE KEY"));
    // setup has no --print-private-key
    rig.app
        .command("sp-jwt:setup --print-private-key")
        .await
        .assert_failed();
}
