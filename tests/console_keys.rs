//! SPAPI-48 Task 5: `sp-jwt:keys` with `.env` handling, `--print-private-key` and the
//! retire/revoke instructions.
#![cfg(unix)]

mod console_common;

use console_common::{Rig, mode, pem_body_lines};
use laravel::testing::prelude::*;
use sp_jwt_rust::testing::{second_rsa_test_keys, test_keys};
use sp_jwt_rust::{SigningKeyRepository, SpAlgorithm};

fn all_output(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

#[laravel::test]
async fn keys_generate_writes_pair_0600_and_default_output_has_no_private_key_text() {
    let rig = Rig::new();
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=gen-1")
        .await;
    cmd.assert_successful();
    let (private, public) = (
        rig.path("storage/jwt-private-gen-1.key"),
        rig.path("storage/jwt-public-gen-1.key"),
    );
    assert_eq!(mode(&private), 0o600);
    assert_eq!(mode(&public), 0o644);
    assert_eq!(mode(&rig.path("storage")), 0o700);
    let out = all_output(&cmd);
    for line in pem_body_lines(&private) {
        assert!(!out.contains(&line), "private key text printed");
    }
    assert!(!out.contains("PRIVATE KEY"));
    cmd.assert_output_contains("SP_JWT_ACTIVE_KID=gen-1");
    cmd.assert_output_contains("SP_JWT_PRIVATE_KEY_PATH=storage/jwt-private-gen-1.key");
    cmd.assert_output_contains("SP_JWT_PUBLIC_KEY_PATH=storage/jwt-public-gen-1.key");
    assert!(
        !rig.path(".env").exists(),
        ".env created without --write-env"
    );
}

#[laravel::test]
async fn keys_pem_flag_changes_the_extension_and_path_flag_the_directory() {
    let rig = Rig::new();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=EdDSA --kid=p-1 --pem --path=secrets/jwt")
        .await
        .assert_successful();
    assert!(rig.path("secrets/jwt/jwt-private-p-1.pem").exists());
    assert!(rig.path("secrets/jwt/jwt-public-p-1.pem").exists());
}

#[laravel::test]
async fn keys_print_private_key_prints_it_once_to_stdout_with_a_stderr_warning() {
    let rig = Rig::new(); // APP_ENV is `testing` in the test application
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=pp-1 --print-private-key")
        .await;
    cmd.assert_successful();
    let private = std::fs::read_to_string(rig.path("storage/jwt-private-pp-1.key")).unwrap();
    assert_eq!(cmd.output().matches("BEGIN PRIVATE KEY").count(), 1);
    for line in pem_body_lines(&rig.path("storage/jwt-private-pp-1.key")) {
        assert_eq!(cmd.output().matches(&line).count(), 1);
        assert!(!cmd.error_output().contains(&line), "key text on stderr");
    }
    assert!(cmd.output().contains(private.trim()));
    assert!(
        cmd.error_output().to_lowercase().contains("private key"),
        "warning on stderr"
    );
}

#[laravel::test]
async fn print_private_key_is_an_allow_list_not_a_deny_list() {
    // Only local/testing/dev/development print a private key; any other name (production
    // spellings, staging, a typo, empty) refuses before a key is generated.
    for env in [
        "production",
        "prod",
        "staging",
        "live",
        "prod-eu",
        "",
        "locall",
        "production ",
    ] {
        let rig = Rig::with(|b| {
            b.with_env("APP_ENV", env)
                .with_env("SP_JWT_ALLOW_MEMORY_STORE", "true")
        });
        let cmd = rig
            .app
            .command("sp-jwt:keys --generate --algorithm=ES256 --kid=x-1 --print-private-key")
            .await;
        cmd.assert_failed();
        assert!(
            cmd.error_output()
                .contains("--print-private-key is only available"),
            "{env:?}: refused for another reason: {}",
            cmd.error_output()
        );
        assert!(
            !all_output(&cmd).contains("PRIVATE KEY"),
            "{env:?} printed a key"
        );
        assert!(
            !rig.path("storage/jwt-private-x-1.key").exists(),
            "{env:?}: nothing may be generated when the print is refused"
        );
    }
    // the same environments may still generate files without printing
    let rig = Rig::with(|b| {
        b.with_env("APP_ENV", "production")
            .with_env("SP_JWT_ALLOW_MEMORY_STORE", "true")
    });
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=x-2")
        .await
        .assert_successful();
}

#[laravel::test]
async fn keys_without_write_env_leaves_env_untouched_and_prints_the_lines() {
    let rig = Rig::new();
    std::fs::write(rig.path(".env"), "APP_KEY=base64:keepme\n").unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=nw-1")
        .await;
    cmd.assert_successful();
    assert_eq!(rig.read(".env"), "APP_KEY=base64:keepme\n");
    cmd.assert_output_contains("SP_JWT_ACTIVE_KID=nw-1");
    assert!(!all_output(&cmd).contains("keepme"), ".env content printed");
}

#[laravel::test]
async fn keys_write_env_appends_only_missing_keys_and_never_prints_env_values() {
    let rig = Rig::new();
    std::fs::write(
        rig.path(".env"),
        "APP_KEY=base64:keepme\nSP_JWT_ACTIVE_KID=old-kid\n",
    )
    .unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=we-1 --write-env")
        .await;
    cmd.assert_successful();
    let env = rig.read(".env");
    assert!(
        env.contains("SP_JWT_ACTIVE_KID=old-kid\n"),
        "existing value overwritten"
    );
    assert!(!env.contains("SP_JWT_ACTIVE_KID=we-1"));
    // APP_BASE_PATH is not the working directory here, so the paths written for the runtime
    // loader (which opens them relative to the cwd) are absolute.
    let root = rig.root();
    assert!(env.contains(&format!(
        "SP_JWT_PRIVATE_KEY_PATH={}/storage/jwt-private-we-1.key\n",
        root.display()
    )));
    assert!(env.contains(&format!(
        "SP_JWT_PUBLIC_KEY_PATH={}/storage/jwt-public-we-1.key\n",
        root.display()
    )));
    assert!(
        std::path::Path::new(&format!("{}/storage/jwt-private-we-1.key", root.display())).is_file()
    );
    assert!(env.contains("APP_KEY=base64:keepme\n"));
    let out = all_output(&cmd);
    assert!(!out.contains("keepme") && !out.contains("old-kid"));
    assert!(
        out.contains("SP_JWT_ACTIVE_KID"),
        "tells which keys were kept"
    );

    // a missing .env is created 0600
    let rig = Rig::new();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=we-2 --write-env")
        .await
        .assert_successful();
    assert_eq!(mode(&rig.path(".env")), 0o600);
}

#[laravel::test]
async fn keys_write_env_refuses_a_symlinked_env_file() {
    let rig = Rig::new();
    std::fs::write(rig.path("real.env"), "A=1\n").unwrap();
    std::os::unix::fs::symlink(rig.path("real.env"), rig.path(".env")).unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=sl-1 --write-env")
        .await;
    cmd.assert_failed();
    assert_eq!(rig.read("real.env"), "A=1\n");
}

#[laravel::test]
async fn keys_generate_twice_without_force_exits_1_and_force_replaces() {
    let rig = Rig::new();
    let args = "sp-jwt:keys --generate --algorithm=ES256 --kid=tw-1";
    rig.app.command(args).await.assert_successful();
    let first = rig.read("storage/jwt-private-tw-1.key");
    rig.app.command(args).await.assert_failed();
    assert_eq!(
        rig.read("storage/jwt-private-tw-1.key"),
        first,
        "refused run changed the key"
    );
    rig.app
        .command(&format!("{args} --force"))
        .await
        .assert_successful();
    let second = rig.read("storage/jwt-private-tw-1.key");
    assert_ne!(second, first);
    assert_eq!(mode(&rig.path("storage/jwt-private-tw-1.key")), 0o600);
}

#[laravel::test]
async fn keys_refuse_escapes_and_symlinked_destinations() {
    let rig = Rig::new();
    let outside = tempfile::tempdir().unwrap();
    for path in [
        "../escape",
        "a/../../escape",
        &outside.path().to_string_lossy(),
    ] {
        rig.app
            .command_args([
                "sp-jwt:keys",
                "--generate",
                "--kid=e-1",
                &format!("--path={path}"),
            ])
            .await
            .assert_failed();
    }
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    std::os::unix::fs::symlink(outside.path(), rig.path("linked")).unwrap();
    rig.app
        .command("sp-jwt:keys --generate --kid=e-2 --path=linked")
        .await
        .assert_failed();
    assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);
    // a dangling symlink where the private key goes is not followed either
    std::fs::create_dir_all(rig.path("storage")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("nowhere"),
        rig.path("storage/jwt-private-e-3.key"),
    )
    .unwrap();
    rig.app
        .command("sp-jwt:keys --generate --kid=e-3 --force")
        .await
        .assert_failed();
    assert!(!outside.path().join("nowhere").exists());
}

#[laravel::test]
async fn keys_rotate_makes_previous_kid_line_and_flushes_the_repository() {
    // keys.items.test-key points at a copy of key A under the project root
    let rig = Rig::build(
        |root| {
            std::fs::create_dir_all(root.join("keys")).unwrap();
            let a = test_keys(SpAlgorithm::Rs256);
            std::fs::write(root.join("keys/priv.pem"), a.private_pem()).unwrap();
            std::fs::write(root.join("keys/pub.pem"), a.public_pem()).unwrap();
        },
        |b, root| {
            b.with_env(
                "SP_JWT_PRIVATE_KEY_PATH",
                root.join("keys/priv.pem").to_string_lossy().into_owned(),
            )
            .with_env(
                "SP_JWT_PUBLIC_KEY_PATH",
                root.join("keys/pub.pem").to_string_lossy().into_owned(),
            )
        },
    );
    let repo = rig.app.resolve::<dyn SigningKeyRepository>().await;
    let before = repo.active().unwrap().kid;
    assert_eq!(before, "test-key");
    // swap the key file contents on disk: the repository serves its cache until flushed
    let b = second_rsa_test_keys();
    std::fs::write(rig.path("keys/pub.pem"), b.public_pem()).unwrap();
    std::fs::write(rig.path("keys/priv.pem"), b.private_pem()).unwrap();
    let cached = repo.public_keys(true).unwrap()[0].clone();
    let cmd = rig
        .app
        .command("sp-jwt:keys --rotate --algorithm=ES256 --kid=next-1")
        .await;
    cmd.assert_successful();
    cmd.assert_output_contains("SP_JWT_ACTIVE_KID=next-1");
    cmd.assert_output_contains("SP_JWT_PREVIOUS_KIDS=test-key");
    assert!(
        rig.path("storage/jwt-private-next-1.key").exists(),
        "--rotate also generates"
    );
    let fresh = repo.public_keys(true).unwrap()[0].clone();
    assert_ne!(
        cached.public_pem, fresh.public_pem,
        "flush() must make the repository re-read its key files"
    );
}

#[laravel::test]
async fn keys_retire_and_revoke_print_instructions_and_no_action_exits_1() {
    let rig = Rig::new();
    let retire = rig.app.command("sp-jwt:keys --retire --kid=old-1").await;
    retire.assert_successful();
    retire.assert_output_contains("SP_JWT_PREVIOUS_KIDS");
    retire.assert_output_contains("old-1");
    let revoke = rig.app.command("sp-jwt:keys --revoke --kid=bad-1").await;
    revoke.assert_successful();
    revoke.assert_output_contains("SP_JWT_COMPROMISED_KIDS");
    revoke.assert_output_contains("bad-1");
    // nothing is generated by either
    assert!(!rig.path("storage").exists());
    // retire/revoke need a valid kid
    rig.app
        .command("sp-jwt:keys --retire")
        .await
        .assert_failed();
    rig.app
        .command("sp-jwt:keys --revoke --kid=../x")
        .await
        .assert_failed();
    // no action: usage, exit 1
    let none = rig.app.command("sp-jwt:keys --kid=x-1").await;
    none.assert_failed();
    assert!(none.error_output().contains("--generate"));
    assert!(!rig.path("storage").exists());
}

#[laravel::test]
async fn keys_rejects_unknown_algorithm_and_bad_kid_characters() {
    let rig = Rig::new();
    for args in [
        "--algorithm=HS256",
        "--algorithm=none",
        "--algorithm=RS1",
        "--algorithm=RSA1024",
        "--algorithm=",
        "--kid=../evil",
        "--kid=a%20b",
        "--kid=a/b",
        "--kid=",
    ] {
        let cmd = rig
            .app
            .command_args(["sp-jwt:keys", "--generate", args])
            .await;
        cmd.assert_failed();
    }
    assert!(!rig.path("storage").exists());
    rig.app
        .command("sp-jwt:keys --generate --algorithm=RS256 --kid=ok-rsa")
        .await
        .assert_successful();
    // the generated RSA key is 2048 bits or more: the public PEM decodes to a >= 256-byte modulus
    let public = rig.read("storage/jwt-public-ok-rsa.key");
    assert!(
        public.len() > 380,
        "RSA public key looks smaller than 2048 bits"
    );
}

#[test]
fn key_commands_never_use_the_logging_facade() {
    // The private key may reach stdout only through `--print-private-key`; nothing in the
    // console module logs.
    for file in std::fs::read_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/src/console")).unwrap() {
        let path = file.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            for needle in [
                "laravel::log",
                "tracing::",
                "log::info",
                "log::warn",
                "log::error",
                "log::debug",
                "println!(\"{:?}",
            ] {
                assert!(!text.contains(needle), "{} uses {needle}", path.display());
            }
        }
    }
}

#[laravel::test]
async fn generated_pair_is_a_working_key_pair_for_its_algorithm() {
    use sp_jwt_rust::testing::test_config;
    use sp_jwt_rust::token::{JwtCodec, NewAccessClaims};
    use sp_jwt_rust::{ConfigSigningKeyRepository, FixedClock};
    use std::sync::Arc;
    use uuid::Uuid;

    let rig = Rig::new();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=gen-1")
        .await
        .assert_successful();
    let mut cfg = test_config(SpAlgorithm::Es256);
    let mut item = test_keys(SpAlgorithm::Es256).item("active");
    item.private_key_path = Some(
        rig.path("storage/jwt-private-gen-1.key")
            .to_string_lossy()
            .into_owned(),
    );
    item.public_key_path = Some(
        rig.path("storage/jwt-public-gen-1.key")
            .to_string_lossy()
            .into_owned(),
    );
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
}

#[laravel::test]
async fn public_key_write_failure_removes_the_private_file_it_created_and_never_a_foreign_one() {
    let rig = Rig::new();
    std::fs::create_dir_all(rig.path("storage")).unwrap();
    // a dangling symlink where the public key goes: refused, and the private file made by this
    // run is removed again
    std::os::unix::fs::symlink(rig.path("nowhere"), rig.path("storage/jwt-public-c-1.key"))
        .unwrap();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=c-1")
        .await
        .assert_failed();
    assert!(
        !rig.path("storage/jwt-private-c-1.key").exists(),
        "private key left behind"
    );
    assert!(
        rig.path("storage/jwt-public-c-1.key")
            .symlink_metadata()
            .is_ok()
    );
    // a pre-existing private file is never removed or changed
    std::fs::write(rig.path("storage/jwt-private-c-2.key"), "mine").unwrap();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=c-2")
        .await
        .assert_failed();
    assert_eq!(rig.read("storage/jwt-private-c-2.key"), "mine");
}

#[laravel::test]
async fn force_with_a_refused_public_destination_keeps_both_old_files_byte_identical() {
    let rig = Rig::new();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=k1")
        .await
        .assert_successful();
    let (private, public) = (
        rig.path("storage/jwt-private-k1.key"),
        rig.path("storage/jwt-public-k1.key"),
    );
    let old_private = std::fs::read(&private).unwrap();
    let old_public = std::fs::read(&public).unwrap();
    // the public file becomes a symlink to a foreign file
    let foreign = rig.path("foreign.txt");
    std::fs::write(&foreign, "foreign").unwrap();
    std::fs::remove_file(&public).unwrap();
    std::os::unix::fs::symlink(&foreign, &public).unwrap();
    let cmd = rig
        .app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=k1 --force")
        .await;
    cmd.assert_failed();
    assert_eq!(
        std::fs::read(&private).unwrap(),
        old_private,
        "old private key lost"
    );
    assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "foreign");
    assert!(
        std::fs::symlink_metadata(&public)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    // and a directory in the public slot is refused the same way
    std::fs::remove_file(&public).unwrap();
    std::fs::create_dir(&public).unwrap();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=k1 --force")
        .await
        .assert_failed();
    assert_eq!(std::fs::read(&private).unwrap(), old_private);
    // restoring the public file lets --force replace both together
    std::fs::remove_dir(&public).unwrap();
    std::fs::write(&public, &old_public).unwrap();
    rig.app
        .command("sp-jwt:keys --generate --algorithm=ES256 --kid=k1 --force")
        .await
        .assert_successful();
    assert_ne!(std::fs::read(&private).unwrap(), old_private);
    assert_ne!(std::fs::read(&public).unwrap(), old_public);
    assert_eq!(mode(&private), 0o600);
}
