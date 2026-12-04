//! SPAPI-48 Task 10: `sp-jwt:boost` and `sp-jwt:agent`.
#![cfg(unix)]

mod console_common;

use console_common::Rig;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::testing::TEST_HASH_KEY;

const PRIVATE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_private.pem"
);
const PUBLIC: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/keys/rsa_public.pem"
);

fn rig(command: &str) -> Rig {
    Rig::fresh_with_resolver(
        command,
        &[
            ("SP_JWT_STORE", "memory"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
            ("SP_JWT_REFRESH_HASH_KEY", TEST_HASH_KEY),
            ("SP_JWT_ACTIVE_KID", "test-key"),
            ("SP_JWT_PRIVATE_KEY_PATH", PRIVATE),
            ("SP_JWT_PUBLIC_KEY_PATH", PUBLIC),
            ("SP_JWT_ISSUER", "https://issuer.test"),
        ],
    )
}

fn all_output(cmd: &laravel::testing::TestCommandResult) -> String {
    format!("{}\n{}", cmd.output(), cmd.error_output())
}

fn mcp_json(rig: &Rig) -> Value {
    serde_json::from_str(&rig.read(".mcp.json")).expect("valid .mcp.json")
}

fn expected_entry(command: &str, principal: &str) -> Value {
    json!({"type":"stdio","command":command,"args":["sp-jwt:mcp","--principal",principal]})
}

#[laravel::test]
async fn boost_creates_mcp_json_with_the_sp_jwt_entry_and_runs_validate() {
    let rig = rig("sp-jwt:boost");
    let cmd = rig.app.command("sp-jwt:boost").await;
    cmd.assert_successful();
    assert_eq!(
        mcp_json(&rig)["mcpServers"]["sp-jwt"],
        expected_entry("laravel", "sp-jwt-agent")
    );
    assert!(all_output(&cmd).contains("Validating"), "validate must run");
    let rig2 = self::rig("sp-jwt:boost");
    rig2.app
        .command("sp-jwt:boost --command=mybin --principal=ops-bot")
        .await
        .assert_successful();
    assert_eq!(
        mcp_json(&rig2)["mcpServers"]["sp-jwt"],
        expected_entry("mybin", "ops-bot")
    );
}

#[laravel::test]
async fn boost_preserves_other_servers_and_unknown_keys_and_is_idempotent() {
    let rig = rig("sp-jwt:boost");
    std::fs::write(
        rig.path(".mcp.json"),
        r#"{"extra":{"keep":[1,2]},"mcpServers":{"other":{"command":"x","args":["a"]}}}"#,
    )
    .unwrap();
    rig.app.command("sp-jwt:boost").await.assert_successful();
    let first = rig.read(".mcp.json");
    let doc = mcp_json(&rig);
    assert_eq!(doc["extra"], json!({"keep":[1,2]}));
    assert_eq!(
        doc["mcpServers"]["other"],
        json!({"command":"x","args":["a"]})
    );
    assert_eq!(
        doc["mcpServers"]["sp-jwt"],
        expected_entry("laravel", "sp-jwt-agent")
    );
    // second run: byte-identical
    let again = self::rig("sp-jwt:boost");
    std::fs::write(again.path(".mcp.json"), &first).unwrap();
    let second = again.app.command("sp-jwt:boost").await;
    second.assert_successful();
    assert_eq!(again.read(".mcp.json"), first);
    assert!(
        all_output(&second).contains("already has"),
        "an unchanged entry is reported, not rewritten"
    );
    // a different principal updates only our entry
    again
        .app
        .command("sp-jwt:boost --principal=other-id")
        .await
        .assert_successful();
    let doc = mcp_json(&again);
    assert_eq!(
        doc["mcpServers"]["other"],
        json!({"command":"x","args":["a"]})
    );
    assert_eq!(
        doc["mcpServers"]["sp-jwt"],
        expected_entry("laravel", "other-id")
    );
}

#[laravel::test]
async fn boost_refuses_unparseable_mcp_json_and_leaves_the_file_byte_identical() {
    for content in [
        "{ not json",
        "[1,2]",
        "\"text\"",
        "",
        r#"{"mcpServers":[1]}"#,
        r#"{"mcpServers":"x"}"#,
    ] {
        let rig = rig("sp-jwt:boost");
        std::fs::write(rig.path(".mcp.json"), content).unwrap();
        rig.app.command("sp-jwt:boost").await.assert_failed();
        assert_eq!(rig.read(".mcp.json"), content, "{content:?}");
    }
}

#[laravel::test]
async fn boost_refuses_symlinked_mcp_json_and_invalid_principal_or_command_with_whitespace() {
    let rig = rig("sp-jwt:boost");
    let target = rig.path("elsewhere.json");
    std::fs::write(&target, "{}").unwrap();
    std::os::unix::fs::symlink(&target, rig.path(".mcp.json")).unwrap();
    rig.app.command("sp-jwt:boost").await.assert_failed();
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "{}");
    assert!(
        std::fs::symlink_metadata(rig.path(".mcp.json"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    for args in [
        "--principal=",
        "--principal=--force",
        "--principal=-x",
        "--command=-x",
        "--principal='a b'",
        "--command=",
        "--command='my bin'",
        "--command='x;y z'",
    ] {
        let rig = self::rig("sp-jwt:boost");
        rig.app
            .command(&format!("sp-jwt:boost {args}"))
            .await
            .assert_failed();
        assert!(!rig.path(".mcp.json").exists(), "{args}");
    }
    let rig = self::rig("sp-jwt:boost");
    rig.app
        .command(&format!("sp-jwt:boost --principal={}", "a".repeat(129)))
        .await
        .assert_failed();
    assert!(!rig.path(".mcp.json").exists());
}

#[laravel::test]
async fn boost_entry_contains_no_env_values_or_secrets() {
    let rig = rig("sp-jwt:boost");
    let cmd = rig.app.command("sp-jwt:boost").await;
    cmd.assert_successful();
    let written = rig.read(".mcp.json");
    for secret in [
        TEST_HASH_KEY,
        PRIVATE,
        PUBLIC,
        "https://issuer.test",
        "test-key",
    ] {
        assert!(!written.contains(secret), "{secret}");
        assert!(!all_output(&cmd).contains(secret), "{secret}");
    }
}

#[laravel::test]
async fn agent_writes_skill_and_rules_create_only_and_force_overwrites() {
    let rig = rig("sp-jwt:agent");
    rig.app.command("sp-jwt:agent").await.assert_successful();
    let skill = rig.read(".agents/skills/sp-jwt/SKILL.md");
    let rules = rig.read(".agents/rules/sp-jwt.md");
    assert!(skill.contains("sp-jwt:validate") && rules.contains("sp-jwt:"));
    assert_eq!(
        mcp_json(&rig)["mcpServers"]["sp-jwt"],
        expected_entry("laravel", "sp-jwt-agent")
    );
    // customised files survive a plain re-run
    std::fs::write(rig.path(".agents/skills/sp-jwt/SKILL.md"), "mine").unwrap();
    std::fs::write(rig.path(".agents/rules/sp-jwt.md"), "mine too").unwrap();
    rig.app.command("sp-jwt:agent").await.assert_successful();
    assert_eq!(rig.read(".agents/skills/sp-jwt/SKILL.md"), "mine");
    assert_eq!(rig.read(".agents/rules/sp-jwt.md"), "mine too");
    rig.app
        .command("sp-jwt:agent --force")
        .await
        .assert_successful();
    assert_eq!(rig.read(".agents/skills/sp-jwt/SKILL.md"), skill);
    assert_eq!(rig.read(".agents/rules/sp-jwt.md"), rules);
}

#[laravel::test]
async fn agent_flags_install_only_the_requested_parts() {
    let rig = rig("sp-jwt:agent");
    rig.app
        .command("sp-jwt:agent --skill")
        .await
        .assert_successful();
    assert!(rig.path(".agents/skills/sp-jwt/SKILL.md").exists());
    assert!(!rig.path(".agents/rules/sp-jwt.md").exists());
    assert!(!rig.path(".mcp.json").exists());
    let rig = self::rig("sp-jwt:agent");
    rig.app
        .command("sp-jwt:agent --rules")
        .await
        .assert_successful();
    assert!(rig.path(".agents/rules/sp-jwt.md").exists());
    assert!(!rig.path(".agents/skills").exists());
    assert!(!rig.path(".mcp.json").exists());
    let rig = self::rig("sp-jwt:agent");
    rig.app
        .command("sp-jwt:agent --mcp")
        .await
        .assert_successful();
    assert!(rig.path(".mcp.json").exists());
    assert!(!rig.path(".agents").exists());
    let rig = self::rig("sp-jwt:agent");
    rig.app
        .command("sp-jwt:agent --all")
        .await
        .assert_successful();
    assert!(rig.path(".agents/rules/sp-jwt.md").exists() && rig.path(".mcp.json").exists());
}

#[laravel::test]
async fn agent_never_writes_outside_the_project_root() {
    let rig = rig("sp-jwt:agent");
    let outside = tempfile::tempdir().unwrap();
    let outside_path = outside.path().canonicalize().unwrap();
    // a symlinked .agents directory is refused and nothing lands in its target
    std::os::unix::fs::symlink(&outside_path, rig.path(".agents")).unwrap();
    rig.app
        .command("sp-jwt:agent --skill")
        .await
        .assert_failed();
    rig.app
        .command("sp-jwt:agent --rules")
        .await
        .assert_failed();
    assert_eq!(std::fs::read_dir(&outside_path).unwrap().count(), 0);
    // a symlinked skill directory deeper down too
    let rig = self::rig("sp-jwt:agent");
    std::fs::create_dir_all(rig.path(".agents/skills")).unwrap();
    std::os::unix::fs::symlink(&outside_path, rig.path(".agents/skills/sp-jwt")).unwrap();
    rig.app
        .command("sp-jwt:agent --skill")
        .await
        .assert_failed();
    assert_eq!(std::fs::read_dir(&outside_path).unwrap().count(), 0);
    // the command takes no path option at all
    let rig = self::rig("sp-jwt:agent");
    rig.app
        .command("sp-jwt:agent --path=../x")
        .await
        .assert_failed();
}

#[test]
fn embedded_templates_mention_the_sp_jwt_prefix_and_never_the_php_artisan_commands() {
    for (name, text) in [
        ("SKILL", include_str!("../resources/agent/SKILL.md")),
        ("rules", include_str!("../resources/agent/rules.md")),
    ] {
        assert!(text.contains("sp-jwt:"), "{name}");
        assert!(text.contains("sp-jwt:validate"), "{name}");
        for banned in ["php artisan", "sp-jwt-auth:", "artisan"] {
            assert!(!text.contains(banned), "{name} mentions {banned}");
        }
        assert!(!text.contains(TEST_HASH_KEY));
    }
}

#[laravel::test]
async fn boost_and_agent_exit_1_after_writing_when_validation_reports_errors_and_say_so() {
    // no signing key configured: the merge succeeds, validation fails
    for command in ["sp-jwt:boost", "sp-jwt:agent --mcp"] {
        let rig = Rig::fresh_with_resolver(
            command.split(' ').next().unwrap(),
            &[
                ("SP_JWT_STORE", "memory"),
                ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
            ],
        );
        let cmd = rig.app.command(command).await;
        cmd.assert_failed();
        assert!(
            rig.path(".mcp.json").exists(),
            "{command}: the merge still happened"
        );
        assert!(
            cmd.error_output().contains("files were written"),
            "{command}: {}",
            cmd.error_output()
        );
    }
}
