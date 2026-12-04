//! SPAPI-45 Task 8: the Phase 2 gate script and the environment the harness prints for it.

use std::process::Command;

use laravel::testing::prelude::*;
use sp_jwt_rust::testing::{ContractFlags, contract_app_for, seed_contract_user};

const ISSUER: &str = "http://127.0.0.1:18000";

fn all_flags_app() -> Application {
    contract_app_for(
        ContractFlags {
            mfa: true,
            first_factor_otp: true,
            sessions: true,
            account: true,
            api_keys: true,
            ..ContractFlags::default()
        },
        ISSUER,
        "body",
    )
}

#[laravel::test(app = all_flags_app)]
async fn print_env_lists_all_phase2_variables_and_no_real_secret_names(app: Application) {
    let env = seed_contract_user(&app).await;
    let lines = env.lines();
    let names: Vec<&str> = lines
        .iter()
        .filter_map(|l| l.split_once('=').map(|p| p.0))
        .collect();
    for expected in [
        "SP_CONTRACT_URL",
        "SP_CONTRACT_TOKEN",
        "SP_CONTRACT_ISSUER",
        "SP_CONTRACT_USER_EMAIL",
        "SP_CONTRACT_USER_PASSWORD",
        "SP_CONTRACT_MFA_EMAIL",
        "SP_CONTRACT_MFA_PASSWORD",
        "SP_CONTRACT_OTP_DESTINATION",
        "SP_CONTRACT_OTP_CODE",
        "SP_CONTRACT_API_KEY",
    ] {
        assert!(names.contains(&expected), "{expected}");
    }
    // only SP_CONTRACT_* names, never the package's own secret settings or any key material
    assert!(
        names.iter().all(|n| n.starts_with("SP_CONTRACT_")),
        "{names:?}"
    );
    let all = lines.join("\n");
    for forbidden in ["SP_JWT_", "PRIVATE KEY", "HASH_KEY", "hash_keys"] {
        assert!(!all.contains(forbidden), "{forbidden}");
    }
    // the key is a throwaway API key, shown once
    let key = lines
        .iter()
        .find(|l| l.starts_with("SP_CONTRACT_API_KEY="))
        .unwrap();
    assert!(key.starts_with("SP_CONTRACT_API_KEY=spak_live_"));
}

fn gate(args: &[&str]) -> (bool, String) {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/contract_gate.sh");
    let out = Command::new("bash")
        .arg(script)
        .args(args)
        .output()
        .expect("bash runs");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), text)
}

#[test]
fn gate_script_phase2_lists_the_expected_suites() {
    let (ok, text) = gate(&["--phase2", "--dry-run"]);
    assert!(ok, "{text}");
    for expected in [
        "test/core/auth.contract.test.ts",
        "test/verify/verify.contract.test.ts",
        "test/mfa/mfa.contract.test.ts",
        "test/otp/otp.contract.test.ts",
        "test/sessions",
        "test/account/account.contract.test.ts",
        "test/oauth/oauth.contract.test.ts",
        "dart run bin/smoke.dart",
        "dart analyze",
    ] {
        assert!(text.contains(expected), "missing {expected} in:\n{text}");
    }
    assert!(
        text.contains("testing,mfa,first-factor-otp,sessions,account,api-keys"),
        "{text}"
    );
    for flag in [
        "CONTRACT_MFA=1",
        "CONTRACT_OTP=1",
        "CONTRACT_SESSIONS=1",
        "CONTRACT_ACCOUNT=1",
        "CONTRACT_API_KEYS=1",
        "CONTRACT_OAUTH=1",
    ] {
        assert!(text.contains(flag), "{flag}");
    }
    assert!(text.contains("oauth-server"), "{text}");
    assert!(!text.contains("not wired"), "{text}");
}

#[test]
fn gate_script_suite_oauth_is_wired_and_not_part_of_phase1() {
    let (ok, text) = gate(&["--suite", "oauth", "--dry-run"]);
    assert!(ok, "{text}");
    assert!(text.contains("test/oauth/oauth.contract.test.ts"));
    assert!(!text.contains("test/mfa/"));
    let (ok, text) = gate(&["--dry-run"]);
    assert!(ok, "{text}");
    assert!(
        !text.contains("test/oauth/"),
        "phase 1 does not run the oauth suite"
    );
}

#[test]
fn gate_script_suite_account_is_wired_and_phase1_stays_the_default() {
    let (ok, text) = gate(&["--suite", "account", "--dry-run"]);
    assert!(ok, "{text}");
    assert!(text.contains("test/account/account.contract.test.ts"));
    assert!(!text.contains("test/mfa/"));
    let (ok, text) = gate(&["--dry-run"]);
    assert!(ok, "{text}");
    assert!(text.contains("test/core/auth.contract.test.ts"));
    assert!(
        !text.contains("test/account/"),
        "phase 1 does not run the account suite"
    );
    assert!(!text.contains("test/otp/"), "the otp suite is Phase 2");
    let (ok, text) = gate(&["--suite", "nope", "--dry-run"]);
    assert!(!ok);
    assert!(text.contains("unknown suite"));
}
