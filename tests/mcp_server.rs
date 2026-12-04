//! SPAPI-48 Task 9: the read-only MCP request handler.

use std::sync::Arc;

use serde_json::{Value, json};
use sp_jwt_rust::console::mcp::{McpServer, PROTOCOL_VERSIONS, SafeConfigView, valid_principal};
use sp_jwt_rust::console::validate::ValidationReport;
use sp_jwt_rust::testing::{TEST_HASH_KEY, test_config, test_keys};
use sp_jwt_rust::{
    ConfigIssue, ConfigSigningKeyRepository, Secret, SigningKeyRepository, SpAlgorithm,
    SpHashKeyItemConfig, SpJwtConfig,
};

fn config() -> SpJwtConfig {
    let mut c = test_config(SpAlgorithm::Rs256);
    c.keys.items.clear();
    c.keys.items.insert(
        "active-k".into(),
        test_keys(SpAlgorithm::Rs256).item("active"),
    );
    c.keys.items.insert(
        "previous-k".into(),
        test_keys(SpAlgorithm::Rs256).item("previous"),
    );
    c.keys.items.insert(
        "bad-k".into(),
        test_keys(SpAlgorithm::Rs256).item("compromised"),
    );
    c.keys.active_kid = Some("active-k".into());
    c.keys.previous_kids = vec!["previous-k".into()];
    c.keys.compromised_kids = vec!["bad-k".into()];
    c.issuer = Some("https://issuer.test".into());
    c.audience = Some("aud-test".into());
    c.hash_keys.items.insert(
        "default".into(),
        SpHashKeyItemConfig {
            state: "active".into(),
            key: Some(Secret::new(TEST_HASH_KEY)),
        },
    );
    c
}

fn server_with(cfg: &SpJwtConfig, report: ValidationReport) -> McpServer {
    let keys: Arc<dyn SigningKeyRepository> =
        Arc::new(ConfigSigningKeyRepository::new(cfg).expect("keys"));
    McpServer::new(
        keys,
        SafeConfigView::from_config(cfg),
        Box::new(move || report.clone()),
    )
}

fn server() -> McpServer {
    server_with(&config(), ValidationReport::default())
}

async fn call(server: &McpServer, message: Value) -> Value {
    server.handle(message).await.expect("a response")
}

fn tool_text(response: &Value) -> String {
    response["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn principal_rule_matches_sibling() {
    assert!(valid_principal("sp-jwt-agent"));
    assert!(valid_principal("user:42"));
    assert!(valid_principal("khmer-\u{1780}\u{17B6}"));
    assert!(valid_principal(&"a".repeat(128)));
    assert!(!valid_principal(""));
    assert!(!valid_principal(&"a".repeat(129)));
    assert!(!valid_principal("a b"));
    assert!(!valid_principal(" ab"));
    assert!(!valid_principal("a\tb"));
    assert!(!valid_principal("a\nb"));
    assert!(!valid_principal("a\0b"));
    assert!(!valid_principal("a\u{7f}b"));
    // format characters that can hide or reorder text, and an option-looking id
    for bad in [
        "a\u{200b}b",
        "a\u{200c}b",
        "a\u{200d}b",
        "a\u{200e}b",
        "a\u{200f}b",
        "a\u{202a}b",
        "a\u{202e}b",
        "a\u{2066}b",
        "a\u{2069}b",
        "a\u{feff}b",
        "-force",
        "--force",
        "-",
    ] {
        assert!(!valid_principal(bad), "{bad:?}");
    }
    assert!(valid_principal("a-b"));
}

#[tokio::test]
async fn initialize_returns_protocol_metadata_and_echoes_supported_version_else_newest() {
    let s = server();
    let r = call(
        &s,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
    )
    .await;
    assert_eq!(r["jsonrpc"], "2.0");
    assert_eq!(r["id"], 1);
    assert_eq!(r["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(r["result"]["serverInfo"]["name"], "sp-jwt");
    assert_eq!(
        r["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );
    assert_eq!(r["result"]["capabilities"]["tools"]["listChanged"], false);
    // an unknown or malformed version gets the newest supported one
    for params in [
        json!({"protocolVersion":"1999-01-01"}),
        json!({"protocolVersion": 7}),
        json!({}),
    ] {
        let r = call(
            &s,
            json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":params}),
        )
        .await;
        assert_eq!(r["result"]["protocolVersion"], PROTOCOL_VERSIONS[0]);
    }
    assert_eq!(PROTOCOL_VERSIONS, ["2024-11-05"]);
}

#[tokio::test]
async fn initialized_notification_returns_none_and_ping_is_acknowledged() {
    let s = server();
    assert!(
        s.handle(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))
            .await
            .is_none()
    );
    let r = call(&s, json!({"jsonrpc":"2.0","id":"p","method":"ping"})).await;
    assert_eq!(r["id"], "p");
    assert_eq!(r["result"], json!({}));
}

#[tokio::test]
async fn tools_list_has_exactly_validate_jwks_config_and_every_schema_forbids_additional_properties()
 {
    let r = call(
        &server(),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
    )
    .await;
    let tools = r["result"]["tools"].as_array().unwrap();
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(names, ["config", "jwks", "validate"]);
    for tool in tools {
        assert!(tool["description"].as_str().is_some_and(|d| !d.is_empty()));
        assert_eq!(tool["inputSchema"]["type"], "object");
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
}

#[tokio::test]
async fn validate_tool_reports_ok_and_error_and_is_error_flag_matches() {
    let ok = server_with(&config(), ValidationReport::default());
    let r = call(
        &ok,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false);
    let body: Value = serde_json::from_str(&tool_text(&r)).unwrap();
    assert_eq!(body["status"], "ok");

    let bad = ValidationReport {
        errors: vec![ConfigIssue::error("store", "broken")],
        warnings: vec![ConfigIssue::warning("issuer", "unset")],
    };
    let bad = server_with(&config(), bad);
    let r = call(
        &bad,
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate","arguments":{}}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], true);
    let body: Value = serde_json::from_str(&tool_text(&r)).unwrap();
    assert_eq!(body["status"], "error");
    assert_eq!(body["errors"][0]["key"], "store");
    // warnings alone do not set the flag
    let warn = ValidationReport {
        errors: vec![],
        warnings: vec![ConfigIssue::warning("issuer", "unset")],
    };
    let r = call(
        &server_with(&config(), warn),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"validate"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false);
}

#[tokio::test]
async fn jwks_tool_returns_public_keys_only_never_private_or_compromised() {
    let r = call(
        &server(),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"jwks"}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false);
    let text = tool_text(&r);
    let set: Value = serde_json::from_str(&text).unwrap();
    let kids: Vec<&str> = set["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kid"].as_str().unwrap())
        .collect();
    assert_eq!(kids, ["active-k", "previous-k"]);
    for key in set["keys"].as_array().unwrap() {
        for private in ["d", "p", "q", "dp", "dq", "qi"] {
            assert!(key.get(private).is_none(), "private member {private}");
        }
    }
    assert!(!text.contains("PRIVATE KEY"));
    assert!(!text.contains("bad-k"));
}

#[tokio::test]
async fn config_tool_never_exposes_secrets_even_when_hash_key_and_private_key_are_set() {
    let mut cfg = config();
    let pem = std::fs::read_to_string(test_keys(SpAlgorithm::Rs256).private_path).unwrap();
    let body_line = pem
        .lines()
        .find(|l| !l.starts_with("-----") && l.len() > 20)
        .unwrap()
        .to_owned();
    cfg.keys.items.get_mut("active-k").unwrap().private_key = Some(Secret::new(pem));
    let r = call(
        &server_with(&cfg, ValidationReport::default()),
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"config"}}),
    )
    .await;
    let everything = r.to_string();
    for secret in [
        TEST_HASH_KEY,
        body_line.as_str(),
        "PRIVATE KEY",
        "rsa_private",
    ] {
        assert!(!everything.contains(secret), "{secret}");
    }
    let view: Value = serde_json::from_str(&tool_text(&r)).unwrap();
    let mut names: Vec<&str> = view
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "access_ttl_minutes",
            "active_kid",
            "algorithm",
            "audience",
            "email_verification_enabled",
            "guard",
            "issuer",
            "jwks_enabled",
            "jwks_route",
            "mfa_enabled",
            "otp_enabled",
            "refresh_ttl_days",
        ]
    );
    assert_eq!(view["active_kid"], "active-k");
    assert_eq!(view["issuer"], "https://issuer.test");
    // the view struct has no Secret-typed field
    let source = include_str!("../src/console/mcp.rs");
    let start = source.find("pub struct SafeConfigView").expect("struct");
    let body = &source[start..source[start..].find("\n}\n").map(|i| start + i).unwrap()];
    assert!(!body.contains("Secret"), "{body}");
}

#[tokio::test]
async fn unknown_tool_unknown_method_missing_method_and_non_object_arguments_return_the_right_errors()
 {
    let s = server();
    let r = call(&s, json!({"jsonrpc":"2.0","id":1,"method":"nope"})).await;
    assert_eq!(r["error"]["code"], -32601);
    assert_eq!(r["id"], 1);
    let r = call(&s, json!({"jsonrpc":"2.0","id":2})).await;
    assert_eq!(r["error"]["code"], -32600);
    let r = call(&s, json!({"jsonrpc":"2.0","id":3,"method":7})).await;
    assert_eq!(r["error"]["code"], -32600);
    // bad params
    for params in [
        json!({}),
        json!({"name": 5}),
        json!({"name":"validate","arguments":[1]}),
        json!({"name":"validate","arguments":"x"}),
        json!("not-an-object"),
    ] {
        let r = call(
            &s,
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":params}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32602, "{params}");
    }
    // an unknown tool is invalid params, and its name is never echoed
    let r = call(
        &s,
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"delete_everything"}}),
    )
    .await;
    assert_eq!(r["error"]["code"], -32602);
    assert!(!r.to_string().contains("delete_everything"));
    // "arguments": null is the same as no arguments
    let r = call(
        &s,
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"ping_nothing_null","arguments":null}}),
    )
    .await;
    assert_eq!(r["error"]["code"], -32602);
    let r = call(
        &s,
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"config","arguments":null}}),
    )
    .await;
    assert_eq!(r["result"]["isError"], false);
}

#[tokio::test]
async fn tool_names_with_path_or_shell_text_are_unknown_tools() {
    let s = server();
    for name in [
        "../x",
        "validate; rm -rf /",
        "validate ",
        "VALIDATE",
        "/etc/passwd",
        "",
    ] {
        let r = call(
            &s,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32602, "{name:?}");
        assert!(!r.to_string().contains("rm -rf"), "{name:?}");
    }
}

#[tokio::test]
async fn no_tool_mutates_state() {
    let dir = tempfile::tempdir().unwrap();
    let canonical = dir.path().canonicalize().unwrap();
    std::fs::write(canonical.join("marker"), b"unchanged").unwrap();
    let key_paths = [
        test_keys(SpAlgorithm::Rs256).private_path,
        test_keys(SpAlgorithm::Rs256).public_path,
    ];
    let snapshot = || {
        let mut env: Vec<(String, String)> = std::env::vars().collect();
        env.sort();
        let files: Vec<Vec<u8>> = key_paths
            .iter()
            .map(|p| std::fs::read(p).unwrap())
            .collect();
        let mut entries: Vec<String> = std::fs::read_dir(&canonical)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();
        (env, files, entries)
    };
    let before = snapshot();
    let s = server();
    for name in ["validate", "jwks", "config", "nope"] {
        let _ = call(
            &s,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name}}),
        )
        .await;
    }
    assert!(before == snapshot());
}

#[tokio::test]
async fn tools_reject_any_argument_the_schema_does_not_declare() {
    let s = server();
    for name in ["validate", "jwks", "config"] {
        let r = call(
            &s,
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call",
                "params":{"name":name,"arguments":{"path":"/etc/passwd"}}}),
        )
        .await;
        assert_eq!(r["error"]["code"], -32602, "{name}");
        assert!(!r.to_string().contains("/etc/passwd"));
    }
}

#[tokio::test]
async fn a_message_without_an_id_is_a_notification_and_gets_no_reply_for_any_method() {
    let s = server();
    for message in [
        json!({"jsonrpc":"2.0","method":"tools/list"}),
        json!({"jsonrpc":"2.0","method":"ping"}),
        json!({"jsonrpc":"2.0","method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","method":"tools/call","params":{"name":"config"}}),
        json!({"jsonrpc":"2.0","method":"nope"}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ] {
        assert!(s.handle(message.clone()).await.is_none(), "{message}");
    }
    // an explicit null id is still a request
    assert!(
        s.handle(json!({"jsonrpc":"2.0","id":null,"method":"ping"}))
            .await
            .is_some()
    );
    // a missing method is an invalid request, answered with a null id
    let r = call(&s, json!({"jsonrpc":"2.0"})).await;
    assert_eq!(r["error"]["code"], -32600);
    assert_eq!(r["id"], Value::Null);
}

#[tokio::test]
async fn a_batch_array_gets_one_invalid_request_reply() {
    let r = call(&server(), json!([{"jsonrpc":"2.0","id":1,"method":"ping"}])).await;
    assert_eq!(r["error"]["code"], -32600);
    assert_eq!(r["id"], Value::Null);
}
