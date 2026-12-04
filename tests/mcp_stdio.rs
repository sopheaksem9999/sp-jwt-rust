//! SPAPI-48 Task 9: the bounded stdio loop and the `sp-jwt:mcp` command's fail-closed start.
#![cfg(unix)]

mod console_common;

use std::io::Cursor;
use std::sync::Arc;

use console_common::Rig;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use sp_jwt_rust::console::mcp::{MAX_LINE_BYTES, McpServer, SafeConfigView, serve};
use sp_jwt_rust::console::validate::ValidationReport;
use sp_jwt_rust::testing::{TEST_HASH_KEY, test_config, test_keys};
use sp_jwt_rust::{ConfigSigningKeyRepository, SigningKeyRepository, SpAlgorithm};

const PRINCIPAL: &str = "principal-canary-77";

fn server() -> McpServer {
    let mut cfg = test_config(SpAlgorithm::Rs256);
    cfg.keys.items.clear();
    cfg.keys
        .items
        .insert("k1".into(), test_keys(SpAlgorithm::Rs256).item("active"));
    cfg.keys.active_kid = Some("k1".into());
    let keys: Arc<dyn SigningKeyRepository> =
        Arc::new(ConfigSigningKeyRepository::new(&cfg).expect("keys"));
    McpServer::new(
        keys,
        SafeConfigView::from_config(&cfg),
        Box::new(ValidationReport::default),
    )
}

async fn run(input: Vec<u8>) -> (String, String) {
    let mut out = Vec::new();
    let mut diag = Vec::new();
    serve(
        &server(),
        PRINCIPAL,
        Cursor::new(input),
        &mut out,
        &mut diag,
    )
    .await
    .expect("serve ends cleanly");
    (
        String::from_utf8(out).unwrap(),
        String::from_utf8(diag).unwrap(),
    )
}

fn lines(out: &str) -> Vec<Value> {
    out.lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|_| panic!("not JSON: {l}")))
        .collect()
}

#[tokio::test]
async fn stdio_processes_lines_ignores_malformed_json_with_a_stderr_note_and_ends_on_eof() {
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n",
        "this is not json\n",
        "\n",
        "[1,2,3]\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}", // no trailing newline, then EOF
    );
    let (out, diag) = run(input.as_bytes().to_vec()).await;
    let replies = lines(&out);
    // ping 1, parse error, batch/array -> invalid request, ping 2 (the notification is silent)
    assert_eq!(replies.len(), 4, "{out}");
    assert_eq!(replies[0]["id"], 1);
    assert_eq!(replies[1]["error"]["code"], -32700);
    assert_eq!(replies[1]["id"], Value::Null);
    assert_eq!(replies[2]["error"]["code"], -32600);
    assert_eq!(replies[3]["id"], 2);
    assert!(diag.contains("malformed"), "{diag}");
    assert!(
        !diag.contains("this is not json"),
        "the line text is not echoed"
    );
}

#[tokio::test]
async fn stdio_oversized_line_is_discarded_with_an_error_response_and_the_loop_continues() {
    let mut input = Vec::new();
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n");
    input.extend_from_slice(b"{\"pad\":\"");
    input.extend(std::iter::repeat_n(b'x', MAX_LINE_BYTES * 3));
    input.extend_from_slice(b"\"}\n");
    input.extend_from_slice(b"{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}\n");
    let (out, diag) = run(input).await;
    let replies = lines(&out);
    assert_eq!(replies.len(), 3, "{out}");
    assert_eq!(replies[0]["id"], 1);
    assert_eq!(replies[1]["error"]["code"], -32600);
    assert_eq!(replies[2]["id"], 3);
    assert!(diag.contains("too large"), "{diag}");
    // a line of exactly the limit is accepted
    assert_eq!(MAX_LINE_BYTES, 65_536);
    let mut exact = b"{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"ping\",\"x\":\"".to_vec();
    let tail = b"\"}";
    let pad = MAX_LINE_BYTES - exact.len() - tail.len();
    exact.extend(std::iter::repeat_n(b'y', pad));
    exact.extend_from_slice(tail);
    assert_eq!(exact.len(), MAX_LINE_BYTES);
    exact.push(b'\n');
    let (out, _) = run(exact).await;
    assert_eq!(lines(&out)[0]["id"], 9);
}

#[tokio::test]
async fn stdout_contains_only_json_rpc_messages_one_per_line() {
    let input = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"config"}})
            .to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"jwks"}}).to_string(),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"validate"}})
            .to_string(),
        "garbage".to_owned(),
        json!({"jsonrpc":"2.0","id":6,"method":"nope"}).to_string(),
    ]
    .join("\n");
    let (out, diag) = run(input.into_bytes()).await;
    assert!(out.ends_with('\n'));
    let replies = lines(&out);
    assert_eq!(replies.len(), 7);
    for reply in &replies {
        assert_eq!(reply["jsonrpc"], "2.0");
        assert!(reply.get("result").is_some() || reply.get("error").is_some());
    }
    // pretty-printed JSON inside a tool result must not introduce extra stdout lines
    assert_eq!(out.lines().count(), 7);
    assert!(!out.contains(TEST_HASH_KEY));
    // the principal is a diagnostic, never protocol output
    assert!(!out.contains(PRINCIPAL));
    assert!(diag.contains(PRINCIPAL), "{diag}");
}

#[tokio::test]
async fn principal_appears_in_stderr_diagnostics_only() {
    let (out, diag) = run(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n".to_vec()).await;
    assert!(!out.contains(PRINCIPAL));
    assert!(diag.contains(PRINCIPAL));
}

#[laravel::test]
async fn command_fails_closed_without_or_with_invalid_principal_before_reading_stdin() {
    // The test process's stdin is never read: a refused start returns at once.
    for command in [
        "sp-jwt:mcp",
        "sp-jwt:mcp --principal=",
        "sp-jwt:mcp --principal='a b'",
        "sp-jwt:mcp --principal=\"tab\tid\"",
    ] {
        let rig = Rig::fresh_with_resolver(
            "sp-jwt:mcp",
            &[
                ("SP_JWT_STORE", "memory"),
                ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
            ],
        );
        let cmd = rig.app.command(command).await;
        cmd.assert_failed();
        assert!(
            cmd.output().is_empty(),
            "stdout must stay empty on a refused start: {command}"
        );
        assert!(cmd.error_output().contains("principal"), "{command}");
    }
    let long = format!("sp-jwt:mcp --principal={}", "a".repeat(129));
    let rig = Rig::fresh_with_resolver(
        "sp-jwt:mcp",
        &[
            ("SP_JWT_STORE", "memory"),
            ("SP_JWT_ALLOW_MEMORY_STORE", "true"),
        ],
    );
    rig.app.command(&long).await.assert_failed();
}

#[tokio::test]
async fn diagnostics_echo_the_principal_escaped() {
    let mut out = Vec::new();
    let mut diag = Vec::new();
    serve(
        &server(),
        "evil\u{202e}id\nFAKE LINE",
        Cursor::new(Vec::new()),
        &mut out,
        &mut diag,
    )
    .await
    .unwrap();
    let diag = String::from_utf8(diag).unwrap();
    assert!(!diag.contains('\u{202e}'), "{diag:?}");
    assert_eq!(diag.lines().count(), 1, "one diagnostic line: {diag:?}");
}
