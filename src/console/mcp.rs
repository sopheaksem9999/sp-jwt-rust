//! `sp-jwt:mcp`: a read-only stdio MCP server (PHP `McpServer` and `McpCommand`).
//!
//! One JSON-RPC message per line on stdin, one response per line on stdout; stdout carries
//! protocol messages only and diagnostics go to stderr. The tools are exactly `validate`,
//! `jwks` and `config`: none takes an argument, a path or a name, and none changes anything.
//! A console process has no request, so who it runs as is stated once by the operator
//! (`--principal <id>`, required and validated); the id appears in diagnostics only.

use std::io::{BufRead, Read, Write};
use std::sync::Arc;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use serde::Serialize;
use serde_json::{Map, Value, json};

use super::validate::{BoundServices, ValidationContext, ValidationReport, validation_report};
use crate::config::{AppEnv, SpJwtConfig};
use crate::provider::SpJwtServices;
use crate::signing::{JwksFormatter, SigningKeyRepository};

/// The protocol versions this server speaks, newest last.
pub const PROTOCOL_VERSIONS: &[&str] = &["2024-11-05"];
/// Longest line (message) the stdio server reads.
pub const MAX_LINE_BYTES: usize = 65_536;

const METHOD_NOT_FOUND: i64 = -32601;
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const INVALID_PARAMS: i64 = -32602;

/// Characters that are not control characters but can hide or reorder text in a log line:
/// zero-width and directional marks (U+200B-U+200F), embeddings and overrides
/// (U+202A-U+202E), isolates (U+2066-U+2069) and the byte order mark (U+FEFF).
fn is_invisible_format(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// A principal id the operator may state: 1-128 characters, none whitespace, control or
/// invisible format characters, and not starting with `-` (it would read as an option when
/// the id is passed on a command line). It is not trimmed: `" id"` is refused rather than
/// silently corrected.
pub fn valid_principal(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && id.chars().count() <= 128
        && id
            .chars()
            .all(|c| !c.is_whitespace() && !c.is_control() && !is_invisible_format(c))
}

/// The settings the `config` tool shows. Built field by field from [`SpJwtConfig`]; every
/// field is a plain value and none is a secret (no hash key, key material, key path or code).
#[derive(Debug, Clone, Serialize)]
pub struct SafeConfigView {
    pub guard: String,
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub algorithm: String,
    pub access_ttl_minutes: i64,
    pub refresh_ttl_days: i64,
    pub active_kid: Option<String>,
    pub jwks_enabled: bool,
    pub jwks_route: String,
    pub mfa_enabled: bool,
    pub otp_enabled: bool,
    pub email_verification_enabled: bool,
}

impl SafeConfigView {
    pub fn from_config(cfg: &SpJwtConfig) -> Self {
        Self {
            guard: cfg.guard.clone(),
            issuer: cfg.issuer.clone(),
            audience: cfg.audience.clone(),
            algorithm: cfg.algorithm.clone(),
            access_ttl_minutes: cfg.access_ttl_minutes,
            refresh_ttl_days: cfg.refresh_ttl_days,
            active_kid: cfg.keys.active_kid.clone(),
            jwks_enabled: cfg.keys.jwks_enabled,
            jwks_route: cfg.keys.jwks_route.clone(),
            mfa_enabled: cfg.mfa.enabled,
            otp_enabled: cfg.mfa.otp.enabled,
            email_verification_enabled: cfg.email_verification.enabled,
        }
    }
}

type ValidateFn = Box<dyn Fn() -> ValidationReport + Send + Sync>;

/// Answers MCP requests from a key repository, a config view and a validation callback.
pub struct McpServer {
    keys: Arc<dyn SigningKeyRepository>,
    config: SafeConfigView,
    validate: ValidateFn,
}

impl std::fmt::Debug for McpServer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpServer").finish_non_exhaustive()
    }
}

fn response(id: &Value, result: Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "result": result })
}

fn error_response(id: &Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

fn tool_result(id: &Value, text: String, is_error: bool) -> Value {
    response(
        id,
        json!({ "content": [{ "type": "text", "text": text }], "isError": is_error }),
    )
}

fn pretty(value: &Value) -> String {
    serde_json::to_string_pretty(value).unwrap_or_else(|_| "{}".to_owned())
}

fn no_arguments_schema() -> Value {
    json!({ "type": "object", "properties": {}, "additionalProperties": false })
}

fn tools() -> Value {
    json!([
        {
            "name": "validate",
            "description": "Validate the sp-jwt-rust setup. Returns {\"status\":\"ok\"|\"error\",\"errors\":[...],\"warnings\":[...]}.",
            "inputSchema": no_arguments_schema(),
        },
        {
            "name": "jwks",
            "description": "Return the public JWKS document for token verification.",
            "inputSchema": no_arguments_schema(),
        },
        {
            "name": "config",
            "description": "Return safe (non-secret) sp-jwt-rust configuration values.",
            "inputSchema": no_arguments_schema(),
        },
    ])
}

impl McpServer {
    pub fn new(
        keys: Arc<dyn SigningKeyRepository>,
        config: SafeConfigView,
        validate: ValidateFn,
    ) -> Self {
        Self {
            keys,
            config,
            validate,
        }
    }

    /// The server over the application's services: validation runs on a snapshot of the
    /// configuration, the environment and the bound services taken now.
    pub fn from_services(
        services: &SpJwtServices,
        keys: Arc<dyn SigningKeyRepository>,
        env: AppEnv,
        bound: BoundServices,
    ) -> Self {
        let cfg = services.config.clone();
        let config = SafeConfigView::from_config(&cfg);
        Self::new(
            keys,
            config,
            Box::new(move || {
                validation_report(&ValidationContext {
                    cfg: &cfg,
                    env: &env,
                    store_kind: cfg.store,
                    bound: &bound,
                })
            }),
        )
    }

    /// Handles one JSON-RPC message. `None` for notifications (no response is sent).
    pub async fn handle(&self, message: Value) -> Option<Value> {
        let Some(object) = message.as_object() else {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "Invalid request: expected an object.",
            ));
        };
        let has_id = object.contains_key("id");
        let id = object.get("id").cloned().unwrap_or(Value::Null);
        if !matches!(id, Value::Null | Value::String(_) | Value::Number(_)) {
            return Some(error_response(
                &Value::Null,
                INVALID_REQUEST,
                "Invalid request: id must be a string, number or null.",
            ));
        }
        let Some(method) = object.get("method").and_then(Value::as_str) else {
            return Some(error_response(
                &id,
                INVALID_REQUEST,
                "Invalid request: missing method.",
            ));
        };
        // A message without an id is a notification: it is never answered.
        if !has_id || method.starts_with("notifications/") {
            return None;
        }
        Some(match method {
            "initialize" => self.initialize(&id, object.get("params")),
            "ping" => response(&id, json!({})),
            "tools/list" => response(&id, json!({ "tools": tools() })),
            "tools/call" => self.call_tool(&id, object.get("params")),
            _ => error_response(&id, METHOD_NOT_FOUND, "Method not found."),
        })
    }

    fn initialize(&self, id: &Value, params: Option<&Value>) -> Value {
        let requested = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str);
        let version = requested
            .and_then(|v| PROTOCOL_VERSIONS.iter().find(|supported| **supported == v))
            .or(PROTOCOL_VERSIONS.last())
            .copied()
            .unwrap_or("2024-11-05");
        response(
            id,
            json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "sp-jwt", "version": env!("CARGO_PKG_VERSION") },
            }),
        )
    }

    fn call_tool(&self, id: &Value, params: Option<&Value>) -> Value {
        let Some(params) = params.and_then(Value::as_object) else {
            return error_response(id, INVALID_PARAMS, "Invalid params: expected an object.");
        };
        let Some(name) = params.get("name").and_then(Value::as_str) else {
            return error_response(id, INVALID_PARAMS, "Invalid params: missing tool name.");
        };
        let empty = Map::new();
        let arguments = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(Value::Object(map)) => map,
            Some(_) => {
                return error_response(
                    id,
                    INVALID_PARAMS,
                    "Invalid params: arguments must be an object.",
                );
            }
        };
        match name {
            "validate" | "jwks" | "config" if !arguments.is_empty() => error_response(
                id,
                INVALID_PARAMS,
                "Invalid params: this tool takes no arguments.",
            ),
            "validate" => {
                let report = (self.validate)();
                tool_result(id, pretty(&report.to_json()), !report.is_ok())
            }
            "jwks" => match self
                .keys
                .public_keys(false)
                .and_then(|keys| JwksFormatter::format(&keys))
            {
                Ok(set) => tool_result(id, pretty(&set), false),
                Err(_) => tool_result(id, "The key set is unavailable.".to_owned(), true),
            },
            "config" => match serde_json::to_value(&self.config) {
                Ok(view) => tool_result(id, pretty(&view), false),
                Err(_) => tool_result(id, "The configuration is unavailable.".to_owned(), true),
            },
            // The name is never echoed: it is attacker-controlled text.
            _ => error_response(id, INVALID_PARAMS, "Invalid params: unknown tool."),
        }
    }
}

enum Line {
    Text(Vec<u8>),
    TooLong,
}

/// Reads one line without ever holding more than `max` bytes; the rest of an oversized line is
/// discarded in bounded chunks.
fn read_line<R: BufRead>(reader: &mut R, max: usize) -> std::io::Result<Option<Line>> {
    let mut buf = Vec::new();
    let read = reader
        .by_ref()
        .take(max as u64 + 1)
        .read_until(b'\n', &mut buf)?;
    if read == 0 {
        return Ok(None);
    }
    let content = buf.strip_suffix(b"\n").unwrap_or(&buf);
    if content.len() <= max {
        return Ok(Some(Line::Text(buf)));
    }
    if !buf.ends_with(b"\n") {
        loop {
            let mut sink = Vec::new();
            let n = reader.by_ref().take(8192).read_until(b'\n', &mut sink)?;
            if n == 0 || sink.ends_with(b"\n") {
                break;
            }
        }
    }
    Ok(Some(Line::TooLong))
}

fn note<D: Write>(diagnostics: &mut D, text: &str) {
    // A broken stderr must not stop the server.
    let _ = writeln!(diagnostics, "sp-jwt:mcp: {text}");
    let _ = diagnostics.flush();
}

/// Serves `reader` to `writer` until the input closes. The (blocking) reads happen on their own
/// thread, so waiting for the next line never stalls an async worker. `principal` and the
/// notes about ignored input go to `diagnostics` only.
pub async fn serve<R, W, D>(
    server: &McpServer,
    principal: &str,
    reader: R,
    mut writer: W,
    mut diagnostics: D,
) -> std::io::Result<()>
where
    R: BufRead + Send + 'static,
    W: Write,
    D: Write,
{
    note(
        &mut diagnostics,
        &format!(
            "serving read-only tools as principal {}",
            principal.escape_debug()
        ),
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel::<std::io::Result<Line>>(1);
    std::thread::spawn(move || {
        let mut reader = reader;
        loop {
            let item = match read_line(&mut reader, MAX_LINE_BYTES) {
                Ok(Some(line)) => Ok(line),
                Ok(None) => break,
                Err(error) => Err(error),
            };
            let failed = item.is_err();
            if tx.blocking_send(item).is_err() || failed {
                break;
            }
        }
    });
    while let Some(line) = rx.recv().await {
        let reply = match line? {
            Line::TooLong => {
                note(
                    &mut diagnostics,
                    &format!(
                        "discarded a message that was too large (limit {MAX_LINE_BYTES} bytes)"
                    ),
                );
                Some(error_response(
                    &Value::Null,
                    INVALID_REQUEST,
                    "Request too large",
                ))
            }
            Line::Text(bytes) => {
                let trimmed = bytes.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_slice::<Value>(trimmed) {
                    // A non-object (a batch array, a scalar) is answered -32600 by `handle`.
                    Ok(message) => server.handle(message).await,
                    Err(_) => {
                        note(&mut diagnostics, "ignored a malformed message");
                        Some(error_response(&Value::Null, PARSE_ERROR, "Parse error"))
                    }
                }
            }
        };
        if let Some(reply) = reply {
            let text = serde_json::to_string(&reply).unwrap_or_else(|_| {
                "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}"
                    .to_owned()
            });
            writeln!(writer, "{text}")?;
            writer.flush()?;
        }
    }
    Ok(())
}

/// Run the read-only MCP stdio server.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:mcp", visible_alias = "sp-jwt-auth:mcp")]
pub(crate) struct Mcp {
    /// Who the server runs as (required): 1-128 characters, no whitespace or control character.
    #[arg(long)]
    principal: Option<String>,
}

#[laravel::console::command]
impl Mcp {
    async fn handle(
        self,
        console: &mut Console,
        services: Inject<SpJwtServices>,
        keys: Inject<dyn SigningKeyRepository>,
        env: Inject<AppEnv>,
        bound: Inject<BoundServices>,
    ) -> laravel::Result<u8> {
        // Both refusals happen before stdin is touched, and name the option only.
        let Some(principal) = self.principal.as_deref() else {
            console.error(
                "Refusing to start: --principal <id> is required. The MCP server never runs as an ambient identity.",
            );
            return Ok(1);
        };
        if !valid_principal(principal) {
            console.error(
                "Refusing to start: --principal is not a valid id (1-128 characters, no whitespace or control characters).",
            );
            return Ok(1);
        }
        let server =
            McpServer::from_services(&services, keys.into(), (*env).clone(), (*bound).clone());
        // Not the `lock()` guards: they are not `Send`, and the command future must be.
        let stdin = std::io::BufReader::new(std::io::stdin());
        match serve(
            &server,
            principal,
            stdin,
            std::io::stdout(),
            std::io::stderr(),
        )
        .await
        {
            Ok(()) => Ok(0),
            Err(error) => {
                console.error(format!("MCP stdio stopped: {}", error.kind()));
                Ok(1)
            }
        }
    }
}
