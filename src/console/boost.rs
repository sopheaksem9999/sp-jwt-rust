//! `sp-jwt:boost`: registers the read-only MCP server in `<root>/.mcp.json`.
//!
//! The merge is read-modify-write: an unparseable or unexpectedly shaped file is refused and
//! left byte-identical, a symlinked file is refused, every other server and key is kept, an
//! entry that already matches is not rewritten, and the write is atomic (temp file + rename).
//! Known limit: the file is re-serialised, so its keys end up sorted alphabetically and its
//! formatting is normalised (pretty JSON, two spaces).

use std::path::Path;

use laravel::console::{Console, clap};
use laravel::container::Inject;
use serde_json::{Map, Value, json};

use super::mcp::valid_principal;
use super::validate::{BoundServices, ValidationContext, validation_report};
use super::{ProjectRoot, print_report};
use crate::config::AppEnv;
use crate::provider::SpJwtServices;

pub(crate) const DEFAULT_COMMAND: &str = "laravel";
pub(crate) const DEFAULT_PRINCIPAL: &str = "sp-jwt-agent";
const SERVER_NAME: &str = "sp-jwt";
const FILE_NAME: &str = ".mcp.json";

/// A launcher command: 1-128 characters, no whitespace or control character.
pub(crate) fn valid_command(command: &str) -> bool {
    valid_principal(command)
}

pub(crate) fn entry(command: &str, principal: &str) -> Value {
    json!({
        "type": "stdio",
        "command": command,
        "args": ["sp-jwt:mcp", "--principal", principal],
    })
}

/// What a merge did.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Merge {
    Created,
    Updated,
    Unchanged,
}

/// Why a merge was refused (fixed texts, no file content or path).
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MergeError {
    Unparseable,
    Symlink,
    Io,
}

impl MergeError {
    pub(crate) fn message(&self) -> &'static str {
        match self {
            Self::Unparseable => {
                ".mcp.json is not a JSON object with an object \"mcpServers\"; it was left untouched"
            }
            Self::Symlink => ".mcp.json is a symlink; it was left untouched",
            Self::Io => ".mcp.json could not be read or written",
        }
    }
}

/// Merges the `sp-jwt` entry into `<root>/.mcp.json`.
pub(crate) fn merge_mcp_json(
    root: &Path,
    command: &str,
    principal: &str,
) -> Result<Merge, MergeError> {
    let root = root.canonicalize().map_err(|_| MergeError::Io)?;
    let path = root.join(FILE_NAME);
    let wanted = entry(command, principal);
    let (mut document, existed, mode) = match std::fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_symlink() => return Err(MergeError::Symlink),
        Ok(meta) if meta.is_file() => {
            let bytes = std::fs::read(&path).map_err(|_| MergeError::Io)?;
            let value: Value =
                serde_json::from_slice(&bytes).map_err(|_| MergeError::Unparseable)?;
            let Value::Object(map) = value else {
                return Err(MergeError::Unparseable);
            };
            #[cfg(unix)]
            let mode = {
                use std::os::unix::fs::PermissionsExt;
                Some(meta.permissions().mode() & 0o777)
            };
            #[cfg(not(unix))]
            let mode = None;
            (map, true, mode)
        }
        Ok(_) => return Err(MergeError::Unparseable),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Map::new(), false, Some(0o644)),
        Err(_) => return Err(MergeError::Io),
    };
    let servers = document
        .entry("mcpServers")
        .or_insert_with(|| Value::Object(Map::new()));
    let Value::Object(servers) = servers else {
        return Err(MergeError::Unparseable);
    };
    if servers.get(SERVER_NAME) == Some(&wanted) {
        return Ok(Merge::Unchanged);
    }
    servers.insert(SERVER_NAME.to_owned(), wanted);
    let mut text =
        serde_json::to_string_pretty(&Value::Object(document)).map_err(|_| MergeError::Io)?;
    text.push('\n');
    super::fs::replace_file(&path, text.as_bytes(), mode).map_err(|e| match e {
        super::fs::FsError::Symlink => MergeError::Symlink,
        _ => MergeError::Io,
    })?;
    Ok(if existed {
        Merge::Updated
    } else {
        Merge::Created
    })
}

/// Validates `command` and `principal`, merges, and reports. Returns false on refusal.
pub(crate) fn run_merge(
    console: &mut Console,
    root: &ProjectRoot,
    command: &str,
    principal: &str,
) -> bool {
    if !valid_command(command) {
        console.error(
            "--command is not valid (1-128 characters, no whitespace or control characters).",
        );
        return false;
    }
    if !valid_principal(principal) {
        console.error("--principal is not a valid id (1-128 characters, no whitespace or control characters).");
        return false;
    }
    match merge_mcp_json(&root.0, command, principal) {
        Ok(Merge::Created) => console.info("Created .mcp.json with the sp-jwt server."),
        Ok(Merge::Updated) => console.info("Added the sp-jwt server to .mcp.json."),
        Ok(Merge::Unchanged) => console.info(".mcp.json already has the sp-jwt server."),
        Err(error) => {
            console.error(error.message());
            return false;
        }
    }
    true
}

pub(crate) fn validate_and_report(
    console: &mut Console,
    services: &SpJwtServices,
    env: &AppEnv,
    bound: &BoundServices,
) -> bool {
    let report = validation_report(&ValidationContext {
        cfg: &services.config,
        env,
        store_kind: services.config.store,
        bound,
    });
    print_report(console, &report, false);
    if !report.is_ok() {
        console.error(
            "The files were written, but the command exits 1 because validation reported errors.",
        );
    }
    report.is_ok()
}

/// Register the read-only MCP server in `.mcp.json`.
#[derive(clap::Parser)]
#[command(name = "sp-jwt:boost")]
pub(crate) struct Boost {
    /// The launcher the MCP client runs.
    #[arg(long, default_value = DEFAULT_COMMAND)]
    command: String,
    /// The principal the server runs as.
    #[arg(long, default_value = DEFAULT_PRINCIPAL)]
    principal: String,
}

#[laravel::console::command]
impl Boost {
    async fn handle(
        self,
        console: &mut Console,
        root: Inject<ProjectRoot>,
        services: Inject<SpJwtServices>,
        env: Inject<AppEnv>,
        bound: Inject<BoundServices>,
    ) -> laravel::Result<u8> {
        if !run_merge(console, &root, &self.command, &self.principal) {
            return Ok(1);
        }
        let ok = validate_and_report(console, &services, &env, &bound);
        Ok(u8::from(!ok))
    }
}
