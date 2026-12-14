---
title: Console Commands
description: Set up authentication and manage signing keys, JWKS, and retention from the host CLI.
---

# Console commands

Run these through the Laravel Rust application's console. For a Cargo-run host, a typical invocation is `cargo run -- sp-jwt:validate`. Install, jwks, keys, mcp, prune, prune-devices, setup and validate are also registered under their PHP names `sp-jwt-auth:<name>` (clap aliases, same flags, exit codes and output), so existing runbooks and cron entries keep working. `agent` and `boost` have no PHP alias (see [Differences from PHP](./differences-from-php)).

| Command | Purpose |
| --- | --- |
| `sp-jwt:setup [--keys] [--force] [--write-env] [--skip-migrations] [--skip-auth-guard]` | Lists required migrations and validates the setup. With `--keys`, generates a signing key pair. With `--write-env`, adds missing settings. |
| `sp-jwt:install [--keys] [--write-env]` | Runs the installation and validation flow. Run the host's `migrate` command to apply migrations. |
| `sp-jwt:validate [--json] [--fix]` | Checks configuration, storage, signing keys, and the enabled modules. Returns exit code 1 when validation finds errors. |
| `sp-jwt:keys` | Generates, rotates, retires, or revokes signing keys. Use `--generate`, `--rotate`, `--retire --kid`, or `--revoke --kid`. `.env` is only updated with `--write-env`; `--no-write-env` is accepted and wins. |
| `sp-jwt:jwks [--pretty] [--active-only]` | Prints the public key set when the `jwks` feature is built. |
| `sp-jwt:prune --dry-run` | Previews token retention cleanup. Use `--force` to apply it. |
| `sp-jwt:prune-devices` | Cleans up devices when the `devices` feature is built. |
| `sp-jwt:mcp --principal <id>` | Starts the read-only stdio MCP server for configuration, validation, and JWKS. |
| `sp-jwt:agent`, `sp-jwt:boost` | Installs agent guidance and can register the MCP server for the host. |

Keep private keys outside version control. Verify the public set and run validation after changing an active signing key. See [Configuration](./configuration) for the corresponding settings.
