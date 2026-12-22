---
title: Differences from PHP
description: What changes when an application moves from SP JWT Auth for PHP to Laravel Rust.
---

# Differences from PHP

The Rust crate follows the PHP package's wire contract for shared flows. When migrating an app, verify the routes and modules you use against your existing JavaScript, Dart, or Flutter clients.

| Area | Laravel Rust wiring |
| --- | --- |
| Registration | Add `SpJwtRustServiceProvider` with the application's provider builder. |
| Auth guard | Attach `Authenticate::via::<JwtGuard>()` and extract `Authenticated<JwtPrincipal>` in the route handler. |
| Settings | Use environment variables and the Rust configuration types. |
| Console | Run `sp-jwt:*` commands through the Rust application. |
| User lookup | Implement the Rust `SubjectResolver` contract for refresh and other enabled flows that resolve accounts. |
| Optional modules | Build the corresponding Cargo feature and enable its runtime configuration. |
| JWKS | Rust supplies a cache lifetime through `SP_JWT_JWKS_CACHE_SECONDS`. Check verifier caching when rotating keys. |
| PostgreSQL PHP schemas | SQL stores introspect `information_schema.columns` once per store on PostgreSQL and cast parameters (`$n::uuid`, `$n::json`, `$n::jsonb`) to match PHP-created `uuid` user/device IDs and `json` columns. Integer (`bigint`) `user_id` columns are not supported and are reported by `sp-jwt:validate` and `boot()`. |

### Console parity

Aliases: `sp-jwt-auth:<name>` works for install, jwks, keys, mcp, prune, prune-devices, setup and validate (clap `visible_alias`; `laravel-rust` 0.3 resolves aliases and lists them in `list`). Laravel Boost is PHP-only: `sp-jwt:agent` and `sp-jwt:boost` are kept as they are, without PHP alias parity (`agent-init`, `sp-jwt-auth:agent`, `sp-jwt-auth:boost` do not exist).

| Command | PHP flags | Rust difference |
| --- | --- | --- |
| `validate` | `--fix`, `--json` | `--fix` is accepted and a no-op (nothing to publish, no `config/auth.php`); it only prints a note. |
| `keys` | `--generate --rotate --retire --revoke --force --kid --compromised --algorithm=RS256 --path=storage --pem --write-env --no-write-env` | PHP updates `.env` by default; Rust only with `--write-env` (`--no-write-env` is accepted and wins). `--algorithm` defaults to the configured one. Extra: `--print-private-key`. Without an action flag Rust exits 1. |
| `install` | `--keys` | Publishes nothing; lists the embedded migrations. Extra: `--algorithm --path --force --write-env`. |
| `setup` | `--keys --force --skip-migrations --skip-auth-guard` | `--skip-migrations` hides the migration list, `--skip-auth-guard` skips the guard check; nothing is published or patched. Extra: `--algorithm --path --write-env`. |
| `prune` | `--expired-days=30 --revoked-days=30 --chunk=1000 --dry-run` | Refuses without `--dry-run` or `--force`; bounded values (exit 1). Extra: `--oauth`. |
| `prune-devices` | `--inactive-days --chunk=1000 --dry-run` | Same `--force` rule and bounds. |
| `jwks` | `--output --pretty --active-only` | Same. |
| `mcp` | none | Requires `--principal <id>` (fails closed). |

Review your schema before pointing both implementations at the same database. The Rust token store uses UTC timestamps, and the Rust device tables use UUID keys. Run [validation](./console-commands) in the target app before switching traffic.

For Laravel PHP, see the [PHP guide](/getting-started/overview).

## Rust-only options

- **`SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES` (Rust only, off by default).** For RFC 7591 clients registered without a scope on a server with no scope list, requested scopes are ignored on authorize and refresh (RFC 6749 §3.3) instead of refused (SPAPI-179).
