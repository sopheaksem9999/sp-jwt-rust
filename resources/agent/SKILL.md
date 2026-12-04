---
name: sp-jwt
description: Work with the sp-jwt-rust authentication package: JWT access tokens, rotating refresh tokens, signing keys, JWKS and its `sp-jwt:` console commands. Use when setting up, validating, rotating keys or pruning tokens.
---

# sp-jwt-rust

The package registers `SpJwtRustServiceProvider`. Configuration comes from `SP_JWT_*` environment variables; this skill never needs their values and you must never print, log or commit them.

## Commands

Run them through the application binary, for example `laravel sp-jwt:validate`.

- `sp-jwt:validate [--json]` checks the keys, hash keys, store and settings. Run it first and after every change. Messages name settings only.
- `sp-jwt:install [--keys] [--write-env]` lists the package migrations and can generate a first key pair.
- `sp-jwt:setup [--keys] [--write-env]` installs, checks the refresh hash key and the request guard, then validates.
- `sp-jwt:keys --generate | --rotate | --retire --kid <id> | --revoke --kid <id>` manages signing keys. Key files are created `0600` and are never printed. `--write-env` only adds missing lines to `.env`.
- `sp-jwt:jwks [--pretty]` prints the public key set.
- `sp-jwt:prune --dry-run | --force` and `sp-jwt:prune-devices --dry-run | --force` delete expired token records in bounded batches. Start with `--dry-run`.
- `sp-jwt:mcp --principal <id>` is the read-only MCP server (tools `validate`, `jwks`, `config`). `sp-jwt:boost` registers it in `.mcp.json`.

## Request guard

Protect routes with `route.middleware(Authenticate::via::<sp_jwt_rust::JwtGuard>())`. A route without it does not authenticate.

## Rules

- Never read or print `.env*`, private keys, refresh tokens or hash keys.
- Fix every `error` from `sp-jwt:validate` before shipping; warnings are advice.
- Prefer `--dry-run` before any deletion and review the counts.
