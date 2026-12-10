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

Review your schema before pointing both implementations at the same database. The Rust token store uses UTC timestamps, and the Rust device tables use UUID keys. Run [validation](./console-commands) in the target app before switching traffic.

For Laravel PHP, see the [PHP guide](/getting-started/overview).
