# Architecture

- **Config:** one `#[derive(Debug, Clone, Section)]` struct per `config/sp-jwt-auth.php` section; env keys mirror PHP verbatim (`SP_JWT_*`). `SpJwtConfig` composes the sections (read with `#[env(with = ..)]`) so `config.section::<SpJwtConfig>()` loads them as a unit.
- **Stores:** object-safe traits (`TokenStore`, later `SessionStore`, ...) with `BoxFuture`; `MemoryTokenStore` (bounded, tests/harness) and a SQL store (SPAPI-40). `SP_JWT_STORE=memory` is refused outside `local`/`testing` unless `SP_JWT_ALLOW_MEMORY_STORE=true`.
- **Migrations:** `.rs` schema-builder files in `database/migrations/`, registered with `app.migrations().add(laravel::db::migrations!("database/migrations"))`; fixed timestamps from the interfaces doc; forward-only.
- **Validation:** `validation_report(&ValidationContext)` aggregates per-module checks in `src/console/validate/`; used by `sp-jwt:validate` and `boot()` (fails closed).

## laravel-rust request-guard spike (SPAPI-38 Task 6)

Findings are appended below once the spike is done.
