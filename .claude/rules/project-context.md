# Project context

`sp-jwt-rust` is a native `laravel-rust` library crate that rewrites the PHP package `sopheak/sp-jwt-auth`: JWT access tokens, rotating opaque refresh tokens, JWKS, MFA/OTP, API keys, devices, sessions, OAuth server mode and external identities. Existing JS/Dart/Flutter clients must work unchanged.

- Stack: Rust edition 2024, `rust-version 1.99`, `laravel-rust 0.1` (`database` feature plus a driver feature), DBs via `laravel::db`.
- Contract owners: `../sp-jwt-auth` (PHP: `config/sp-jwt-auth.php`, `src/CoreSpJwtAuthServiceProvider.php`, `src/Traits/HasJwtTokens.php`) and the clients `../sp-nodejs/sp-jwt-auth-js`, `../sp-nodejs/sp-jwt-auth-dart`. They beat the Rust docs on any conflict.
- Spec: `../../docs/rust/jwt-rust/` (`README`, `wire-contract`, `modules-and-security`, `support-and-helpers`, `stories`). Plans: `../../docs/superpowers/plans/2026-12-03-spapi-38..48-*.md`. CRM space: SPAPI.
- Independent of `sp-api-rust` (no dependency either way); a host bridges `JwtPrincipal` to its own principal type.
- Cargo features (canonical list, edit here and in the interfaces doc only together): `default = ["jwt", "jwks", "sqlite"]`, `jwt`, `jwks`, `sqlite`/`postgres`/`mysql` (laravel-rust drivers), `mfa = ["totp"]`, `totp`, `first-factor-otp`, `api-keys`, `devices`, `account`, `sessions`, `oauth-server`, `external-identities`, `full`, plus `testing` (harness only, never production).
- Repo map: `src/{lib,config,error,secret,clock,provider,testing}.rs`, `src/contracts/`, `src/store/`, `src/guards/`, `src/console/`, `database/migrations/`, `tests/`.
- Host wiring: `.with_providers(|p| p.add(SpJwtRustServiceProvider::new()))`; the request guard is wired as laravel-rust middleware (see `architecture.md`).
- `.superpowers/` (SDD ledgers/reports) and `.claude/settings.local.json` are git-ignored scratch.
