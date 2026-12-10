# sp-jwt-rust

JWT authentication for [Laravel Rust](https://laravel.com/rust/docs): short-lived access tokens, rotating opaque refresh tokens, JWKS, and opt-in modules for MFA/OTP, passwordless first-factor OTP, API keys, devices, sessions, an OAuth 2.0 server, and external identities.

It is the Rust counterpart of [`sopheak/sp-jwt-auth`](https://packagist.org/packages/sopheak/sp-jwt-auth) and speaks the same wire contract, so the existing JS and Dart/Flutter client SDKs work against both backends.

- **Crate:** [crates.io/crates/sp-jwt-rust](https://crates.io/crates/sp-jwt-rust)
- **API Docs:** [docs.rs/sp-jwt-rust](https://docs.rs/sp-jwt-rust)
- **Repository:** [github.com/sopheaksem9999/sp-jwt-rust](https://github.com/sopheaksem9999/sp-jwt-rust)
- **PHP package (contract owner):** [packagist.org/packages/sopheak/sp-jwt-auth](https://packagist.org/packages/sopheak/sp-jwt-auth)
- **JS / TS SDK:** [`@sokpheak/sp-jwt-auth`](https://www.npmjs.com/package/@sokpheak/sp-jwt-auth)
- **Dart / Flutter SDK:** [`sp_jwt_auth`](https://pub.dev/packages/sp_jwt_auth)

---

## Requirements

- **Rust:** 1.99+ (edition 2024)
- **laravel-rust:** 0.3

## Installation

Add `sp-jwt-rust` to your `Cargo.toml`:

```toml
[dependencies]
sp-jwt-rust = "0.1"
```

The default features enable `jwt`, `jwks`, and `sqlite`. To use PostgreSQL or MySQL/MariaDB, or to opt into additional modules:

```toml
[dependencies]
sp-jwt-rust = { version = "0.1", default-features = false, features = ["jwt", "jwks", "postgres", "sessions", "mfa"] }
```

### Cargo Features

| Feature | What it provides | Default |
|---|---|---|
| `jwt` | JWT signing/verification, rotating refresh tokens, `JwtGuard`, token endpoints, `AuthenticateJwt`, scope middlewares | Yes |
| `jwks` | JWKS endpoint (`/.well-known/sp-jwt-auth/jwks.json`) and `sp-jwt:jwks` | Yes |
| `sqlite` | SQLite database support via `laravel-rust/database-sqlite` | Yes |
| `postgres` | PostgreSQL database support via `laravel-rust/database-postgres` | No |
| `mysql` | MySQL/MariaDB database support via `laravel-rust/database-mysql` | No |
| `mfa` | MFA challenge broker, email/SMS OTP, and TOTP + recovery codes (enables `totp`) | No |
| `totp` | RFC 6238 TOTP enrolment/verification and AES-256-GCM secret encryption | No |
| `first-factor-otp` | Passwordless OTP sign-in routes and rate-limit store | No |
| `sessions` | Active session listing and single/all/device revocation routes + `NewDeviceLogin` event | No |
| `devices` | Anonymous device registration, credential exchange, upgrade-to-user, and `AuthenticateDevice` (enables `sessions`) | No |
| `account` | Email verification and password reset brokers | No |
| `api-keys` | Scoped, IP-allowlisted API keys, rotation, `AuthenticateApiKey` + scope middlewares | No |
| `oauth-server` | RFC 8628 device authorization and RFC 8693 token exchange grants | No |
| `external-identities` | External identity provider linking and encrypted provider token storage | No |
| `full` | Enables all database drivers and all production modules | No |

> `testing` enables the in-process contract harness (`sp_jwt_rust::testing`) and is intended for tests/examples only, not production builds.

---

## Quick Start

Register `SpJwtRustServiceProvider` and protect routes with `Authenticate::via::<JwtGuard>()`:

```rust
use laravel::auth::Authenticate;
use laravel::http::Authenticated;
use laravel::prelude::*;
use sp_jwt_rust::{JwtGuard, JwtPrincipal, SpJwtRustServiceProvider};

pub fn app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(SpJwtRustServiceProvider::new());
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .get("/me", me)
                    .middleware(Authenticate::via::<JwtGuard>());
            });
        })
        .create()
}

async fn me(principal: Authenticated<JwtPrincipal>) -> String {
    format!("subject={}", principal.sub)
}
```

Then bootstrap keys, migrations, and validate your configuration:

```bash
cargo run -- sp-jwt:install --keys --write-env
cargo run -- migrate
cargo run -- sp-jwt:validate
```

Configuration is read from `SP_JWT_*` environment variables mirroring `sopheak/sp-jwt-auth` (`SP_JWT_ISSUER`, `SP_JWT_ALGORITHM`, `SP_JWT_ACTIVE_KID`, `SP_JWT_REFRESH_HASH_KEY`, `SP_JWT_TOKEN_ENDPOINTS_ENABLED`, etc.).

---

## Core Architecture & Modules

### Guard & Middlewares (`jwt`)

- **Guard:** `JwtGuard` is a `RequestGuard` used via `Authenticate::via::<JwtGuard>()`. Reading `Authenticated<JwtPrincipal>` without the middleware fails closed with `500`.
- **Middlewares:** `AuthenticateJwt` (`401`), `RequireJwtScope` (all scopes, `403`), and `RequireAnyJwtScope` (any scope; empty list is `403`). Put `AuthenticateJwt` before scope middlewares to return `401` for anonymous callers.
- **Custom principal:** Add a small middleware that reads `JwtPrincipal` from request extensions and inserts your application's own principal type.

### Signing Keys & JWKS (`jwt`, `jwks`)

- Supported algorithms (`SP_JWT_ALGORITHM`): `RS256` (default), `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`. `HS*` and `none` are always rejected, and incoming token `alg` headers are compared strictly against the configured algorithm.
- Active key comes from `SP_JWT_ACTIVE_KID` + `SP_JWT_PRIVATE_KEY_PATH` / `SP_JWT_PUBLIC_KEY_PATH`. Retired keys (`SP_JWT_PREVIOUS_KIDS`) continue verifying and stay in JWKS; leaked keys (`SP_JWT_COMPROMISED_KIDS`) are rejected immediately and omitted from JWKS.
- JWKS is served at `SP_JWT_JWKS_ROUTE` (default `/.well-known/sp-jwt-auth/jwks.json`, `Cache-Control: public, max-age=300` by default via `SP_JWT_JWKS_CACHE_SECONDS`).

### Refresh Tokens & Token Endpoints (`jwt`)

- `TokenService` issues short-lived JWT access tokens and opaque refresh tokens (`"<uuid>.<64 lowercase hex>"`), storing only `HMAC-SHA256(secret, hash_key)` (`SP_JWT_REFRESH_HASH_KEY`, minimum 32 bytes).
- Rotation is single-flight: concurrent refreshes with one token yield a single new pair; presenting an already used token with its valid secret triggers `RefreshTokenReuseDetected` and applies `SP_JWT_REUSE_DETECTION` (`revoke_session` or `revoke_user`).
- Register a `SubjectResolver` (`with_subject_resolver`) so refresh can look up the account.
- With `SP_JWT_TOKEN_ENDPOINTS_ENABLED=true`, mounts `POST /{prefix}/token/refresh` and `POST /{prefix}/token/revoke` (default prefix `auth`) supporting `body`, `cookie`, and `both` refresh transports, double-submit CSRF (`sp_csrf` / `X-SP-CSRF`), and optional `sp-laravel-api` error envelopes.

### Optional Modules

- **MFA (`mfa`, `totp`):** `MfaChallengeBroker`, `OtpChallengeBroker`, and `TotpFactorBroker` for host-owned 2FA routes, with atomic attempt reservation, AES-256-GCM TOTP secret storage (`SP_JWT_TOTP_ENCRYPTION_KEY`), and single-use recovery codes.
- **First-factor OTP (`first-factor-otp`):** Passwordless sign-in routes (`POST /otp/request`, `/otp/resend`, `/otp/resend-by-destination`, `/otp/verify`) with constant-time verification and atomic multi-bucket rate limiting.
- **Sessions (`sessions`):** `GET /auth/sessions`, `DELETE /auth/sessions`, `DELETE /auth/sessions/devices/{deviceId}`, `DELETE /auth/sessions/{sessionId}`, and `NewDeviceLogin` events.
- **Account security & API keys (`account`, `api-keys`):** `EmailVerificationBroker`, `PasswordResetBroker`, and `ApiKeyService` (`<prefix>_<env>_<public_id>.<secret>`) with `AuthenticateApiKey`, `RequireApiKeyScope`, and `RequireAnyApiKeyScope`.
- **Devices (`devices`):** Anonymous device registration (`POST /{prefix}/devices`) and credential exchange (`POST /{prefix}/devices/token`), `AuthenticateDevice`, `AuthenticateUserOrDevice`, and `DeviceService::upgrade_to_user`.
- **OAuth server (`oauth-server`):** RFC 8628 device authorization (`POST /{prefix}/device_authorization`) and RFC 8693 token exchange on `POST /{prefix}/token`.
- **External identities (`external-identities`):** External provider account linking and encrypted provider token storage.

---

## Console Commands (`sp-jwt:*`)

| Command | Description |
|---|---|
| `sp-jwt:validate [--json]` | Checks keys, hash keys, store, and enabled modules (exits `1` on errors) |
| `sp-jwt:keys --generate \| --rotate \| --retire --kid \| --revoke --kid` | Manages asymmetric signing keypairs (`0600`, atomic replace with `--force`, `--write-env`) |
| `sp-jwt:install [--keys] [--write-env]` / `sp-jwt:setup` | Lists migrations, optionally generates keys, checks guard/hash key, and validates |
| `sp-jwt:prune [--expired-days --revoked-days --chunk --dry-run --force --oauth]` | Prunes expired/revoked token rows in bounded chunks |
| `sp-jwt:prune-devices` | Prunes expired/revoked device rows |
| `sp-jwt:mcp --principal <id>` | Runs the read-only stdio MCP server (`validate`, `jwks`, `config` tools) |
| `sp-jwt:boost` / `sp-jwt:agent` | Registers the MCP server in `.mcp.json` and installs agent skills/rules |

---

## License

MIT
