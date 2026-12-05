---
title: Modules
description: Cargo features, runtime switches, and Laravel Rust host responsibilities.
---

# Modules

Enable the relevant Cargo feature and runtime settings before using an optional module. Leave the database driver enabled when selecting features.

| Area | Cargo feature | Runtime wiring |
| --- | --- | --- |
| JWT and JWKS | `jwt`, `jwks` | Configure signing keys and attach `JwtGuard` to protected routes. |
| Token refresh and revoke | `jwt` | Enable `SP_JWT_TOKEN_ENDPOINTS_ENABLED` and register a `SubjectResolver`. The default endpoints are `POST /auth/token/refresh` and `POST /auth/token/revoke`. |
| MFA and authenticator apps | `mfa`, `totp` | Enable `SP_JWT_MFA_ENABLED` and configure delivery as needed. Include `totp` and set the dedicated TOTP encryption key for authenticator enrollment. |
| First-factor OTP | `first-factor-otp` | Supply the account resolver and delivery sender for passwordless flows. |
| Email verification and password reset | `account` | Enable the broker you need and wire delivery. Your app owns the routes and account changes. |
| API keys | `api-keys` | Enable `SP_JWT_API_KEYS_ENABLED`. Use `AuthenticateApiKey` before scope middleware. |
| Sessions and devices | `sessions`, `devices` | Enable `SP_JWT_SESSION_ROUTES_ENABLED` or `SP_JWT_DEVICES_ENABLED`. Use device middleware for routes that accept device identities. |
| OAuth server | `oauth-server` | Enable `SP_JWT_OAUTH_SERVER_ENABLED` and configure your clients and consent flow. Device authorization and token exchange have separate switches. |
| External identities | `external-identities` | Enable `SP_JWT_EXTERNAL_IDENTITIES_ENABLED`. Your app owns the provider login and account linking flow. |

The `full` feature enables all shipped modules and database drivers. The `testing` feature is for the crate's test harness. Use [Configuration](./configuration) for the common settings and `sp-jwt:validate` to check the enabled modules.
