---
title: Configuration
description: Database storage, signing keys, token lifetime, and refresh transport settings.
---

# Configuration

The provider reads the application's environment into `SpJwtConfig`. It uses the app's database connection by default. To use in-memory storage with `APP_ENV=local` or `APP_ENV=testing`, set `SP_JWT_STORE=memory`.

## Signing and storage

| Setting | Purpose |
| --- | --- |
| `SP_JWT_ISSUER` | Token issuer. Falls back to `APP_URL`. |
| `SP_JWT_AUDIENCE` | Expected audience when configured. |
| `SP_JWT_ALGORITHM` | Signing algorithm. Defaults to `RS256`. |
| `SP_JWT_ACTIVE_KID` | Identifier of the active signing key. |
| `SP_JWT_PRIVATE_KEY_PATH`, `SP_JWT_PUBLIC_KEY_PATH` | Paths to the active key pair. |
| `SP_JWT_REFRESH_HASH_KEY` | Independent key used to hash refresh token secrets. Use at least 32 bytes. |
| `SP_JWT_ACCESS_TTL_MINUTES` | Access token lifetime. Defaults to 15 minutes. |
| `SP_JWT_REFRESH_TTL_DAYS` | Refresh token lifetime. Defaults to 60 days. |

Set signing and hash keys through your deployment's secret configuration. Keep database timestamps in UTC when sharing JWT tables with the PHP package. For key rotation and JWKS inspection, see [Console commands](./console-commands).

## Refresh and JWKS

| Setting | Default | Effect |
| --- | --- | --- |
| `SP_JWT_TOKEN_ENDPOINTS_ENABLED` | `false` | Mounts token refresh and revoke endpoints. |
| `SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX` | `auth` | Prefix for token endpoints. |
| `SP_JWT_REFRESH_TRANSPORT` | `body` | Accepts `body`, `cookie`, or `both`. |
| `SP_JWT_REFRESH_COOKIE_SECURE` | `true` | Sets the refresh cookie's Secure attribute. Keep this enabled over HTTPS. |
| `SP_JWT_JWKS_ENABLED` | `true` | Publishes the JWKS when the `jwks` feature is built. |
| `SP_JWT_JWKS_ROUTE` | `/.well-known/sp-jwt-auth/jwks.json` | Public signing-key discovery endpoint. |
| `SP_JWT_JWKS_CACHE_SECONDS` | `300` | Cache lifetime advertised to verifiers and proxies. |

In `both` mode a nonempty body token takes precedence. Requests that use the refresh cookie must echo the `sp_csrf` cookie in the `X-SP-CSRF` header.
