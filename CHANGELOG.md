# Changelog

## Unreleased

- Crate foundation: Cargo features, `SpJwtConfig` sections, errors, `Secret`, `Clock`, subject contracts, token store abstraction with an in-memory store, service provider, request guard and `sp-jwt:validate`.
- Signing keys with `active`/`previous`/`compromised` rotation, `JwtCodec` (sign and verify with a pinned algorithm and clock skew), the JWKS formatter and route, `sp-jwt:keys` and `sp-jwt:jwks`, and signing-key checks in `sp-jwt:validate`.
- Hashed rotating refresh tokens: `SecretHasher` (HMAC-SHA256, constant-time, legacy keys), `TokenService` (issue, validate against the store, single-flight rotation with reuse detection, revoke session/subject/access token), `LastUsedThrottle`, token events, and `SqlTokenStore` (PostgreSQL, MySQL, SQLite) as the default database store.
- Token endpoints (`POST /{prefix}/token/refresh` and `/token/revoke`) with body, cookie and both transports, double-submit CSRF, `raw`/`sp-laravel-api`/custom response envelopes, `AuthenticateJwt`, `RequireJwtScope` and `RequireAnyJwtScope`, and the `token_endpoints` checks in `sp-jwt:validate`.
- Phase 1 gate: a loopback-only contract harness (`sp_jwt_rust::testing::contract_app`, `examples/contract_server.rs`, `scripts/contract_gate.sh`, a Dart live smoke). The JS `auth.contract` (5) and `verify.contract` (2) suites pass live with nothing skipped, the JS and Dart unit suites pass, and the Dart smoke prints `OK login/refresh/reuse/logout`.
