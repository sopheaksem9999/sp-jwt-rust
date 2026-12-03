# Changelog

## Unreleased

- Crate foundation: Cargo features, `SpJwtConfig` sections, errors, `Secret`, `Clock`, subject contracts, token store abstraction with an in-memory store, service provider, request guard and `sp-jwt:validate`.
- Signing keys with `active`/`previous`/`compromised` rotation, `JwtCodec` (sign and verify with a pinned algorithm and clock skew), the JWKS formatter and route, `sp-jwt:keys` and `sp-jwt:jwks`, and signing-key checks in `sp-jwt:validate`.
- Hashed rotating refresh tokens: `SecretHasher` (HMAC-SHA256, constant-time, legacy keys), `TokenService` (issue, validate against the store, single-flight rotation with reuse detection, revoke session/subject/access token), `LastUsedThrottle`, token events, and `SqlTokenStore` (PostgreSQL, MySQL, SQLite) as the default database store.
- Token endpoints (`POST /{prefix}/token/refresh` and `/token/revoke`) with body, cookie and both transports, double-submit CSRF, `raw`/`sp-laravel-api`/custom response envelopes, `AuthenticateJwt`, `RequireJwtScope` and `RequireAnyJwtScope`, and the `token_endpoints` checks in `sp-jwt:validate`.
- Phase 1 gate (`scripts/contract_gate.sh --phase1`, live against `examples/contract_server.rs`):

  | Check | Result |
  | --- | --- |
  | JS `auth.contract` (live, nothing skipped) | PASS 5/5 |
  | JS `verify.contract` (live, nothing skipped) | PASS 2/2 |
  | JS `typecheck` + `test` + `check` (harness env unset) | PASS (1239 passed, 17 skipped: replay-mode suites without fixtures) |
  | JS `test/core/cookie.test.ts` | PASS (104 with the second cookie file) |
  | Dart `analyze` + `test` | PASS (no issues, 212 passed) |
  | Dart live smoke | PASS (`OK login/refresh/reuse/logout`) |
  | JS mfa / otp / sessions / account / oauth / social contract suites | NOT RUN (Phase 2 modules; they fail against the Phase 1 harness by design) |
  | `cargo test --all-features`, clippy `-D warnings`, `cargo fmt --check` | PASS |
