# Changelog

## Unreleased

- Crate foundation: Cargo features, `SpJwtConfig` sections, errors, `Secret`, `Clock`, subject contracts, token store abstraction with an in-memory store, service provider, request guard and `sp-jwt:validate`.
- Signing keys with `active`/`previous`/`compromised` rotation, `JwtCodec` (sign and verify with a pinned algorithm and clock skew), the JWKS formatter and route, `sp-jwt:keys` and `sp-jwt:jwks`, and signing-key checks in `sp-jwt:validate`.
- Hashed rotating refresh tokens: `SecretHasher` (HMAC-SHA256, constant-time, legacy keys), `TokenService` (issue, validate against the store, single-flight rotation with reuse detection, revoke session/subject/access token), `LastUsedThrottle`, token events, and `SqlTokenStore` (PostgreSQL, MySQL, SQLite) as the default database store.
- Token endpoints (`POST /{prefix}/token/refresh` and `/token/revoke`) with body, cookie and both transports, double-submit CSRF, `raw`/`sp-laravel-api`/custom response envelopes, `AuthenticateJwt`, `RequireJwtScope` and `RequireAnyJwtScope`, and the `token_endpoints` checks in `sp-jwt:validate`.
- MFA (`mfa` feature, SPAPI-42): shared OTP primitives and sender traits, `MfaChallengeBroker`, `OtpChallengeBroker` (create, resend, verify, revoke; reserve-then-compare attempts, resend cooldown, delivery failure handling), `TotpFactorBroker` (enrol, confirm, verify with replay protection and lockout, recovery codes, disable, regenerate), an AES-256-GCM `LaravelPayloadCipher` for secrets at rest, `MemoryMfaStore`/`SqlMfaStore` and `MemoryTotpStore`/`SqlTotpStore`, migrations `000010` and `000011` (PHP's tables and columns), provider wiring (`with_mfa_store`, `with_totp_store`, `with_otp_sender`, `with_otp_delivery_sender`, `SpJwtServices::mfa`), `mfa` checks in `sp-jwt:validate`, the `CONTRACT_MFA=1` harness routes and the JS `mfa` gate.
- MFA hardening (SPAPI-42 fix round): the TOTP attempt that reaches `max_attempts` now locks the factor in the same conditional `UPDATE` (the separate `lock` write is gone, `release_lock` gives the lock back to a right code on that attempt, `accept_step` no longer clears `locked_until`); resend retires older codes only after a successful delivery and only those older than the new row; AES-GCM nonce/tag construction no longer uses the `generic-array` `from_slice` calls deprecated in 0.14.9. Documented: OTP attempts are per challenge (the host throttles login and challenge creation), a lock expiry resets the failure count, and MFA tables are not pruned by the crate.
- Phase 1 gate (`scripts/contract_gate.sh --phase1`, live against `examples/contract_server.rs`):

  | Check | Result |
  | --- | --- |
  | JS `auth.contract` (live, nothing skipped) | PASS 5/5 |
  | JS `verify.contract` (live, nothing skipped) | PASS 2/2 |
  | JS `typecheck` + `test` + `check` (harness env unset) | PASS (1239 passed, 17 skipped: replay-mode suites without fixtures) |
  | JS `test/core/cookie.test.ts` | PASS (104 with the second cookie file) |
  | Dart `analyze` + `test` | PASS (no issues, 212 passed) |
  | Dart live smoke | PASS (`OK login/refresh/reuse/logout`) |
  | JS `mfa.contract` (live, harness with `CONTRACT_MFA=1`, nothing skipped) | PASS 1/1 |
  | Dart live smoke, OTP second-factor step | PASS (`OK second factor (otp)`) |
  | JS otp / sessions / account / oauth / social contract suites | NOT RUN (Phase 2 modules; they fail against the Phase 1 harness by design) |
  | `cargo test --all-features`, clippy `-D warnings`, `cargo fmt --check` | PASS |
