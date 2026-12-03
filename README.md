# sp-jwt-rust

JWT authentication for [Laravel Rust](https://laravel.com/rust/docs): short-lived access tokens, rotating opaque refresh tokens, JWKS, and (behind Cargo features) MFA/OTP, API keys, devices, sessions, an OAuth server and external identities. It is the Rust counterpart of the PHP package `sopheak/sp-jwt-auth` and speaks the same wire contract, so the existing JS and Dart clients work unchanged.

Status: foundation (config, errors, subject contracts, store abstraction, provider). Token issuing, keys and routes land in the following releases.

## Install

```toml
[dependencies]
sp-jwt-rust = "0.1"
# another database driver:
# sp-jwt-rust = { version = "0.1", default-features = false, features = ["jwt", "jwks", "postgres"] }
```

## Host wiring

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(sp_jwt_rust::SpJwtRustServiceProvider::new());
    })
    .with_routing(|routing, _| {
        routing.routes(|route| {
            // The middleware is mandatory: it runs the JWT request guard.
            route
                .get("/me", me)
                .middleware(Authenticate::via::<sp_jwt_rust::JwtGuard>());
        });
    })
    .create();

async fn me(principal: Authenticated<sp_jwt_rust::JwtPrincipal>) -> String { /* .. */ }
```

`laravel-rust` has no `with_auth` hook for a package guard (that registers the session guard only); a guard is a `RequestGuard` service used through `Authenticate::via`. A route that reads `Authenticated<JwtPrincipal>` without `Authenticate::via::<JwtGuard>()` answers `500` (fail closed, never a principal). A guard can only return a user or none, so every authenticator failure that is not infrastructure is a `401`; put throttling in middleware before the guard.

Configuration is read from `SP_JWT_*` environment variables, identical to the PHP package (`SP_JWT_ISSUER`, `SP_JWT_ALGORITHM`, `SP_JWT_ACTIVE_KID`, `SP_JWT_REFRESH_HASH_KEY`, `SP_JWT_TOKEN_ENDPOINTS_ENABLED`, ...). Check a deployment with `sp-jwt:validate`.

## Signing keys and JWKS

One algorithm applies to every key (`SP_JWT_ALGORITHM`: `RS256` default, `RS384`, `RS512`, `ES256`, `ES384`, `EdDSA`; `HS*` and `none` are never accepted), exactly as in the PHP package; each key must be of the matching type (RSA >= 2048 bits, P-256, P-384, Ed25519). Mixed-algorithm rotation is not supported. The header `alg` of an incoming token is only compared with the configured algorithm, never used to choose how to verify.

The active key comes from `SP_JWT_ACTIVE_KID` with `SP_JWT_PRIVATE_KEY_PATH` / `SP_JWT_PUBLIC_KEY_PATH`. Retired keys are listed in `SP_JWT_PREVIOUS_KIDS` (still verify, still published in the JWKS) and leaked keys in `SP_JWT_COMPROMISED_KIDS` (rejected at once, never published). Previous keys need a `keys.items.<kid>` entry, which a host adds to `SpJwtConfig` in code (the environment only describes the active key). The JWKS is served at `SP_JWT_JWKS_ROUTE` (default `/.well-known/sp-jwt-auth/jwks.json`, disable with `SP_JWT_JWKS_ENABLED=false`, cache with `SP_JWT_JWKS_CACHE_SECONDS`). `sp-jwt:keys [--algorithm --kid --path --rotate]` generates a pair and prints the environment changes (it never edits `.env` or prints the private key); `sp-jwt:jwks [--output --pretty --active-only]` prints the set.

Operational notes. The JWKS response carries `Cache-Control: public, max-age=300` (PHP sets none): behind a CDN or shared proxy a verifier that refetches after an unknown `kid` can be served the stale set for up to that long after a rotation. Set `SP_JWT_JWKS_CACHE_SECONDS=0`, or publish the new key as a verify-only `previous`/listed key before switching the active kid. Verification is stricter than PHP about claim types: `aud` must be a string (an array `aud` is rejected even when no audience is configured), and `jti`/`sid` must be UUIDs and `scopes` a list of strings; tokens issued by this package or by the PHP package are unaffected. `sp-jwt:keys` and `sp-jwt:validate` run even when the application is not configured yet (every other command and the server still refuse to boot with an invalid configuration); on non-Unix targets generated key files get the default permissions. The applied clock skew is capped at 300 seconds.

## Refresh tokens and the token service

`TokenService` (bound by the provider and used by the request guard) issues an access JWT and an opaque refresh token `"<row uuid>.<64 lowercase hex>"`. Only `HMAC-SHA256(secret, hash key)` is stored. Hash keys come from `SP_JWT_REFRESH_HASH_KEY` (id `default`, at least 32 bytes) and `SP_JWT_HASH_KEY_ID`; a key marked `legacy` keeps verifying tokens minted under it, a `compromised` or removed key never does. Access tokens are checked against their row (not revoked, `expires_at` plus clock skew still ahead, `sub`, `sid` and `scopes` equal the row's); `last_used_at` is written per `SP_JWT_LAST_USED_INTERVAL_MINUTES` and a failed write never fails a request.

Rotation is single-flight: concurrent refreshes with one token produce exactly one new pair, and every other caller is `Unauthenticated`. Presenting an already used token **with its correct secret** is treated as theft: `RefreshTokenReuseDetected` is emitted and `SP_JWT_REUSE_DETECTION` is applied (`revoke_session`, the default, or `revoke_user`; `revoke_all` is an alias). Unlike the PHP package, the secret is verified first, so a replay with a wrong secret (anyone who only knows the public token id) revokes nothing and emits nothing. An unknown id, a malformed token, a bad secret, an expired token and a deleted subject are indistinguishable to the caller. A refresh token revoked by logout counts as used (PHP parity): presenting it again triggers reuse detection.

The default store for `SP_JWT_STORE=database` is `SqlTokenStore` over the application's database connection (PostgreSQL, MySQL/MariaDB, SQLite); host code can supply its own with `with_token_store`. Timestamps are stored as UTC wall-clock values, which matches a table written by the PHP package when its `app.timezone` is `UTC`. Events (`TokenIssued`, `TokenRefreshed`, `TokenRevoked`, `RefreshTokenReuseDetected`, `AllUserTokensRevoked`, `SessionRevoked`, `NewDeviceLogin`) carry ids only and go to the application's event dispatcher; override the destination with `with_event_sink`. `LaravelEventSink` delivers in the background and only inside an application scope (request, command, scope); an event raised elsewhere, or refused by the dispatcher, is reported with a fixed one-line warning on stderr (event name only) instead of being dropped silently. Hosts that alert on `RefreshTokenReuseDetected` should supply their own sink with `with_event_sink`.

Refresh needs a `SubjectResolver` (`with_subject_resolver`) to find the account again. A configuration without one is refused at boot (and reported by `sp-jwt:validate` as `subject_resolver`); `sp-jwt:keys` and `sp-jwt:validate` still run without it. Timezone: the `app.timezone != UTC` warning of the PHP validator is not implemented (the framework config exposes no timezone); keep the database on UTC.

## Token endpoints, middlewares and the contract gate

With `SP_JWT_TOKEN_ENDPOINTS_ENABLED=true` the provider mounts `POST /{SP_JWT_TOKEN_ENDPOINTS_ROUTE_PREFIX}/token/refresh` and `/token/revoke` (default prefix `auth`).

- **Refresh source** (`SP_JWT_REFRESH_TRANSPORT`): `body` reads the JSON body only; `cookie` reads the HttpOnly cookie only (a body token is ignored); `both` lets a non-empty body token win, otherwise the cookie. CSRF (double submit: the `sp_csrf` cookie echoed in `X-SP-CSRF`) is checked only when the token came from the cookie; a mismatch is `403 {"message":"CSRF token mismatch."}`, never `401`, because clients read `401` as "session ended". Cookie parsing fails closed: a duplicated cookie name counts as no cookie, values over 512 bytes are ignored, and a `SameSite=None` cookie is always `Secure`.
- **Failures** are `401 {"message":"Unauthenticated."}`; with `SP_JWT_TOKEN_ENDPOINTS_RESPONSE_ENVELOPE=sp-laravel-api` they also carry `error_code` (`10002`, `10008` for 403, `10004` for 400/413/422, `10010` for 5xx) and `data: null`. A failed cookie-borne refresh expires both cookies. Responses carry `Cache-Control: no-store`.
- **Revoke** authenticates by bearer token first, then by the refresh token in the body or cookie, and is idempotent. It expires the cookies whenever the transport uses cookies and the request carried the refresh cookie.
- **Middlewares**: `AuthenticateJwt` (`401`), `RequireJwtScope` (all scopes, else `403`) and `RequireAnyJwtScope` (any scope; an empty list is `403`). Add them with `.middleware(..)` on a route; the principal is then in `request.extension::<JwtPrincipal>()`.
- **Scope middleware caveats**: `RequireJwtScope::new([])` with an empty list lets every request through, anonymous ones included (PHP `foreach` parity), so never build the list from data that can be empty; `RequireAnyJwtScope` with an empty list is `403`. Put `AuthenticateJwt` first for `401` on anonymous callers.
- **`__extract` is semver-fragile**: the middlewares and host-route helpers fetch the package services through `laravel::http::__extract`, which is `#[doc(hidden)]` in `laravel-rust`. A `0.1.x` patch release can break it (a compile error, never a fail-open: an extraction error answers a fixed `500`). The crate was built and tested against `laravel-rust 0.1.5`; re-run the suite before upgrading, or pin `laravel-rust = "=0.1.5"` in your host.
- **Custom envelopes**: register one with `SpJwtRustServiceProvider::with_response_envelope(name, Arc<dyn ResponseEnvelope>)` and select it by name; an unregistered name fails `sp-jwt:validate` and boot.

`scripts/contract_gate.sh` runs the client suites against `examples/contract_server.rs`, a loopback-only server with an in-memory store and an ephemeral signing key (`cargo run --features testing --example contract_server -- --port 18000 [--print-env]`). `--print-env` prints a throwaway token and the seeded user's password, so only use it when you mean to read them. The harness refuses to start under `APP_ENV=production`. In `CONTRACT_TRANSPORT=cookie` the refresh cookie path is `/auth` so a browser sends it to the host aliases `/auth/refresh` and `/auth/logout` as well as `/auth/token/*` (a host that mounts its own aliases outside the cookie path must set `SP_JWT_REFRESH_COOKIE_PATH` to cover them). Phase 1 covers the JS `auth`, `verify` and `mfa` contract suites, the JS and Dart unit suites and a Dart live smoke (including its OTP second-factor step); the otp, sessions, account and oauth suites are Phase 2. The gate builds the harness with `--features testing,mfa` and starts it with `CONTRACT_MFA=1`.

## MFA: challenges, one-time codes and authenticator apps (`mfa` feature)

`features = ["mfa"]` adds brokers only, as in the PHP package: the host owns the routes. `SpJwtServices::mfa` (an `MfaServices`) holds `challenges` (`MfaChallengeBroker`), `otp` (`OtpChallengeBroker`, when `SP_JWT_OTP_ENABLED=true` and a sender is registered) and `totp` (`TotpFactorBroker`, when `SP_JWT_TOTP_ENABLED=true`).

- **Flow**: the host checks the password, calls `challenges.create(subject, TokenContext)` and answers `{ "challenge_id": .. }`; `otp.create_otp(challenge_id, OtpDestination::email(..))` sends a code through the registered sender; the second step calls `otp.verify_otp`, `totp.verify_totp` or `totp.verify_recovery_code`, each returning the stored `TokenContext` (exactly one caller gets it), and the host issues the token pair.
- **Senders**: `with_otp_sender(Arc<dyn OtpChannelSender>)` or `with_otp_delivery_sender(..)`. `SP_JWT_OTP_ENABLED=true` with no sender refuses to boot (a host that delivers out of band registers a no-op sender). A failing sender deletes the new code, arms no cooldown, emits `OtpDeliveryFailed { reason }` (a fixed error-kind string, never the sender's message) and answers `SpJwtError::DeliveryFailed` (502).
- **Stores**: `with_mfa_store` / `with_totp_store`; by default the SQL stores (`SqlMfaStore`, `SqlTotpStore`, tables `sp_jwt_mfa_challenges`, `sp_jwt_mfa_otp_codes`, `sp_jwt_totp_factors`, `sp_jwt_totp_recovery_codes`, PHP's column names) when `SP_JWT_STORE=database`, in-memory otherwise. Every race (attempt counters, single use of a code, a TOTP step or a recovery code, challenge completion) is decided by one conditional `UPDATE` whose `rows_affected` is the winner test.
- **Failures** are one shape: `SpJwtError::Unauthenticated` for an unknown, expired or completed challenge, a wrong, replayed or locked code, a user without a factor, a malformed id or an oversize code. Unknown-challenge and no-factor paths do the same work as a real comparison.
- **Attempts**: counters are reserved by a conditional write *before* the code is compared, so no number of concurrent guesses evaluates more than `max_attempts` comparisons. A resend or a new challenge cannot reset them (the new OTP row inherits `attempts`; at the cap `create_otp` answers `RateLimited`). TOTP locks for `SP_JWT_TOTP_LOCKOUT_MINUTES` after `SP_JWT_TOTP_MAX_ATTEMPTS` consecutive failures: the attempt that reaches the cap sets `locked_until` and resets the counter in the same `UPDATE`, so there is no moment where the cap is hit but the lock is not recorded. A success resets the counter (a right code on that last attempt succeeds and gives back the lock it took), and a lock that ends starts a fresh count (PHP parity).
- **TOTP**: RFC 6238 HMAC-SHA1, steps `current-window ..= current+window` are all compared (no early exit), a step is accepted once and never at or before the last used one. The secret is stored as a Laravel `Encrypter`-compatible AES-256-GCM payload keyed by `SP_JWT_TOTP_ENCRYPTION_KEY` (`base64:`-prefixed 32 bytes; `APP_KEY` is never a fallback, and the key is validated at boot). The enrolment secret and `otpauth://` URI exist only in the `TotpEnrolment` returned by `enrol` (redacted `Debug`, no `Serialize`). Recovery codes (`xxxxx-xxxxx`) are shown once and stored as keyed hashes.
- **Rulings that differ from PHP** (details in the interfaces doc): resend attempts are inherited (PHP reset them), `resend_cooldown_seconds` is enforced (PHP declared it and never used it), TOTP `digits` are limited to `6..=8` (the range `totp-rs` accepts), the unconfirmed-factor replace and the challenge completion are atomic, and one failure shape replaces PHP's differing messages.
- **Throttling is the host's job.** OTP attempts are counted per challenge (and inherited by its resends), exactly as in PHP, not per user or per IP. An attacker who can mint new challenges (by passing the first factor again) gets a fresh set of OTP attempts each time, so the host must rate-limit login and challenge creation (per user and per IP). TOTP attempts are per factor and are not reset by new challenges.
- **Housekeeping.** Finished challenges and OTP rows are never deleted by this crate (there is no prune command yet). Rows are small and carry no plaintext, but on a busy installation delete `sp_jwt_mfa_challenges` rows whose `expires_at` or `completed_at` is older than your retention window (and their `sp_jwt_mfa_otp_codes` rows, by `challenge_id`) from a scheduled job.
- **Resend.** The previous code is retired only after the new one was delivered, so a failed send leaves the earlier code usable; when resends race, only the newest code stays open.
- **Validate**: `sp-jwt:validate` and `boot()` check the parts that are switched on (key sizes and ranges, sender present, memory store acknowledgement), naming config keys only.
- **Contract harness**: `CONTRACT_MFA=1` adds a second seeded user (`SP_CONTRACT_MFA_EMAIL`, default `mfa@example.test`) whose login answers `{ "challenge_id": .. , "mfa_required": true }`, host routes `POST /auth/login/2fa` (alias `/auth/mfa/verify`) and `POST /auth/login/2fa/resend`, and `GET /__contract/last-otp` for the code the in-process sender captured. The harness runs with a resend cooldown of 0 so the JS resend contract works right after a login (as against PHP); `contract_app_mfa(.., cooldown_secs)` enforces another value. Compiled only with the `testing` feature.

## Bridging to your own principal type

The crate defines its own `JwtPrincipal` and never depends on another auth crate. If your application has its own principal type, add a small middleware that reads `JwtPrincipal` from the request extensions and inserts yours.

## License

MIT
