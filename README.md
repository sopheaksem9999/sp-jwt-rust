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

## Bridging to your own principal type

The crate defines its own `JwtPrincipal` and never depends on another auth crate. If your application has its own principal type, add a small middleware that reads `JwtPrincipal` from the request extensions and inserts yours.

## License

MIT
