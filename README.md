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

## Bridging to your own principal type

The crate defines its own `JwtPrincipal` and never depends on another auth crate. If your application has its own principal type, add a small middleware that reads `JwtPrincipal` from the request extensions and inserts yours.

## License

MIT
