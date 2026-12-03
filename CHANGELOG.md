# Changelog

## Unreleased

- Crate foundation: Cargo features, `SpJwtConfig` sections, errors, `Secret`, `Clock`, subject contracts, token store abstraction with an in-memory store, service provider, request guard and `sp-jwt:validate`.
- Signing keys with `active`/`previous`/`compromised` rotation, `JwtCodec` (sign and verify with a pinned algorithm and clock skew), the JWKS formatter and route, `sp-jwt:keys` and `sp-jwt:jwks`, and signing-key checks in `sp-jwt:validate`.
- Hashed rotating refresh tokens: `SecretHasher` (HMAC-SHA256, constant-time, legacy keys), `TokenService` (issue, validate against the store, single-flight rotation with reuse detection, revoke session/subject/access token), `LastUsedThrottle`, token events, and `SqlTokenStore` (PostgreSQL, MySQL, SQLite) as the default database store.
