# Changelog

## Unreleased

- Crate foundation: Cargo features, `SpJwtConfig` sections, errors, `Secret`, `Clock`, subject contracts, token store abstraction with an in-memory store, service provider, request guard and `sp-jwt:validate`.
- Signing keys with `active`/`previous`/`compromised` rotation, `JwtCodec` (sign and verify with a pinned algorithm and clock skew), the JWKS formatter and route, `sp-jwt:keys` and `sp-jwt:jwks`, and signing-key checks in `sp-jwt:validate`.
