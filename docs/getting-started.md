---
title: Getting Started
description: Install and wire the JWT provider and request guard in a Laravel Rust application.
---

# Getting started

## Add the crate

Use Rust 1.99 or later and an existing Laravel Rust application. The default features enable JWT, JWKS, and SQLite.

```toml
[dependencies]
sp-jwt-rust = { path = "../sp-jwt-rust" }
```

For PostgreSQL, select its driver explicitly. For MySQL, replace `postgres` with `mysql`.

```toml
[dependencies]
sp-jwt-rust = { path = "../sp-jwt-rust", default-features = false, features = ["jwt", "jwks", "postgres"] }
```

## Register the provider and guard

Add the provider to your existing application builder. Pass your app's `SubjectResolver` to `with_subject_resolver` so the crate can look up the account behind a refresh token. This example mounts a protected route that returns the authenticated subject ID.

```rust
use std::sync::Arc;

use laravel::auth::{Authenticate, Authenticated};
use laravel::foundation::Application;
use sp_jwt_rust::guards::JwtGuard;
use sp_jwt_rust::{JwtPrincipal, SpJwtRustServiceProvider, SubjectResolver};

async fn me(principal: Authenticated<JwtPrincipal>) -> String {
    principal.subject_id.clone()
}

fn build_app(subjects: Arc<dyn SubjectResolver>) -> Application {
    Application::configure()
        .with_providers(move |providers| {
            providers.add(SpJwtRustServiceProvider::new().with_subject_resolver(subjects));
        })
        .with_routing(|routing, _| {
            routing.routes(|routes| {
                routes.get("/me", me).middleware(Authenticate::via::<JwtGuard>());
            });
        })
        .create()
}
```

## Set up the application

1. Configure the app's database and set the [JWT issuer and key settings](./configuration).
2. Run `sp-jwt:setup --keys --write-env` from the host app if you want the command to generate a key pair and add missing key settings. Follow the [command reference](./console-commands) for manual configuration.
3. Run the application's `migrate` command, then run `sp-jwt:validate`.
4. In your sign-in handler, validate the user's credentials, then call `TokenService::issue_token_pair` with the authenticated subject and a `TokenContext`.
5. Send the access token as an `Authorization: Bearer <access-token>` header when calling the protected route.

See [Modules](./modules) to enable the refresh and revoke endpoints or add optional flows.
