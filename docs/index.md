---
title: JWT Auth for Rust
description: JWT authentication for Laravel Rust, from setup to production configuration.
---

# JWT Auth for Rust

`sp-jwt-rust` adds short-lived JWT access tokens, rotating refresh tokens, and JWKS to [Laravel Rust](https://laravel.com/rust/docs). Cargo features add modules such as MFA, API keys, sessions, and OAuth.

::: warning Preview
This guide documents the `0.1.0` development checkout. Use a local checkout of the crate when following the examples.
:::

| Page | Covers |
| --- | --- |
| [Getting started](./getting-started) | Add the crate, register the provider, and protect your first route |
| [Configuration](./configuration) | Choose a database, set up signing keys, and configure refresh transport |
| [Modules](./modules) | Choose Cargo features and connect them to your app |
| [Console commands](./console-commands) | Install, validate, rotate keys, and prune records |
| [Differences from PHP](./differences-from-php) | Plan a migration and check client compatibility |

Your app owns user lookup, password validation, sign-in and registration routes, delivery, and business authorization.
