# Coding standards

- Rust 2024, `rustfmt` defaults, clippy clean with `-D warnings`. Typed errors (`thiserror`); no `unwrap`/`expect` on request paths.
- TDD: failing test first. Integration tests in `tests/`, gated by feature where the module is optional.
- Behavior parity beats elegance: check the PHP implementation and the JS/Dart clients before choosing semantics. Record deliberate deviations as `Ruling:` lines in the plan and in `../../docs/rust/jwt-rust/`.
- Async traits are object-safe with `BoxFuture<'a, T>`; no `async_trait`. Time comes from `Arc<dyn Clock>`, never `SystemTime` inside logic.
- Secrets are wrapped in `Secret` (redacting `Debug`/`Display`, no `Serialize`); compare with `subtle`. No secret, token or key in a log line, error string, `Debug` output or response body. Validation messages name config keys, never values.
- Harness-only code stays behind the `testing` feature.
- The crate is public-facing: no internal client or brand names in code, tests or docs.
- Git: branch per plan (`spapi-NN-...`), commit messages end with the co-author trailer; merge a finished ticket into `develop` and push `develop` when the next ticket starts; never `git pull`.
- Release: before merging to `main`, bump `version` in `Cargo.toml` and move the `CHANGELOG.md` `Unreleased` entries under that version, in a `chore(release): X.Y.Z` commit. A push to `main` then tags, releases and publishes to crates.io, so merge to `main` only when asked. A push to `develop` whose last commit touches `Cargo.toml` also publishes a beta. So when releasing, commit something that leaves `Cargo.toml` alone on top of the release commit before pushing `develop`.
- Update the matching spec doc in `../../docs/rust/jwt-rust/` and the CRM task when behavior or scope changes.
