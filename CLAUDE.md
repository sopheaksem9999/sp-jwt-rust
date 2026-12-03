# Claude Code Instructions — sp-jwt-rust

Entrypoint. Project context lives in `.claude/rules/`; read what your task needs:

- `.claude/rules/project-context.md` — what this crate is, contract owners, repo map, spec location, features
- `.claude/rules/architecture.md` — layers, store abstraction, request guard (laravel-rust spike findings), config
- `.claude/rules/commands.md` — build / test / clippy / contract-gate commands
- `.claude/rules/coding-standards.md` — conventions, testing, git and security rules

## Working Rules
- **PHP wins.** `../sp-jwt-auth` (PHP) and the clients `../sp-nodejs/sp-jwt-auth-js` and `../sp-nodejs/sp-jwt-auth-dart` are the contract. If the Rust spec in `../../docs/rust/jwt-rust/` disagrees, follow PHP/JS/Dart and fix the doc.
- Any change to a route, header, cookie, claim, `error_code` or response shape is a contract change: update `../../docs/rust/jwt-rust/wire-contract.md` and keep the contract gate green.
- Use laravel-rust facilities (schema-builder `.rs` migrations, provider `register`, `#[derive(Section)]`) before hand-rolling. No raw `.sql` migrations. Docs: https://laravel.com/rust/docs
- Small diffs, follow existing patterns, TDD (failing test first). Run the commands in `commands.md` before committing.
- Never `git pull` here; merge locally, never push without being asked.
- Never read, print or commit `.env*`, tokens or keys.
- No internal client or brand names anywhere (this crate is public).
- Track work in the CRM SPAPI space per `../../.agents/rules/task-tracking.md`; plans live in `../../docs/superpowers/plans/` (`2026-12-03-spapi-38..48-*.md`, shared names in `2026-12-03-sp-jwt-rust-epic1-interfaces.md`).
