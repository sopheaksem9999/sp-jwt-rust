# Commands (run in `projects/sp-jwt-rust`)

```bash
cargo test                                          # default features
cargo test --all-features                           # full surface
cargo test --test config                            # one integration test file
cargo clippy --all-targets --all-features -- -D warnings   # must be clean
cargo fmt --check
```

Contract gate (added by SPAPI-41): `scripts/contract_gate.sh` (`--phase1` default, `--phase2`, `--suite <name>`, `--dry-run`) starts `examples/contract_server.rs` and runs the JS and Dart client suites against it.
Features needed by tests are declared via `[[test]] required-features` / `[[example]] required-features` in `Cargo.toml`.
Console: `sp-jwt:validate [--json]` (more commands from later plans; all prefixed `sp-jwt:`).
