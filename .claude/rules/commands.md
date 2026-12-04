# Commands (run in `projects/sp-jwt-rust`)

```bash
cargo test                                          # default features
cargo test --all-features                           # full surface
cargo test --test config                            # one integration test file
cargo clippy --all-targets --all-features -- -D warnings   # must be clean
cargo fmt --check
```

Contract gate (added by SPAPI-41, Phase 2 by SPAPI-45): `scripts/contract_gate.sh` (`--phase1` default, `--phase2`, `--suite auth|verify|mfa|otp|sessions|account|oauth`, `--dry-run`) starts `examples/contract_server.rs` (features `testing,mfa,first-factor-otp,sessions,account,api-keys,devices,oauth-server`, all `CONTRACT_*=1` flags) and runs the JS and Dart client suites against it; `--phase2` runs past failures and prints a pass/fail table. Live SQL tests: `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` with `cargo test --all-features --test account_apikey_sql -- --ignored --test-threads=1` (throwaway databases).
Features needed by tests are declared via `[[test]] required-features` / `[[example]] required-features` in `Cargo.toml`.
Console (all prefixed `sp-jwt:`): `validate [--json]`, `keys --generate|--rotate|--retire|--revoke`, `install`, `setup`, `prune`, `prune-devices`, `jwks`, `mcp --principal <id>`, `boost`, `agent`. Live prune SQL tests: `SP_JWT_TEST_POSTGRES_URL` / `SP_JWT_TEST_MYSQL_URL` with `cargo test --all-features --test prune_sql_live_databases -- --ignored --test-threads=1`.
