# sp-jwt-rust rules

- Use the `sp-jwt:` console commands (`sp-jwt:validate`, `sp-jwt:keys`, `sp-jwt:prune`, `sp-jwt:setup`) instead of editing key files or `.env` by hand.
- Run `sp-jwt:validate` after any change to authentication settings; it must report no errors.
- Never print, log, paste or commit `.env*` files, private keys, refresh tokens, refresh hash keys or signing key material.
- Key files are written with mode `0600`; never loosen it. Rotate with `sp-jwt:keys --rotate`; retire or revoke a key by id.
- Retention commands refuse to run without `--dry-run` or `--force`; run `--dry-run` first.
- Protect API routes with `Authenticate::via::<sp_jwt_rust::JwtGuard>()`.
- The MCP server (`sp-jwt:mcp --principal <id>`) is read-only. Do not extend it with tools that change state or take paths.
