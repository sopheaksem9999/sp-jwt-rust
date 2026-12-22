---
title: "Unlisted OAuth scopes are ignored, never granted"
author: Sem
date: 2026-12-22
branch: spapi-179-unlisted-scopes
id: l-0187fd26
scope: repo
status: active
src: agent
touches:
  - src/modules/oauth/service/mod.rs
---

## Decided
The opt-in for clients without scopes drops the requested scopes on authorize and refresh, because a self-registered client could otherwise give itself any scope, including write ones, with one consent click.
## Tried and ruled out
Accepting the requested scopes as asked: same setting name and a simpler host setup, but it grants unreviewed privileges.
## Watch out
Tokens then carry no scope, so a host that depends on one must list it on the server.
In the code: SP_JWT_OAUTH_ACCEPT_UNLISTED_SCOPES, ignores_scopes in src/modules/oauth/service/mod.rs.
