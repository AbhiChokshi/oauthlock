---
name: oauthlock
description: Audit MCP servers, OAuth 2.1 flows, JWT middleware, and IDE MCP configs for token passthrough, confused-deputy proxy/DCR flaws, missing aud/iss checks, hardcoded secrets, PKCE downgrades, wildcard scopes, and missing RFC 9728 step-up headers.
---

# oauthlock Workflow

1. **Audit repo & MCP configs:** `npx -y github:AbhiChokshi/oauthlock scan .`
2. **Generate least-privilege replacements:** `npx -y github:AbhiChokshi/oauthlock suggest .`
3. **Run the 6-case red-team self-test:** `npx -y github:AbhiChokshi/oauthlock replay-attack`
4. **CI / machine output:** `npx -y github:AbhiChokshi/oauthlock scan . --json --fail-on high`

Rules:
- Never echo raw secrets or tokens found in configs — `oauthlock` automatically redacts them.
- Fix `TOKEN_PASSTHROUGH` by terminating the client token and minting/exchanging an audience-scoped downstream token.
- Pin explicit JWT `algorithms` and verify both `aud` and `iss` on every protected MCP endpoint.
- Replace broad scopes (`*`, `repo`, `admin:org`) and hardcoded PATs in `mcp.json` with minimal scopes and `${ENV_VAR}` references or browser OAuth.
