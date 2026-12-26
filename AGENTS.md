# OAuthLock Security Rules

When building or auditing MCP servers, OAuth 2.1 flows, JWT middleware, or IDE MCP configs:
- Never pass an incoming client `Authorization` token straight through to a downstream API (`TOKEN_PASSTHROUGH`). Terminate and exchange/mint an audience-scoped token instead.
- Always verify JWT `algorithms`, `audience` (`aud`), and `issuer` (`iss`) claims; never trust `jwt.decode()` for authorization.
- Never hardcode raw API keys, PATs, or client secrets inside `mcp.json`, `.mcp.json`, or `claude_desktop_config.json` — use `${ENV_VAR}` references or browser OAuth.
- Always use PKCE `S256` and exact HTTPS (or localhost) redirect URIs; never use wildcard scopes (`*`, `repo`, `admin:org`) where fine-grained scopes suffice.
- Run `oauthlock scan` and `oauthlock replay-attack` in CI and confirm 6/6 attacks are caught.
