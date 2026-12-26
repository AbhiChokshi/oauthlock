# OAuthLock Rules

- Never forward incoming client `Authorization` headers to downstream APIs (`TOKEN_PASSTHROUGH`).
- Always pin JWT `algorithms` and validate `aud` and `iss`; never authorize from `jwt.decode()`.
- Never store raw API keys or PATs in `mcp.json` or IDE configs — use `${ENV_VAR}` or OAuth.
- Require PKCE `S256`, exact HTTPS (or localhost) redirect URIs, and least-privilege OAuth scopes.
- Run `oauthlock scan` and `oauthlock replay-attack` before merging auth or MCP config changes.
