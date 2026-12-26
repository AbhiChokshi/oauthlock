# OAuthLock — GitHub Copilot Instructions

- Never forward incoming client `Authorization` headers to downstream APIs (`TOKEN_PASSTHROUGH`).
- Always pin JWT `algorithms` and verify both `aud` and `iss`; never trust `jwt.decode()` for authorization.
- Never hardcode raw API keys, PATs, or client secrets in `mcp.json` or IDE configs — use `${ENV_VAR}` or browser OAuth.
- Require PKCE `S256`, exact HTTPS (or localhost) redirect URIs, RFC 9728 `WWW-Authenticate` on `401`, and least-privilege scopes.
- Run `oauthlock scan .` and `oauthlock replay-attack` after auth or MCP config changes.
