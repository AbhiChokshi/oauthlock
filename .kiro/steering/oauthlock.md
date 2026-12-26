# OAuthLock Steering

- Ban token passthrough on MCP servers; validate JWT `algorithms`, `aud`, and `iss`.
- Use `${ENV_VAR}` or browser OAuth instead of hardcoded secrets in `mcp.json`.
- Enforce PKCE `S256`, exact redirect URIs, and least-privilege OAuth scopes.
- Verify with `oauthlock scan .` and `oauthlock replay-attack`.
