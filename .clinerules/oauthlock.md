# OAuthLock Rules

Never pass incoming `Authorization` headers to downstream APIs. Always pin JWT `algorithms` and check `aud`/`iss`. Keep raw secrets out of `mcp.json` and use least-privilege OAuth scopes. Run `oauthlock scan .` to verify.
