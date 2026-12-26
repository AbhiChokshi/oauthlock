<div align="center">

# 🔑 oauthlock

**Generic SAST tools don't speak MCP OAuth 2.1. `oauthlock` catches confused-deputy proxies, token passthrough, unpinned JWTs, wildcard scopes, and hardcoded `mcp.json` secrets in milliseconds.**

[![License: MIT](https://img.shields.io/badge/License-MIT-38BDF8.svg)](LICENSE)
[![Node](https://img.shields.io/badge/node-%3E%3D20-339933.svg)](package.json)
[![Runtime Deps](https://img.shields.io/badge/deps-0-brightgreen.svg)](package.json)
[![Replay Attacks](https://img.shields.io/badge/replay--attack-6%2F6%20caught-brightgreen.svg)](#built-in-red-team-self-test)

*MCP Authorization Spec auditor · Confused-deputy & token-passthrough detector · Least-privilege scope narrower · Cross-IDE plugin · 6-case red-team self-test*

</div>

---

## Why `oauthlock` exists

The MCP Authorization Spec explicitly bans **token passthrough**, requires strict **`aud`/`iss` JWT validation**, warns against **confused-deputy static-client-ID proxy traps**, enforces **PKCE `S256`**, and relies on **RFC 9728 `WWW-Authenticate` step-up challenges** — yet generic SAST scanners miss MCP semantics and ignore IDE `mcp.json` files.

`oauthlock` complements [`mcp-pinlock`](https://github.com/AbhiChokshi/mcp-pinlock) (runtime stdio RBAC firewall) by auditing the **auth, OAuth 2.1, JWT, and config layer** with **0 dependencies, 0 cloud calls, and 0 telemetry**.

## What it detects (10 deterministic checks)

| Code | Severity | What it catches |
| :--- | :---: | :--- |
| `TOKEN_PASSTHROUGH` | CRITICAL | Incoming `Authorization` header forwarded directly to outbound `fetch`/`axios`/`httpx`/`requests` |
| `STATIC_SECRET_IN_MCP_CONFIG` | CRITICAL | Hardcoded PATs, API keys, JWTs, or plaintext secret env values in `mcp.json` / source (auto-redacted!) |
| `JWT_ALG_NONE_OR_UNPINNED` | CRITICAL/HIGH | `jwt.decode()` without verify, `algorithms: ['none']`, or missing algorithm pin |
| `JWT_MISSING_AUD_ISS` | HIGH | JWT verification missing `audience` (`aud`) or `issuer` (`iss`) check |
| `OVER_SCOPED_OAUTH` | HIGH | Broad/wildcard scopes (`*`, `repo`, `admin:org`, `delete_repo`, `full_access`, `write:*`) |
| `MISSING_PKCE_S256` | HIGH | `code_challenge_method: 'plain'` or `code_challenge` missing `S256` |
| `CONFUSED_DEPUTY_PROXY_DCR` | HIGH | `/register` + static `client_id` + `/authorize`/`/callback` proxy without visible consent/state check |
| `WILDCARD_REDIRECT_URI` | HIGH | Wildcard `*` or non-localhost `http://` redirect URIs |
| `TOKEN_LOG_OR_CLI_LEAK` | HIGH | Logging raw `Authorization` headers or OAuth tokens |
| `MISSING_STEP_UP_CHALLENGE` | MEDIUM | HTTP `401` in auth/MCP code without `WWW-Authenticate` Bearer header (RFC 9728) |

## Quick Start

```bash
# Audit your repo and IDE MCP config files
npx -y github:AbhiChokshi/oauthlock scan .

# Generate least-privilege scope replacements & safe ${ENV_VAR} mcp.json snippets
npx -y github:AbhiChokshi/oauthlock suggest .

# Machine-readable JSON output + CI severity threshold
npx -y github:AbhiChokshi/oauthlock scan . --json --fail-on high

# Run the built-in 6-case red-team self-test
npx -y github:AbhiChokshi/oauthlock replay-attack
```

## Built-in red-team self-test

`oauthlock replay-attack` synthesizes 6 vulnerable fixtures in a temp directory (never touches your repo) and verifies all 6/6 are caught — including verifying that detected secret values are **never leaked** into output.

## Cross-IDE support

One source of truth: [`skills/oauthlock/SKILL.md`](skills/oauthlock/SKILL.md) and [`AGENTS.md`](AGENTS.md). See **[INSTALL.md](INSTALL.md)** for Antigravity, Claude Code, Codex, Cursor, Kiro, Cline, Windsurf, Gemini CLI, and OpenCode.

## License

MIT © 2026 Abhi Chokshi
