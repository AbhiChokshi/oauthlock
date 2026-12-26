# Security Policy

`oauthlock` runs 100% locally with **zero runtime dependencies**, **zero network calls**, and **zero telemetry**.

## Design guarantees

- Always redacts matched secrets (`ghp_****ab`) in both terminal and `--json` reports — raw credentials are never printed.
- Static heuristic scanner only: never executes scanned code or makes live OAuth calls.
- Skips symlinks when walking repositories.
- Because static pattern checks can have false negatives on heavily abstracted middleware, pair `oauthlock` with runtime tests, `mcp-pinlock`, and OAuth provider audit logs.

## Reporting a vulnerability

Please open a private GitHub Security Advisory on `AbhiChokshi/oauthlock`.
