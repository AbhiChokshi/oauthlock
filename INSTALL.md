# Installing `oauthlock` Across IDEs

`oauthlock` requires **Node >= 20** and has **zero dependencies**.

## CLI (anywhere)

```bash
npx -y github:AbhiChokshi/oauthlock scan .
npx -y github:AbhiChokshi/oauthlock suggest .
npx -y github:AbhiChokshi/oauthlock replay-attack
```

## Antigravity (`agy`)

```bash
agy plugin install https://github.com/AbhiChokshi/oauthlock
```

## Claude Code

```text
/plugin marketplace add AbhiChokshi/oauthlock
/plugin install oauthlock@oauthlock
```

## Codex

```bash
codex plugin marketplace add AbhiChokshi/oauthlock
codex plugin add oauthlock@oauthlock
```

## Cursor, Kiro, Cline, Windsurf, Gemini CLI, OpenCode

- **Cursor:** copy `.cursor/rules/oauthlock.mdc` into your project.
- **Kiro:** copy `.kiro/steering/oauthlock.md` into your project.
- **Cline / Roo Code:** copy `.clinerules/oauthlock.md` into your project.
- **Windsurf:** copy `.windsurfrules` into your project root.
- **Gemini CLI:** uses `gemini-extension.json` pointing to `AGENTS.md`.
- **Any other agent:** copy `AGENTS.md` or `skills/oauthlock/SKILL.md` into your project.
