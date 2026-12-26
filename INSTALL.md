# Install `oauthlock` — Every CLI, IDE & Extension

`oauthlock` requires **Node >= 20** and has **0 runtime dependencies**.

> **Private repository note:** While `AbhiChokshi/oauthlock` is **private**, remote URLs (`npx github:...`, `agy plugin install https://...`, `/plugin marketplace add ...`) only work on machines authenticated to your GitHub account. For instant local/offline use, install from your local clone (shown below).

## Support Matrix

| Tool / IDE | Format / File | Install Method |
| :--- | :--- | :--- |
| **CLI (global)** | `oauthlock` | `npm link` from clone (or `node bin/oauthlock.mjs`) |
| **Antigravity (`agy`)** | `plugin.json` + `skills/` + `rules/` + `.vsix` | `agy plugin install <path-or-url>` |
| **Claude Code** | `.claude-plugin/marketplace.json` | `/plugin marketplace add` |
| **OpenAI Codex** | `.codex-plugin/plugin.json` | `codex plugin marketplace add` |
| **Gemini CLI** | `gemini-extension.json` + `AGENTS.md` | `gemini extensions install <path-or-url>` |
| **VS Code / Copilot** | `.github/copilot-instructions.md` + `extension/*.vsix` | `code --install-extension extension/oauthlock-ide-0.1.0.vsix` |
| **Cursor** | `.cursor/rules/oauthlock.mdc` + `extension/*.vsix` | Copy rule + Install from VSIX |
| **Kiro (IDE & CLI)** | `.kiro/steering/oauthlock.md` | Copy into `.kiro/steering/` |
| **Windsurf** | `.windsurfrules` | Copy to project root |
| **OpenCode** | `opencode.json` + `AGENTS.md` | Copy `AGENTS.md` to project root |
| **Cline / Roo Code** | `.clinerules/oauthlock.md` | Copy into `.clinerules/` |
| **Universal Skills CLI** | `skills/oauthlock/SKILL.md` | `npx skills add AbhiChokshi/oauthlock` |

## 1. CLI (Local clone — works offline & for private repos)

```bash
git clone https://github.com/AbhiChokshi/oauthlock.git
cd oauthlock
node --test test/*.test.mjs
npm link                 # on Windows PowerShell: npm.cmd link
```

Then inside any project:

```bash
oauthlock scan .
oauthlock suggest .
oauthlock replay-attack
```

## 2. Antigravity (`agy`)

```bash
agy plugin validate /path/to/oauthlock
agy plugin install /path/to/oauthlock

# Or from authenticated GitHub:
agy plugin install https://github.com/AbhiChokshi/oauthlock
```

Sidebar dashboard: **Extensions → `...` → Install from VSIX…** → `extension/oauthlock-ide-0.1.0.vsix`.

## 3. Claude Code

```text
/plugin marketplace add AbhiChokshi/oauthlock
/plugin install oauthlock@oauthlock
```

## 4. OpenAI Codex

```bash
codex plugin marketplace add AbhiChokshi/oauthlock
codex plugin add oauthlock@oauthlock
```

## 5. Gemini CLI

```bash
gemini extensions install /path/to/oauthlock
# or (with GitHub auth): gemini extensions install https://github.com/AbhiChokshi/oauthlock
```

## 6. VS Code / Cursor / Antigravity `.vsix` Extension

Build the offline-bundled `.vsix`:

```bash
cd extension
node package.mjs         # outputs extension/oauthlock-ide-0.1.0.vsix
code --install-extension oauthlock-ide-0.1.0.vsix
```
