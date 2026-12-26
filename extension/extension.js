const vscode = require('vscode');
const { execFile } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

function getWorkspaceRoot() {
  const folder = vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0];
  return folder ? folder.uri.fsPath : '';
}

function getCliCommand() {
  const bundled = path.join(__dirname, 'core', 'bin', 'oauthlock.mjs');
  if (fs.existsSync(bundled)) return { cmd: process.execPath, prefix: [bundled] };
  const sibling = path.join(__dirname, '..', 'bin', 'oauthlock.mjs');
  if (fs.existsSync(sibling)) return { cmd: process.execPath, prefix: [sibling] };
  return { cmd: 'oauthlock', prefix: [] };
}

function runCli(args, cwd) {
  return new Promise((resolve) => {
    const { cmd, prefix } = getCliCommand();
    execFile(cmd, [...prefix, ...args], { cwd: cwd || undefined, timeout: 15000, maxBuffer: 1024 * 1024 }, (err, stdout, stderr) => {
      resolve({
        code: err ? (typeof err.code === 'number' ? err.code : 1) : 0,
        output: (stdout || '') + (stderr ? (stdout ? '\n' : '') + stderr : ''),
      });
    });
  });
}

function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function buildHtml(nonce, state) {
  const badge = state.status === 'ok' ? '#38BDF8' : state.status === 'fail' ? '#FF5E7E' : '#94A3B8';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<style>
  body { font-family: var(--vscode-font-family); color: var(--vscode-foreground); padding: 12px; font-size: 12px; }
  h2 { margin: 0 0 8px; font-size: 14px; display: flex; align-items: center; gap: 6px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; background: ${badge}; display: inline-block; }
  .btns { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin: 10px 0; }
  button { background: var(--vscode-button-background); color: var(--vscode-button-foreground); border: none; padding: 6px 8px; border-radius: 4px; cursor: pointer; font-size: 11px; }
  button:hover { background: var(--vscode-button-hoverBackground); }
  pre { background: var(--vscode-textBlockQuote-background); padding: 8px; border-radius: 4px; white-space: pre-wrap; word-break: break-word; max-height: 360px; overflow: auto; font-size: 11px; }
  .meta { opacity: 0.75; margin-bottom: 6px; }
</style>
</head>
<body>
  <h2><span class="dot"></span>oauthlock</h2>
  <div class="meta">${escapeHtml(state.title)}</div>
  <div class="btns">
    <button data-cmd="scan">Scan Workspace</button>
    <button data-cmd="suggest">Suggest Fixes</button>
    <button data-cmd="replay">Replay 6/6</button>
  </div>
  <pre>${escapeHtml(state.output)}</pre>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.querySelectorAll('button[data-cmd]').forEach(btn => {
      btn.addEventListener('click', () => vscode.postMessage({ cmd: btn.dataset.cmd }));
    });
  </script>
</body>
</html>`;
}

class OAuthLockViewProvider {
  constructor() {
    this._view = null;
    this._state = { status: 'idle', title: 'Click a button to audit MCP OAuth 2.1, JWTs, and mcp.json.', output: 'Ready.' };
  }

  resolveWebviewView(view) {
    this._view = view;
    view.webview.options = { enableScripts: true };
    view.webview.onDidReceiveMessage((msg) => {
      if (msg && msg.cmd) this.execute(msg.cmd);
    });
    this._render();
  }

  async execute(cmd) {
    const root = getWorkspaceRoot();
    const map = {
      scan: { label: 'Scanning workspace for OAuth/MCP flaws...', args: ['scan', root] },
      suggest: { label: 'Generating least-privilege suggestions...', args: ['suggest', root] },
      replay: { label: 'Running 6-case replay-attack...', args: ['replay-attack'] },
    };
    const job = map[cmd];
    if (!job) return;
    if (cmd !== 'replay' && !root) {
      this._state = { status: 'fail', title: 'Open a workspace folder first.', output: 'No workspace folder is open.' };
      this._render();
      return;
    }
    this._state = { status: 'idle', title: job.label, output: 'Running...' };
    this._render();
    const res = await runCli(job.args, root);
    this._state = {
      status: res.code === 0 ? 'ok' : 'fail',
      title: res.code === 0 ? `${cmd} passed` : `${cmd} reported findings (exit ${res.code})`,
      output: res.output.trim() || '(no output)',
    };
    this._render();
  }

  _render() {
    if (!this._view) return;
    const nonce = crypto.randomBytes(16).toString('hex');
    this._view.webview.html = buildHtml(nonce, this._state);
  }
}

function activate(context) {
  const provider = new OAuthLockViewProvider();
  context.subscriptions.push(
    vscode.window.registerWebviewViewProvider('oauthlock.dashboard', provider),
    vscode.commands.registerCommand('oauthlock.openDashboard', () => vscode.commands.executeCommand('oauthlock.dashboard.focus')),
    vscode.commands.registerCommand('oauthlock.scan', () => provider.execute('scan')),
    vscode.commands.registerCommand('oauthlock.suggest', () => provider.execute('suggest')),
    vscode.commands.registerCommand('oauthlock.replayAttack', () => provider.execute('replay')),
  );
}

module.exports = { activate, deactivate: () => {} };
