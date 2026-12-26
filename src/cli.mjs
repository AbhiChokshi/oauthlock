import { runReplayAttacks } from './replay.mjs';
import { scanDirectory } from './scanner.mjs';
import { generateSuggestions } from './suggest.mjs';

const HELP = `oauthlock — MCP OAuth 2.1, confused-deputy & least-privilege scope auditor

Usage:
  oauthlock scan [dir] [--json] [--fail-on critical|high|medium|low]
                                  Audit MCP servers, OAuth/JWT code, and IDE MCP configs
  oauthlock suggest [dir] [--json]
                                  Emit least-privilege scope & env-var replacements
  oauthlock replay-attack [--json]
                                  Run 6-case built-in red-team self-test
  oauthlock help                  Show this help
`;

function parseArgs(argv) {
  const flags = new Set();
  const positional = [];
  let failOn = 'high';
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--fail-on' && argv[i + 1]) {
      failOn = argv[++i];
    } else if (arg.startsWith('--fail-on=')) {
      failOn = arg.slice('--fail-on='.length);
    } else if (arg.startsWith('--')) {
      flags.add(arg);
    } else {
      positional.push(arg);
    }
  }
  return { flags, positional, failOn };
}

export function main(argv, io = { out: (s) => process.stdout.write(s + '\n'), err: (s) => process.stderr.write(s + '\n') }) {
  const cmd = argv[0] || 'help';
  const { flags, positional, failOn } = parseArgs(argv.slice(1));
  const dir = positional[0] || process.cwd();
  const asJson = flags.has('--json');

  if (cmd === 'help' || cmd === '--help' || cmd === '-h') {
    io.out(HELP.trimEnd());
    return 0;
  }

  if (cmd === 'scan') {
    const res = scanDirectory(dir, { failOn });
    if (asJson) {
      io.out(JSON.stringify(res, null, 2));
    } else if (res.findings.length === 0) {
      io.out(`[oauthlock] OK — scanned ${res.filesScanned} file(s), 0 findings.`);
    } else {
      for (const f of res.findings) {
        const loc = f.line ? `${f.file}:${f.line}` : f.file;
        io.out(`[${f.severity}] ${f.code} (${loc}): ${f.message}`);
      }
      io.out(
        `\n[oauthlock] Scanned ${res.filesScanned} file(s): ${res.counts.CRITICAL} critical, ${res.counts.HIGH} high, ${res.counts.MEDIUM} medium, ${res.counts.LOW} low (fail-on: ${res.failOn})`,
      );
    }
    return res.ok ? 0 : 1;
  }

  if (cmd === 'suggest') {
    const s = generateSuggestions(dir);
    if (asJson) {
      io.out(JSON.stringify(s, null, 2));
    } else {
      io.out(`[oauthlock] Least-privilege suggestions (${s.totalFindings} finding(s) across ${s.filesScanned} file(s)):`);
      if (s.scopeMap.length) {
        io.out('\n  Scope narrowing:');
        for (const item of s.scopeMap) io.out(`    - ${item.from} -> ${item.to}`);
      }
      if (s.envReplacements.length) {
        io.out('\n  MCP config secret replacements:');
        for (const item of s.envReplacements) io.out(`    - ${item.file} (${item.keyPath}) -> "${item.replaceWith}"`);
      }
      if (s.stepUpHeaderExample) {
        io.out(`\n  RFC 9728 step-up header:\n    ${s.stepUpHeaderExample}`);
      }
      if (!s.scopeMap.length && !s.envReplacements.length && !s.stepUpHeaderExample) {
        io.out('  No narrowing changes suggested.');
      }
    }
    return 0;
  }

  if (cmd === 'replay-attack') {
    const res = runReplayAttacks();
    if (asJson) {
      io.out(JSON.stringify(res, null, 2));
    } else {
      for (const r of res.results) {
        io.out(`  ${r.blocked ? 'BLOCKED' : 'FAILED '} [#${r.id}] ${r.name}`);
      }
      io.out(`\n[oauthlock] replay-attack: ${res.passed}/${res.total} caught`);
    }
    return res.passed === res.total ? 0 : 1;
  }

  io.err(`Unknown command: ${cmd}\n`);
  io.out(HELP.trimEnd());
  return 2;
}
