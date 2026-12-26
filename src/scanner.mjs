import fs from 'node:fs';
import path from 'node:path';

const IGNORE_DIRS = new Set([
  '.git',
  'node_modules',
  'dist',
  'dist-test',
  'build',
  'coverage',
  '.next',
  '.venv',
  '__pycache__',
]);

const CODE_EXTS = new Set(['.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.go']);

const MCP_CONFIG_NAMES = new Set([
  'mcp.json',
  '.mcp.json',
  'claude_desktop_config.json',
  'mcp_config.json',
  'opencode.json',
]);

const SECRET_KEY_RE = /(TOKEN|SECRET|API[_-]?KEY|PASSWORD|PASSWD|PRIVATE[_-]?KEY|ACCESS[_-]?KEY|CLIENT[_-]?SECRET|AUTHORIZATION)$/i;
const RAW_SECRET_PREFIXES = [
  { label: 'GitHub PAT', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/ },
  { label: 'GitHub fine-grained PAT', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/ },
  { label: 'OpenAI/Anthropic-style key', re: /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}\b/ },
  { label: 'Stripe live key', re: /\bsk_live_[A-Za-z0-9]{16,}\b/ },
  { label: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/ },
  { label: 'Hardcoded JWT', re: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/ },
  { label: 'Bearer token literal', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/ },
];

export const SCOPE_REPLACEMENTS = {
  '*': 'explicit resource:action scopes (e.g., files:read, issues:read)',
  all: 'explicit resource:action scopes (avoid "all")',
  full_access: 'read-only scope + step-up write scope',
  repo: 'fine-grained contents:read, pull_requests:write (or public_repo)',
  'admin:org': 'read:org (remove admin:org unless strictly required)',
  delete_repo: 'remove delete_repo from agent tokens; require human approval',
  'write:*': 'enumerate specific write scopes (e.g., issues:write)',
  'read:*': 'enumerate specific read scopes (e.g., contents:read)',
  'https://www.googleapis.com/auth/cloud-platform': 'service-specific minimal GCP scope',
  'https://mail.google.com/': 'https://www.googleapis.com/auth/gmail.readonly',
  'openid profile email *': 'openid profile email (remove wildcard)',
};

const BROAD_SCOPES = new Set(Object.keys(SCOPE_REPLACEMENTS));
const SEVERITY_RANK = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1 };

function toPosix(p) {
  return p.split(path.sep).join('/');
}

function lineNumberAt(text, index) {
  return text.slice(0, index).split('\n').length;
}

function isEnvReference(val) {
  const s = val.trim();
  if (!s) return true;
  if (/^\$\{[A-Za-z_][A-Za-z0-9_]*\}$/.test(s)) return true;
  if (/^\$[A-Za-z_][A-Za-z0-9_]*$/.test(s)) return true;
  if (/^<[A-Za-z0-9_ -]+>$/.test(s)) return true;
  if (/^(YOUR_|REPLACE_|EXAMPLE_|CHANGEME|TODO|xxx+|\*+|\.\.\.)/i.test(s)) return true;
  if (/^env:[A-Za-z_][A-Za-z0-9_]*$/i.test(s)) return true;
  return false;
}

export function redactSecret(val) {
  const s = String(val || '');
  if (s.length <= 6) return '***';
  return `${s.slice(0, 4)}****${s.slice(-2)}`;
}

function isMcpConfig(relPosix) {
  const base = path.posix.basename(relPosix);
  if (MCP_CONFIG_NAMES.has(base)) return true;
  if (relPosix.endsWith('.vscode/mcp.json') || relPosix.endsWith('.cursor/mcp.json')) return true;
  return false;
}

function extractCallSnippet(text, startIndex, maxLen = 400) {
  let depth = 0;
  let started = false;
  const end = Math.min(text.length, startIndex + maxLen);
  for (let i = startIndex; i < end; i++) {
    const ch = text[i];
    if (ch === '(') {
      depth++;
      started = true;
    } else if (ch === ')' && started) {
      depth--;
      if (depth === 0) return text.slice(startIndex, i + 1);
    }
  }
  return text.slice(startIndex, end);
}

function scanMcpConfigFile(rel, text) {
  const findings = [];
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return findings;
  }

  function walkObj(node, keyPath) {
    if (!node || typeof node !== 'object') return;
    if (Array.isArray(node)) {
      node.forEach((item, idx) => walkObj(item, `${keyPath}[${idx}]`));
      return;
    }
    for (const [k, v] of Object.entries(node)) {
      const nextPath = keyPath ? `${keyPath}.${k}` : k;
      if (typeof v === 'string') {
        const trimmed = v.trim();
        for (const sig of RAW_SECRET_PREFIXES) {
          if (sig.re.test(trimmed)) {
            findings.push({
              severity: 'CRITICAL',
              code: 'STATIC_SECRET_IN_MCP_CONFIG',
              file: rel,
              message: `${sig.label} hardcoded at "${nextPath}" (${redactSecret(trimmed)}). Replace with \${ENV_VAR} or browser OAuth.`,
              keyPath: nextPath,
              envHint: k.replace(/[^A-Za-z0-9_]/g, '_').toUpperCase(),
            });
            break;
          }
        }
        if (
          SECRET_KEY_RE.test(k) &&
          !isEnvReference(trimmed) &&
          trimmed.length >= 12 &&
          !RAW_SECRET_PREFIXES.some((sig) => sig.re.test(trimmed))
        ) {
          findings.push({
            severity: 'CRITICAL',
            code: 'STATIC_SECRET_IN_MCP_CONFIG',
            file: rel,
            message: `Plaintext credential value at "${nextPath}" (${redactSecret(trimmed)}). Use \${${k.toUpperCase()}} reference instead.`,
            keyPath: nextPath,
            envHint: k.replace(/[^A-Za-z0-9_]/g, '_').toUpperCase(),
          });
        }
        if (/^(scope|scopes)$/i.test(k)) {
          for (const token of trimmed.split(/[\s,]+/).filter(Boolean)) {
            if (BROAD_SCOPES.has(token)) {
              findings.push({
                severity: 'HIGH',
                code: 'OVER_SCOPED_OAUTH',
                file: rel,
                scope: token,
                message: `Over-scoped OAuth scope "${token}" at "${nextPath}" -> use ${SCOPE_REPLACEMENTS[token]}`,
              });
            }
          }
        }
      } else {
        walkObj(v, nextPath);
      }
    }
  }

  walkObj(data, '');
  return findings;
}

function scanCodeFile(rel, text) {
  const findings = [];
  const lower = text.toLowerCase();

  // 1. TOKEN_PASSTHROUGH: forwarding incoming Authorization header to outbound HTTP call.
  const hasIncomingAuth = /\b(?:req|request|ctx|c\.req)\.(?:headers?(?:\.(?:get|authorization)|\s*\[\s*['"]authorization['"]\s*\]|\(\s*['"]authorization['"]\s*\)))/i.test(text);
  const directPassthroughRe = /(?:fetch|axios(?:\.(?:get|post|put|patch|delete|request))?|got|http\.request|https\.request|httpx\.(?:get|post|put|patch|delete|request)|requests\.(?:get|post|put|patch|delete|request))[\s\S]{0,240}['"]?authorization['"]?\s*:\s*[^\n,}]*(?:req|request|ctx|c\.req)\.headers?/i;
  if (directPassthroughRe.test(text)) {
    const m = text.match(directPassthroughRe);
    findings.push({
      severity: 'CRITICAL',
      code: 'TOKEN_PASSTHROUGH',
      file: rel,
      line: lineNumberAt(text, m.index || 0),
      message: 'Incoming Authorization header forwarded directly to outbound HTTP call (banned by MCP Auth Spec; causes confused-deputy risk).',
    });
  } else if (hasIncomingAuth) {
    // Also detect var assignment then passed as Authorization header: const token = req.headers.authorization; ... Authorization: token
    const assignMatch = text.match(/\b(?:const|let|var)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*[^\n;]*(?:req|request|ctx|c\.req)\.(?:headers?(?:\.authorization|\s*\[\s*['"]authorization['"]\s*\]|\.get\(\s*['"]authorization['"]\s*\)))/i);
    if (assignMatch) {
      const varName = assignMatch[1];
      const forwardRe = new RegExp(`(?:fetch|axios|got|httpx|requests)[\\s\\S]{0,260}['"]?authorization['"]?\\s*:\\s*(?:\`Bearer\\s+\\$\\{${varName}\\}\`|['"]Bearer\\s+['"]\\s*\\+\\s*${varName}|${varName}\\b)`, 'i');
      if (forwardRe.test(text)) {
        const m = text.match(forwardRe);
        findings.push({
          severity: 'CRITICAL',
          code: 'TOKEN_PASSTHROUGH',
          file: rel,
          line: lineNumberAt(text, m.index || 0),
          message: `Variable "${varName}" read from incoming Authorization header is forwarded downstream (token passthrough). Exchange for an audience-scoped token instead.`,
        });
      }
    }
  }

  // 2 & 3. JWT algorithm pinning, jwt.decode misuse, missing aud/iss.
  const isPython = rel.endsWith('.py');
  const hasVerifyCall = isPython ? /\bjwt\.decode\s*\(/.test(text) : /\b(?:jwt\.verify|jwtVerify)\s*\(/.test(text);

  if (!isPython && /\bjwt\.decode\s*\(/.test(text) && !hasVerifyCall) {
    const idx = text.search(/\bjwt\.decode\s*\(/);
    findings.push({
      severity: 'CRITICAL',
      code: 'JWT_ALG_NONE_OR_UNPINNED',
      file: rel,
      line: lineNumberAt(text, idx),
      message: 'jwt.decode() called without jwt.verify() — signature is NOT verified.',
    });
  }

  const verifyCallRe = isPython ? /\bjwt\.decode\s*\(/g : /\b(?:jwt\.verify|jwtVerify)\s*\(/g;
  let vm;
  while ((vm = verifyCallRe.exec(text)) !== null) {
    const snippet = extractCallSnippet(text, vm.index);
    const line = lineNumberAt(text, vm.index);
    if (/algorithms?\s*[:=]\s*[\['"]?none/i.test(snippet) || /['"]none['"]\s*\]/i.test(snippet)) {
      findings.push({
        severity: 'CRITICAL',
        code: 'JWT_ALG_NONE_OR_UNPINNED',
        file: rel,
        line,
        message: 'JWT verification permits "none" algorithm (authentication bypass).',
      });
    } else if (!/\balgorithms?\s*[:=]/i.test(snippet)) {
      findings.push({
        severity: 'HIGH',
        code: 'JWT_ALG_NONE_OR_UNPINNED',
        file: rel,
        line,
        message: 'JWT verification does not explicitly pin allowed "algorithms" (e.g., ["RS256"]).',
      });
    }
    const hasAud = /\b(?:audience|aud)\b/i.test(snippet);
    const hasIss = /\b(?:issuer|iss)\b/i.test(snippet);
    if (!hasAud || !hasIss) {
      const missing = [!hasAud && 'audience (aud)', !hasIss && 'issuer (iss)'].filter(Boolean).join(' and ');
      findings.push({
        severity: 'HIGH',
        code: 'JWT_MISSING_AUD_ISS',
        file: rel,
        line,
        message: `JWT verification is missing ${missing} check (violates MCP resource-server token isolation).`,
      });
    }
  }

  // 4. Hardcoded secrets in source code literals.
  for (const sig of RAW_SECRET_PREFIXES) {
    const m = text.match(sig.re);
    if (m) {
      findings.push({
        severity: 'CRITICAL',
        code: 'STATIC_SECRET_IN_MCP_CONFIG',
        file: rel,
        line: lineNumberAt(text, m.index || 0),
        message: `${sig.label} literal detected in source (${redactSecret(m[0])}). Move to environment variable or OAuth.`,
      });
    }
  }

  // 5. Over-scoped OAuth scopes in code literals.
  const scopeLiteralRe = /\bscopes?\s*[:=]\s*(?:['"]([^'"]+)['"]|\[([^\]]+)\])/gi;
  let sm;
  while ((sm = scopeLiteralRe.exec(text)) !== null) {
    const raw = sm[1] ?? sm[2] ?? '';
    const tokens = raw
      .split(/[\s,'"]+/)
      .map((t) => t.trim())
      .filter(Boolean);
    const line = lineNumberAt(text, sm.index);
    for (const tok of tokens) {
      if (BROAD_SCOPES.has(tok)) {
        findings.push({
          severity: 'HIGH',
          code: 'OVER_SCOPED_OAUTH',
          file: rel,
          line,
          scope: tok,
          message: `Over-scoped OAuth scope "${tok}" -> replace with ${SCOPE_REPLACEMENTS[tok]}`,
        });
      }
    }
  }

  // 6. PKCE downgrade or missing S256.
  const plainPkceRe = /code_challenge_method['"]?\s*[:=]\s*['"]plain['"]/i;
  if (plainPkceRe.test(text)) {
    const m = text.match(plainPkceRe);
    findings.push({
      severity: 'HIGH',
      code: 'MISSING_PKCE_S256',
      file: rel,
      line: lineNumberAt(text, m.index || 0),
      message: 'OAuth PKCE uses "plain" code_challenge_method; MUST use "S256".',
    });
  } else if (
    /\bcode_challenge\b/i.test(text) &&
    !/code_challenge_method['"]?\s*[:=]\s*['"]S256['"]/i.test(text)
  ) {
    const idx = text.search(/\bcode_challenge\b/i);
    findings.push({
      severity: 'HIGH',
      code: 'MISSING_PKCE_S256',
      file: rel,
      line: lineNumberAt(text, idx),
      message: 'OAuth code_challenge used without explicit code_challenge_method: "S256".',
    });
  }

  // 7. Confused-deputy proxy / DCR without per-client consent/state binding.
  // Strip comments so a "TODO: add consent/state check" comment never suppresses the alert.
  const codeNoComments = text.replace(/("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|\/\/.*$|\/\*[\s\S]*?\*\/|#.*$/gm, (m, str) => (str ? str : ''));
  const looksLikeDcrProxy =
    /(?:\/register\b|\bregisterClient\b)/i.test(codeNoComments) &&
    /\bclient_id\b/i.test(codeNoComments) &&
    /\/authorize\b|\/callback\b/i.test(codeNoComments);
  if (looksLikeDcrProxy && !/\b(?:consent|verifyState|expectedState|csrf|per[_-]?client)\b/i.test(codeNoComments)) {
    findings.push({
      severity: 'HIGH',
      code: 'CONFUSED_DEPUTY_PROXY_DCR',
      file: rel,
      line: lineNumberAt(text, text.search(/\/register\b|\bregisterClient\b/i)),
      message: 'OAuth proxy/DCR endpoint uses static client_id routing without visible per-client consent or state validation (confused-deputy risk).',
    });
  }

  // 8. Wildcard or non-localhost HTTP redirect_uri.
  const redirRe = /\bredirect_?uris?['"]?\s*[:=]\s*(?:['"]([^'"]+)['"]|\[([^\]]+)\])/gi;
  let rm;
  while ((rm = redirRe.exec(text)) !== null) {
    const body = rm[1] ?? rm[2] ?? '';
    const line = lineNumberAt(text, rm.index);
    const uris = body.split(/['",\s]+/).filter(Boolean);
    for (const u of uris) {
      if (u.includes('*')) {
        findings.push({
          severity: 'HIGH',
          code: 'WILDCARD_REDIRECT_URI',
          file: rel,
          line,
          message: `Wildcard redirect_uri "${u}" violates OAuth 2.1 exact-match requirement.`,
        });
      } else if (/^http:\/\//i.test(u) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[\::1\])(?::\d+)?(?:\/|$)/i.test(u)) {
        findings.push({
          severity: 'HIGH',
          code: 'WILDCARD_REDIRECT_URI',
          file: rel,
          line,
          message: `Non-localhost plaintext HTTP redirect_uri "${u}" exposes authorization codes in transit.`,
        });
      }
    }
  }

  // 9. Missing RFC 9728 WWW-Authenticate step-up challenge on 401 in auth-aware files.
  const authContext = /\b(?:oauth|bearer|jwt|mcp|resource_metadata|authorization)\b|\/authorize\b/i.test(text);
  const returns401 = /\b(?:status\(\s*401\s*\)|writeHead\(\s*401\b|status_code\s*=\s*401\b|StatusUnauthorized|sendStatus\(\s*401\s*\))/i.test(text);
  if (authContext && returns401 && !lower.includes('www-authenticate')) {
    const idx = text.search(/\b(?:status\(\s*401\s*\)|writeHead\(\s*401\b|status_code\s*=\s*401\b|StatusUnauthorized|sendStatus\(\s*401\s*\))/i);
    findings.push({
      severity: 'MEDIUM',
      code: 'MISSING_STEP_UP_CHALLENGE',
      file: rel,
      line: lineNumberAt(text, idx),
      message: 'Returns HTTP 401 without WWW-Authenticate Bearer header (breaks RFC 9728 / MCP OAuth step-up discovery).',
    });
  }

  // 10. Logging raw tokens or Authorization headers.
  const logLeakRe = /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:log|info|warn|error|debug)|print)\s*\([^\n;]{0,160}\b(?:authorization|auth_?header|bearer_?token|access_?token|refresh_?token|id_?token|client_?secret)\b/i;
  if (logLeakRe.test(text)) {
    const m = text.match(logLeakRe);
    findings.push({
      severity: 'HIGH',
      code: 'TOKEN_LOG_OR_CLI_LEAK',
      file: rel,
      line: lineNumberAt(text, m.index || 0),
      message: 'Potential secret/token logging detected (redact Authorization headers and OAuth tokens before logging).',
    });
  }

  return findings;
}

export function scanDirectory(rootDir, opts = {}) {
  const absRoot = path.resolve(rootDir);
  const findings = [];
  let filesScanned = 0;

  function walk(current) {
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(current, entry.name);
      const rel = toPosix(path.relative(absRoot, full));
      if (entry.isDirectory()) {
        if (IGNORE_DIRS.has(entry.name)) continue;
        walk(full);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (isMcpConfig(rel)) {
          filesScanned++;
          findings.push(...scanMcpConfigFile(rel, fs.readFileSync(full, 'utf8')));
        } else if (CODE_EXTS.has(ext) && !rel.startsWith('test/')) {
          filesScanned++;
          findings.push(...scanCodeFile(rel, fs.readFileSync(full, 'utf8')));
        }
      }
    }
  }

  walk(absRoot);
  findings.sort((a, b) => (SEVERITY_RANK[b.severity] || 0) - (SEVERITY_RANK[a.severity] || 0));

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;

  const failOn = (opts.failOn || 'high').toUpperCase();
  const threshold = SEVERITY_RANK[failOn] || SEVERITY_RANK.HIGH;
  const blocked = findings.some((f) => (SEVERITY_RANK[f.severity] || 0) >= threshold);

  return { ok: !blocked, filesScanned, failOn, counts, findings };
}
