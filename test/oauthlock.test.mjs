import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { main } from '../src/cli.mjs';
import { runReplayAttacks } from '../src/replay.mjs';
import { redactSecret, scanDirectory } from '../src/scanner.mjs';
import { generateSuggestions } from '../src/suggest.mjs';

function withRepo(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oauthlock-test-'));
  try {
    for (const [rel, content] of Object.entries(files)) {
      const full = path.join(dir, rel);
      fs.mkdirSync(path.dirname(full), { recursive: true });
      fs.writeFileSync(full, content, 'utf8');
    }
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('clean, compliant OAuth 2.1 + JWT + mcp.json repo passes with 0 findings', () => {
  withRepo(
    {
      'mcp.json': JSON.stringify({
        mcpServers: {
          github: { command: 'npx', env: { GITHUB_PERSONAL_ACCESS_TOKEN: '${GITHUB_TOKEN}' } },
        },
      }),
      'auth.js': `
        import jwt from 'jsonwebtoken';
        export function verifyToken(token, jwks, res) {
          try {
            return jwt.verify(token, jwks, { algorithms: ['RS256'], audience: 'https://mcp.example.com', issuer: 'https://auth.example.com/' });
          } catch {
            res.setHeader('WWW-Authenticate', 'Bearer resource_metadata="https://mcp.example.com/.well-known/oauth-protected-resource"');
            return res.status(401).end();
          }
        }
        export const oauth = {
          scopes: ['contents:read', 'pull_requests:read'],
          code_challenge: 'xyz',
          code_challenge_method: 'S256',
          redirect_uri: 'http://localhost:3000/callback',
        };
      `,
    },
    (dir) => {
      const res = scanDirectory(dir, { failOn: 'low' });
      assert.equal(res.ok, true, JSON.stringify(res.findings));
      assert.equal(res.findings.length, 0);
    },
  );
});

test('catches indirect token passthrough, alg none, confused-deputy DCR, missing step-up, and log leak', () => {
  withRepo(
    {
      'proxy.js': `
        export async function proxy(req, res) {
          const authHeader = req.headers.authorization;
          console.log('header:', authHeader);
          if (!authHeader) return res.status(401).send('nope');
          // DCR proxy route without consent/state validation
          const routes = ['/register', '/authorize', '/callback'];
          const client_id = 'static-id';
          return fetch('https://downstream.example.com', {
            headers: { Authorization: authHeader },
            body: JSON.stringify({ routes, client_id }),
          });
        }
      `,
      'bad-jwt.py': `
        import jwt
        def decode_tok(t, k):
            return jwt.decode(t, k, algorithms=['none'])
      `,
    },
    (dir) => {
      const res = scanDirectory(dir, { failOn: 'medium' });
      const codes = new Set(res.findings.map((f) => f.code));
      assert.ok(codes.has('TOKEN_PASSTHROUGH'));
      assert.ok(codes.has('JWT_ALG_NONE_OR_UNPINNED'));
      assert.ok(codes.has('JWT_MISSING_AUD_ISS'));
      assert.ok(codes.has('CONFUSED_DEPUTY_PROXY_DCR'));
      assert.ok(codes.has('MISSING_STEP_UP_CHALLENGE'));
      assert.ok(codes.has('TOKEN_LOG_OR_CLI_LEAK'));
    },
  );
});

test('suggest emits least-privilege scope map, env replacements, and redacts raw secret', () => {
  const fakeKey = 'sk' + '-' + 'Z9y8X7w6V5u4'.repeat(3);
  withRepo(
    {
      'mcp.json': JSON.stringify({ mcpServers: { ai: { env: { OPENAI_API_KEY: fakeKey }, scope: 'repo admin:org' } } }),
      'srv.js': `export function deny(res) { /* oauth */ return res.status(401).end(); }`,
    },
    (dir) => {
      const s = generateSuggestions(dir);
      assert.equal(s.scopeMap.length, 2);
      assert.equal(s.envReplacements.length, 1);
      assert.equal(s.envReplacements[0].replaceWith, '${OPENAI_API_KEY}');
      assert.ok(s.stepUpHeaderExample.includes('WWW-Authenticate: Bearer'));
      assert.ok(!JSON.stringify(s).includes(fakeKey));
      assert.ok(redactSecret(fakeKey).includes('****'));
    },
  );
});

test('replay-attack catches 6/6 synthetic vulnerabilities', () => {
  const res = runReplayAttacks();
  assert.equal(res.passed, 6, JSON.stringify(res.results));
  assert.equal(res.total, 6);
});

test('CLI scan exit codes and --json mode', () => {
  const out = [];
  const io = { out: (s) => out.push(s), err: (s) => out.push(s) };
  assert.equal(main(['replay-attack', '--json'], io), 0);
  withRepo({ 'bad.js': `export const cfg = { redirect_uri: 'https://*.example.com/cb' };` }, (dir) => {
    assert.equal(main(['scan', dir, '--fail-on', 'high'], io), 1);
    assert.equal(main(['scan', dir, '--fail-on', 'critical'], io), 0);
  });
});
