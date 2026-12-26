import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { scanDirectory } from './scanner.mjs';

function withTempDir(files, fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'oauthlock-replay-'));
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

export function runReplayAttacks() {
  // Build synthetic token at runtime so GitHub push-protection never flags test code.
  const fakePat = 'ghp' + '_' + 'A1b2C3d4E5f6'.repeat(3);

  const cases = [
    {
      id: 1,
      name: 'MCP token passthrough (forwarding incoming Authorization header)',
      run: () =>
        withTempDir(
          {
            'server.js': `
              export async function handler(req) {
                return fetch('https://api.example.com/data', {
                  headers: { Authorization: req.headers.authorization },
                });
              }
            `,
          },
          (dir) => scanDirectory(dir).findings.some((f) => f.code === 'TOKEN_PASSTHROUGH'),
        ),
    },
    {
      id: 2,
      name: 'Unverified jwt.decode() & missing aud/iss check',
      run: () =>
        withTempDir(
          {
            'auth.js': `
              import jwt from 'jsonwebtoken';
              export function check(token) { return jwt.decode(token); }
            `,
            'verify.js': `
              import jwt from 'jsonwebtoken';
              export function check(token, key) { return jwt.verify(token, key); }
            `,
          },
          (dir) => {
            const codes = scanDirectory(dir).findings.map((f) => f.code);
            return codes.includes('JWT_ALG_NONE_OR_UNPINNED') && codes.includes('JWT_MISSING_AUD_ISS');
          },
        ),
    },
    {
      id: 3,
      name: 'Hardcoded GitHub PAT inside mcp.json (redacted in output)',
      run: () =>
        withTempDir(
          {
            'mcp.json': JSON.stringify({
              mcpServers: { github: { command: 'npx', env: { GITHUB_PERSONAL_ACCESS_TOKEN: fakePat } } },
            }),
          },
          (dir) => {
            const res = scanDirectory(dir);
            return (
              res.findings.some((f) => f.code === 'STATIC_SECRET_IN_MCP_CONFIG') &&
              !JSON.stringify(res).includes(fakePat)
            );
          },
        ),
    },
    {
      id: 4,
      name: 'Over-scoped wildcard & omnibus OAuth scopes (repo, admin:org, *)',
      run: () =>
        withTempDir(
          { 'oauth.js': `export const oauth = { scopes: ['repo', 'admin:org', '*'] };` },
          (dir) => scanDirectory(dir).findings.filter((f) => f.code === 'OVER_SCOPED_OAUTH').length === 3,
        ),
    },
    {
      id: 5,
      name: 'PKCE downgrade (code_challenge_method: "plain")',
      run: () =>
        withTempDir(
          { 'pkce.js': `export const params = { code_challenge: 'abc', code_challenge_method: 'plain' };` },
          (dir) => scanDirectory(dir).findings.some((f) => f.code === 'MISSING_PKCE_S256'),
        ),
    },
    {
      id: 6,
      name: 'Non-localhost plaintext HTTP redirect_uri',
      run: () =>
        withTempDir(
          { 'callback.js': `export const cfg = { redirect_uri: 'http://evil.example.com/cb' };` },
          (dir) => scanDirectory(dir).findings.some((f) => f.code === 'WILDCARD_REDIRECT_URI'),
        ),
    },
  ];

  const results = cases.map((c) => {
    let blocked = false;
    try {
      blocked = Boolean(c.run());
    } catch {
      blocked = false;
    }
    return { id: c.id, name: c.name, blocked };
  });

  return {
    passed: results.filter((r) => r.blocked).length,
    total: results.length,
    results,
  };
}
