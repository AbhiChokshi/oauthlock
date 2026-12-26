import { SCOPE_REPLACEMENTS, scanDirectory } from './scanner.mjs';

export function generateSuggestions(rootDir) {
  const scan = scanDirectory(rootDir);
  const scopeMap = [];
  const seenScopes = new Set();
  const envReplacements = [];
  let needsStepUp = false;

  for (const f of scan.findings) {
    if (f.code === 'OVER_SCOPED_OAUTH' && f.scope && !seenScopes.has(f.scope)) {
      seenScopes.add(f.scope);
      scopeMap.push({
        from: f.scope,
        to: SCOPE_REPLACEMENTS[f.scope] || 'explicit minimal scope',
      });
    }
    if (f.code === 'STATIC_SECRET_IN_MCP_CONFIG' && f.keyPath && f.envHint) {
      envReplacements.push({
        file: f.file,
        keyPath: f.keyPath,
        replaceWith: `\${${f.envHint}}`,
      });
    }
    if (f.code === 'MISSING_STEP_UP_CHALLENGE') {
      needsStepUp = true;
    }
  }

  return {
    filesScanned: scan.filesScanned,
    totalFindings: scan.findings.length,
    scopeMap,
    envReplacements,
    stepUpHeaderExample: needsStepUp
      ? 'WWW-Authenticate: Bearer resource_metadata="https://your-mcp.example.com/.well-known/oauth-protected-resource", scope="files:read"'
      : null,
  };
}
