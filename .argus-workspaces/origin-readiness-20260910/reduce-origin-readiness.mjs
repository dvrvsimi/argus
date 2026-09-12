import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = fs.realpathSync('/Users/dvrvsimi/projects/argus');
const originRoot = fs.realpathSync(path.join(root, 'test/vulnerable-repos/Origin'));
const allowedRepos = new Set(['origin-dollar', 'arm-oeth', 'ousd-governance']);
const scopePath = path.join(root, 'src/knowledge/scopes/origin-protocol.scope');
const profilePath = path.join(root, 'src/knowledge/protocols/origin-protocol.json');
const scope = fs.readFileSync(scopePath, 'utf8').split(/\r?\n/u)
  .map((line) => line.trim()).filter((line) => line && !line.startsWith('#'));
const scopeSet = new Set(scope);
const stats = {};
const files = [];
const closureMisses = [];
const unresolvedRelativeImports = [];
const importPattern = /\bimport\s+(?:[^'";]*?\s+from\s+)?["']([^"']+)["']\s*;/gu;

for (const relative of scope) {
  const repo = relative.split('/')[0];
  if (!allowedRepos.has(repo)) throw new Error(`undeclared repository: ${repo}`);
  const absolute = fs.realpathSync(path.join(originRoot, relative));
  if (!absolute.startsWith(fs.realpathSync(path.join(originRoot, repo)) + path.sep)) {
    throw new Error(`scope escape: ${relative}`);
  }
  const content = fs.readFileSync(absolute, 'utf8');
  const bytes = Buffer.byteLength(content);
  const record = stats[repo] ??= { files: 0, bytes: 0, lines: 0 };
  record.files++;
  record.bytes += bytes;
  record.lines += content.split(/\r?\n/u).length;
  files.push({ path: relative, bytes });

  for (const match of content.matchAll(importPattern)) {
    const specifier = match[1];
    if (!specifier.startsWith('.')) continue;
    const candidate = path.resolve(path.dirname(absolute), specifier);
    const variants = path.extname(candidate) ? [candidate] : [`${candidate}.sol`, candidate];
    const resolved = variants.find((entry) => fs.existsSync(entry));
    if (!resolved) {
      unresolvedRelativeImports.push({ source: relative, importHash: crypto.createHash('sha256').update(specifier).digest('hex') });
      continue;
    }
    const imported = path.relative(originRoot, fs.realpathSync(resolved)).split(path.sep).join('/');
    if (!scopeSet.has(imported)) closureMisses.push({ source: relative, imported });
  }
}

const profile = JSON.parse(fs.readFileSync(profilePath, 'utf8'));
const summarize = (value) => Array.isArray(value) ? value.length
  : value && typeof value === 'object' ? Object.keys(value).length : value == null ? 0 : 1;
const profileShape = Object.fromEntries(Object.entries(profile).map(([key, value]) => [key, summarize(value)]));
const profileFileRefs = [
  ...(profile.aggressiveSearchAreas ?? []).flatMap((entry) => [entry.file]),
  ...(profile.criticalFlows ?? []).flatMap((entry) => entry.targetFiles ?? []),
  ...(profile.specificChecks ?? []).flatMap((entry) => entry.targetFiles ?? []),
].filter((entry) => typeof entry === 'string');
const refResolution = { exact: 0, uniqueSuffix: 0, ambiguous: [], missing: [] };
for (const reference of [...new Set(profileFileRefs)]) {
  const normalized = reference.replace(/:\d+(?:-\d+)?$/u, '').replace(/^\.\//u, '');
  if (scopeSet.has(normalized)) {
    refResolution.exact++;
    continue;
  }
  const matches = scope.filter((entry) => entry === normalized || entry.endsWith(`/${normalized}`));
  if (matches.length === 1) refResolution.uniqueSuffix++;
  else if (matches.length > 1) refResolution.ambiguous.push({ reference: normalized, matches });
  else refResolution.missing.push(normalized);
}
console.log(JSON.stringify({
  scope: {
    sha256: crypto.createHash('sha256').update(fs.readFileSync(scopePath)).digest('hex'),
    entries: scope.length,
    bytes: files.reduce((sum, file) => sum + file.bytes, 0),
    lines: Object.values(stats).reduce((sum, record) => sum + record.lines, 0),
    byRepository: stats,
    largestFiles: files.sort((left, right) => right.bytes - left.bytes).slice(0, 12),
    closureMisses,
    unresolvedRelativeImports,
  },
  profile: {
    sha256: crypto.createHash('sha256').update(fs.readFileSync(profilePath)).digest('hex'),
    topLevelShape: profileShape,
    protocol: typeof profile.protocol === 'string' ? profile.protocol : null,
    scopeFile: profile.auditScope?.scopeFile ?? profile.scopeFile ?? null,
    scopeFileSha256: profile.auditScope?.scopeFileSha256 ?? profile.scopeFileSha256 ?? null,
    fileReferences: { total: profileFileRefs.length, unique: new Set(profileFileRefs).size, resolution: refResolution },
  },
}));
