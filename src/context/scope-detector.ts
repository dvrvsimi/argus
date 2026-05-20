/**
 * Scope Detection for Bug Bounties & Competitions
 *
 * Detects and parses scope files from major platforms:
 * - Code4rena: scope.txt with file paths
 * - Sherlock: SCOPE.md with markdown tables
 * - CodeHawks: scope.txt or README section
 * - Immunefi: Web page with contract addresses (requires URL)
 *
 * Design rule: explicit scope ALWAYS overrides recon's judgment.
 * If a scope file exists, we use it — recon is only for repos without scope.
 */

import { readFile } from 'fs/promises';
import { dirname, join } from 'path';
import { existsSync } from 'fs';
import { glob } from 'glob';

// ─── Types ───────────────────────────────────────────────────────────────────

export type ScopePlatform = 'code4rena' | 'sherlock' | 'codehawks' | 'immunefi' | 'unknown';

export interface ImmunefiProgramAsset {
  id?: string;
  type: string;
  url?: string;
  description: string;
  isPrimacyOfImpact?: boolean;
  contractNames: string[];
}

export function isLikelyNonCodeImmunefiAsset(asset: Pick<ImmunefiProgramAsset, 'description' | 'url'>): boolean {
  const description = asset.description.trim().toLowerCase();
  if (description !== 'primacy of impact') return false;

  if (!asset.url) return true;

  try {
    const parsed = new URL(asset.url);
    return parsed.hostname === 'immunefi.com' || parsed.hostname.endsWith('.immunefi.com');
  } catch {
    return false;
  }
}

export interface DetectedScope {
  platform: ScopePlatform;
  source: string;           // file path or URL
  inScope: string[];        // file paths (relative to repo root)
  outOfScope: string[];     // explicitly excluded paths
  explicit: boolean;        // true if from scope file, false if guessed
}

function normalizeScopePath(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/^\/+/, '')
    .replace(/\/+/g, '/');
}

// ─── Main Entry Point ────────────────────────────────────────────────────────

/**
 * Detect scope from repo files. Checks for scope.txt, SCOPE.md, contest.json.
 * Returns null if no scope file found (recon will decide).
 */
export async function detectScope(repoPath: string): Promise<DetectedScope | null> {
  // Priority order: more specific files first
  const checks: Array<{
    file: string;
    platform: ScopePlatform;
    parser: (content: string) => { inScope: string[]; outOfScope: string[] };
  }> = [
    { file: 'scope.txt', platform: 'code4rena', parser: parseScopeTxt },
    { file: 'SCOPE.md', platform: 'sherlock', parser: parseScopeMd },
    { file: 'Scope.md', platform: 'sherlock', parser: parseScopeMd },
    { file: '.scope', platform: 'unknown', parser: parseScopeTxt },
  ];

  for (const check of checks) {
    const filePath = join(repoPath, check.file);
    if (existsSync(filePath)) {
      try {
        const content = await readFile(filePath, 'utf-8');
        const parsed = check.parser(content);

        // Expand globs to actual files
        const expanded = await expandScopeGlobs(parsed.inScope, repoPath);

        return {
          platform: check.platform,
          source: filePath,
          inScope: expanded,
          outOfScope: parsed.outOfScope,
          explicit: true,
        };
      } catch (e) {
        console.warn(`[SCOPE] Failed to parse ${check.file}:`, e);
      }
    }
  }

  // Check for contest.json (Code4rena v2 format)
  const contestJson = join(repoPath, 'contest.json');
  if (existsSync(contestJson)) {
    try {
      const content = JSON.parse(await readFile(contestJson, 'utf-8'));
      if (content.scope && Array.isArray(content.scope)) {
        const expanded = await expandScopeGlobs(content.scope, repoPath);
        return {
          platform: 'code4rena',
          source: contestJson,
          inScope: expanded,
          outOfScope: content.outOfScope || [],
          explicit: true,
        };
      }
    } catch (e) {
      console.warn('[SCOPE] Failed to parse contest.json:', e);
    }
  }

  return null;
}

// ─── Parsers ─────────────────────────────────────────────────────────────────

/**
 * Parse Code4rena scope.txt format.
 * Format: one file path per line, # for comments, empty lines ignored.
 * Lines starting with ! are out-of-scope.
 */
export function parseScopeTxt(content: string): { inScope: string[]; outOfScope: string[] } {
  const inScope: string[] = [];
  const outOfScope: string[] = [];

  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed.startsWith('!')) {
      outOfScope.push(normalizeScopePath(trimmed.slice(1).trim()));
    } else {
      inScope.push(normalizeScopePath(trimmed));
    }
  }

  return { inScope, outOfScope };
}

/**
 * Parse Sherlock SCOPE.md format.
 * Format: markdown with tables containing file paths.
 * Looks for | File | or | Contract | columns.
 */
function parseScopeMd(content: string): { inScope: string[]; outOfScope: string[] } {
  const inScope: string[] = [];
  const outOfScope: string[] = [];

  // Find markdown tables and extract file paths
  const lines = content.split('\n');
  let inTable = false;
  let fileColumnIndex = -1;
  let isOutOfScopeSection = false;

  for (const line of lines) {
    const lower = line.toLowerCase();

    // Track section headers
    if (lower.includes('out of scope') || lower.includes('out-of-scope')) {
      isOutOfScopeSection = true;
    } else if (lower.includes('in scope') || lower.includes('in-scope') ||
               (lower.startsWith('#') && !lower.includes('out'))) {
      isOutOfScopeSection = false;
    }

    // Detect table header
    if (line.includes('|') && (lower.includes('file') || lower.includes('contract') || lower.includes('path'))) {
      const columns = line.split('|').map(c => c.trim().toLowerCase());
      fileColumnIndex = columns.findIndex(c =>
        c === 'file' || c === 'contract' || c === 'path' || c.includes('file')
      );
      inTable = true;
      continue;
    }

    // Skip table separator
    if (line.match(/^\s*\|[\s\-:|]+\|\s*$/)) {
      continue;
    }

    // Parse table row
    if (inTable && line.includes('|') && fileColumnIndex >= 0) {
      const columns = line.split('|').map(c => c.trim());
      if (columns[fileColumnIndex]) {
        // Extract path, handle markdown links
        let path = columns[fileColumnIndex];
        const linkMatch = path.match(/\[([^\]]+)\]\([^)]+\)/);
        if (linkMatch) path = linkMatch[1];

        // Clean up path
        path = path.replace(/`/g, '').trim();
        if (path && !path.startsWith('-') && path.includes('/') || path.endsWith('.sol') || path.endsWith('.rs')) {
          if (isOutOfScopeSection) {
            outOfScope.push(path);
          } else {
            inScope.push(path);
          }
        }
      }
    }

    // End of table
    if (inTable && !line.includes('|') && line.trim()) {
      inTable = false;
      fileColumnIndex = -1;
    }
  }

  // Also look for code blocks with file lists
  const codeBlockMatch = content.match(/```[^\n]*\n([\s\S]*?)```/g);
  if (codeBlockMatch) {
    for (const block of codeBlockMatch) {
      const blockContent = block.replace(/```[^\n]*\n/, '').replace(/```$/, '');
      for (const line of blockContent.split('\n')) {
        const trimmed = line.trim();
        if (trimmed && (trimmed.endsWith('.sol') || trimmed.endsWith('.rs') || trimmed.includes('/'))) {
          if (!inScope.includes(trimmed) && !outOfScope.includes(trimmed)) {
            inScope.push(trimmed);
          }
        }
      }
    }
  }

  return { inScope, outOfScope };
}

// ─── Immunefi Support ────────────────────────────────────────────────────────

/**
 * Fetch Immunefi scope from community-maintained JSON mirror.
 *
 * Immunefi pages are client-side rendered (Next.js RSC), so we can't scrape
 * directly. Instead, we use the infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial
 * mirror which is updated daily via bot.
 *
 * Data source: https://github.com/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial
 * URL pattern: https://cdn.jsdelivr.net/gh/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial/project/{program-id}.json
 *
 * @param immunefiUrl - Full Immunefi URL (e.g., https://immunefi.com/bug-bounty/layerzero/scope/)
 * @returns Array of contract names from the scope
 */
export async function fetchImmunefiAssets(immunefiUrl: string): Promise<ImmunefiProgramAsset[]> {
  // Extract program ID: immunefi.com/bug-bounty/{id}/... → {id}
  const match = immunefiUrl.match(/bug-bounty\/([^\/]+)/);
  if (!match) {
    throw new Error(`Invalid Immunefi URL: ${immunefiUrl}. Expected format: https://immunefi.com/bug-bounty/{program}/...`);
  }
  const programId = match[1];

  // Use actively maintained mirror via jsDelivr CDN
  const jsonUrl = `https://cdn.jsdelivr.net/gh/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial/project/${programId}.json`;

  console.log(`[SCOPE] Fetching Immunefi scope for '${programId}' from mirror...`);

  const response = await fetch(jsonUrl);
  if (!response.ok) {
    throw new Error(`Immunefi program not found: ${programId}. URL: ${jsonUrl} (status: ${response.status})`);
  }

  const data = await response.json() as {
    id: string;
    project: string;
    assets: Array<{
      id?: string;
      type: string;
      url?: string;
      description?: string;  // Contract name is in description, not name
      isPrimacyOfImpact?: boolean;
    }>;
  };

  // Extract contract names from smart_contract assets.
  // Immunefi descriptions are not consistently filename-shaped:
  // examples include "Foo.sol V2", "Bar V2", or "Baz.sol (EVM)".
  const assets = data.assets
    .filter(a => a.type === 'smart_contract')
    .map((asset) => ({
      id: asset.id,
      type: asset.type,
      url: asset.url,
      description: asset.description ?? '',
      isPrimacyOfImpact: asset.isPrimacyOfImpact,
      contractNames: asset.description ? normalizeImmunefiContractDescription(asset.description) : [],
    }))
    .filter((asset) => !isLikelyNonCodeImmunefiAsset(asset));

  console.log(`[SCOPE] Found ${assets.length} smart contract assets in Immunefi scope for '${data.project}'`);

  return assets;
}

export async function fetchImmunefiScope(immunefiUrl: string): Promise<string[]> {
  const assets = await fetchImmunefiAssets(immunefiUrl);
  return unique(assets.flatMap((asset) => asset.contractNames));
}

function normalizeImmunefiContractDescription(description: string): string[] {
  const cleaned = description
    .trim()
    .replace(/[`'"]/g, '')
    .replace(/\s*\([^)]+\)\s*$/g, '')
    .replace(/\s+/g, ' ');

  const candidates = new Set<string>();
  const addFromSegment = (segment: string): void => {
    const piece = segment.trim();
    if (!piece) return;
    addCandidate(piece);

    const solMatch = piece.match(/([A-Za-z_][A-Za-z0-9_]*)\.sol\b/i);
    if (solMatch) addCandidate(solMatch[1]);

    const spacedVersionMatch = piece.match(/^([A-Za-z_][A-Za-z0-9_]*)\s+(V\d+)$/i);
    if (spacedVersionMatch) {
      addCandidate(`${spacedVersionMatch[1]}${spacedVersionMatch[2]}`);
      addCandidate(spacedVersionMatch[1]);
    }

    const leadingIdentifierMatch = piece.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s*[:\-–—].*)?$/);
    if (leadingIdentifierMatch) addCandidate(leadingIdentifierMatch[1]);
  };

  const addCandidate = (value: string) => {
    const normalized = value.trim().replace(/\s+/g, '');
    if (!normalized) return;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(normalized)) return;
    candidates.add(normalized);
  };

  addFromSegment(cleaned);

  for (const segment of cleaned.split(/\s*(?:,|\/|&|\band\b)\s*/i)) {
    addFromSegment(segment);
  }

  return [...candidates];
}


/** Directories that contain deployment artifacts, scripts, or vendored copies — never auditable source. */
const SCOPE_IGNORE = [
  '**/node_modules/**',
  '**/lib/**',
  '**/forge-std/**',
  '**/deployments/**',
  '**/deployments-zk/**',
  '**/script/**',
  '**/deploy/**',
  '**/test/**',
  '**/mocks/**',
];

/**
 * Given multiple glob matches for the same contract name, prefer the canonical
 * source path (contains /src/) over deployment copies or duplicates.
 */
function preferSourcePath(paths: string[]): string {
  // Prefer paths under a src/ directory (canonical source)
  const srcPaths = paths.filter(p => /\bsrc\//.test(p));
  if (srcPaths.length > 0) return srcPaths[0];
  const abiPaths = paths.filter(p => /\babis?\//i.test(p));
  if (abiPaths.length > 0) return abiPaths[0];
  // Fallback: shortest path (least nested = more likely canonical)
  return paths.sort((a, b) => a.length - b.length)[0];
}

/** Common token/chain suffixes used in deployment names but not in source files. Sorted longest-first. */
const DEPLOYMENT_SUFFIXES = [
  'Native', 'METIS', 'WETH', 'WBTC', 'mETH', 'EURC', 'USDC', 'USDT', 'ETH', 'DAI',
].sort((a, b) => b.length - a.length);

/**
 * Strip deployment suffixes to get base contract name.
 * e.g., "FeeLibV1ETH" → "FeeLibV1", "StargatePoolUSDT" → "StargatePool"
 * Checks longest suffixes first to avoid partial matches (mETH before ETH).
 */
function stripDeploymentSuffix(name: string): string | null {
  for (const suffix of DEPLOYMENT_SUFFIXES) {
    if (name.endsWith(suffix) && name.length > suffix.length) {
      return name.slice(0, -suffix.length);
    }
  }
  return null;
}

/**
 * Strip common proxy wrappers from deployed names.
 * e.g. Proxy__LightBridge -> LightBridge, Proxy_LightBridge -> LightBridge
 */
function stripProxyPrefix(name: string): string | null {
  const stripped = name.replace(/^Proxy_+/, '').replace(/^Proxy/, '');
  return stripped !== name && stripped.length > 0 ? stripped : null;
}

function unique<T>(values: T[]): T[] {
  return [...new Set(values)];
}

function normalizeContractIdentifier(value: string): string {
  return value
    .trim()
    .replace(/[`'"]/g, '')
    .replace(/\.sol\b/gi, '')
    .replace(/\s*\([^)]+\)\s*$/g, '')
    .replace(/[\s\-_]+/g, '')
    .toLowerCase();
}

function splitContractTokens(value: string): string[] {
  return value
    .replace(/\.sol\b/gi, '')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .split(/[^A-Za-z0-9]+/)
    .map(token => token.trim().toLowerCase())
    .filter(Boolean);
}

function relatedByFamily(candidateName: string, unmatchedName: string): boolean {
  const candidateNorm = normalizeContractIdentifier(candidateName);
  const unmatchedNorm = normalizeContractIdentifier(unmatchedName);

  if (!candidateNorm || !unmatchedNorm) return false;
  if (candidateNorm === unmatchedNorm) return true;

  const shorter = Math.min(candidateNorm.length, unmatchedNorm.length);
  if (shorter >= 6 && (candidateNorm.startsWith(unmatchedNorm) || unmatchedNorm.startsWith(candidateNorm))) {
    return true;
  }

  const candidateTokens = new Set(splitContractTokens(candidateName));
  const unmatchedTokens = new Set(splitContractTokens(unmatchedName));
  let overlap = 0;
  for (const token of candidateTokens) {
    if (unmatchedTokens.has(token)) overlap += 1;
  }

  return overlap >= 2;
}

/**
 * When Immunefi scope resolves to ABI/config/docs rather than Solidity source,
 * widen to the local artifact neighborhood so the audit still has enough
 * deployment-facing context to reason about the scoped live surface.
 */
export async function expandArtifactBackedScope(
  initialPaths: string[],
  repoPath: string,
): Promise<string[]> {
  const expanded = new Set(initialPaths);

  for (const path of initialPaths) {
    // ABI-heavy subgraph/package layout:
    // packages/foo/bar/abis/Contract.json
    const abiMatch = path.match(/^(.*\/)(abis)\/[^/]+\.json$/);
    if (abiMatch) {
      const baseDir = abiMatch[1].replace(/\/$/, '');
      const siblingPatterns = [
        `${baseDir}/networks.json`,
        `${baseDir}/config/*.json`,
        `${baseDir}/src/**/*.ts`,
        `${baseDir}/src/**/*.js`,
        `${baseDir}/schema.graphql`,
        `${baseDir}/subgraph*.yaml`,
        `${baseDir}/subgraph*.yml`,
        `${baseDir}/README.md`,
        `${baseDir}/readme.md`,
        `${baseDir}/package.json`,
      ];
      for (const pattern of siblingPatterns) {
        const matches = await glob(pattern, { cwd: repoPath, ignore: SCOPE_IGNORE });
        for (const m of matches) expanded.add(m);
      }
      continue;
    }

    // Config-first package layout:
    // packages/foo/bar/config/mainnet.json
    const configMatch = path.match(/^(.*\/)(config)\/[^/]+\.json$/);
    if (configMatch) {
      const baseDir = configMatch[1].replace(/\/$/, '');
      const siblingPatterns = [
        `${baseDir}/abis/*.json`,
        `${baseDir}/networks.json`,
        `${baseDir}/src/**/*.ts`,
        `${baseDir}/src/**/*.js`,
        `${baseDir}/schema.graphql`,
        `${baseDir}/subgraph*.yaml`,
        `${baseDir}/subgraph*.yml`,
        `${baseDir}/README.md`,
        `${baseDir}/readme.md`,
        `${baseDir}/package.json`,
      ];
      for (const pattern of siblingPatterns) {
        const matches = await glob(pattern, { cwd: repoPath, ignore: SCOPE_IGNORE });
        for (const m of matches) expanded.add(m);
      }
    }
  }

  return [...expanded];
}

/**
 * Match contract names to source files in the repo.
 * Tries exact filename match first, then base name (stripped suffix), then greps for contract declaration.
 * Excludes deployment artifacts, test files, and vendored copies.
 * Deduplicates by preferring src/ paths over deployment copies.
 */
export async function matchContractNamesToFiles(
  contractNames: string[],
  repoPath: string
): Promise<string[]> {
  const matches: string[] = [];
  console.log(`[SCOPE] Matching ${contractNames.length} contract names against repo: ${repoPath}`);

  for (const name of contractNames) {
    // Try exact filename match
    const exactMatches = await glob(`**/${name}.sol`, {
      cwd: repoPath,
      ignore: SCOPE_IGNORE,
    });

    if (exactMatches.length > 0) {
      const selected = preferSourcePath(exactMatches);
      console.log(`[SCOPE]   ${name} → ${selected}`);
      matches.push(selected);
      continue;
    }

    // Try proxy wrapper prefix stripping (Proxy__LightBridge -> LightBridge)
    const unproxiedName = stripProxyPrefix(name);
    if (unproxiedName) {
      const unproxiedMatches = await glob(`**/${unproxiedName}.sol`, {
        cwd: repoPath,
        ignore: SCOPE_IGNORE,
      });
      if (unproxiedMatches.length > 0) {
        const selected = preferSourcePath(unproxiedMatches);
        console.log(`[SCOPE]   ${name} → ${selected} (unproxied: ${unproxiedName})`);
        matches.push(selected);
        continue;
      }
    }

    // Try stripping deployment suffix (FeeLibV1ETH → FeeLibV1)
    const baseName = stripDeploymentSuffix(name);
    if (baseName) {
      const baseMatches = await glob(`**/${baseName}.sol`, {
        cwd: repoPath,
        ignore: SCOPE_IGNORE,
      });
      if (baseMatches.length > 0) {
        const selected = preferSourcePath(baseMatches);
        console.log(`[SCOPE]   ${name} → ${selected} (base: ${baseName})`);
        matches.push(selected);
        continue;
      }
    }

    // Try ABI artifacts when source is not shipped in the repo.
    // This is important for repos that include live scoped contract ABIs/docs
    // but not the Solidity implementation itself.
    const abiCandidates = [name, unproxiedName, baseName].filter((v): v is string => Boolean(v));
    let abiSelected = false;
    for (const candidateName of abiCandidates) {
      const abiMatches = [
        ...await glob(`**/abis/${candidateName}.json`, { cwd: repoPath, ignore: SCOPE_IGNORE }),
        ...await glob(`**/${candidateName}.abi.json`, { cwd: repoPath, ignore: SCOPE_IGNORE }),
      ];
      if (abiMatches.length > 0) {
        const selected = preferSourcePath(abiMatches);
        const detail = candidateName === name ? 'abi' : `abi:${candidateName}`;
        console.log(`[SCOPE]   ${name} → ${selected} (${detail})`);
        matches.push(selected);
        abiSelected = true;
        break;
      }
    }
    if (abiSelected) {
      continue;
    }

    // Try finding contract declaration in source files
    try {
      const allSolFiles = await glob('**/*.sol', {
        cwd: repoPath,
        ignore: SCOPE_IGNORE,
      });

      for (const file of allSolFiles) {
        const content = await readFile(join(repoPath, file), 'utf-8');
        if (new RegExp(`\\bcontract\\s+${name}\\s*[{\\s]`).test(content)) {
          console.log(`[SCOPE]   ${name} → ${file} (declaration)`);
          matches.push(file);
          break;
        }
      }
    } catch {
      // Ignore glob/read errors
    }
  }

  return unique(matches);
}

export async function completeScopedContractFamilies(
  contractNames: string[],
  matchedFiles: string[],
  repoPath: string,
): Promise<string[]> {
  const matched = new Set(matchedFiles);
  const matchedStems = new Set(
    matchedFiles
      .filter(file => file.endsWith('.sol'))
      .map(file => file.replace(/^.*\//, '').replace(/\.sol$/, '')),
  );
  const unmatchedNames = unique(
    contractNames.filter(name => !matchedStems.has(name)),
  );

  if (matchedFiles.length === 0 || unmatchedNames.length === 0) {
    return matchedFiles;
  }

  const directories = unique(
    matchedFiles
      .filter(file => file.endsWith('.sol'))
      .map(file => dirname(file)),
  );

  for (const directory of directories) {
    const siblingCandidates = await glob(`${directory}/*.sol`, {
      cwd: repoPath,
      ignore: SCOPE_IGNORE,
    });

    for (const file of siblingCandidates) {
      if (matched.has(file)) continue;

      const stem = file.replace(/^.*\//, '').replace(/\.sol$/, '');
      if (/^(Test|Mock)/.test(stem) || /^WETH\d*$/.test(stem)) continue;

      const isFamilyMatch = unmatchedNames.some(name => relatedByFamily(stem, name));
      if (!isFamilyMatch) continue;

      matched.add(file);
      console.log(`[SCOPE]   ${stem} → ${file} (family-complete)`);
    }
  }

  return [...matched];
}

// ─── Glob Expansion ──────────────────────────────────────────────────────────

/**
 * Expand glob patterns in scope list to actual file paths.
 */
async function expandScopeGlobs(patterns: string[], repoPath: string): Promise<string[]> {
  const expanded: string[] = [];

  for (const pattern of patterns) {
    const normalizedPattern = normalizeScopePath(pattern);
    // Check if it's a glob pattern
    if (normalizedPattern.includes('*') || normalizedPattern.includes('?')) {
      const matches = await glob(normalizedPattern, {
        cwd: repoPath,
        ignore: ['node_modules/**', 'lib/**', 'forge-std/**'],
      });
      expanded.push(...matches.map(normalizeScopePath));
    } else {
      // Direct file path — verify it exists
      const fullPath = join(repoPath, normalizedPattern);
      if (existsSync(fullPath)) {
        expanded.push(normalizedPattern);
      } else {
        // Maybe it's relative from a subdir, try to find it
        const found = await glob(`**/${normalizedPattern}`, {
          cwd: repoPath,
          ignore: ['node_modules/**', 'lib/**', 'forge-std/**'],
        });
        if (found.length > 0) {
          expanded.push(...found.map(normalizeScopePath));
        } else {
          // Keep it anyway — might be created later or typo in scope file
          console.warn(`[SCOPE] File not found: ${normalizedPattern}`);
          expanded.push(normalizedPattern);
        }
      }
    }
  }

  return [...new Set(expanded)];
}

// ─── Formatting for Prompts ──────────────────────────────────────────────────

/**
 * Format detected scope for injection into recon/hunter prompts.
 */
export function formatScopeForRecon(scope: DetectedScope): string {
  const lines: string[] = [
    `## Explicit Scope Definition (${scope.platform.toUpperCase()})`,
    '',
    `Source: \`${scope.source}\``,
    '',
    '**CRITICAL: You MUST audit ONLY the files listed below. Do NOT select other files.**',
    '',
    '### In-Scope Files',
  ];

  for (const file of scope.inScope) {
    lines.push(`- \`${file}\``);
  }

  if (scope.outOfScope.length > 0) {
    lines.push('', '### Out-of-Scope (DO NOT audit)');
    for (const file of scope.outOfScope) {
      lines.push(`- \`${file}\``);
    }
  }

  lines.push('', '---', '');
  return lines.join('\n');
}

/**
 * Create a DetectedScope from Immunefi URL + repo path.
 * Fetches contract names from Immunefi mirror, matches to source files in repo.
 *
 * @param immunefiUrl - Immunefi bounty URL (e.g., https://immunefi.com/bug-bounty/layerzero/scope/)
 * @param repoPath - Path to the repository to search
 */
export async function createImmunefiScope(
  immunefiUrl: string,
  repoPath: string
): Promise<DetectedScope> {
  const contractNames = await fetchImmunefiScope(immunefiUrl);
  const matchedFiles = await matchContractNamesToFiles(contractNames, repoPath);
  const completedFiles = await completeScopedContractFamilies(contractNames, matchedFiles, repoPath);
  const files = await expandArtifactBackedScope(completedFiles, repoPath);

  return {
    platform: 'immunefi',
    source: immunefiUrl,
    inScope: files,
    outOfScope: [],
    explicit: files.length > 0,
  };
}
