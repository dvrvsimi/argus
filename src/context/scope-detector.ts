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

import { dirname, join } from 'path';
import { glob } from 'glob';
import { minimatch } from 'minimatch';
import {
  resolveScopeDeclaration,
  readContainedTextFile,
  ScopeResolutionError,
  type ResolvedScope,
  type ScopeDeclaration,
  type ScopePlatform,
} from './scope-resolver.js';
import { isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';

export type { ScopePlatform } from './scope-resolver.js';

const MAX_SCOPE_DECLARATION_BYTES = 1024 * 1024;
const MAX_CONTRACT_DISCOVERY_BYTES = 4 * 1024 * 1024;

export interface SealedScopeInventory {
  files: readonly string[];
  readText(path: string, maxBytes: number): Promise<string | null>;
}

function inventoryMatches(inventory: SealedScopeInventory, pattern: string): string[] {
  return inventory.files.filter((file) =>
    !SCOPE_IGNORE.some((ignored) => minimatch(file, ignored, { dot: true })) &&
    minimatch(file, pattern, { dot: false }),
  );
}

// ─── Types ───────────────────────────────────────────────────────────────────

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

  // "Primacy of Impact" entries pointing back at immunefi.com are metadata
  // about scoping rules, not code. Always drop.
  if (description === 'primacy of impact') {
    if (!asset.url) return true;
    try {
      const parsed = new URL(asset.url);
      if (parsed.hostname === 'immunefi.com' || parsed.hostname.endsWith('.immunefi.com')) {
        return true;
      }
    } catch {
      return false;
    }
  }

  // Catalog-style smart_contract entries: the asset URL points at a
  // *registry* page (wiki, release index, tags index) rather than a single
  // verified deployment. Some programs list their assets this way —
  // descriptions like "Smart Contracts" or "<project> contracts" with
  // URLs at github.com/<org>/<repo>/wiki/* or .../releases. The Immunefi
  // mirror's description-to-contract-name normalizer slugifies the
  // description to a synthetic identifier (e.g. "SmartContracts") that
  // never matches any real source file, and the remote explorer fetcher
  // can't follow a wiki page either, so these would hard-abort the audit
  // even though the program is perfectly auditable from its repo. Filter
  // them out so the rest of the pipeline (local repo matching, manifest
  // write, scope detection) runs unblocked.
  if (asset.url) {
    try {
      const parsed = new URL(asset.url);
      if (parsed.hostname === 'github.com') {
        const path = parsed.pathname.replace(/\/+$/, '');
        // org/repo/wiki or org/repo/wiki/<page>
        if (/^\/[^/]+\/[^/]+\/wiki(?:\/|$)/.test(path)) return true;
        // org/repo/releases (bare index, NOT /releases/tag/<version>)
        if (/^\/[^/]+\/[^/]+\/releases$/.test(path)) return true;
        // org/repo/tags (bare index)
        if (/^\/[^/]+\/[^/]+\/tags$/.test(path)) return true;
        // Note: we intentionally do NOT filter bare org/repo URLs. A
        // program may legitimately point at a repo root while providing a
        // parseable contract description (e.g., "<ContractName>.sol V2")
        // that the local-resolution pipeline can match against a real file.
        // Filtering on repo-root would silently break those.
      }
    } catch {
      /* fall through — unparseable URL is not catalog evidence */
    }
  }

  return false;
}

export interface DetectedScope {
  platform: ScopePlatform;
  source: string;           // file path or URL
  inScope: string[];        // file paths (relative to repo root)
  outOfScope: string[];     // explicitly excluded paths
  explicit: boolean;        // true if from scope file, false if guessed
  /** Unified resolution behind this scope (primary/evidence/excluded +
   * per-pattern diagnostics). Present for every adapter-resolved scope. */
  resolved?: ResolvedScope;
}

/**
 * Result of parsing a recognized scope file, before glob resolution.
 * `ambiguous` holds paths lifted from Markdown tables/code blocks OUTSIDE any
 * in-scope/out-of-scope section. They are authorized as evidence only: an
 * unsectioned mention is useful context, but is not an affirmative grant to
 * originate a reportable finding.
 */
interface ParsedScopeFile {
  inScope: string[];
  outOfScope: string[];
  ambiguous?: string[];
}

function normalizeScopePath(rawPath: string): string {
  return rawPath
    .trim()
    .replace(/\\/g, '/')
    .replace(/^\.\//, '')
    .replace(/\/+/g, '/');
}

// ─── Main Entry Point ────────────────────────────────────────────────────────

/**
 * Detect scope from repo files. Checks for scope.txt, SCOPE.md, contest.json.
 * Returns null if no scope file found (recon will decide).
 *
 * Fail-closed (roadmap Phase 1.1/1.2): a RECOGNIZED scope file that is
 * unreadable, malformed, unsafe, or resolves to zero auditable primary files
 * throws ScopeResolutionError — it never falls through to a lower-priority
 * source or to whole-repository selection.
 */
export async function detectScope(repoPath: string): Promise<DetectedScope | null> {
  // Priority order: more specific files first
  const checks: Array<{
    file: string;
    platform: ScopePlatform;
    kind: ScopeDeclaration['kind'];
    parser: (content: string) => ParsedScopeFile;
  }> = [
    { file: 'scope.txt', platform: 'code4rena', kind: 'auto-text', parser: parseScopeTxt },
    { file: 'SCOPE.md', platform: 'sherlock', kind: 'auto-markdown', parser: parseScopeMd },
    { file: 'Scope.md', platform: 'sherlock', kind: 'auto-markdown', parser: parseScopeMd },
    { file: '.scope', platform: 'unknown', kind: 'auto-text', parser: parseScopeTxt },
  ];

  for (const check of checks) {
    const filePath = join(repoPath, check.file);
    const scopeRead = await readContainedTextFile(repoPath, check.file, {
      maxBytes: MAX_SCOPE_DECLARATION_BYTES,
    });
    if (!scopeRead.ok) {
      if (scopeRead.reason === 'missing') continue;
      // Recognized but unreadable authoritative declaration — stop before
      // recon instead of silently falling to a lower-priority source.
      throw new ScopeResolutionError(
        `Recognized scope file ${check.file} exists but is not a safe bounded file: ${scopeRead.detail}`,
      );
    }

    const parsed = check.parser(scopeRead.content);
    const declaration: ScopeDeclaration = {
      source: filePath,
      kind: check.kind,
      platform: check.platform,
      includes: parsed.inScope,
      ambiguousIncludes: parsed.ambiguous,
      excludes: parsed.outOfScope,
      authoritative: true,
    };
    const resolved = await resolveScopeDeclaration(repoPath, declaration);

    return {
      platform: check.platform,
      source: filePath,
      inScope: resolved.primaryFiles,
      outOfScope: resolved.excludedFiles,
      explicit: true,
      resolved,
    };
  }

  // Check for contest.json (Code4rena v2 format)
  const contestJson = join(repoPath, 'contest.json');
  const contestRead = await readContainedTextFile(repoPath, 'contest.json', {
    maxBytes: MAX_SCOPE_DECLARATION_BYTES,
  });
  if (contestRead.ok) {
    let content: { scope?: unknown; outOfScope?: unknown };
    try {
      content = JSON.parse(contestRead.content);
    } catch (e) {
      throw new ScopeResolutionError(
        `Recognized scope file contest.json exists but is malformed: ${e instanceof Error ? e.message : String(e)}`,
      );
    }
    if (Array.isArray(content.scope)) {
      const declaration: ScopeDeclaration = {
        source: contestJson,
        kind: 'contest-json',
        platform: 'code4rena',
        includes: content.scope.filter((p): p is string => typeof p === 'string'),
        // outOfScope entries are expanded and subtracted exactly like every
        // other exclusion source (previously passed raw and never matched).
        excludes: Array.isArray(content.outOfScope)
          ? content.outOfScope.filter((p): p is string => typeof p === 'string')
          : [],
        authoritative: true,
      };
      const resolved = await resolveScopeDeclaration(repoPath, declaration);
      return {
        platform: 'code4rena',
        source: contestJson,
        inScope: resolved.primaryFiles,
        outOfScope: resolved.excludedFiles,
        explicit: true,
        resolved,
      };
    }
    if (content.scope !== undefined) {
      // A `scope` key of the wrong shape is a recognized-but-malformed
      // authoritative declaration — fail closed, never fall through.
      throw new ScopeResolutionError(
        'Recognized scope file contest.json is malformed: `scope` must be an array of path/glob strings',
      );
    }
    // A contest.json that exists but carries no `scope` key at all yields
    // zero usable in-scope entries. Silently ignoring it (the old behavior)
    // fails OPEN into whole-repository selection even though an
    // authoritative declaration file is present — fail closed like every
    // other malformed authoritative declaration.
    throw new ScopeResolutionError(
      'Recognized scope file contest.json exists but declares no `scope` array (zero usable in-scope entries); refusing whole-repository fallback',
    );
  } else if (contestRead.reason !== 'missing') {
    throw new ScopeResolutionError(
      `Recognized scope file contest.json exists but is not a safe bounded file: ${contestRead.detail}`,
    );
  }

  return null;
}

// ─── Parsers ─────────────────────────────────────────────────────────────────

/**
 * Parse Code4rena scope.txt format.
 * Format: one file path per line, # for comments, empty lines ignored.
 * Lines starting with ! are out-of-scope.
 */
export function parseScopeTxt(content: string): ParsedScopeFile {
  const inScope: string[] = [];
  const outOfScope: string[] = [];

  for (const line of content.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;

    if (trimmed.startsWith('!')) {
      const excludedPath = normalizeScopePath(trimmed.slice(1).trim());
      if (excludedPath) outOfScope.push(excludedPath);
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
 *
 * Section provenance (roadmap §1.2): paths lifted from fenced code blocks
 * inside an out-of-scope section are EXCLUDES, not includes (previously every
 * fenced .sol/.rs path-like line entered inScope regardless of the section it
 * appeared in). Code blocks in an in-scope section are includes; code blocks
 * outside any scope section are evidence-only and recorded in `ambiguous` so
 * the resolver preserves their weaker provenance.
 */
function parseScopeMd(content: string): ParsedScopeFile {
  const inScope: string[] = [];
  const outOfScope: string[] = [];
  const ambiguous: string[] = [];

  const lines = content.split('\n');
  let inTable = false;
  let fileColumnIndex = -1;
  // 'in' = in-scope section, 'out' = out-of-scope section, null = no or
  // unrelated section. A new non-scope header ends the current section.
  let section: 'in' | 'out' | null = null;
  let sectionHeadingLevel: number | null = null;
  let inCodeBlock = false;

  for (const line of lines) {
    const lower = line.toLowerCase();

    // Fenced code blocks — section headers do not apply inside them, so the
    // block inherits the section it appeared in.
    if (line.trimStart().startsWith('```')) {
      inCodeBlock = !inCodeBlock;
      inTable = false;
      fileColumnIndex = -1;
      continue;
    }

    if (inCodeBlock) {
      const trimmed = line.trim();
      if (trimmed && (trimmed.endsWith('.sol') || trimmed.endsWith('.rs') || trimmed.includes('/'))) {
        if (section === 'out') {
          if (!outOfScope.includes(trimmed)) outOfScope.push(trimmed);
        } else if (section === 'in') {
          if (!inScope.includes(trimmed) && !outOfScope.includes(trimmed)) {
            inScope.push(trimmed);
          }
        } else if (!ambiguous.includes(trimmed)) {
          ambiguous.push(trimmed);
        }
      }
      continue;
    }

    // Track section headers. ONLY markdown headings (`#`/`##`/... lines)
    // change section state — ordinary prose containing the words "in scope"
    // or "out of scope" (e.g. "This attack is out of scope because…") must
    // NOT flip the section, or table rows / code blocks that follow would be
    // misclassified as excludes.
    const heading = lower.match(/^\s{0,3}(#{1,6})\s+(.+?)\s*#*\s*$/);
    if (heading) {
      const headingLevel = heading[1].length;
      const headingText = heading[2].trim();
      if (headingText.includes('out of scope') || headingText.includes('out-of-scope')) {
        section = 'out';
        sectionHeadingLevel = headingLevel;
      } else if (
        headingText.includes('in scope') ||
        headingText.includes('in-scope') ||
        /^(?:audit\s+)?scope$/.test(headingText)
      ) {
        section = 'in';
        sectionHeadingLevel = headingLevel;
      } else if (sectionHeadingLevel === null || headingLevel <= sectionHeadingLevel) {
        // A sibling/ancestor heading ends the section; a deeper child heading
        // (e.g. `# Scope` → `## Smart Contracts`) inherits its scope role.
        section = null;
        sectionHeadingLevel = null;
      }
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
        if (
          path &&
          !path.startsWith('-') &&
          (path.includes('/') || path.endsWith('.sol') || path.endsWith('.rs'))
        ) {
          if (section === 'out') {
            outOfScope.push(path);
          } else if (section === 'in') {
            inScope.push(path);
          } else {
            ambiguous.push(path);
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

  return { inScope, outOfScope, ambiguous };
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
export async function fetchImmunefiAssets(immunefiUrl: string, signal?: AbortSignal): Promise<ImmunefiProgramAsset[]> {
  // Extract program ID: immunefi.com/bug-bounty/{id}/... → {id}
  const match = immunefiUrl.match(/bug-bounty\/([^\/]+)/);
  if (!match) {
    throw new Error(`Invalid Immunefi URL: ${immunefiUrl}. Expected format: https://immunefi.com/bug-bounty/{program}/...`);
  }
  const programId = match[1];

  // Use actively maintained mirror via jsDelivr CDN
  const jsonUrl = `https://cdn.jsdelivr.net/gh/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial/project/${programId}.json`;

  console.log(`[SCOPE] Fetching Immunefi scope for '${programId}' from mirror...`);

  const response = await fetch(jsonUrl, { signal });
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

export async function fetchImmunefiScope(immunefiUrl: string, signal?: AbortSignal): Promise<string[]> {
  const assets = await fetchImmunefiAssets(immunefiUrl, signal);
  return unique(assets.flatMap((asset) => asset.contractNames));
}

// ─── Known Issues / Out-of-Scope Auto-Acquisition ──────────────────────────
//
// Pulls the program's published known-issues, custom out-of-scope text, and
// custom prohibited activities from the same Immunefi mirror used for scope.
// Protocol-agnostic: works for ANY program-id. The output feeds the
// protocol-context loader, which augments `notABug` so falsifier auto-reject
// catches re-discoveries grounded in the program's own published exclusions.

export interface ImmunefiKnownIssue {
  id?: number;
  link?: string;
  description: string;
  lastUpdatedAt?: string;
  relatedImpactInScope?: string;
}

export interface ImmunefiPublicExclusions {
  programId: string;
  /** Structured `knownIssues` entries — pre-disclosed bugs / acknowledged limitations. */
  knownIssues: ImmunefiKnownIssue[];
  /** Free-text `customOutOfScopeInformation`. */
  customOutOfScopeInformation: string;
  /** Free-text `defaultOutOfScopeSmartContract` (Immunefi's standard SC exclusions). */
  defaultOutOfScopeSmartContract: string;
  /** Custom prohibited activities (array of strings). */
  customProhibitedActivities: string[];
}

/**
 * Fetch the published "out-of-scope" / "known-issues" surface for an
 * Immunefi program. Best-effort: returns empty fields if the mirror is
 * unreachable or the program has no published exclusions.
 *
 * Same mirror, same URL pattern, same protocol-agnostic design as
 * fetchImmunefiAssets — just pulling different fields.
 */
export async function fetchImmunefiKnownIssues(immunefiUrl: string, signal?: AbortSignal): Promise<ImmunefiPublicExclusions> {
  const match = immunefiUrl.match(/bug-bounty\/([^\/]+)/);
  if (!match) {
    throw new Error(`Invalid Immunefi URL: ${immunefiUrl}. Expected format: https://immunefi.com/bug-bounty/{program}/...`);
  }
  const programId = match[1];
  const jsonUrl = `https://cdn.jsdelivr.net/gh/infosec-us-team/Immunefi-Bug-Bounty-Programs-Unofficial/project/${programId}.json`;

  console.log(`[KNOWN-ISSUES] Fetching Immunefi exclusions for '${programId}'...`);

  let response: Response;
  try {
    response = await fetch(jsonUrl, { signal });
  } catch (err) {
    if (isAuditCancellation(err, signal)) {
      throwIfAuditCancelled(signal);
      throw err;
    }
    console.warn(`[KNOWN-ISSUES] Network error for '${programId}': ${(err as Error).message}. Returning empty exclusions.`);
    return emptyExclusions(programId);
  }
  if (!response.ok) {
    console.warn(`[KNOWN-ISSUES] Mirror returned ${response.status} for '${programId}'. Returning empty exclusions.`);
    return emptyExclusions(programId);
  }

  const data = await response.json() as Partial<{
    knownIssues: unknown;
    customOutOfScopeInformation: unknown;
    defaultOutOfScopeSmartContract: unknown;
    customProhibitedActivities: unknown;
  }>;

  const knownIssues = Array.isArray(data.knownIssues)
    ? (data.knownIssues as unknown[])
        .filter((item): item is Record<string, unknown> => typeof item === 'object' && item !== null)
        .filter((item) => typeof item.description === 'string' && (item.description as string).trim().length > 0)
        .map((item) => ({
          id: typeof item.id === 'number' ? item.id : undefined,
          link: typeof item.link === 'string' ? item.link : undefined,
          description: (item.description as string).trim(),
          lastUpdatedAt: typeof item.lastUpdatedAt === 'string' ? item.lastUpdatedAt : undefined,
          relatedImpactInScope: typeof item.relatedImpactInScope === 'string'
            ? item.relatedImpactInScope
            : undefined,
        }))
    : [];

  const customProhibitedActivities = Array.isArray(data.customProhibitedActivities)
    ? (data.customProhibitedActivities as unknown[])
        .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
        .map((item) => item.trim())
    : [];

  const exclusions: ImmunefiPublicExclusions = {
    programId,
    knownIssues,
    customOutOfScopeInformation: typeof data.customOutOfScopeInformation === 'string'
      ? data.customOutOfScopeInformation
      : '',
    defaultOutOfScopeSmartContract: typeof data.defaultOutOfScopeSmartContract === 'string'
      ? data.defaultOutOfScopeSmartContract
      : '',
    customProhibitedActivities,
  };

  console.log(
    `[KNOWN-ISSUES] '${programId}': ${knownIssues.length} knownIssues, ` +
    `${customProhibitedActivities.length} prohibited activities, ` +
    `${exclusions.customOutOfScopeInformation.length}b customOutOfScope, ` +
    `${exclusions.defaultOutOfScopeSmartContract.length}b defaultOutOfScope`
  );

  return exclusions;
}

function emptyExclusions(programId: string): ImmunefiPublicExclusions {
  return {
    programId,
    knownIssues: [],
    customOutOfScopeInformation: '',
    defaultOutOfScopeSmartContract: '',
    customProhibitedActivities: [],
  };
}

/**
 * Render an ImmunefiPublicExclusions object into a list of notABug-shaped
 * prose strings ready for the falsifier auto-reject pipeline. Each string
 * embeds enough context for citesAuthoritativeDocumentation() to recognize
 * it as authoritative (Immunefi-language markers + link URL when available).
 */
// ─── Repo-Side Known-Issues Scanner ─────────────────────────────────────────
//
// Many repos publish known-issues / threat-model / audit-notes files
// directly in the source tree. Names and locations vary, so we glob a
// fixed set of well-known filename patterns from common locations.
// Protocol-agnostic: this is a generic file-finder over a curated allow-list.

/**
 * Common filenames that publish documented design / known issues / threat
 * model. Order matters: shorter / more-canonical names listed first so
 * de-dup prefers them when multiple files exist.
 */
const KNOWN_ISSUES_FILENAME_PATTERNS = [
  'KNOWN_ISSUES.md',
  'KNOWN-ISSUES.md',
  'known-issues.md',
  'known_issues.md',
  'known-issues.txt',
  'known_issues.txt',
  'AUDIT.md',
  'AUDIT_README.md',
  'AUDIT-README.md',
  'audit.md',
  'audit_readme.md',
  'audit-readme.md',
  'AUDIT_NOTES.md',
  'audit_notes.md',
  'audit-notes.md',
  'SECURITY.md',
  'security.md',
  'THREAT_MODEL.md',
  'THREAT-MODEL.md',
  'threat_model.md',
  'threat-model.md',
  'thread-model.md',
] as const;

/**
 * Directories to scan, in priority order. The first hit wins per filename
 * to avoid pulling stale copies from build/dependency dirs.
 */
const KNOWN_ISSUES_SCAN_ROOTS = ['', 'doc', 'docs', 'audit', 'audits', '.audit', 'security', 'spec'];

export interface RepoKnownIssuesFile {
  /** Absolute path on disk. */
  path: string;
  /** Path relative to repo root, for citation in rendered notABug entries. */
  relativePath: string;
  /** Raw file contents. */
  content: string;
}

/**
 * Scan the repository for known-issues / audit-notes / threat-model files.
 * Best-effort; never throws.
 *
 * @param repoRoot Absolute path to the repository root.
 * @param maxFileBytes Skip files larger than this (default 256 KB). Prevents
 *                     accidental ingestion of giant transcripts.
 */
export async function findKnownIssuesInRepo(
  repoRoot: string,
  maxFileBytes = 256 * 1024,
  allowedPaths?: ReadonlySet<string>,
): Promise<RepoKnownIssuesFile[]> {
  // The supplied repo root is an authorization boundary. Do not walk ancestors:
  // a caller auditing `repo/contracts` has not thereby authorized reading
  // `repo/SECURITY.md`, and repository docs are target-controlled input.
  const rootsToScan: string[] = [repoRoot];

  const found = new Map<string, RepoKnownIssuesFile>();

  for (const root of rootsToScan) {
    for (const dir of KNOWN_ISSUES_SCAN_ROOTS) {
      for (const pattern of KNOWN_ISSUES_FILENAME_PATTERNS) {
        const subRelative = dir ? `${dir}/${pattern}` : pattern;
        if (allowedPaths && !allowedPaths.has(subRelative)) continue;
        try {
          const fileRead = await readContainedTextFile(root, subRelative, {
            maxBytes: maxFileBytes,
          });
          if (!fileRead.ok) continue;
          // Dedup by ABSOLUTE path (different roots may resolve to the same
          // file via symlinks; case-insensitive for filename quirks).
          const dedupKey = fileRead.realPath.toLowerCase();
          if (!found.has(dedupKey)) {
            found.set(dedupKey, {
              path: fileRead.realPath,
              relativePath: subRelative,
              content: fileRead.content,
            });
          }
        } catch {
          // unreadable file — skip silently
        }
      }
    }
  }

  const results = [...found.values()];
  if (results.length > 0) {
    console.log(`[KNOWN-ISSUES] Found ${results.length} repo-side documentation file(s): ${results.map((f) => f.relativePath).join(', ')}`);
  }
  return results;
}

/**
 * Render repo-discovered known-issues / audit-notes files into notABug-
 * shaped prose strings. Splits each file on H2 headings (or paragraph
 * boundaries) so the matcher sees individual rules, not one wall of text.
 */
export function repoKnownIssuesToNotABug(files: RepoKnownIssuesFile[]): string[] {
  const out: string[] = [];

  for (const file of files) {
    // Strip code fences (often contain example exploit code; keeping them
    // hurts matching). Then split on markdown H2/H3 headings, else on
    // blank-line paragraph boundaries.
    const stripped = file.content.replace(/```[\s\S]*?```/g, '');
    const segments = stripped
      .split(/\n\s*(?=##\s|###\s)/)
      .flatMap((section) => section.split(/\n\s*\n/))
      .map((s) => s.replace(/\s+/g, ' ').trim())
      .filter((s) => s.length >= 80 && s.length <= 1500);

    for (const segment of segments) {
      // Skip pure navigational/heading-only fragments.
      if (/^#+ /.test(segment) && segment.length < 200) continue;
      out.push(
        `Per repo doc ${file.relativePath}: ${segment} — auto-reject any candidate whose mechanism is the documented behavior described here unless an unprivileged bypass is proved.`
      );
    }
  }

  return out;
}

/**
 * Excluded attack class — derived from the program's published
 * customOutOfScopeInformation / defaultOutOfScopeSmartContract text.
 * Each class has:
 *   - A short label (used in rejection messages)
 *   - A regex pattern matched against the candidate's type / description
 *   - The source line that produced it (for evidence)
 */
export interface ExcludedAttackClass {
  label: string;
  pattern: RegExp;
  evidence: string;
}

/**
 * Extract ATTACK-CLASS-level exclusions from the program's published
 * out-of-scope text. This is CATEGORICAL — not a fuzzy-match threshold.
 * The patterns are tightly anchored to canonical phrases used by Immunefi
 * programs, such as frontrunning/backrunning/sandwich, testnet assets,
 * social engineering, and third-party-service misconfiguration.
 *
 * Different from notABug (which is fuzzy phrase/token overlap) — this is
 * binary class matching on the candidate's `type` and description
 * keywords. Designed to be called as the FIRST gate in the falsifier
 * before any LLM call, so candidates of explicitly-excluded classes are
 * rejected at zero token cost.
 *
 * Protocol-agnostic: the extracted classes come entirely from the
 * program's own published text. No protocol-specific hardcoding.
 */
export function extractExcludedAttackClasses(
  exclusions: ImmunefiPublicExclusions,
): ExcludedAttackClass[] {
  const classes: ExcludedAttackClass[] = [];
  const fullText = [
    exclusions.customOutOfScopeInformation,
    exclusions.defaultOutOfScopeSmartContract,
  ].join('\n').toLowerCase();

  // Each entry: probe phrase → class definition. We check if the probe
  // phrase appears in the program text, and if so, register the class.
  // The class's matching regex is then applied to candidate findings.
  const knownExclusionClasses: Array<{
    probe: RegExp;
    label: string;
    candidateMatcher: RegExp;
  }> = [
    {
      probe: /\b(front[-\s]?running|sandwich|back[-\s]?running)\b/,
      label: 'sandwich-or-frontrun',
      candidateMatcher: /\b(sandwich|front[-\s]?run(ning|ner)?|back[-\s]?run(ning|ner)?|mempool[-\s]?observ|mev[-\s]?extract|atomic[-\s]?bundle)/i,
    },
    {
      probe: /\b(token[-\s]?price|impact[-\s]?(on|to)[-\s]?(token[-\s]?)?price|price[-\s]?impact)\b/,
      label: 'token-price-impact',
      candidateMatcher: /\b((impact|manipul|affect|move|crash|pump|drop)[-\s].{0,30}token[-\s]?price|price[-\s]?(manipul|impact|move|crash|pump)|token[-\s]?dump)/i,
    },
    {
      probe: /\bsocial[-\s]?engineer/,
      label: 'social-engineering',
      candidateMatcher: /\b(social[-\s]?engineer|phish|spear[-\s]?phish|impersonat|trick.{0,20}user)/i,
    },
    {
      probe: /\b(man[-\s]?in[-\s]?the[-\s]?middle|mitm)\b/,
      label: 'mitm',
      candidateMatcher: /\b(man[-\s]?in[-\s]?the[-\s]?middle|mitm|tls[-\s]?downgrade|cert[-\s]?spoof)/i,
    },
    {
      probe: /\bvictim['s]?\s+(machine|browser|wallet|device|computer)/,
      label: 'victim-machine-access',
      candidateMatcher: /\b(victim['s]?\s+(machine|browser|wallet|device|computer)|requires?\s+access.{0,20}victim|browser[-\s]?extension)/i,
    },
    {
      probe: /\bthird[-\s]?party[-\s]?service/,
      label: 'third-party-service-misconfiguration',
      candidateMatcher: /\bthird[-\s]?party[-\s]?(service|provider|misconfig|cloudflare|aws[-\s]?bucket)/i,
    },
    {
      probe: /\bbest[-\s]?practice/,
      label: 'best-practice-critique',
      candidateMatcher: /\bbest[-\s]?practice[-\s]?(critique|violat|deviation)/i,
    },
    {
      probe: /\btestnet[-\s]?asset/,
      label: 'testnet-assets',
      candidateMatcher: /\btestnet[-\s]?(asset|deployment|contract|address)/i,
    },
    {
      probe: /\b(denial[-\s]?of[-\s]?service|\bdos\b|ddos)/,
      label: 'denial-of-service',
      // VERY tight — DoS is sometimes a Critical class, sometimes excluded. Only
      // matches candidates that EXPLICITLY frame themselves as DoS-only with no
      // fund-loss; don't catch "indirect DoS leads to fund loss" findings.
      candidateMatcher: /\bdos[-\s]?(only|attack)[-\s]?(rate|spam|griefing[-\s]?only)|\bunlimited[-\s]?spam|\bautomated[-\s]?traffic/i,
    },
  ];

  for (const cls of knownExclusionClasses) {
    if (cls.probe.test(fullText)) {
      // Find the exact line that triggered for evidence
      const lines = fullText.split('\n');
      const triggerLine = lines.find((l) => cls.probe.test(l))?.trim().slice(0, 240) ?? '';
      classes.push({
        label: cls.label,
        pattern: cls.candidateMatcher,
        evidence: triggerLine || `derived from out-of-scope text (probe: ${cls.probe.source})`,
      });
    }
  }

  return classes;
}

/**
 * Test whether a candidate finding falls under an explicitly-excluded
 * attack class. Returns the matching class or null.
 *
 * Used by the falsifier as a categorical pre-filter BEFORE the LLM
 * validator. Saves tokens for candidates whose class is published as
 * out-of-scope by the program.
 */
export function matchesExcludedAttackClass(
  candidateText: string,
  excludedClasses: ExcludedAttackClass[],
): ExcludedAttackClass | null {
  if (excludedClasses.length === 0) return null;
  const text = candidateText.toLowerCase();
  for (const cls of excludedClasses) {
    if (cls.pattern.test(text)) return cls;
  }
  return null;
}

export function exclusionsToNotABug(exclusions: ImmunefiPublicExclusions): string[] {
  const out: string[] = [];

  for (const issue of exclusions.knownIssues) {
    const linkPart = issue.link ? ` (link: ${issue.link})` : '';
    const datePart = issue.lastUpdatedAt ? ` [Immunefi known issue, listed ${issue.lastUpdatedAt.slice(0, 10)}]` : ' [Immunefi known issue]';
    out.push(
      `${issue.description}${datePart}${linkPart}. Pre-disclosed by the protocol team and listed in the Immunefi exclusion list — auto-reject any candidate whose mechanism matches unless the report proves an unprivileged bypass or a distinct ENSv2/v2-equivalent code path not covered by the original disclosure.`
    );
  }

  for (const activity of exclusions.customProhibitedActivities) {
    out.push(
      `Immunefi exclusion list (custom prohibited activity): ${activity}. Out of scope by program-published rules — auto-reject any candidate that requires this activity to reproduce.`
    );
  }

  // Free-text out-of-scope blocks are useful but verbose. Split on blank
  // lines and turn each non-trivial paragraph into a separate prose entry —
  // gives the matcher individual rule-shaped strings instead of one wall.
  //
  // Skip paragraphs that are basically URL lists (e.g., the "subdomains out
  // of scope" block: `- explorer.optimism.io - vote.optimism.io - ...`).
  // Those describe HOSTNAMES that are out of scope, not contract bug
  // patterns — feeding them into the matcher as keyword soup means any
  // candidate with common stop-words gets a fuzzy hit against an unrelated
  // rule (observed false positive on Optimism PreimageOracle.initLPP).
  // Hunters still see the full free-text via the protocol-context prompt.
  for (const blob of [exclusions.customOutOfScopeInformation, exclusions.defaultOutOfScopeSmartContract]) {
    if (!blob) continue;
    const paragraphs = blob
      .split(/\n\s*\n/)
      .map((p) => p.replace(/\s+/g, ' ').trim())
      .filter((p) => p.length >= 60 && p.length <= 1500);
    for (const para of paragraphs) {
      if (isUrlListParagraph(para)) continue;
      out.push(
        `Immunefi out-of-scope (documented): ${para} — auto-reject any candidate that falls under this exclusion.`
      );
    }
  }

  return out;
}

/**
 * Heuristic: a paragraph is a "URL list" when it contains ≥3 URL-like tokens
 * (bare hostnames or http(s) URLs) AND those tokens dominate the prose
 * (URL bytes account for ≥40% of the trimmed paragraph length). Such blocks
 * describe out-of-scope hostnames/subdomains, not contract bug patterns,
 * and feeding them to the notABug fuzzy matcher produces spurious hits.
 */
function isUrlListParagraph(paragraph: string): boolean {
  // Match http(s) URLs OR bare host.tld[.tld] tokens (one or more TLDs).
  const urlLike = paragraph.match(/\bhttps?:\/\/\S+|\b[a-z0-9-]+(?:\.[a-z0-9-]+){1,}\.[a-z]{2,}\b/gi) ?? [];
  if (urlLike.length < 3) return false;
  const urlBytes = urlLike.reduce((sum, u) => sum + u.length, 0);
  return urlBytes >= 0.4 * paragraph.length;
}

/**
 * Extract candidate contract names from an Immunefi asset `description`.
 *
 * Real-world Immunefi descriptions are NOT filename-shaped. Observed patterns
 * (genuinely seen across bounty programs):
 *   "RewardsDistributor (Arbitrum)"
 *   "GovernanceToken - Ethereum Mainnet"
 *   "TokenLockWallet (Token Distribution - https://github.com/... ) (Ethereum mainnet)"
 *   "BillingConnector - Ethereum Mainnet"
 *   "Foo.sol V2"
 *
 * Strategy:
 *   1. Iteratively strip ALL parenthesized groups (handles mid-string + nested
 *      noise — the old regex only stripped one TRAILING group).
 *   2. Pull `.sol` filename mentions anywhere in the original (highest signal).
 *   3. Pull the LEAD PascalCase identifier (contract name is almost always
 *      first in Immunefi descriptions — old regex required a `:`/`-`/`—`
 *      delimiter and rejected anything followed by mid-string parens).
 *   4. Handle "Foo V2" → FooV2 + Foo variants.
 *   5. Split on `,` / `/` / `&` / "and" to handle multi-contract descriptions.
 *
 * Protocol-agnostic: no project-specific tokens or hard-coded names.
 */
function normalizeImmunefiContractDescription(description: string): string[] {
  const candidates = new Set<string>();

  const addCandidate = (value: string): void => {
    const normalized = value.trim().replace(/\s+/g, '');
    if (!normalized) return;
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(normalized)) return;
    if (normalized.length < 2) return;
    candidates.add(normalized);
  };

  // Pull .sol filename mentions before stripping anything — the dot is the
  // strongest signal that this token is a filename, not prose.
  for (const m of description.matchAll(/\b([A-Z][A-Za-z0-9_]*)\.sol\b/g)) {
    addCandidate(m[1]);
  }

  // Iteratively strip ALL parenthesized groups, innermost first. Replacing
  // `\([^()]*\)` once handles flat groups; looping picks up groups that get
  // exposed after the inner ones are gone.
  let cleaned = description.trim().replace(/[`'"]/g, '');
  let prev = '';
  while (prev !== cleaned) {
    prev = cleaned;
    cleaned = cleaned.replace(/\([^()]*\)/g, ' ');
  }
  cleaned = cleaned.replace(/\s+/g, ' ').trim();

  const addFromSegment = (segment: string): void => {
    const piece = segment.trim();
    if (!piece) return;

    // Whole segment, if it happens to already be a clean identifier.
    addCandidate(piece);

    // Versioned variant: "Foo V2" → FooV2 + Foo. Anchored to start of segment
    // so we don't pick "Mainnet V2" out of trailing noise.
    const spacedVersionMatch = piece.match(/^([A-Z][A-Za-z0-9_]+)\s+(V\d+)\b/);
    if (spacedVersionMatch) {
      addCandidate(`${spacedVersionMatch[1]}${spacedVersionMatch[2]}`);
      addCandidate(spacedVersionMatch[1]);
    }

    // LEAD PascalCase identifier — the most reliable signal in Immunefi
    // descriptions. Requires uppercase first char to avoid matching prose
    // tokens like "in", "the", "and". Min 2 chars to avoid single letters.
    const leadIdentifier = piece.match(/^\s*([A-Z][A-Za-z0-9_]+)/);
    if (leadIdentifier) addCandidate(leadIdentifier[1]);
  };

  addFromSegment(cleaned);

  for (const segment of cleaned.split(/\s*(?:,|\/|&|\band\b)\s*/i)) {
    addFromSegment(segment);
  }

  return [...candidates];
}


/**
 * Directories that contain deployment artifacts, scripts, or vendored copies — never auditable source.
 *
 * IMPORTANT: This list also excludes COMPILED-OUTPUT / FLATTENED directories
 * (build, artifacts, cache, dist, .next, out, typechain*) so the
 * scope matcher never picks a Hardhat/Foundry/typechain build artifact as
 * the canonical source path for a contract name. These directories
 * typically hold flattened or post-processed copies of contracts whose
 * canonical source lives at contracts/<Name>.sol or src/<Name>.sol.
 * Surfacing the build copy to hunters/falsifier breaks line-number cites,
 * pragma checks, and import resolution.
 */
const SCOPE_IGNORE = [
  '**/node_modules/**',
  '**/lib/**',
  '**/forge-std/**',
  '**/deployments/**',
  '**/deployments-zk/**',
  '**/script/**',
  '**/scripts/**',
  '**/deploy/**',
  '**/test/**',
  '**/tests/**',
  '**/spec/**',
  '**/specs/**',
  '**/mocks/**',
  '**/mock/**',
  '**/fixtures/**',
  '**/fixture/**',
  // Compiled output / flattened artifact / build-cache directories.
  // These hold copies of source — never the canonical source itself.
  '**/build/**',
  '**/artifacts/**',
  '**/cache/**',
  '**/cache_forge/**',
  '**/dist/**',
  '**/.next/**',
  '**/out/**',
  '**/typechain/**',
  '**/typechain-types/**',
];

/** Path-segment matcher: true if any component of the path matches one of the segment names. */
function pathHasSegment(path: string, segments: string[]): boolean {
  const normalized = path.replace(/\\/g, '/');
  const parts = normalized.split('/');
  return parts.some((part) => segments.includes(part));
}

/**
 * Compiled-output / generated-artifact path segments. A path containing any
 * of these is considered NON-canonical source — used by preferSourcePath as
 * a tiebreaker AND by matchContractNamesToFiles as a secondary filter when
 * SCOPE_IGNORE didn't catch it (e.g., a build/ directory nested under a
 * package that the glob ignore syntax didn't reach).
 */
const COMPILED_OUTPUT_SEGMENTS = [
  'build', 'artifacts', 'cache', 'cache_forge', 'dist', '.next', 'out',
  'typechain', 'typechain-types',
];

/** True if the path lives under a compiled-output / generated-artifact directory. */
function isCompiledOutputPath(path: string): boolean {
  return pathHasSegment(path, COMPILED_OUTPUT_SEGMENTS);
}

/**
 * Given multiple glob matches for the same contract name, prefer canonical
 * source paths over deployment copies, ABI fixtures, or build artifacts.
 *
 * Priority order:
 *   1. Paths under contracts/ (Hardhat/Foundry canonical: contracts/<Name>.sol)
 *   2. Paths under src/ (Foundry/forge canonical: src/<Name>.sol)
 *   3. Paths under abis/ (ABI fixtures when source isn't shipped)
 *   4. Shortest path overall (least nested = most likely canonical)
 *
 * At every tier, paths inside compiled-output directories (build/, artifacts/,
 * cache/, dist/, etc.) are DEPRIORITIZED — they're flattened/post-processed
 * copies whose line numbers and imports differ from the canonical source.
 */
function preferSourcePath(paths: string[]): string {
  // Split candidates into "canonical source candidates" vs "compiled-output copies".
  // SCOPE_IGNORE filters most compiled-output hits at glob time, but defense in
  // depth: explicit paths supplied by callers (e.g., Immunefi asset descriptions)
  // can still surface a build/ copy if it slipped through.
  const sourceCandidates = paths.filter((p) => !isCompiledOutputPath(p));
  const ranked = sourceCandidates.length > 0 ? sourceCandidates : paths;

  // 1. contracts/ (Hardhat layout: contracts/<Name>.sol or contracts/libraries/<Name>.sol)
  const contractsPaths = ranked.filter((p) => /(^|\/)contracts\//.test(p));
  if (contractsPaths.length > 0) {
    return contractsPaths.sort((a, b) => a.length - b.length)[0];
  }
  // 2. src/ (Foundry/forge canonical layout)
  const srcPaths = ranked.filter((p) => /(^|\/)src\//.test(p));
  if (srcPaths.length > 0) {
    return srcPaths.sort((a, b) => a.length - b.length)[0];
  }
  // 3. abis/ (ABI fixtures when source isn't shipped — explicit ABI tier so
  //    we don't accidentally pick a deployment artifact when an ABI is available)
  const abiPaths = ranked.filter((p) => /\babis?\//i.test(p));
  if (abiPaths.length > 0) {
    return abiPaths.sort((a, b) => a.length - b.length)[0];
  }
  // 4. Shortest path overall (least nested = most likely canonical)
  return ranked.sort((a, b) => a.length - b.length)[0];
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
  inventory?: SealedScopeInventory,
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
        const matches = inventory
          ? inventoryMatches(inventory, pattern)
          : await glob(pattern, { cwd: repoPath, ignore: SCOPE_IGNORE });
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
        const matches = inventory
          ? inventoryMatches(inventory, pattern)
          : await glob(pattern, { cwd: repoPath, ignore: SCOPE_IGNORE });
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
  repoPath: string,
  inventory?: SealedScopeInventory,
): Promise<string[]> {
  const matches: string[] = [];
  console.log(`[SCOPE] Matching ${contractNames.length} contract names against repo: ${repoPath}`);

  for (const name of contractNames) {
    // Try exact filename match
    const exactMatches = inventory ? inventoryMatches(inventory, `**/${name}.sol`) : await glob(`**/${name}.sol`, {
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
      const unproxiedMatches = inventory ? inventoryMatches(inventory, `**/${unproxiedName}.sol`) : await glob(`**/${unproxiedName}.sol`, {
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
      const baseMatches = inventory ? inventoryMatches(inventory, `**/${baseName}.sol`) : await glob(`**/${baseName}.sol`, {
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
        ...(inventory ? inventoryMatches(inventory, `**/abis/${candidateName}.json`) : await glob(`**/abis/${candidateName}.json`, { cwd: repoPath, ignore: SCOPE_IGNORE })),
        ...(inventory ? inventoryMatches(inventory, `**/${candidateName}.abi.json`) : await glob(`**/${candidateName}.abi.json`, { cwd: repoPath, ignore: SCOPE_IGNORE })),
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
      const allSolFiles = inventory ? inventoryMatches(inventory, '**/*.sol') : await glob('**/*.sol', {
        cwd: repoPath,
        ignore: SCOPE_IGNORE,
      });

      for (const file of allSolFiles) {
        const sourceContent = inventory
          ? await inventory.readText(file, MAX_CONTRACT_DISCOVERY_BYTES)
          : await readContainedTextFile(repoPath, file, {
              maxBytes: MAX_CONTRACT_DISCOVERY_BYTES,
              allowContainedSymlinks: true,
            }).then((source) => source.ok ? source.content : null);
        if (!sourceContent) continue;
        if (new RegExp(`\\bcontract\\s+${name}\\s*[{\\s]`).test(sourceContent)) {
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
  inventory?: SealedScopeInventory,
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
    const siblingCandidates = inventory ? inventoryMatches(inventory, `${directory}/*.sol`) : await glob(`${directory}/*.sol`, {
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
  repoPath: string,
  inventory?: SealedScopeInventory,
  signal?: AbortSignal,
): Promise<DetectedScope> {
  const contractNames = await fetchImmunefiScope(immunefiUrl, signal);
  const matchedFiles = await matchContractNamesToFiles(contractNames, repoPath, inventory);
  const completedFiles = await completeScopedContractFamilies(contractNames, matchedFiles, repoPath, inventory);
  const files = await expandArtifactBackedScope(completedFiles, repoPath, inventory);
  const declaration: ScopeDeclaration = {
    source: immunefiUrl,
    kind: 'immunefi',
    platform: 'immunefi',
    includes: files,
    excludes: [],
    authoritative: true,
  };
  const resolved = await resolveScopeDeclaration(repoPath, declaration, {
    availableFiles: inventory ? new Set(inventory.files) : undefined,
  });

  return {
    platform: 'immunefi',
    source: immunefiUrl,
    inScope: resolved.primaryFiles,
    outOfScope: resolved.excludedFiles,
    explicit: true,
    resolved,
  };
}
