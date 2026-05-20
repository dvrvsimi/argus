/**
 * Protocol Context Loader & Matcher (Layer 2 + Layer 3)
 *
 * Reads curated protocol entries from src/knowledge/protocols/*.json and the
 * exploit catalog from src/knowledge/exploits-by-type.json, then matches a
 * target repo's deterministic fingerprint against them.
 *
 * Matching is intentionally boring — just count signal overlap and pick the
 * highest-confidence entry, with a fallback to the generic-by-type entry.
 *
 * The library is the source of truth; this module never generates content.
 */
import { readFile, readdir } from 'fs/promises';
import { join, dirname } from 'path';
import { fileURLToPath } from 'url';
import type { DeterministicContext } from './deterministic.js';

const __dirname = dirname(fileURLToPath(import.meta.url));

// When running from dist/ resolve back to src/ for JSON files
function knowledgeDir(subdir: string): string {
  let base = __dirname;
  if (base.includes('/dist/')) {
    base = base.replace(/\/dist\/src\b/, '/src');
  }
  return join(base, '..', 'knowledge', subdir);
}

export interface ProtocolFingerprint {
  deps?: string[];
  dirs?: string[];
  symbols?: string[];
  testKeywords?: string[];
  macros?: string[];
  /**
   * Optional grouped symbols — each sub-array is an independent cluster of
   * related signals (e.g., one cluster per deployment target, feature area, or
   * repo variant).  When present, the scoring function evaluates each group
   * separately and uses the BEST group's score for the symbols contribution.
   * This prevents unrelated signal clusters from inflating the denominator and
   * dragging down the match score.
   *
   * Falls back to flat `symbols` if not provided.  If BOTH are present,
   * `symbolGroups` takes precedence and `symbols` is ignored.
   */
  symbolGroups?: string[][];
  /** Same as symbolGroups but for test keywords. */
  testKeywordGroups?: string[][];
}

/** Attack surface entry for a specific contract file. */
export interface AggressiveSearchArea {
  file: string;
  functions: string[];
  vulnerabilities: string[];
  searchPatterns?: string[];
  /** Optional subsystem label for surface-conditioned injection/prompting. */
  surface?: string;
  /** Optional evidence class of this file/area. */
  evidenceClass?: 'implementation' | 'abi' | 'subgraph' | 'config' | 'docs' | 'tests' | 'audit-history';
}

/** Critical cross-contract flow to trace. */
export interface CriticalFlow {
  name: string;
  path: string;
  check: string;
  /** Optional subsystem label for surface-conditioned injection/prompting. */
  surface?: string;
}

export interface SpecificCheckEntry {
  check: string;
  /** Optional subsystem label for surface-conditioned injection/prompting. */
  surface?: string;
  /** Optional evidence class of this check's primary backing material. */
  evidenceClass?: 'implementation' | 'abi' | 'subgraph' | 'config' | 'docs' | 'tests' | 'audit-history';
}

export interface PostMortemAttackPlaybookEntry {
  incident: string;
  source?: string;
  attackLesson: string;
  waysToBreak?: string[];
  /** Protocol-specific alias used by curated profiles, e.g. waysToBreakSSV. */
  waysToBreakSSV?: string[];
  entryPoints?: string[];
  /** Protocol-specific alias used by curated profiles, e.g. ssvEntryPoints. */
  ssvEntryPoints?: string[];
  validImpactShape?: string;
}

export interface ResearchReferenceEntry {
  title: string;
  source?: string;
  takeaway: string;
  offensiveUse: string;
}

export interface FixRegressionCheckEntry {
  issue: string;
  lesson: string;
  attackerObjective: string;
  targets?: string[];
  probeIdeas: string[];
  falsifiesIf: string[];
}

export interface CriticalBugPatternEntry {
  pattern: string;
  whyCritical: string;
  attackerGoal: string;
  mustTrace: string[];
  invariantsToBreak: string[];
  skepticalChecks: string[];
}

export interface HunterAssignmentEntry {
  hunter: string;
  goal: string;
  playbookInputs?: string[];
  passes?: string[];
}

export interface ExecutableProbeEntry {
  name: string;
  command: string[];
  reason: string;
  surfaces?: string[];
  invariantKeywords?: string[];
  timeoutMs?: number;
}

export interface ProtocolEntry {
  id: string;
  displayName: string;
  type: string;
  fingerprint: ProtocolFingerprint;
  trustModel: string;
  invariants: string[];
  historicalExploitClasses: string[];
  notABug: string[];
  auditorHeuristics: string[];
  entryPoints?: string[];
  /** Per-file attack surface targeting — rendered to hunters as concrete search directives. */
  aggressiveSearchAreas?: AggressiveSearchArea[];
  /** Critical cross-contract flows to trace end-to-end. */
  criticalFlows?: CriticalFlow[];
  /** Specific grep/trace checks for the codebase. */
  specificChecks?: Array<string | SpecificCheckEntry>;
  /** Post-mortem-derived attack priors rendered as high-priority hunter memory. */
  postMortemAttackPlaybook?: PostMortemAttackPlaybookEntry[];
  /** References to prior incidents or audits, with explicit offensive use instructions. */
  researchReferences?: ResearchReferenceEntry[];
  /** Break-the-fix work items derived from prior incidents and patches. */
  fixRegressionChecks?: FixRegressionCheckEntry[];
  /** Critical exploit families that should be forced into the hunt up front. */
  criticalBugPatterns?: CriticalBugPatternEntry[];
  /** Hunter-specific passes derived from post-mortem lessons. */
  hunterAssignments?: HunterAssignmentEntry[];
  /** Bounded local commands that exercise protocol-specific invariants. */
  executableProbes?: ExecutableProbeEntry[];
  /** Guidance for how protocol memory should be prioritized and merged. */
  memoryInjectionHints?: string[];
}

export interface ExploitEntry {
  name: string;
  example: string;
  loss: string;
  signal: string;
  check: string;
}

export type ExploitCatalog = Record<string, ExploitEntry[]>;

export interface ProtocolMatch {
  /** The primary entry — the specific curated match, the generic fallback, or unknown. */
  entry: ProtocolEntry;
  /** The generic class-level entry for this protocol's type (e.g., bridge-generic for a bridge). Always present if type is known. */
  genericEntry: ProtocolEntry | null;
  /** Match confidence 0.0 - 1.0. Below 0.3 means we fell back. */
  confidence: number;
  /** Human-readable match reason — why we picked this entry. */
  matchReason: string;
  /** Exploit catalog entries relevant to this protocol type. */
  relevantExploits: ExploitEntry[];
  /** Overflow-checks build flag from the target (surfaces into not_a_bug context). */
  overflowChecksEnabled: boolean | null;
  /** README snippet from the target repo — injected into preamble for architecture context. */
  readmeSnippet: string;
  /** Runtime protocol signals inferred from loaded code and deployment-facing structure. */
  runtimeSignals?: string[];
  /** Runtime heuristics inferred from the currently loaded codebase. */
  runtimeHeuristics?: string[];
}

let _protocolCache: ProtocolEntry[] | null = null;
let _exploitsCache: ExploitCatalog | null = null;

/** Load all curated protocol entries. */
export async function loadProtocols(): Promise<ProtocolEntry[]> {
  if (_protocolCache) return _protocolCache;
  const dir = knowledgeDir('protocols');
  const entries: ProtocolEntry[] = [];
  try {
    const files = await readdir(dir);
    for (const file of files) {
      if (!file.endsWith('.json')) continue;
      const content = await readFile(join(dir, file), 'utf-8');
      entries.push(JSON.parse(content) as ProtocolEntry);
    }
  } catch (e) {
    // If the dir doesn't exist, return empty — matcher will fall through to unknown
    console.warn('[protocol-context] Could not load protocols dir:', (e as Error).message);
  }
  _protocolCache = entries;
  return entries;
}

/** Load the exploit catalog keyed by protocol type. */
export async function loadExploitCatalog(): Promise<ExploitCatalog> {
  if (_exploitsCache) return _exploitsCache;
  const path = join(knowledgeDir('.'), 'exploits-by-type.json');
  try {
    const content = await readFile(path, 'utf-8');
    const parsed = JSON.parse(content) as Record<string, unknown>;
    // Strip _meta key, cast everything else
    const catalog: ExploitCatalog = {};
    for (const [k, v] of Object.entries(parsed)) {
      if (k.startsWith('_meta')) continue;
      if (Array.isArray(v)) catalog[k] = v as ExploitEntry[];
    }
    _exploitsCache = catalog;
    return catalog;
  } catch (e) {
    console.warn('[protocol-context] Could not load exploit catalog:', (e as Error).message);
    _exploitsCache = {};
    return {};
  }
}

/**
 * Score a single flat list of signals against the blob.
 * Returns { hits, total } where total = signals.length * weight.
 */
function scoreSignalList(
  signals: string[],
  blob: string,
  weight: number,
): { hits: number; total: number } {
  if (signals.length === 0) return { hits: 0, total: 0 };
  let hits = 0;
  for (const sig of signals) {
    if (blob.includes(sig.toLowerCase())) hits += weight;
  }
  return { hits, total: signals.length * weight };
}

/**
 * Score grouped signals: each sub-array is scored independently against the
 * blob, and the BEST group's { hits, total } is returned.  This prevents
 * unrelated clusters (e.g., EVM symbols vs Solana symbols in a cross-chain
 * protocol) from inflating the denominator when only one cluster is relevant.
 */
function scoreBestGroup(
  groups: string[][],
  blob: string,
  weight: number,
): { hits: number; total: number } {
  if (groups.length === 0) return { hits: 0, total: 0 };

  let bestRatio = -1;
  let bestHits = 0;
  let bestTotal = 0;

  for (const group of groups) {
    const { hits, total } = scoreSignalList(group, blob, weight);
    const ratio = total > 0 ? hits / total : 0;
    if (ratio > bestRatio || (ratio === bestRatio && hits > bestHits)) {
      bestRatio = ratio;
      bestHits = hits;
      bestTotal = total;
    }
  }

  return { hits: bestHits, total: bestTotal };
}

/**
 * Score how well the detected context matches a given protocol entry.
 * Returns a 0-1 score based on overlap with fingerprint signals.
 *
 * Supports `symbolGroups` / `testKeywordGroups` — when present, each group
 * is scored independently and only the best-matching group contributes to the
 * denominator.  This is critical for cross-deployment protocols (e.g., a
 * bridge with separate EVM and Solana repos) where one cluster of signals
 * will never appear in the other's repo.
 */
function scoreMatch(entry: ProtocolEntry, ctx: DeterministicContext): number {
  if (!entry.fingerprint) return 0;
  const fp = entry.fingerprint;

  const blob = [
    ...ctx.dependencies,
    ...ctx.topLevelDirs,
    ...ctx.structs,
    ...ctx.functions,
  ]
    .join(' ')
    .toLowerCase();

  let hits = 0;
  let total = 0;

  // Dep matches (weighted higher — imports are strong signals)
  if (fp.deps && fp.deps.length > 0) {
    const r = scoreSignalList(fp.deps, blob, 2);
    hits += r.hits;
    total += r.total;
  }

  // Symbol matches (medium weight) — prefer groups if available
  if (fp.symbolGroups && fp.symbolGroups.length > 0) {
    const r = scoreBestGroup(fp.symbolGroups, blob, 1);
    hits += r.hits;
    total += r.total;
  } else if (fp.symbols && fp.symbols.length > 0) {
    const r = scoreSignalList(fp.symbols, blob, 1);
    hits += r.hits;
    total += r.total;
  }

  // Directory matches (low weight — common words collide)
  if (fp.dirs && fp.dirs.length > 0) {
    total += fp.dirs.length * 0.5;
    for (const d of fp.dirs) {
      if (ctx.topLevelDirs.includes(d.toLowerCase())) hits += 0.5;
    }
  }

  // Test keyword matches (low weight) — prefer groups if available
  if (fp.testKeywordGroups && fp.testKeywordGroups.length > 0) {
    const testBlob = ctx.testKeywords.join(' ').toLowerCase();
    const r = scoreBestGroup(fp.testKeywordGroups, testBlob, 0.5);
    hits += r.hits;
    total += r.total;
  } else if (fp.testKeywords && fp.testKeywords.length > 0) {
    const testBlob = ctx.testKeywords.join(' ').toLowerCase();
    const r = scoreSignalList(fp.testKeywords, testBlob, 0.5);
    hits += r.hits;
    total += r.total;
  }

  if (total === 0) return 0;
  return Math.min(1.0, hits / total);
}

/**
 * Match a target's deterministic context against the protocol library.
 * Returns both the best specific match (or generic fallback) AND the generic-for-type entry.
 * This gives hunters the full picture: specific invariants + broad class wisdom.
 */
export async function matchProtocol(ctx: DeterministicContext): Promise<ProtocolMatch> {
  const protocols = await loadProtocols();
  const catalog = await loadExploitCatalog();

  // 1. Score every NON-generic protocol entry
  const scored = protocols
    .filter((p) => !p.id.endsWith('-generic') && p.id !== 'unknown')
    .map((p) => ({ entry: p, score: scoreMatch(p, ctx) }))
    .sort((a, b) => b.score - a.score);

  let entry: ProtocolEntry | null = null;
  let genericEntry: ProtocolEntry | null = null;
  let confidence = 0;
  let matchReason = '';

  // High-confidence specific match
  if (scored.length > 0 && scored[0].score >= 0.3) {
    entry = scored[0].entry;
    confidence = scored[0].score;
    const fpDeps = (entry.fingerprint.deps || []).filter((d) =>
      ctx.dependencies.some((dep) => dep.toLowerCase().includes(d.toLowerCase())),
    );
    matchReason = `Matched ${entry.id} via fingerprint score ${confidence.toFixed(2)}${
      fpDeps.length > 0 ? ` (deps: ${fpDeps.slice(0, 3).join(', ')})` : ''
    }`;
  } else if (ctx.protocolHints.length > 0) {
    // Medium: fall back to generic-by-type based on heuristic hints
    for (const hint of ctx.protocolHints) {
      const generic = protocols.find((p) => p.id === `${hint}-generic`);
      if (generic) {
        entry = generic;
        confidence = 0.25;
        matchReason = `No specific protocol matched; falling back to generic ${hint} context (hints: ${ctx.protocolHints.join(', ')})`;
        break;
      }
    }
  }

  // Lowest: unknown
  if (!entry) {
    const unknown = protocols.find((p) => p.id === 'unknown');
    if (unknown) {
      entry = unknown;
    } else {
      // Ultimate fallback: synthesize an empty entry
      entry = {
        id: 'unknown',
        displayName: 'Unknown Protocol',
        type: 'unknown',
        fingerprint: {},
        trustModel: 'Unknown.',
        invariants: [],
        historicalExploitClasses: [],
        notABug: [],
        auditorHeuristics: [],
      };
    }
    confidence = 0.0;
    matchReason = 'No protocol match — using unknown fallback';
  }

  // 2. Always look up the generic entry for the matched entry's type
  //    (unless entry is already "unknown" or has an unknown type)
  if (entry && entry.type && entry.type !== 'unknown') {
    genericEntry = protocols.find((p) => p.id === `${entry.type}-generic`) || null;
  }

  // 3. Pull relevant exploits from the catalog by type + generic, dedup by name
  const relevantExploits: ExploitEntry[] = [];
  const seenExploitNames = new Set<string>();
  const pushUnique = (entries: ExploitEntry[] | undefined): void => {
    if (!entries) return;
    for (const ex of entries) {
      if (seenExploitNames.has(ex.name)) continue;
      seenExploitNames.add(ex.name);
      relevantExploits.push(ex);
    }
  };
  pushUnique(catalog[entry.type]);
  pushUnique(catalog['_generic']);

  return {
    entry,
    genericEntry,
    confidence,
    matchReason,
    relevantExploits,
    overflowChecksEnabled: ctx.buildFlags.overflowChecks,
    readmeSnippet: ctx.readmeSnippet || '',
  };
}
