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
import { validateProtocolEntry } from './protocol-schema.js';
import {
  exclusionsToNotABug,
  findKnownIssuesInRepo,
  repoKnownIssuesToNotABug,
} from './scope-detector.js';
import {
  assertImmunefiPolicyMatchesUrl,
  fetchImmunefiProgramPolicy,
  type ImmunefiProgramPolicy,
} from './immunefi-program.js';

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
  /** Exact repository-relative implementation/evidence paths required by this flow. */
  targetFiles?: string[];
}

export interface SpecificCheckEntry {
  /** Stable authored identifier used by routing and profile parity checks. */
  id?: string;
  title?: string;
  check: string;
  /** Optional subsystem label for surface-conditioned injection/prompting. */
  surface?: string;
  /** Multi-surface form used when one check crosses protocol/runtime boundaries. */
  surfaces?: string[];
  /** Hunters that should receive this check in projected-context mode. */
  hunters?: string[];
  /** Evidence classes that must be present before the check can be resolved. */
  requiredEvidence?: string[];
  /** Concrete conditions that disconfirm the suspected integration failure. */
  falsifiers?: string[];
  /** Optional evidence class of this check's primary backing material. */
  evidenceClass?: 'implementation' | 'abi' | 'subgraph' | 'config' | 'docs' | 'tests' | 'audit-history';
  /** Exact repository-relative implementation/evidence paths required by this check. */
  targetFiles?: string[];
}

export interface PostMortemAttackPlaybookEntry {
  incident: string;
  source?: string;
  attackLesson: string;
  /** Authored as string[] OR a single delimited string — coerce on read. */
  waysToBreak?: ProfileStringList;
  /** Protocol-specific alias used by curated profiles, e.g. waysToBreakSSV. */
  waysToBreakSSV?: ProfileStringList;
  entryPoints?: ProfileStringList;
  /** Protocol-specific alias used by curated profiles, e.g. ssvEntryPoints. */
  ssvEntryPoints?: ProfileStringList;
  validImpactShape?: string;
}

/**
 * Profiles are hand-authored JSON: list-shaped fields are frequently written
 * as a single comma/newline-delimited string instead of an array. Consumers
 * normalize via `coerceStringArray` at the use site, so the type accepts both
 * shapes (TS can't catch the mismatch post-parse; declaring `string[]` led to
 * `.map is not a function` / "not iterable" crashes in real runs).
 */
type ProfileStringList = string[] | string;

export interface ResearchReferenceEntry {
  title: string;
  source?: string;
  /** Source authority/classification, not a claim that the prose is correct. */
  sourceClass?: ProtocolClaimSource['kind'];
  /** Exact repository revision represented by the source URL or acquisition. */
  pinnedRevision?: string;
  /** ISO acquisition date for the local research review. */
  acquiredAt?: string;
  /** Exact component/version/deployment boundary to which the reference applies. */
  applicability?: string;
  /** Confidence in provenance/applicability, never proof of the source's assertions. */
  confidence?: 'high' | 'medium' | 'low';
  takeaway: string;
  offensiveUse: string;
}

export interface FixRegressionCheckEntry {
  issue: string;
  lesson: string;
  attackerObjective: string;
  targets?: ProfileStringList;
  probeIdeas?: ProfileStringList;
  falsifiesIf?: ProfileStringList;
}

export interface ProtocolClaimSource {
  kind: 'audit-report' | 'release-changelog' | 'architecture-decision-record' |
    'security-advisory' | 'project-documentation' | 'source-code';
  reference: string;
  additionalReferences?: string[];
  pinnedRevision?: string;
  release?: string;
  date?: string;
}

export interface KnownIssueClaimEntry {
  id: string;
  title: string;
  claim: string;
  status: 'fixed' | 'acknowledged' | 'open' | 'unknown';
  source: ProtocolClaimSource;
  affectedSurfaces: string[];
  auditTreatment: string;
  fixedIn?: string;
  applicability?: string;
  regressionChecks?: string[];
}

export interface IntendedDesignClaimEntry {
  id: string;
  title: string;
  claim: string;
  status: 'accepted' | 'draft' | 'superseded' | 'unknown';
  source: ProtocolClaimSource;
  affectedSurfaces: string[];
  auditTreatment: string;
  applicability?: string;
  verifyAgainst?: string[];
}

export interface PriorAuditCorpusEntry {
  status: 'available' | 'partial' | 'not-publicly-released' | 'unknown';
  asOf: string;
  limitation: string;
  sourcesChecked: Array<{ reference: string; result: string }>;
}

export interface ProtocolProgramContext {
  platform: string;
  programUrl: string;
  acquiredAt: string;
  asset: {
    identifier: string;
    assetType: string;
    /** Missing policy evidence is distinct from confirmed exclusion. */
    eligibleForSubmission: boolean | 'unknown';
    eligibleForBounty: boolean | 'unknown';
    /** A bounty-policy ceiling, not an intrinsic technical severity verdict. */
    maxSeverity: 'unknown' | 'none' | 'low' | 'medium' | 'high' | 'critical';
  };
  attackerModel: string[];
  validationBoundary: string[];
  policySources: Array<{
    kind: 'asset-scope' | 'campaign-policy' | 'program-policy';
    reference: string;
    priority: number;
    appliesTo: string;
    sha256?: string;
  }>;
  conflictRule: string;
  /** Program/audit prose cannot override behavior in the pinned source. */
  behaviorClaimPrecedence: 'pinned-source';
}

export interface CriticalBugPatternEntry {
  pattern: string;
  whyCritical: string;
  attackerGoal: string;
  mustTrace?: ProfileStringList;
  invariantsToBreak?: ProfileStringList;
  skepticalChecks?: ProfileStringList;
}

export interface HunterAssignmentEntry {
  hunter: string;
  goal?: string;
  /** Legacy name retained for existing curated profiles. */
  focus?: string;
  /** Authored as string[] OR a single delimited string — coerce on read. */
  playbookInputs?: ProfileStringList;
  passes?: ProfileStringList;
  /** Stable specific-check identifiers assigned to this hunter. */
  checkIds?: ProfileStringList;
}

export interface ExecutableProbeEntry {
  name: string;
  command: string[];
  reason: string;
  surfaces?: string[];
  invariantKeywords?: string[];
  timeoutMs?: number;
  /** Exact test identifiers expected to appear in runner output. */
  expectedTests?: string[];
  /** Stable assertion labels/messages expected on the proof-producing path. */
  assertionIds?: string[];
  /**
   * Explicit proof semantics. Omitted entries remain diagnostic-only: an
   * arbitrary red test must never become finding evidence by inference.
   */
  proofPolarity?: 'failure-proves-violation' | 'diagnostic-only';
  /** Optional direct bindings supplied by a curated profile. */
  targetIds?: string[];
  claimIds?: string[];
  findingIds?: string[];
  /** Routing/scope hints only; file overlap never binds proof to a finding. */
  invariantToAssert?: string;
  targetFiles?: string[];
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
  /**
   * Roadmap §2.4: set when low-confidence protocol SYNTHESIS was attempted
   * but the provider refused/failed, so the audit proceeded on the generic
   * deterministic fallback. Downstream reporting must treat protocol context
   * as degraded rather than silently complete.
   */
  contextDegraded?: boolean;
  /**
   * Typed notABug rules — structured siblings of `notABug: string[]`.
   * The prose entries are matched fuzzily by falsifier:matchesNotABug.
   * Typed rules carry explicit `appliesTo` constraints + verdict, so they
   * gate deterministically instead of via phrase overlap. Both fields
   * coexist; typed rules are evaluated FIRST. Migration of prose entries
   * to typed rules is incremental — see src/types/notabug-rule.ts.
   */
  notABugRules?: import('../types/notabug-rule.js').NotABugRule[];
  /** Explicit availability statement for prior third-party audit material. */
  priorAuditCorpus?: PriorAuditCorpusEntry;
  /** Source-pinned audit-program rules and authorization boundary. */
  programContext?: ProtocolProgramContext;
  /** Sourced disclosed defects; never interpreted as blanket design exclusions. */
  knownIssueClaims?: KnownIssueClaimEntry[];
  /** Sourced design intent with authority/status and explicit verification treatment. */
  intendedDesignClaims?: IntendedDesignClaimEntry[];
  /**
   * Optional explicit Immunefi slug (e.g. "example-protocol", "ens", "ethena").
   * If absent, the loader derives it from `bountyMeta.program` URL.
   * When the caller invokes matchProtocol with an Immunefi slug from the
   * acquisition pipeline, the matcher prefers a profile whose
   * immunefiSlug matches over any fingerprint score — same protocol,
   * authoritatively keyed.
   */
  immunefiSlug?: string;
  /**
   * Optional bounty metadata block. Profiles use a free shape:
   *   { program: "https://immunefi.com/bug-bounty/<slug>/", ... }
   * The loader extracts the slug from `program` and back-fills
   * `immunefiSlug` so the matcher can look it up uniformly.
   */
  bountyMeta?: Record<string, unknown> & { program?: string };
  /**
   * LEGACY structured fields. Older profiles split rejection rules across
   * three sections (notABug, investigatedSoftFindings, immunefiExclusions).
   * The runtime now consumes a single source — these are merged into
   * notABug at load time. Keep declared so they don't get silently dropped
   * by JSON.parse / type assertion. New profiles should put everything in
   * notABug.
   */
  /** Free-shape — different profiles use different field names. Loader pulls
   *  whichever of {verdict, matchRule, hypothesis, why_likely_rejected,
   *  root_cause, title, description} contains the rejection summary. */
  investigatedSoftFindings?: Array<Record<string, unknown> & { id?: string }>;
  immunefiExclusions?: Array<Record<string, unknown> & { id?: string }>;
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
  /**
   * Per-protocol composite-attack knowledge consumed by the slot-graph ranker
   * (src/static-analysis/slot-graph-ranker.ts). Declares value-bearing slots,
   * dispatcher/snapshot-bound functions, transient locks, false-positive slots
   * and per-key score weights. When present, the ranker applies protocol-specific
   * scoring; when absent it falls back to generic name-regex heuristics. No
   * profile currently defines this — authoring it is what turns the slot-graph
   * ranker from a generic noise-gate into a protocol-aware prioritizer.
   */
  compositeAttackProfile?: import('../static-analysis/slot-graph-types.js').CompositeAttackProfile;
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
      const raw = JSON.parse(content) as ProtocolEntry;
      // [SCHEMA-1] Validate shape before use. On failure, SKIP this one profile with a
      // loud error rather than crash the whole run on one stale field (degrade-don't-crash).
      const validation = validateProtocolEntry(raw, file);
      if (!validation.ok) {
        console.error(`[protocol-context] ${validation.error}`);
        continue;
      }
      entries.push(backfillImmunefiSlug(mergeLegacyRejectionFields(raw)));
    }
  } catch (e) {
    // If the dir doesn't exist, return empty — matcher will fall through to unknown
    console.warn('[protocol-context] Could not load protocols dir:', (e as Error).message);
  }
  _protocolCache = entries;
  return entries;
}

/**
 * Derive `immunefiSlug` from `bountyMeta.program` if the profile didn't set
 * it explicitly. Recognized URL shapes:
 *   - https://immunefi.com/bug-bounty/<slug>/...
 *   - https://immunefi.com/bug-bounty/<slug>
 *
 * If neither an explicit immunefiSlug nor a parseable program URL exists,
 * the field stays undefined — slug-based lookup is skipped for that profile.
 *
 * Protocol-agnostic: works for any program-id. No hardcoded protocol names.
 */
function backfillImmunefiSlug(entry: ProtocolEntry): ProtocolEntry {
  if (entry.immunefiSlug && entry.immunefiSlug.trim().length > 0) return entry;

  const programUrl = entry.bountyMeta?.program;
  if (typeof programUrl !== 'string' || programUrl.trim().length === 0) return entry;

  const match = programUrl.match(/immunefi\.com\/bug-bounty\/([^\/?#]+)/i);
  if (!match) return entry;

  return { ...entry, immunefiSlug: match[1].toLowerCase() };
}

/**
 * Extract an Immunefi-style program slug from a full URL or pre-extracted
 * slug. Accepts:
 *   - "example-protocol"
 *   - "https://immunefi.com/bug-bounty/example-protocol/"
 *   - "https://immunefi.com/bug-bounty/example-protocol/scope/"
 *
 * Returns the lowercased slug, or null if the input doesn't look like
 * either. Tolerant: trims whitespace, ignores trailing slashes.
 */
export function extractImmunefiSlug(input: string | undefined | null): string | null {
  if (!input) return null;
  const trimmed = input.trim();
  if (trimmed.length === 0) return null;
  const urlMatch = trimmed.match(/immunefi\.com\/bug-bounty\/([^\/?#]+)/i);
  if (urlMatch) return urlMatch[1].toLowerCase();
  // Bare slug — must look like a program id (no scheme, no slash, no spaces)
  if (/^[a-z0-9][a-z0-9_-]*$/i.test(trimmed)) return trimmed.toLowerCase();
  return null;
}

/**
 * Auto-promote legacy `investigatedSoftFindings.verdict` and
 * `immunefiExclusions.matchRule` into `notABug` so the runtime sees ONE
 * source of rejection rules. Profiles that have already migrated
 * (everything-in-notABug) pass through unchanged. Profiles that still use
 * the old split schema (ethena, protocol-family-x, hyperbridge as of
 * 2026-05-24) get auto-merged in memory — no data loss, no behavior split.
 */
function mergeLegacyRejectionFields(entry: ProtocolEntry): ProtocolEntry {
  const promoted: string[] = [];

  // Field name varies across profiles: hyperbridge uses `why_likely_rejected`
  // / `root_cause`, ens-v2 used `verdict`, others use `matchRule`. Pull
  // whichever field has the rejection summary.
  const pickRejectionText = (obj: Record<string, unknown>): string | undefined => {
    const candidates = [
      'verdict',
      'why_likely_rejected',
      'matchRule',
      'match_rule',
      'root_cause',
      'rootCause',
      'hypothesis',
      'description',
      'title',
    ];
    for (const key of candidates) {
      const v = obj[key];
      if (typeof v === 'string' && v.trim().length > 0) return v.trim();
    }
    return undefined;
  };

  for (const soft of entry.investigatedSoftFindings ?? []) {
    const text = pickRejectionText(soft as Record<string, unknown>);
    if (text) {
      const idPart = soft.id ? `[soft:${soft.id}] ` : '';
      promoted.push(`${idPart}${text}`);
    }
  }

  for (const excl of entry.immunefiExclusions ?? []) {
    const text = pickRejectionText(excl as Record<string, unknown>);
    if (text) {
      const source = typeof (excl as Record<string, unknown>).source === 'string'
        ? ` (source: ${(excl as Record<string, unknown>).source as string})`
        : '';
      promoted.push(`Immunefi exclusion list: ${text}${source}.`);
    }
  }

  if (promoted.length === 0) return entry;

  // Dedup by exact-string match against existing notABug entries.
  const existing = new Set((entry.notABug ?? []).map((s) => s.toLowerCase()));
  const novel = promoted.filter((p) => !existing.has(p.toLowerCase()));

  return {
    ...entry,
    notABug: [...(entry.notABug ?? []), ...novel],
  };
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

function dependencySignalMatches(signal: string, dependency: string): boolean {
  const expected = signal.trim().toLowerCase();
  const observed = dependency.trim().toLowerCase();
  return observed === expected || observed.startsWith(`${expected}@`) || observed.endsWith(`/${expected}`);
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
    total += fp.deps.length * 2;
    for (const dependencySignal of fp.deps) {
      if (ctx.dependencies.some((dependency) => dependencySignalMatches(dependencySignal, dependency))) {
        hits += 2;
      }
    }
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
 * Assemble a ProtocolMatch around a chosen primary entry. Centralizes the
 * generic-entry lookup + exploit-catalog merge so both the slug-based fast
 * path and the fingerprint-scoring path produce identical-shape matches.
 */
function buildMatch(
  entry: ProtocolEntry,
  protocols: ProtocolEntry[],
  catalog: ExploitCatalog,
  ctx: DeterministicContext,
  opts: { confidence: number; matchReason: string },
): ProtocolMatch {
  const genericEntry = entry.type && entry.type !== 'unknown'
    ? protocols.find((p) => p.id === `${entry.type}-generic`) ?? null
    : null;

  const relevantExploits: ExploitEntry[] = [];
  const seen = new Set<string>();
  const pushUnique = (entries: ExploitEntry[] | undefined): void => {
    if (!entries) return;
    for (const ex of entries) {
      if (seen.has(ex.name)) continue;
      seen.add(ex.name);
      relevantExploits.push(ex);
    }
  };
  pushUnique(catalog[entry.type]);
  pushUnique(catalog['_generic']);

  return {
    entry,
    genericEntry,
    confidence: opts.confidence,
    matchReason: opts.matchReason,
    relevantExploits,
    overflowChecksEnabled: ctx.buildFlags.overflowChecks,
    readmeSnippet: ctx.readmeSnippet || '',
  };
}

/**
 * Optional input signals for protocol matching beyond the deterministic
 * fingerprint. Provided by orchestrators that know the bounty surface
 * (e.g., when the audit was launched against an Immunefi URL).
 *
 * Slug-based lookup is AUTHORITATIVE: if a profile in the library declares
 * the same Immunefi slug, it's returned at confidence=1.0 regardless of
 * fingerprint score. This handles monorepos where the deterministic
 * fingerprint can miss the dependency surface (workspace-level package.json
 * doesn't list protocol-specific package dependencies, etc.).
 */
export interface ProtocolMatchOptions {
  /**
   * Immunefi slug or full bounty URL. Examples:
   *   - "example-protocol"
   *   - "https://immunefi.com/bug-bounty/example-protocol/"
   *   - "https://immunefi.com/bug-bounty/example-protocol/scope/"
   */
  immunefi?: string;
}

/**
 * Match a target's deterministic context against the protocol library.
 * Returns both the best specific match (or generic fallback) AND the generic-for-type entry.
 * This gives hunters the full picture: specific invariants + broad class wisdom.
 *
 * When `options.immunefi` is provided and any profile declares a matching
 * immunefiSlug (explicit or derived from bountyMeta.program), that profile
 * wins immediately at confidence=1.0. Fingerprint scoring is the FALLBACK
 * path for repos without an Immunefi URL, not the primary path.
 */
export async function matchProtocol(
  ctx: DeterministicContext,
  options: ProtocolMatchOptions = {},
): Promise<ProtocolMatch> {
  const protocols = await loadProtocols();
  const catalog = await loadExploitCatalog();

  // 0. Slug-based authoritative match — if the caller passed an Immunefi
  //    slug (or full bounty URL), look it up against every profile's
  //    immunefiSlug field. Win immediately if found.
  const requestedSlug = extractImmunefiSlug(options.immunefi);
  if (requestedSlug) {
    const slugMatch = protocols.find(
      (p) =>
        !p.id.endsWith('-generic') &&
        p.id !== 'unknown' &&
        typeof p.immunefiSlug === 'string' &&
        p.immunefiSlug.toLowerCase() === requestedSlug,
    );
    if (slugMatch) {
      return buildMatch(slugMatch, protocols, catalog, ctx, {
        confidence: 1.0,
        matchReason: `Matched ${slugMatch.id} by Immunefi slug '${requestedSlug}' (bountyMeta.program → immunefiSlug). Slug lookup is authoritative for bountied audits — fingerprint score not consulted.`,
      });
    }
    // No slug match — fall through to fingerprint scoring. Log so the
    // operator notices a missing profile rather than silently degrading.
    console.warn(`[protocol-context] Immunefi slug '${requestedSlug}' has no matching profile in the curated library; falling back to fingerprint scoring.`);
  }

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
      ctx.dependencies.some((dep) => dependencySignalMatches(d, dep)),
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

/**
 * Augment a ProtocolMatch with public program-policy sources:
 * 1. A pinned official Immunefi asset/policy snapshot, including known issues,
 *    exclusions, impacts, rewards, proof requirements, and testing rules
 * 2. Repo-side known-issues / audit-notes / threat-model files
 *
 * Official Immunefi acquisition is authoritative and fail-closed. The local
 * repository scan remains best-effort because it is supporting context.
 *
 * Returns a new ProtocolMatch with `entry.notABug` extended. Original
 * entry is not mutated (cache safety).
 *
 * @param match The base ProtocolMatch from `matchProtocol`.
 * @param opts.immunefiUrl Optional Immunefi bounty URL. If provided,
 *                         acquires the official program snapshot.
 * @param opts.repoRoot Optional repository root. If provided, scans for
 *                      KNOWN_ISSUES.md / AUDIT.md / SECURITY.md / etc.
 */
function programSeverity(policy: ImmunefiProgramPolicy): ProtocolProgramContext['asset']['maxSeverity'] {
  const order = ['none', 'low', 'medium', 'high', 'critical'] as const;
  let maximum: ProtocolProgramContext['asset']['maxSeverity'] = 'unknown';
  for (const impact of policy.impacts) {
    const severity = impact.severity.toLowerCase() as typeof order[number];
    if (!order.includes(severity)) continue;
    if (maximum === 'unknown' || order.indexOf(severity) > order.indexOf(maximum as typeof order[number])) {
      maximum = severity;
    }
  }
  return maximum;
}

function officialProgramContext(
  current: ProtocolProgramContext | undefined,
  policy: ImmunefiProgramPolicy,
): ProtocolProgramContext {
  const contractAssets = policy.assets.filter((asset) => asset.type === 'smart_contract');
  const officialBoundary = [
    `Official smart-contract assets: ${contractAssets.map((asset) =>
      `${asset.description || asset.id || 'unnamed'}${asset.url ? ` (${asset.url})` : ''}`
    ).join('; ')}.`,
    `Official smart-contract impacts: ${policy.impacts.map((impact) =>
      `${impact.severity}: ${impact.description}`
    ).join('; ')}.`,
    ...(policy.rewards.length > 0 ? [`Official smart-contract rewards: ${policy.rewards.map((reward) => {
      const range = [reward.minReward, reward.maxReward]
        .filter((value): value is number => value !== undefined)
        .join('-');
      return `${reward.severity}${range ? ` ${range}` : ''}${reward.rewardModel ? ` (${reward.rewardModel})` : ''}`;
    }).join('; ')}.`] : []),
    `Proof-of-concept policy: ${policy.proofOfConceptType ?? 'unspecified'}; primacy: ${policy.primacy ?? 'unspecified'}.`,
    ...(policy.prohibitedActivities ? [`Official prohibited activities: ${policy.prohibitedActivities}`] : []),
    ...(policy.feasibilityLimitations ? [`Official feasibility limitations: ${policy.feasibilityLimitations}`] : []),
  ];
  const policySources: ProtocolProgramContext['policySources'] = [
    {
      kind: 'asset-scope',
      reference: policy.sources.assetsUrl,
      priority: 1,
      appliesTo: 'Exact Immunefi asset inventory.',
      sha256: policy.sources.assetsSha256,
    },
    {
      kind: 'program-policy',
      reference: policy.sources.scopeUrl,
      priority: 2,
      appliesTo: 'Impacts, rewards, proof requirements, exclusions, and testing rules.',
      sha256: policy.sources.scopeSha256,
    },
  ];
  if (!current) {
    return {
      platform: 'Immunefi',
      programUrl: policy.programUrl,
      acquiredAt: policy.acquiredAt,
      asset: {
        identifier: policy.programId,
        assetType: 'official smart-contract asset inventory',
        eligibleForSubmission: 'unknown',
        eligibleForBounty: 'unknown',
        maxSeverity: programSeverity(policy),
      },
      attackerModel: [
        'Assess unprivileged smart-contract behavior against the exact official asset and impact lists; privileged actions count only when their authority boundary is bypassed.',
      ],
      validationBoundary: officialBoundary,
      policySources,
      conflictRule: 'The pinned official Immunefi snapshot controls bounty eligibility; exact deployed source controls behavior.',
      behaviorClaimPrecedence: 'pinned-source',
    };
  }
  const sourceByReference = new Map(current.policySources.map((source) => [source.reference, source]));
  for (const source of policySources) sourceByReference.set(source.reference, source);
  return {
    ...current,
    programUrl: policy.programUrl,
    acquiredAt: policy.acquiredAt,
    asset: { ...current.asset, maxSeverity: programSeverity(policy) },
    validationBoundary: [...new Set([...current.validationBoundary, ...officialBoundary])],
    policySources: [...sourceByReference.values()],
  };
}

export async function augmentMatchWithPublicSources(
  match: ProtocolMatch,
  opts: {
    immunefiUrl?: string;
    immunefiPolicy?: ImmunefiProgramPolicy;
    repoRoot?: string;
    repoAllowedPaths?: ReadonlySet<string>;
  },
): Promise<ProtocolMatch> {
  const added: string[] = [];
  let policy = opts.immunefiPolicy;

  if (opts.immunefiUrl) {
    policy ??= await fetchImmunefiProgramPolicy(opts.immunefiUrl);
    assertImmunefiPolicyMatchesUrl(policy, opts.immunefiUrl);
    added.push(...exclusionsToNotABug(policy.exclusions));
  }

  if (opts.repoRoot) {
    try {
      const files = await findKnownIssuesInRepo(opts.repoRoot, undefined, opts.repoAllowedPaths);
      added.push(...repoKnownIssuesToNotABug(files));
    } catch (err) {
      console.warn(`[protocol-context] Repo known-issues scan failed (continuing): ${(err as Error).message}`);
    }
  }

  // Dedup by case-insensitive exact match against the entry's existing notABug.
  const existing = new Set(match.entry.notABug.map((s) => s.toLowerCase()));
  const novel = added.filter((rule) => !existing.has(rule.toLowerCase()));

  if (novel.length > 0) {
    console.log(`[protocol-context] Augmented '${match.entry.id}' notABug with ${novel.length} source-backed rule(s)`);
  }

  return {
    ...match,
    entry: {
      ...match.entry,
      notABug: [...match.entry.notABug, ...novel],
      ...(policy ? { programContext: officialProgramContext(match.entry.programContext, policy) } : {}),
    },
  };
}
