/**
 * Argus V2 orchestrator.
 *
 * Pipeline:
 *   Recon → Deterministic Context (no API)
 *   → Protocol Match (no API) → Context Expansion (no API)
 *   → Coordinator (progressive hunter rounds)
 *   → Falsification
 *   → PoC Generation (existing, kept from v1)
 *   → Report Generation
 *   → Verdict Collection (post-audit CLI)
 *
 * Model transport is selected by the provider layer:
 *   - default Claude Agent SDK / OAuth path, or
 *   - direct Claude Messages API via `claude-direct`, or
 *   - another registered provider
 */

import 'dotenv/config';
import { readFile, mkdir, open } from 'fs/promises';
import { resolve, dirname, basename, sep } from 'path';
import { existsSync } from 'fs';
import { createHash, randomUUID } from 'crypto';
import chalk from 'chalk';

// Engine
import { agentCallAuto, DEFAULT_EFFORT, resolveModelForProvider, resolveModelForRole, setRepositoryAccessPolicy, clearRepositoryAccessPolicy, type EffortLevel, type ModelRole } from './engine/sdk-client.js';
import { AttemptLedger, clearAttemptLedger, getAttemptLedger, setAttemptLedger, summarizeAttemptLedger, type ProviderExecutionSummary } from './providers/attempt-ledger.js';
import { errorFromFailure, extractProviderFailure, refusalFailureFromResult } from './providers/outcomes.js';
import { isPolicyRefusalReason, isPolicyRefusalStopReason } from './providers/refusal.js';
import { getRouter, type ConcreteProviderName, type ProviderName, type ProviderRole } from './providers/index.js';
import { startProviderLivenessMonitor, clearProviderLivenessScope } from './providers/liveness.js';

// Tracing
import { Tracer } from './trace/tracer.js';
import { acquiredCodeDir, acquisitionGroupRootFor, ensureRuntimeScaffold, runtimePath, vulnerableReposDir } from './runtime/paths.js';
import { buildSourceBundleIdentity } from './context/source-provenance.js';
import { runWithAuditRuntimeState } from './runtime/audit-runtime-state.js';
import { isAuditCancellation, throwIfAuditCancelled } from './runtime/cancellation.js';
import { validateAuditScopeOptions } from './audit-options-validation.js';
import { CliConfigurationError, CliUsageError } from './cli-errors.js';
import { VERDICT_STATUS_VALUES } from './feedback/verdicts.js';
import { TargetInspectionBroker } from './inspection/target-inspection.js';
import { createPlatformTargetInspectionBroker } from './inspection/sandbox-runner.js';
import {
  prepareTargetExecution,
  type PreparedTargetExecution,
} from './inspection/target-execution-manifest.js';

// Feedback
import { VerdictStore } from './feedback/store.js';
import type { Verdict, VerdictStatus } from './feedback/verdicts.js';

import type { InvariantExecutionProbeResult } from './verify/execution.js';
import { effectiveFindingStatus } from './verify/evidence-ledger.js';

// Hunter coordinator
import { runCoordinator, type CandidateV2, type HunterOutputIssue } from './agents/coordinator.js';

// Circuit breaker
import { CircuitBreaker } from './breaker/rules.js';

// Metrics
import { buildAuditMetrics } from './metrics/tracker.js';
import { createPostRunMemoryWriter } from './memory/store.js';
import { AttackMemoryStore } from './memory/attack-memory.js';
import { runPostRunMemoryIndexing } from './memory/post-run-indexing.js';
import { planAuditCrashRawProviderOutputPath, planAuditCrashTracePath, writeAuditOutputs } from './report/output.js';
import {
  buildAuditReportV3,
  deriveAuditCoverage,
  deriveReportProofCeiling,
  type AuditCoverageSummary,
  type SourceMaterializationSummary,
} from './report/schema-v3.js';
import { prepareCandidatesForFalsification, type CandidateFalsificationPreparationRejection } from './phases/candidate-promotion.js';
import { summarizeDiscoveryRecall } from './phases/discovery-recall.js';
import {
  canonicalizeDiscoveryClaims,
  serializeCanonicalClaims,
  type CanonicalDiscoveryClaim,
} from './phases/canonical-claims.js';
import { envNonNegativeInt, envNonNegativeNumber } from './utils/env.js';
import {
  createTargetExecutionContext,
  type TargetExecutionContext,
} from './utils/execution-context.js';
import { auditEffortDefaults, type AuditEffort } from './config/audit-effort.js';
import {
  buildLeadQueue,
  leadQueueToInvariantTargets,
  synchronizeLeadAssessmentLifecycle,
  type LeadQueueEntry,
} from './phases/lead-queue.js';
import {
  executePostHuntPhases,
  partitionFindings,
} from './phases/post-hunt.js';
import {
  buildProtocolSynthesisPrompt,
  buildProtocolSynthesisSystemPrompt,
  buildReconPrompt,
  extractAndRepairJSON as extractAndRepairJSONShared,
  loadPrompt as loadSharedPrompt,
  loadSynthesisExamples as loadSynthesisExamplesShared,
} from './orchestrator/prompt-builders.js';

// Kept from v1
import { extractCallGraph, extractDeterministic } from './context/deterministic.js';
import { runRelationalPipeline } from './context/relational-pipeline.js';
import { mergeGraphs } from './context/relational/parser.js';
import { summarizeRelationalGraphQuality } from './context/relational/quality.js';
import { findGuardAsymmetries } from './static-analysis/guard-asymmetry.js';
import { findLiabilityOmissions } from './static-analysis/liability-omission.js';
import { findValueMovementGuardLeads } from './static-analysis/value-movement-guard.js';
import {
  findCallbackValueCompositeLeads,
  findOracleSettlementLeads,
  findSignatureReplayLeads,
  findStateMachineTransitionLeads,
} from './static-analysis/structural-breadth.js';
import { findApprovalDrains } from './static-analysis/approval-drain.js';
import type { RankableHunter } from './context/relational-rank.js';
import { augmentMatchWithPublicSources, matchProtocol, type ProtocolEntry, type ProtocolMatch, type SpecificCheckEntry } from './context/protocol-context.js';
import {
  assessScopeSufficiency,
  classifyEvidenceClass,
  inferGenericSurfaceContext,
  routeHuntersBySurface,
} from './context/surface-context.js';
import { expandContext } from './context/context-expander.js';
import { detectSemantics, generateHypotheses } from './context/semantic-detector.js';
import { detectScope, formatScopeForRecon, parseScopeTxt, type DetectedScope, type SealedScopeInventory } from './context/scope-detector.js';
import {
  resolveScopeDeclaration,
  isBuildArtifactOrDependencyPath,
  isCategoricallyNonProductionSourcePath,
  isExplicitScopeKind,
  isRuntimeArtifactPath,
  isPrimaryCodeFile,
  normalizeContainedRepoPath,
  type ResolvedScope,
  type ScopeDeclaration,
  type ScopePlatform,
} from './context/scope-resolver.js';
import {
  bindRepositoryAccessPolicyCorpora,
  buildRepositoryAccessPolicy,
  classifyPolicyPath,
  extendRepositoryAccessPolicyEvidence,
  isPolicyReadAllowed,
  type RepositoryAccessPolicy,
} from './context/repository-access-policy.js';

// Shared containment/artifact helpers live in context/scope-resolver.ts (the
// single scope-resolution pipeline, roadmap §1.1). Re-exported here for
// existing callers that import them from the orchestrator.
export {
  isBuildArtifactOrDependencyPath,
  normalizeContainedRepoPath,
} from './context/scope-resolver.js';
import { prepareImmunefiCodebase } from './acquisition/immunefi.js';
import {
  fetchImmunefiProgramPolicy,
  type ImmunefiProgramPolicy,
} from './context/immunefi-program.js';
import { resolveManifestScope, describeManifestScope } from './acquisition/acquisition-manifest.js';
import { filterScope } from './scope-filter.js';
import {
  buildInvariantTargets,
  enrichCandidatesWithInvariantLinks,
  reannotateClaimRepresentatives,
  type InvariantTarget,
} from './invariants/targets.js';
import type { InvariantProbePlan } from './invariants/probe-planner.js';
import type { MaterializedProbeSet } from './invariants/probe-materializer.js';
import {
  type PoCResult,
} from './poc/poc-generator.js';

// Types
import type {
  FileContent,
  CodebaseProfile, FindingV2, AuditContext,
  ChainType, Language, Framework, SurfaceContext, EvidenceClass,
} from './types/index.js';

// ─── Logging ─────────────────────────────────────────────────────────────────

function log(msg: string): void {
  console.error(msg);
}

/** Extensions that count as auditable smart contract source code. */
const CONTRACT_EXTENSIONS = ['.sol', '.rs', '.vy'];

function isContractFile(path: string): boolean {
  return CONTRACT_EXTENSIONS.some(ext => path.endsWith(ext));
}

export interface ReconNarrowDecision {
  /** Whether to apply recon's selection as a narrowing filter. */
  narrow: boolean;
  /** How many files survive when narrowing (for logging). */
  keptCount: number;
  /** The computed minimum-survivor floor (for logging). */
  floor: number;
}

/**
 * Decide whether recon's validated file selection should NARROW the loaded
 * set (vs. just being additive). Pure so it's unit-testable.
 *
 * Applies to BOTH scope paths now:
 *   - no explicit scope: narrows the broad-glob "all contract files" set.
 *   - explicit scope: narrows the curated set to (recon ∩ scope), but ONLY
 *     when that intersection is a STRICT SUBSET of the scope (it actually
 *     shrinks) — recon can never WIDEN an explicit scope. See
 *     `decideReconNarrowUnderScope` for the explicit-path gate.
 *
 * Guardrails keep a degenerate recon (1-2 picks, hallucinated set) from
 * wiping the audit: require a minimum number of valid picks, require the
 * result to actually shrink the corpus, and never drop below a floor ratio
 * of the original set.
 */
export function decideReconNarrow(opts: {
  loadedCount: number;
  reconValidCount: number;
  narrowMin?: number;
  floorRatio?: number;
}): ReconNarrowDecision {
  const narrowMin = Math.max(1, opts.narrowMin ?? 3);
  const floorRatio = opts.floorRatio ?? 0.02;
  const floor = Math.max(narrowMin, Math.ceil(opts.loadedCount * floorRatio));
  // recon picks may exceed the loaded set (it can name non-loaded files);
  // the actual kept count is bounded by the loaded set, so callers compute
  // the true survivor count by intersection. For the decision we use the
  // caller-provided survivor count via reconValidCount as an upper bound,
  // but the real shrink/floor checks happen against the intersection in
  // the orchestrator. Here we model the common case where reconValidCount
  // is the survivor count.
  const kept = Math.min(opts.reconValidCount, opts.loadedCount);
  const wouldShrink = kept < opts.loadedCount;
  const enoughPicks = opts.reconValidCount >= narrowMin;
  const aboveFloor = kept >= floor;
  return { narrow: enoughPicks && wouldShrink && aboveFloor, keptCount: kept, floor };
}

/**
 * Gate for narrowing under EXPLICIT scope (FIX 3). Pure so it's unit-testable.
 *
 * The operator-facing case: recon found the right N files INSIDE a curated
 * scope of M (N < M). Previously the explicit-scope path discarded recon
 * entirely ("Explicit scope active — ignored N recon-selected file(s)"). Now
 * we narrow the primary hunt set to the in-scope intersection — but only when
 * it's a STRICT SUBSET (it shrinks the scope, never widens it) and passes the
 * same guardrails as the no-scope path. Files dropped from PRIMARY are kept
 * as EVIDENCE by the caller.
 *
 * @param scopeCount        size of the resolved explicit scope (loaded set).
 * @param reconInScopeCount recon picks that fall WITHIN the scope (intersection).
 */
export function decideReconNarrowUnderScope(opts: {
  scopeCount: number;
  reconInScopeCount: number;
  narrowMin?: number;
  floorRatio?: number;
}): ReconNarrowDecision {
  const base = decideReconNarrow({
    loadedCount: opts.scopeCount,
    reconValidCount: opts.reconInScopeCount,
    narrowMin: opts.narrowMin,
    floorRatio: opts.floorRatio,
  });
  // Strict-subset requirement: must shrink AND keep at least one file. (A
  // recon that matches every scoped file, or none, leaves the scope as-is.)
  const isStrictSubset =
    opts.reconInScopeCount > 0 && opts.reconInScopeCount < opts.scopeCount;
  return { ...base, narrow: base.narrow && isStrictSubset };
}

function isImplementationFile(path: string): boolean {
  return CONTRACT_EXTENSIONS.some(ext => path.endsWith(ext));
}

const EVIDENCE_FILE_PATTERNS = [
  /(^|\/)(test|tests|spec|specs|script|scripts|deploy|deployments|docs)(\/|$)/i,
  /(^|\/)(foundry\.toml|hardhat\.config\.(ts|js)|remappings\.txt|package\.json|Cargo\.toml|README\.md|SCOPE\.md)$/i,
  /\.(abi|json|md|toml|ya?ml|ts|js)$/i,
];

function isEvidenceFile(path: string): boolean {
  if (isImplementationFile(path)) return false;
  return EVIDENCE_FILE_PATTERNS.some((pattern) => pattern.test(path));
}

function evidencePathScore(path: string, loadedStems: Set<string>): number {
  let score = 0;
  if (/(^|\/)(deploy|deployments|script|scripts)(\/|$)/i.test(path)) score += 90;
  if (/(^|\/)(foundry\.toml|hardhat\.config\.(ts|js)|remappings\.txt|package\.json|Cargo\.toml|SCOPE\.md)$/i.test(path)) score += 80;
  if (/\.(abi|json)$/i.test(path) && /(address|deploy|artifact|abi|idl)/i.test(path)) score += 70;
  if (/(^|\/)(test|tests|spec|specs)(\/|$)|\.(test|spec)\.(ts|js)$/i.test(path)) score += 55;
  if (/(^|\/)(docs|README\.md)(\/|$)/i.test(path)) score += 35;
  if (/\.(ya?ml|toml)$/i.test(path)) score += 25;

  const normalized = path.toLowerCase().replace(/[^a-z0-9]+/g, ' ');
  for (const stem of loadedStems) {
    if (stem.length >= 4 && normalized.includes(stem)) score += 20;
  }
  return score;
}

export function selectEvidencePaths(allRepoFiles: string[], loadedPaths: Set<string>, excludedPaths: Set<string>): string[] {
  const loadedStems = new Set([...loadedPaths]
    .map((path) => basename(path).replace(/\.[^.]+$/u, '').toLowerCase().replace(/[^a-z0-9]+/g, ' '))
    .filter((stem) => stem.length >= 4));
  return allRepoFiles
    .map((path, index) => ({ path, index, score: evidencePathScore(path, loadedStems) }))
    .filter(({ path }) => !loadedPaths.has(path) && !excludedPaths.has(path) && isEvidenceFile(path))
    .filter(({ path }) => !/(^|\/)(node_modules|dist|build|target|cache|out|artifacts)(\/|$)/i.test(path))
    .sort((a, b) => b.score - a.score || a.index - b.index)
    .map((item) => item.path)
    .slice(0, 160);
}

// ─── File Utilities ──────────────────────────────────────────────────────────

const MAX_RECON_CONFIG_BYTES = 1024 * 1024;
const MAX_SOURCE_FILE_BYTES = 4 * 1024 * 1024;
const MAX_PRIMARY_CORPUS_BYTES = 64 * 1024 * 1024;
const MAX_EVIDENCE_CORPUS_BYTES = 16 * 1024 * 1024;

async function readBoundedLocalTextFile(path: string, maxBytes: number): Promise<string> {
  const handle = await open(path, 'r');
  try {
    const before = await handle.stat();
    if (!before.isFile()) throw new Error('path is not a regular file');
    if (before.size > maxBytes) {
      throw new Error(`file is ${before.size} bytes; limit is ${maxBytes}`);
    }
    const buffer = Buffer.alloc(maxBytes + 1);
    let bytes = 0;
    while (bytes < buffer.length) {
      const chunk = await handle.read(buffer, bytes, buffer.length - bytes, null);
      if (chunk.bytesRead === 0) break;
      bytes += chunk.bytesRead;
    }
    if (bytes > maxBytes) throw new Error(`file grew beyond the ${maxBytes}-byte limit while being read`);
    const after = await handle.stat();
    if (
      before.dev !== after.dev ||
      before.ino !== after.ino ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs
    ) {
      throw new Error('file changed while being read');
    }
    return buffer.subarray(0, bytes).toString('utf8');
  } finally {
    await handle.close();
  }
}

export async function getAllInspectedFiles(inspection: TargetInspectionBroker): Promise<string[]> {
  const entries: string[] = [];
  const seenEntries = new Set<string>();
  const seenCursors = new Set<string>();
  let cursor: string | undefined;
  let cursorBinding: string | undefined;

  for (;;) {
    const inventory = await inspection.inspect({
      operation: 'enumerate',
      rootId: 'repo',
      relativeDir: '.',
      recursive: true,
      maxEntries: 10_000,
      ...(cursor ? { cursor } : {}),
    });
    if (inventory.status !== 'ok') {
      throw new Error(`Sealed target inventory failed closed (${inventory.status})`);
    }
    if (cursorBinding && inventory.cursorBinding !== cursorBinding) {
      throw new Error('Sealed target inventory snapshot changed between pages');
    }
    cursorBinding ??= inventory.cursorBinding;
    for (const entry of inventory.entries ?? []) {
      if (seenEntries.has(entry)) {
        throw new Error('Sealed target inventory returned a duplicate entry across pages');
      }
      seenEntries.add(entry);
      entries.push(entry);
    }
    if (!inventory.nextCursor) {
      if (inventory.omitted || inventory.complete !== true) {
        throw new Error(
          inventory.omitted?.reason === 'entry_limit'
            ? 'Sealed target inventory exceeded its hard entry limit; narrow the declared target root'
            : 'Sealed target inventory ended without a complete snapshot',
        );
      }
      return entries;
    }
    if ((inventory.entries?.length ?? 0) === 0 || seenCursors.has(inventory.nextCursor)) {
      throw new Error('Sealed target inventory cursor did not make progress');
    }
    seenCursors.add(inventory.nextCursor);
    cursor = inventory.nextCursor;
  }
}

const EXACT_SCOPE_GLOB_MAGIC = /[*?[\]{}()]/u;

interface AuditTargetInspectionOptions {
  /** Exact resolved scope. Supplying an empty or pattern-bearing set is invalid. */
  allowedFiles?: readonly string[];
  /** Injectable only for fresh synthetic tests; production uses the repository acquisition root. */
  vulnerableAcquisitionRoot?: string;
}

export function createAuditTargetInspection(
  repoPath: string,
  auditId: string,
  options: AuditTargetInspectionOptions = {},
): TargetInspectionBroker {
  const acquisitionRoot = resolve(options.vulnerableAcquisitionRoot ?? vulnerableReposDir());
  const acquisitionGroupRoot = acquisitionGroupRootFor(repoPath, acquisitionRoot);
  const normalizedAllowedFiles = options.allowedFiles === undefined
    ? undefined
    : [...new Set(options.allowedFiles.map((file) => normalizeContainedRepoPath(repoPath, file)))];
  if (
    normalizedAllowedFiles?.some((file) => file === null) ||
    options.allowedFiles?.some((file) => EXACT_SCOPE_GLOB_MAGIC.test(file)) ||
    normalizedAllowedFiles?.length === 0
  ) {
    throw new Error('Exact scoped inspection requires a non-empty contained file inventory');
  }
  const allowedFiles = normalizedAllowedFiles as string[] | undefined;
  const exactScopedGroupRoot = Boolean(
    allowedFiles && acquisitionGroupRoot && resolve(repoPath) === resolve(acquisitionGroupRoot),
  );
  return createPlatformTargetInspectionBroker({
    auditId,
    roots: [{
      id: 'repo',
      path: repoPath,
      role: 'target',
      allowedDirectories: ['.'],
      ...(allowedFiles ? { allowedFiles } : {}),
    }],
    // An acquisition root is never valid. A first-level group is valid only
    // when an authoritative scope has already resolved to an exact file set;
    // the broker then grants no directory-wide read authority.
    forbiddenRoots: [
      acquisitionRoot,
      ...(!exactScopedGroupRoot && acquisitionGroupRoot ? [acquisitionGroupRoot] : []),
      acquiredCodeDir(),
      acquiredCodeDir(auditId),
    ],
    excludedPrefixes: ['test/vulnerable-repos'],
    maxReadBytes: MAX_SOURCE_FILE_BYTES,
    maxEntries: 10_000,
  });
}

function isAcquiredTargetPath(repoPath: string): boolean {
  const target = resolve(repoPath);
  const acquisitionRoot = resolve(vulnerableReposDir());
  return target === acquisitionRoot || target.startsWith(acquisitionRoot + sep);
}

function sealedScopeInventory(
  inspection: TargetInspectionBroker,
  files: ReadonlySet<string>,
): SealedScopeInventory {
  return {
    files: [...files],
    async readText(path, maxBytes) {
      const read = await inspection.readSource('repo', path, maxBytes);
      return read.status === 'ok' ? read.content : null;
    },
  };
}

async function readInspectedRepositoryText(
  inspection: TargetInspectionBroker,
  path: string,
  maxBytes: number,
): Promise<
  | { ok: true; content: string; bytes: number }
  | { ok: false; reason: string; detail: string }
> {
  const loaded = await inspection.readSource('repo', path, maxBytes);
  if (loaded.status !== 'ok') {
    return { ok: false, reason: loaded.status === 'too_large' ? 'too-large' : 'inspection-rejected', detail: loaded.status };
  }
  return { ok: true, content: loaded.content, bytes: loaded.bytes };
}

// FileContent imported from types/index.ts

async function loadPrompt(name: string): Promise<string> {
  return loadSharedPrompt(name);
}

function extractAndRepairJSON(text: string): string {
  return extractAndRepairJSONShared(text);
}

function isTestLikePath(path: string): boolean {
  return /(^|\/)(test|tests|__tests__|spec|specs|fixtures|mocks)(\/|$)/i.test(path);
}

function preferCanonicalCandidates(candidates: string[]): string[] {
  if (candidates.length <= 1) return candidates;
  const nonTest = candidates.filter((candidate) => !isTestLikePath(candidate));
  return nonTest.length > 0 ? nonTest : candidates;
}

function normalizeRepoPath(path: string): string {
  return path.replace(/\\/g, '/');
}

function profilePathMatches(candidate: string, profileFile: string): boolean {
  const normalizedCandidate = normalizeRepoPath(candidate);
  const normalizedProfile = normalizeRepoPath(profileFile);
  return normalizedCandidate === normalizedProfile || normalizedCandidate.endsWith(`/${normalizedProfile}`);
}

function inferActiveProtocolSurfaces(entry: ProtocolEntry, loadedFiles: FileContent[]): string[] {
  const taggedAreas = (entry.aggressiveSearchAreas ?? []).filter((area) => area.surface);
  if (taggedAreas.length === 0) return [];

  const loadedPaths = loadedFiles.map((file) => file.path);
  const active = new Set<string>();
  for (const area of taggedAreas) {
    if (loadedPaths.some((path) => profilePathMatches(path, area.file))) {
      active.add(area.surface!);
    }
  }
  return [...active];
}

function normalizeContractStem(path: string): string {
  let stem = basename(path).replace(/\.[^.]+$/u, '');
  if (/^I[A-Z]/.test(stem)) stem = stem.slice(1);
  return stem.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function stripVersionSuffix(stem: string): string {
  return stem.replace(/v\d+$/i, '');
}

function stemsRelated(a: string, b: string): boolean {
  const left = stripVersionSuffix(a);
  const right = stripVersionSuffix(b);
  return left === right || left.startsWith(right) || right.startsWith(left);
}

function isInterfacePath(path: string): boolean {
  return /(^|\/)interfaces?\//i.test(path);
}

function collectExplicitScopeAuxiliaryPaths(
  loadedFiles: FileContent[],
  allRepoFiles: string[],
  entry: ProtocolEntry,
  activeSurfaces: string[],
  excludedPaths: Set<string>,
): string[] {
  const loadedPathSet = new Set(loadedFiles.map((file) => file.path));
  const activeSurfaceSet = new Set(activeSurfaces);
  const scopeStems = new Set(
    loadedFiles
      .filter((file) => isImplementationFile(file.path))
      .map((file) => normalizeContractStem(file.path)),
  );
  const candidates = new Set<string>();

  for (const area of entry.aggressiveSearchAreas ?? []) {
    if (loadedPathSet.has(area.file) || excludedPaths.has(area.file)) continue;
    const auxiliaryTagged =
      area.evidenceClass === 'tests' ||
      (area.evidenceClass === 'implementation' && isInterfacePath(area.file));
    if (!auxiliaryTagged) continue;
    if (area.surface && activeSurfaceSet.size > 0 && !activeSurfaceSet.has(area.surface)) continue;
    candidates.add(area.file);
  }

  for (const repoFile of allRepoFiles) {
    if (loadedPathSet.has(repoFile) || excludedPaths.has(repoFile)) continue;
    const auxiliary = classifyEvidenceClass(repoFile) === 'tests' || isInterfacePath(repoFile);
    if (!auxiliary) continue;
    const stem = normalizeContractStem(repoFile);
    if ([...scopeStems].some((scopeStem) => stemsRelated(scopeStem, stem))) {
      candidates.add(repoFile);
    }
  }

  return [...candidates];
}

function extractTestGapHints(files: FileContent[]): string[] {
  const testFiles = files.filter((file) => classifyEvidenceClass(file.path) === 'tests');
  if (testFiles.length === 0) return [];

  const corpus = testFiles.map((file) => `${file.path}\n${file.content.toLowerCase()}`).join('\n\n');
  const sequences = [
    {
      setup: 'cooldown',
      restriction: '(blacklist|blocklist|restrict|freeze|frozen)',
      exit: '(unstake|withdraw|redeem|claim)',
      note: 'Tests mention cooldown and restriction paths, but no explicit cooldown -> later restriction -> exit transition test was detected.',
    },
    {
      setup: '(deposit|stake|mint)',
      restriction: '(blacklist|blocklist|restrict|freeze|pause|paused)',
      exit: '(withdraw|redeem|claim|unstake)',
      note: 'Tests mention entry, restriction, and exit paths, but no explicit entry -> later restriction -> exit transition test was detected.',
    },
  ];

  const hints: string[] = [];
  for (const sequence of sequences) {
    const setupRe = new RegExp(sequence.setup, 'i');
    const restrictionRe = new RegExp(sequence.restriction, 'i');
    const exitRe = new RegExp(sequence.exit, 'i');
    const transitionRe = new RegExp(
      `${sequence.setup}[\\s\\S]{0,2000}${sequence.restriction}[\\s\\S]{0,2000}${sequence.exit}`,
      'i',
    );
    const restrictionExitRe = new RegExp(`${sequence.restriction}[\\s\\S]{0,2000}${sequence.exit}`, 'i');
    if (
      setupRe.test(corpus) &&
      restrictionRe.test(corpus) &&
      exitRe.test(corpus) &&
      restrictionExitRe.test(corpus) &&
      !transitionRe.test(corpus)
    ) {
      hints.push(sequence.note);
    }
  }

  return [...new Set(hints)].slice(0, 4);
}

function specificCheckSurface(check: string | SpecificCheckEntry): string | undefined {
  return typeof check === 'string' ? undefined : check.surface;
}

function preferExecutableSurfaceEvidence(entry: ProtocolEntry): ProtocolEntry {
  const areas = entry.aggressiveSearchAreas ?? [];
  if (areas.length === 0) return entry;

  const bySurface = new Map<string, typeof areas>();
  for (const area of areas) {
    const key = area.surface ?? '__untagged__';
    const group = bySurface.get(key) ?? [];
    group.push(area);
    bySurface.set(key, group);
  }

  const filteredAreas = areas.filter((area) => {
    const key = area.surface ?? '__untagged__';
    const group = bySurface.get(key) ?? [];
    const hasImplementation = group.some((candidate) => candidate.evidenceClass === 'implementation');
    const hasTests = group.some((candidate) => candidate.evidenceClass === 'tests');
    const hasExecutableTruth = hasImplementation && hasTests;
    if (!hasExecutableTruth) return true;

    return area.evidenceClass !== 'docs' && area.evidenceClass !== 'audit-history';
  });

  return {
    ...entry,
    aggressiveSearchAreas: filteredAreas,
  };
}

function filterProtocolEntryBySurfaces(entry: ProtocolEntry, activeSurfaces: Set<string>): ProtocolEntry {
  const matchesSurface = (surface?: string): boolean => !surface || activeSurfaces.has(surface);

  return preferExecutableSurfaceEvidence({
    ...entry,
    aggressiveSearchAreas: entry.aggressiveSearchAreas?.filter((area) => matchesSurface(area.surface)),
    criticalFlows: entry.criticalFlows?.filter((flow) => matchesSurface(flow.surface)),
    specificChecks: entry.specificChecks?.filter((check) => matchesSurface(specificCheckSurface(check))),
  });
}

function maybeApplySurfaceConditioning(
  match: ProtocolMatch,
  loadedFiles: FileContent[],
  hasExplicitScope: boolean,
): ProtocolMatch {
  if (!hasExplicitScope) return match;
  const taggedSurfaces = inferActiveProtocolSurfaces(match.entry, loadedFiles);
  const availableTaggedSurfaces = new Set<string>([
    ...(match.entry.aggressiveSearchAreas ?? []).map((area) => area.surface).filter((surface): surface is string => Boolean(surface)),
    ...(match.entry.criticalFlows ?? []).map((flow) => flow.surface).filter((surface): surface is string => Boolean(surface)),
  ]);
  const fallbackFamilies = inferGenericSurfaceContext(loadedFiles, assessScopeSufficiency(loadedFiles)).surfaceFamilies
    .filter((surface) => availableTaggedSurfaces.has(surface));
  const activeSurfaces = [...new Set([...taggedSurfaces, ...fallbackFamilies])];
  if (activeSurfaces.length === 0) return match;

  const activeSurfaceSet = new Set(activeSurfaces);
  const filteredEntry = filterProtocolEntryBySurfaces(match.entry, activeSurfaceSet);
  const filteredGenericEntry = match.genericEntry
    ? filterProtocolEntryBySurfaces(match.genericEntry, activeSurfaceSet)
    : null;

  const runtimeHeuristics = [
    ...(match.runtimeHeuristics ?? []),
    `Scoped active protocol surfaces: ${activeSurfaces.join(', ')}`,
    'Surface-conditioned protocol context is active: prioritize these scoped subsystems over unrelated protocol modules unless the loaded files show a direct dependency edge.',
  ];

  return {
    ...match,
    entry: filteredEntry,
    genericEntry: filteredGenericEntry,
    runtimeHeuristics,
  };
}

// ─── Recon ───────────────────────────────────────────────────────────────────

interface ReconResult {
  chain: ChainType;
  framework: Framework | 'unknown';
  language: Language;
  surfaceContext?: {
    surfaceFamilies?: string[];
    evidenceClassesPresent?: Array<'implementation' | 'abi' | 'subgraph' | 'config' | 'docs' | 'tests' | 'audit-history'>;
    scopeSufficiency?: 'implementation-bearing' | 'artifact-heavy' | 'mixed';
    notes?: string[];
  };
  protocolContext?: {
    type: string | null;
    architecture: string | null;
    trustAssumptions: string[] | null;
    valueLocations: string[] | null;
    valueMoves: string[] | null;
  } | null;
  scope: {
    inScope: string[];
    outOfScope: string[];
    scopeFile: string | null;
  };
  invariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  fileSelection: {
    priority1: Array<{ path: string; reason: string }>;
    priority2: Array<{ path: string; reason: string }>;
    skip: Array<{ path: string; reason: string }>;
  };
  programs: Array<{ name: string; entryPoints: string[] }>;
  hunters: string[];
}

const RECON_DEGRADED_FAILURES = new Set([
  'content_filter',
  'provider_unavailable',
  'rate_limit',
  'quota_exhausted',
  'overloaded',
  'transport',
  'startup_timeout',
  'deadline_exceeded',
  'schema_contract',
  'output_parse',
  'tool_execution',
  'provider_internal',
]);

/**
 * Produce the minimum conservative recon needed to keep deterministic scope
 * and routing operational when every configured recon provider fails.
 */
export function buildDeterministicReconFallback(
  files: readonly string[],
  preferredChain?: ChainType,
): ReconResult {
  const normalized = [...new Set(files.map(normalizeRepoPath))].sort();
  const sourceFiles = normalized.filter(isContractFile);
  const counts: Record<Language, number> = {
    solidity: sourceFiles.filter((file) => file.endsWith('.sol')).length,
    rust: sourceFiles.filter((file) => file.endsWith('.rs')).length,
    vyper: sourceFiles.filter((file) => file.endsWith('.vy')).length,
  };
  const languageOrder: Language[] = preferredChain === 'evm'
    ? ['solidity', 'vyper', 'rust']
    : ['rust', 'solidity', 'vyper'];
  const language = languageOrder.reduce((selected, candidate) =>
    counts[candidate] > counts[selected] ? candidate : selected,
  languageOrder[0]);
  const has = (path: string) => normalized.includes(path);
  const compatiblePreferred = language === 'rust'
    ? (preferredChain === 'solana' || preferredChain === 'stellar' ? preferredChain : undefined)
    : (preferredChain === 'evm' ? preferredChain : undefined);
  const chain: ChainType = compatiblePreferred ?? (language === 'rust'
    ? (has('soroban.toml') || normalized.some((file) => /(^|\/)soroban(\/|$)/i.test(file)) ? 'stellar' : 'solana')
    : 'evm');
  let framework: Framework | 'unknown' = 'native';
  if (language === 'solidity' || language === 'vyper') {
    if (has('foundry.toml')) framework = 'foundry';
    else if (has('hardhat.config.ts') || has('hardhat.config.js')) framework = 'hardhat';
    else if (has('brownie-config.yaml') || has('brownie-config.yml')) framework = 'brownie';
  } else if (has('Anchor.toml')) {
    framework = 'anchor';
  } else if (chain === 'stellar') {
    framework = 'soroban';
  }

  return {
    chain,
    framework,
    language,
    surfaceContext: {
      surfaceFamilies: [],
      evidenceClassesPresent: sourceFiles.length > 0 ? ['implementation'] : [],
      scopeSufficiency: sourceFiles.length > 0 ? 'implementation-bearing' : undefined,
      notes: ['Model recon unavailable; deterministic extension/config fallback used.'],
    },
    protocolContext: null,
    scope: { inScope: sourceFiles, outOfScope: [], scopeFile: null },
    invariants: [],
    fileSelection: {
      priority1: sourceFiles.map((path) => ({ path, reason: 'deterministic source inventory' })),
      priority2: [],
      skip: [],
    },
    programs: [],
    hunters: [],
  };
}

function providerAttemptChain(callName?: string): string | null {
  const records = getAttemptLedger()?.getAll();
  const record = callName
    ? records?.filter((entry) => entry.callName === callName).at(-1)
    : records?.at(-1);
  if (!record) return null;
  return record.outcome.attempts.map((attempt) =>
    `${attempt.provider}/${attempt.failure?.kind ?? attempt.outcome}`
  ).join(' -> ') || null;
}

/** Filter the repository index before it is rendered into the recon prompt. */
export function selectReconVisibleFiles(
  files: readonly string[],
  accessPolicy?: RepositoryAccessPolicy,
): string[] {
  return accessPolicy
    ? files.filter((path) => isPolicyReadAllowed(accessPolicy, path))
    : [...files];
}

const RECON_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  additionalProperties: false,
  required: ['chain', 'framework', 'language', 'scope', 'fileSelection', 'programs', 'hunters'],
  properties: {
    chain: { type: 'string' },
    framework: { type: 'string' },
    language: { type: 'string' },
    surfaceContext: {
      type: ['object', 'null'],
      additionalProperties: false,
      properties: {
        surfaceFamilies: {
          type: 'array',
          items: { type: 'string' },
        },
        evidenceClassesPresent: {
          type: 'array',
          items: { type: 'string' },
        },
        scopeSufficiency: {
          type: ['string', 'null'],
        },
        notes: {
          type: 'array',
          items: { type: 'string' },
        },
      },
    },
    protocolContext: {
      type: ['object', 'null'],
      additionalProperties: false,
      properties: {
        type: { type: ['string', 'null'] },
        architecture: { type: ['string', 'null'] },
        trustAssumptions: {
          type: ['array', 'null'],
          items: { type: 'string' },
        },
        valueLocations: {
          type: ['array', 'null'],
          items: { type: 'string' },
        },
        valueMoves: {
          type: ['array', 'null'],
          items: { type: 'string' },
        },
      },
    },
    scope: {
      type: 'object',
      additionalProperties: false,
      required: ['inScope', 'outOfScope', 'scopeFile'],
      properties: {
        inScope: { type: 'array', items: { type: 'string' } },
        outOfScope: { type: 'array', items: { type: 'string' } },
        scopeFile: { type: ['string', 'null'] },
      },
    },
    invariants: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['property', 'type', 'components', 'critical'],
        properties: {
          property: { type: 'string' },
          type: { type: 'string' },
          components: {
            type: 'array',
            items: { type: 'string' },
          },
          critical: { type: 'boolean' },
        },
      },
    },
    fileSelection: {
      type: 'object',
      additionalProperties: false,
      required: ['priority1', 'priority2', 'skip'],
      properties: {
        priority1: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['path', 'reason'],
            properties: {
              path: { type: 'string' },
              reason: { type: 'string' },
            },
          },
        },
        priority2: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['path', 'reason'],
            properties: {
              path: { type: 'string' },
              reason: { type: 'string' },
            },
          },
        },
        skip: {
          type: 'array',
          items: {
            type: 'object',
            additionalProperties: false,
            required: ['path', 'reason'],
            properties: {
              path: { type: 'string' },
              reason: { type: 'string' },
            },
          },
        },
      },
    },
    programs: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['name', 'entryPoints'],
        properties: {
          name: { type: 'string' },
          entryPoints: {
            type: 'array',
            items: { type: 'string' },
          },
        },
      },
    },
    hunters: {
      type: 'array',
      items: { type: 'string' },
    },
  },
};

async function runRecon(
  repoPath: string,
  tracer: Tracer,
  parentSpanId: string,
  inspection: TargetInspectionBroker,
  scopeContext?: string,
  preferredChain?: ChainType,
  effortProfile: AuditEffort = 'balanced',
  accessPolicy?: RepositoryAccessPolicy,
): Promise<ReconResult> {
  log('\n[RECON] Scanning repository...');

  let lastReconProgressLine = '';
  const onReconProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[RECON][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastReconProgressLine) return;
    lastReconProgressLine = line;
    log(line);
  };

  const spanId = tracer.startSpan('phase', 'recon', parentSpanId);
  const reconPrompt = await loadPrompt('recon');
  const enumeratedFiles = await getAllInspectedFiles(inspection);
  // Recon is itself a repository consumer. Its prompt must never enumerate,
  // preview, or read a path that the already-installed access policy denies;
  // provider-side scoped tools are a second boundary, not a substitute for
  // constraining the prompt assembled locally here.
  const allFiles = selectReconVisibleFiles(enumeratedFiles, accessPolicy);
  const allowedFiles = new Set(allFiles);

  // Build context: config files + source previews
  let contextFiles = '';
  const configFiles = ['Cargo.toml', 'package.json', 'foundry.toml', 'hardhat.config.ts', 'hardhat.config.js'];

  for (const configFile of configFiles) {
    if (allowedFiles.has(configFile)) {
      const configRead = await readInspectedRepositoryText(inspection, configFile, MAX_RECON_CONFIG_BYTES);
      if (configRead.ok) {
        contextFiles += `\n### ${configFile}\n\`\`\`\n${configRead.content}\n\`\`\`\n`;
      } else {
        log(`[RECON] Skipped config ${configFile}: ${configRead.reason} (${configRead.detail})`);
      }
    }
  }

  const previewFiles: string[] = [];
  const sourceFiles = allFiles.filter(f =>
    f.endsWith('.rs') || f.endsWith('.sol') || f.endsWith('.vy')
  );
  previewFiles.push(...sourceFiles.slice(0, 5));

  // Fallback for ABI-heavy repos: if live scoped contract source is absent from
  // this checkout, preview shipped ABI artifacts so recon can still infer the
  // active surface instead of only seeing directory names.
  if (previewFiles.length < 5) {
    const abiFiles = allFiles.filter(f => /\babis?\//i.test(f) && f.endsWith('.json'));
    for (const abiFile of abiFiles) {
      if (previewFiles.includes(abiFile)) continue;
      previewFiles.push(abiFile);
      if (previewFiles.length >= 5) break;
    }
  }

  for (const srcFile of previewFiles) {
    const sourceRead = await readInspectedRepositoryText(inspection, srcFile, MAX_SOURCE_FILE_BYTES);
    if (sourceRead.ok) {
      const preview = sourceRead.content.slice(0, 2000);
      contextFiles += `\n### ${srcFile} (preview)\n\`\`\`\n${preview}\n\`\`\`\n`;
    }
  }

  // Build prompt with optional scope context
  const prompt = buildReconPrompt({
    allFiles,
    contextFiles,
    scopeContext,
    preferredChain,
  });

  const reconEffort: EffortLevel = auditEffortDefaults(effortProfile).reconEffort;

  let result: Awaited<ReturnType<typeof agentCallAuto>>;
  try {
    result = await agentCallAuto(
      {
        prompt,
        model: resolveModelForRole('recon'),
        systemPrompt: reconPrompt,
        callName: 'recon',
        maxTurns: 1,
        effort: reconEffort,
        cwd: repoPath,
        outputSchema: RECON_OUTPUT_SCHEMA,
        onProgress: onReconProgress,
      },
      tracer,
      spanId,
    );
  } catch (error) {
    if (isAuditCancellation(error)) throw error;
    const failure = extractProviderFailure(error);
    if (!failure || !RECON_DEGRADED_FAILURES.has(failure.kind)) throw error;
    const recon = buildDeterministicReconFallback(allFiles, preferredChain);
    const attemptChain = providerAttemptChain('recon');
    log(`[RECON] Provider recon unavailable${attemptChain ? ` (${attemptChain})` : ''}; continuing with deterministic degraded recon`);
    log(`[RECON] Deterministic fallback: ${recon.chain}/${recon.framework} (${recon.language}), ${recon.fileSelection.priority1.length} source file(s)`);
    tracer.endSpan(spanId, {
      status: 'degraded-provider-failure',
      failure_kind: failure.kind,
      failure_provider: failure.provider,
      chain: recon.chain,
      framework: recon.framework,
      language: recon.language,
      files_selected: recon.fileSelection.priority1.length,
    });
    return recon;
  }

  if (isPolicyRefusalStopReason(result.stopReason)) {
    tracer.endSpan(spanId, {
      status: 'policy-refusal',
      cost_usd: result.costUsd,
    });
    // Roadmap §2.4: typed terminal failure — the refusal kind must survive
    // to the crash summary as `providerFailure.kind === 'policy_refusal'`,
    // not be stringified into an untyped message. Provider identity comes
    // from the attempt ledger record the runner just wrote for this call.
    const reconProvider =
      getAttemptLedger()?.getAll().filter((r) => r.callName === 'recon').at(-1)
        ?.outcome.attempts.at(-1)?.provider;
    const reconModel = resolveModelForRole('recon');
    const reconFailure = (reconProvider
      ? refusalFailureFromResult(reconProvider, reconModel, result)
      : null) ?? {
      kind: 'policy_refusal' as const,
      provider: reconProvider ?? 'auto',
      model: reconModel,
      message: '',
      retryableSameProvider: false,
      fallbackEligible: false,
      rawStopReason: result.stopReason,
      rawProviderStatus: result.providerStatus ?? null,
    };
    reconFailure.message =
      'Recon was not completed because the model provider refused the request under its policy. No recon output was accepted.';
    throw errorFromFailure(reconFailure);
  }

  // Parse the recon response
  let text = result.text.trim();
  let recon: ReconResult;
  try {
    recon = JSON.parse(extractAndRepairJSON(text)) as ReconResult;
  } catch (e: unknown) {
    const msg = e instanceof Error ? e.message : String(e);
    const rawOutputRef = tracer.captureRawArtifact(result.text, 'text/plain');
    recon = buildDeterministicReconFallback(allFiles, preferredChain);
    log(`[RECON] Provider returned unparseable recon output (${msg}); continuing with deterministic degraded recon`);
    tracer.endSpan(spanId, {
      status: 'degraded-output-parse',
      raw_output_ref: rawOutputRef,
      chain: recon.chain,
      framework: recon.framework,
      language: recon.language,
      files_selected: recon.fileSelection.priority1.length,
      cost_usd: result.costUsd,
    });
    return recon;
  }

  // Defaults
  recon.programs = recon.programs || [];
  recon.hunters = recon.hunters || [];
  recon.scope = recon.scope || { inScope: [], outOfScope: [], scopeFile: null };
  recon.fileSelection = recon.fileSelection || { priority1: [], priority2: [], skip: [] };
  recon.surfaceContext = recon.surfaceContext || {
    surfaceFamilies: [],
    evidenceClassesPresent: [],
    scopeSufficiency: undefined,
    notes: [],
  };

  log(`[RECON] Detected: ${recon.chain}/${recon.framework} (${recon.language})`);
  log(`[RECON] Selected ${recon.fileSelection.priority1.length + recon.fileSelection.priority2.length} files`);
  if (recon.surfaceContext.surfaceFamilies && recon.surfaceContext.surfaceFamilies.length > 0) {
    log(`[RECON] Surface families: ${recon.surfaceContext.surfaceFamilies.join(', ')}`);
  }
  if (recon.surfaceContext.scopeSufficiency) {
    log(`[RECON] Scope sufficiency hint: ${recon.surfaceContext.scopeSufficiency}`);
  }
  if (recon.hunters.length > 0) {
    log(`[RECON] Hunters: ${recon.hunters.join(', ')}`);
  }

  tracer.endSpan(spanId, {
    chain: recon.chain,
    framework: recon.framework,
    language: recon.language,
    files_selected: recon.fileSelection.priority1.length + recon.fileSelection.priority2.length,
    cost_usd: result.costUsd,
  });

  return recon;
}

// ─── Protocol Synthesis (ported from V1) ────────────────────────────────────

async function loadSynthesisExamples(): Promise<string> {
  return loadSynthesisExamplesShared();
}

/**
 * When no curated protocol entry matches well (confidence < 0.3), ask the LLM
 * to synthesize one from README + deps. Uses the recon model (fast, cheap).
 *
 * Roadmap §2.4: on failure the caller proceeds with the deterministic
 * fallback AND marks the protocol context `contextDegraded: true` — the
 * `failure` discriminant tells the caller whether the provider refused
 * ('policy_refusal') or failed for another reason ('error').
 */
async function synthesizeProtocolEntry(
  readmeSnippet: string,
  dependencies: string[],
  topLevelDirs: string[],
  protocolHints: string[],
  tracer: Tracer,
  parentSpanId: string,
): Promise<{ entry: ProtocolEntry | null; failure: 'policy_refusal' | 'error' | null }> {
  try {
    const examples = await loadSynthesisExamples();

    const systemPrompt = buildProtocolSynthesisSystemPrompt(examples);
    const prompt = buildProtocolSynthesisPrompt({
      readmeSnippet,
      dependencies,
      topLevelDirs,
      protocolHints,
    });

    const result = await agentCallAuto(
      {
        prompt,
        model: resolveModelForRole('recon'),
        systemPrompt,
        callName: 'protocol-synthesis',
        providerRole: 'recon',
        maxTurns: 1,
        effort: DEFAULT_EFFORT.recon,
      },
      tracer,
      parentSpanId,
    );

    if (isPolicyRefusalStopReason(result.stopReason)) {
      // Typed terminal refusal (roadmap §2.4) — the catch below classifies
      // via the attached ProviderFailure, not string matching.
      const synthesisProvider =
        getAttemptLedger()?.getAll().filter((r) => r.callName === 'protocol-synthesis').at(-1)
          ?.outcome.attempts.at(-1)?.provider;
      throw errorFromFailure(
        (synthesisProvider
          ? refusalFailureFromResult(synthesisProvider, resolveModelForRole('recon'), result)
          : null) ?? {
          kind: 'policy_refusal',
          provider: synthesisProvider ?? 'auto',
          model: resolveModelForRole('recon'),
          message: 'Protocol synthesis was not completed because the model provider refused the request under its policy.',
          retryableSameProvider: false,
          fallbackEligible: false,
          rawStopReason: result.stopReason,
          rawProviderStatus: result.providerStatus ?? null,
        },
      );
    }

    const parsed = JSON.parse(extractAndRepairJSON(result.text)) as Record<string, unknown>;

    const entry: ProtocolEntry = {
      id: String(parsed.id || 'unknown-synthetic'),
      displayName: `${String(parsed.displayName || 'Unknown')} [DRAFT — LLM-synthesized, not reviewed]`,
      type: String(parsed.type || 'unknown'),
      fingerprint: {},
      trustModel: String(parsed.trustModel || 'Unknown.'),
      invariants: Array.isArray(parsed.invariants) ? parsed.invariants.map(String) : [],
      historicalExploitClasses: Array.isArray(parsed.historicalExploitClasses)
        ? parsed.historicalExploitClasses.map(String) : [],
      notABug: Array.isArray(parsed.notABug) ? parsed.notABug.map(String) : [],
      auditorHeuristics: Array.isArray(parsed.auditorHeuristics)
        ? parsed.auditorHeuristics.map(String) : [],
    };

    if (!entry.id.endsWith('-synthetic')) {
      entry.id = `${entry.id}-synthetic`;
    }

    return { entry, failure: null };
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    const failureKind = extractProviderFailure(e)?.kind;
    const refusal = failureKind === 'policy_refusal' || isPolicyRefusalReason(e);
    log(
      refusal
        ? `[SYNTHESIS] Provider refused protocol synthesis — proceeding with degraded generic context`
        : `[SYNTHESIS] Failed to synthesize protocol entry: ${msg}`,
    );
    return { entry: null, failure: refusal ? 'policy_refusal' : 'error' };
  }
}

// ─── CodebaseProfile Builder ─────────────────────────────────────────────────

function buildCodebaseProfile(recon: ReconResult): CodebaseProfile {
  return {
    chain: recon.chain,
    language: recon.language,
    framework: recon.framework === 'unknown' ? undefined : recon.framework as Framework,
    entryPoints: [],
    contracts: recon.chain === 'evm' ? recon.programs.map(p => ({
      name: p.name,
      path: '',
      isProxy: false,
      inherits: [],
    })) : undefined,
    programs: recon.chain === 'solana' ? recon.programs.map(p => ({
      name: p.name,
      path: '',
      instructions: p.entryPoints,
    })) : undefined,
    externalIntegrations: [],
    accessControlModel: { type: 'none' },
    upgradeability: { upgradeable: false },
    securityMechanisms: {
      reentrancyGuard: false,
      pausable: false,
      rateLimit: false,
      slippageProtection: false,
    },
    riskIndicators: [],
  };
}

// ─── Report Generation ───────────────────────────────────────────────────────

/**
 * JSON report scope metadata (roadmap §1.1/§1.3). `evidence_files` reports
 * the ACTUAL final evidence corpus (resolver-declared + acquisition import
 * closure + general evidence selection + explicit-scope auxiliary
 * insertions) — identical to the refreshed access policy's evidence set
 * under a scoped audit. `detectedScope.resolved.evidenceFiles` alone would
 * omit every late-arriving evidence file.
 *
 * Exported for tests.
 */
export function buildScopeReportMetadata(
  detectedScope: DetectedScope | null,
  evidenceFiles: ReadonlyArray<{ path: string }>,
  finalResolvedScope?: ResolvedScope | null,
): {
  source: string;
  source_sha256?: string;
  platform: ScopePlatform;
  explicit: boolean;
  declaration_kind: ScopeDeclaration['kind'] | null;
  in_scope: string[];
  out_of_scope: string[];
  evidence_files: string[];
  diagnostics: ResolvedScope['diagnostics'];
} | null {
  if (!detectedScope) return null;
  const resolvedScope = finalResolvedScope === undefined
    ? detectedScope.resolved ?? null
    : finalResolvedScope;
  const useFinalResolution = finalResolvedScope !== undefined && resolvedScope !== null;
  return {
    source: resolvedScope?.declaration.source ?? detectedScope.source,
    ...(detectedScope.sourceSha256 ? { source_sha256: detectedScope.sourceSha256 } : {}),
    platform: resolvedScope?.declaration.platform ?? detectedScope.platform,
    explicit: detectedScope.explicit,
    declaration_kind: resolvedScope?.declaration.kind ?? null,
    in_scope: useFinalResolution ? resolvedScope.primaryFiles : detectedScope.inScope,
    out_of_scope: useFinalResolution ? resolvedScope.excludedFiles : detectedScope.outOfScope,
    evidence_files: useFinalResolution
      ? resolvedScope.evidenceFiles
      : evidenceFiles.map((file) => file.path),
    diagnostics: resolvedScope?.diagnostics ?? [],
  };
}

// Exported for tests (candidate-ledger / withheld-bucket rendering).
export function generateMarkdownReport(
  auditId: string,
  target: string,
  findings: FindingV2[],
  profile: CodebaseProfile,
  rawFindingCount: number,
  candidates: CandidateV2[] = [],
  invariantTargets: InvariantTarget[] = [],
  invariantProbePlans: InvariantProbePlan[] = [],
  invariantProbeResults: InvariantExecutionProbeResult[] = [],
  materializedProbeSet: MaterializedProbeSet | null = null,
  pocResults: PoCResult[] = [],
  scopeWithheldCandidates: {
    evidenceOnly: CandidateV2[];
    outOfScope: CandidateV2[];
    /** Roadmap §Phase 4: missing/unsafe cited sources → needs-context lane. */
    needsContext?: CandidateV2[];
    /** Candidates merged into an equivalent direct finding's falsifier input. */
    mergedIntoExisting?: CandidateV2[];
  } = { evidenceOnly: [], outOfScope: [] },
  /**
   * Roadmap §2.5 provider-health reporting. When any provider call was
   * refused/failed, any hunter lane produced an output issue, or the
   * protocol context is degraded, a visible "Coverage & Provider Health"
   * section is rendered so a degraded run can NEVER resemble a clean
   * zero-finding audit.
   */
  providerHealth: {
    execution: ProviderExecutionSummary | null;
    hunterOutputIssues: HunterOutputIssue[];
    protocolContextDegraded?: boolean;
  } | null = null,
  /**
   * Roadmap §Phase 4: canonical claim set for this audit (computed once
   * after the hunt). When supplied, the discovery-recall summary carries
   * the emitted-artifact vs canonical-claim split (v2 metrics).
   */
  canonicalClaims?: CanonicalDiscoveryClaim[],
  /**
   * Roadmap §Phase 4 (rework): raw emitted candidate artifacts (pre-collapse).
   * Forwarded to discovery recall so duplicatesCollapsed /
   * candidateArtifactFamilies measure the true emitted→canonical collapse.
   */
  rawCandidates?: CandidateV2[],
  /** Single coverage summary shared by markdown, JSON, metrics, and result. */
  coverage?: AuditCoverageSummary,
): string {
  const lines: string[] = [];

  lines.push(`# Argus V2 Security Audit Report`);
  lines.push('');
  lines.push(`**Audit ID:** ${auditId}`);
  lines.push(`**Target:** ${target}`);
  lines.push(`**Date:** ${new Date().toISOString().split('T')[0]}`);
  lines.push(`**Chain:** ${profile.chain} | **Language:** ${profile.language}${profile.framework ? ` | **Framework:** ${profile.framework}` : ''}`);
  const proofCeiling = deriveReportProofCeiling(findings);
  lines.push(`**Proof ceiling:** ${proofCeiling.level} — ${proofCeiling.detail}`);
  const routingPolicy = providerHealth?.execution?.routingPolicy;
  if (routingPolicy) {
    const overrides = Object.entries(routingPolicy.providerOverrides)
      .map(([role, provider]) => `${role}=${provider}`)
      .join(', ') || 'none';
    lines.push(
      `**Provider routing:** default=${routingPolicy.defaultProvider}; overrides=${overrides}; ` +
      `refusal fallback=${routingPolicy.refusalFallbackProvider ?? (routingPolicy.refusalFallback ? 'unbound' : 'off')}; ` +
      `failure fallback=${routingPolicy.providerFallbackProvider ?? (routingPolicy.providerFallback ? 'unbound' : 'off')}`,
    );
  }
  lines.push('');

  const partitions = partitionFindings(findings);
  const {
    confirmed,
    triage,
    needsPoc,
    needsContext,
    preDeploymentRegression,
    gateRejected,
    validatorError,
    validatorParseError,
    validatorInconclusive,
    unassessed,
    disproved,
    excludedNotABug,
    excludedArtifact,
    excludedBreaker,
    survivedTotal,
    survivedExcluded,
    deploymentDeployed,
    deploymentLocalOnly,
    deploymentBoth,
    deploymentUnknown,
  } = partitions;

  // Summary
  const discoveryRecall = summarizeDiscoveryRecall(candidates, findings, canonicalClaims, { rawCandidates });
  const candidateAssessmentFindings = findings.filter((finding) =>
    finding.originalFindingId && finding.perspective.endsWith('_candidate')).length;
  const directFindingInputs = findings.length - candidateAssessmentFindings;
  const bySeverity: Record<string, number> = {};
  for (const f of confirmed) {
    bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
  }

  lines.push(`## Summary`);
  lines.push('');
  lines.push(`| Severity | Count |`);
  lines.push(`|----------|-------|`);
  for (const sev of ['critical', 'high', 'medium', 'low', 'info']) {
    if (bySeverity[sev]) {
      lines.push(`| ${sev.charAt(0).toUpperCase() + sev.slice(1)} | ${bySeverity[sev]} |`);
    }
  }
  lines.push('');
  lines.push(`**Falsifier inputs/results:** ${rawFindingCount} raw direct-finding artifact(s) → ${directFindingInputs} unique direct finding input(s) + ${candidateAssessmentFindings} canonical candidate assessment input(s) = ${findings.length} total; ${survivedTotal.length} survived falsification (${confirmed.length} proof-confirmed, ${triage.length} triage, ${needsPoc.length} need PoC, ${needsContext.length} need context, ${preDeploymentRegression.length} pre-deployment regression), ${gateRejected.length} gate-rejected, ${validatorError.length} validator error, ${validatorParseError.length} validator parse error, ${validatorInconclusive.length} validator inconclusive, ${unassessed.length + partitions.excludedUnassessed.length} unassessed (provider refusal/failure), ${disproved.length + partitions.excludedDisproved.length} disproved, ${excludedNotABug.length} excluded (known-OOS / already-refuted — typed not_a_bug rule)`);
  // Deployment-status counters. "Immediately submittable" intersects
  // deployment status with validation status — a gate-rejected finding
  // is NOT submittable even on a deployed contract. local-only = real bug
  // pending the next contract upgrade (F1-class); unknown = couldn't
  // verify either way.
  const submittableNow = partitions.submittableNow.length;
  const deployedButUnreviewed = (deploymentDeployed.length + deploymentBoth.length) - submittableNow;
  const deployedSuffix = deployedButUnreviewed > 0
    ? ` (${deployedButUnreviewed} on deployed code but not submittable after validation/exclusion)`
    : '';
  lines.push(`**Deployment status:** ${submittableNow} immediately submittable (${deploymentDeployed.length} deployed, ${deploymentBoth.length} both)${deployedSuffix}, ${deploymentLocalOnly.length} pending deployment (local-only / F1-class), ${deploymentUnknown.length} unknown`);
  lines.push(`**Invariant targets:** ${invariantTargets.length} normalized safety propert${invariantTargets.length === 1 ? 'y' : 'ies'} used as search work items`);
  lines.push(`**Invariant probe coverage:** ${invariantProbePlans.filter((plan) => plan.executable).length} executable plan(s), ${invariantProbePlans.filter((plan) => !plan.executable).length} generated recipe/static plan(s), ${invariantProbeResults.length} executed`);
  lines.push(`**Candidate ledger:** ${candidates.length} unconfirmed attack path${candidates.length === 1 ? '' : 's'} preserved for follow-up`);
  const needsContextWithheld = scopeWithheldCandidates.needsContext ?? [];
  const mergedIntoExisting = scopeWithheldCandidates.mergedIntoExisting ?? [];
  if (scopeWithheldCandidates.evidenceOnly.length > 0 || scopeWithheldCandidates.outOfScope.length > 0 || needsContextWithheld.length > 0) {
    lines.push(`**Scope gate:** ${scopeWithheldCandidates.evidenceOnly.length} evidence-only + ${scopeWithheldCandidates.outOfScope.length} out-of-scope + ${needsContextWithheld.length} needs-context (missing/unsafe source) candidate(s) not delivered to falsification (visible below — never reportable primary findings)`);
  }
  lines.push(`**Candidate falsification routing:** ${candidateAssessmentFindings} independent assessment(s), ${mergedIntoExisting.length} merged into equivalent direct finding input(s), ${needsContextWithheld.length + scopeWithheldCandidates.evidenceOnly.length + scopeWithheldCandidates.outOfScope.length} source/scope non-delivery disposition(s)`);
  lines.push(`**Discovery recall lane:** ${discoveryRecall.concreteCandidates} concrete candidate(s), ${discoveryRecall.harnessReadyCandidates} harness-ready, ${discoveryRecall.nonReportableConcreteCandidates} concrete non-reportable lead(s) preserved`);
  // Roadmap §Phase 4: emitted-artifact vs canonical-claim split.
  const uniqueClaimCount = Object.values(discoveryRecall.v2.uniqueClaimFamilies).reduce((a, b) => a + b, 0);
  lines.push(`**Canonical claims:** ${uniqueClaimCount} unique claim(s), ${discoveryRecall.v2.duplicatesCollapsed} duplicate artifact(s) collapsed, ${discoveryRecall.v2.unresolvedSourceCandidates} unresolved-source candidate(s)`);
  lines.push(`**Excluded after validation:** ${survivedExcluded.length} surviving findings excluded (${excludedArtifact.length} artifact/context, ${excludedBreaker.length} circuit breaker)`);
  if (coverage) {
    lines.push(`**Audit coverage status:** ${coverage.status.toUpperCase()} (${coverage.gaps.length} explicit gap class${coverage.gaps.length === 1 ? '' : 'es'})`);
    if (coverage.sourceMaterialization) {
      const source = coverage.sourceMaterialization;
      lines.push(
        `**Primary source materialization:** ${source.materializedPrimaryFiles}/${source.selectedPrimaryFiles} selected file(s) ` +
        `materialized as primary input; ${source.omittedPrimaryFiles.length} omitted`,
      );
    }
    if (coverage.protocolContext) {
      const routing = coverage.protocolContext;
      lines.push(
        `**Protocol context routing:** ${routing.delivered} delivered, ` +
        `${routing.failedDeliveryOnly} failed-delivery-only, ${routing.neverRouted} never routed, ` +
        `${routing.deterministicConsumer} deterministic, ${routing.manualOnly} manual-only ` +
        `(metadata coverage ${(routing.routingMetadataCoverage * 100).toFixed(1)}%)`,
      );
      lines.push('**Projected-context QA:** Even a passing Arc parity gate would not establish selector quality for sparse profiles; retain controlled legacy-full spot-checks after activation.');
    }
  }
  lines.push('');

  if (coverage && coverage.gaps.length > 0) {
    lines.push(`## Coverage Status`);
    lines.push('');
    lines.push(`Overall: **${coverage.status.toUpperCase()}**`);
    lines.push('');
    lines.push('| Phase | Gap | Count | Blocking |');
    lines.push('|---|---|---:|:---:|');
    for (const gap of coverage.gaps) {
      lines.push(`| ${gap.phase} | ${gap.code}: ${gap.detail.replace(/\|/g, '\\|')} | ${gap.count} | ${gap.blocking ? 'yes' : 'no'} |`);
    }
    lines.push('');
  }

  // ─── Roadmap §2.5: coverage / provider-health section ────────────────
  // Rendered whenever ANY provider call was refused/failed, any hunter lane
  // reported an output issue, findings were left unassessed by the
  // falsifier, or protocol context is degraded. A run with incomplete
  // hunter/falsifier coverage must never read as a clean zero-finding audit.
  const healthRefusedFailed =
    (providerHealth?.execution ? providerHealth.execution.refused + providerHealth.execution.failed : 0);
  const healthHunterIssues = providerHealth?.hunterOutputIssues ?? [];
  // §2.4: validator-parse-error findings whose cause was a provider-side
  // empty/anomalous response (unassessedReason 'provider-error') were never
  // actually assessed — count them with the unassessed accounting. The
  // partition bucket keeps the legacy status string for compatibility.
  const providerCausedParseErrors = validatorParseError.filter(
    (f) => f.falsification?.unassessedReason === 'provider-error',
  );
  const unassessedTotal =
    unassessed.length + partitions.excludedUnassessed.length + providerCausedParseErrors.length;
  if (
    healthRefusedFailed > 0 ||
    healthHunterIssues.length > 0 ||
    unassessedTotal > 0 ||
    providerHealth?.protocolContextDegraded === true
  ) {
    lines.push(`## Coverage & Provider Health`);
    lines.push('');
    lines.push('⚠️ **This audit had degraded coverage.** Zero findings here does NOT mean the target is clean — the lanes listed below did not complete and their surface was not fully assessed.');
    lines.push('');
    if (providerHealth?.execution) {
      const ex = providerHealth.execution;
      lines.push(`**Provider calls:** ${ex.calls} logical (${ex.attempts} attempts) — ${ex.completed} completed, ${ex.refused} refused, ${ex.failed} failed, ${ex.retried} retried, ${ex.fallbackSucceeded} recovered via fallback`);
      const kindEntries = Object.entries(ex.failuresByKind);
      if (kindEntries.length > 0) {
        lines.push(`**Failures by kind:** ${kindEntries.map(([kind, count]) => `${kind}×${count}`).join(', ')}`);
      }
      const degradedPhases = Object.entries(ex.byPhase).filter(([, bucket]) => bucket.refused + bucket.failed > 0);
      if (degradedPhases.length > 0) {
        lines.push(`**Degraded phases:** ${degradedPhases.map(([phase, bucket]) => `${phase} (${bucket.refused} refused, ${bucket.failed} failed of ${bucket.calls} call(s))`).join('; ')}`);
      }
      lines.push('');
    }
    if (healthHunterIssues.length > 0) {
      lines.push(`**Hunter coverage gaps (${healthHunterIssues.length}):**`);
      lines.push('');
      for (const issue of healthHunterIssues.slice(0, 24)) {
        const meta = [
          issue.provider ? `provider=${issue.provider}` : '',
          issue.model && issue.model !== 'unknown' ? `model=${issue.model}` : '',
          issue.attemptCount ? `attempts=${issue.attemptCount}` : '',
        ].filter(Boolean).join(', ');
        lines.push(`- **${issue.hunter}** (round ${issue.round}, batch ${issue.batch}): ${issue.outputStatus}${meta ? ` — ${meta}` : ''}`);
      }
      lines.push('');
    }
    if (unassessedTotal > 0) {
      lines.push(`**Falsifier coverage gap:** ${unassessedTotal} finding(s) were NEVER assessed because the provider refused or failed the falsification call (status: unassessed, or validator-parse-error from an empty provider response). They are not disproved and not negative evidence — rerun or review manually:`);
      lines.push('');
      for (const f of [...unassessed, ...partitions.excludedUnassessed, ...providerCausedParseErrors].slice(0, 24)) {
        lines.push(`- **${f.id}** (${f.type}, ${f.severity}) — ${f.falsification?.unassessedReason ?? 'unassessed'}`);
      }
      lines.push('');
    }
    const validatorGap =
      validatorError.length +
      (validatorParseError.length - providerCausedParseErrors.length) +
      validatorInconclusive.length;
    if (validatorGap > 0) {
      lines.push(`**Validator issues:** ${validatorGap} finding(s) could not be conclusively validated (${validatorError.length} runtime error, ${validatorParseError.length - providerCausedParseErrors.length} parse error, ${validatorInconclusive.length} inconclusive). These are not negative evidence.`);
      lines.push('');
    }
    if (providerHealth?.protocolContextDegraded) {
      lines.push(`**Protocol context degraded:** protocol synthesis did not complete (provider refusal or failure); hunters ran against the generic fallback protocol profile. Protocol-specific invariants and not-a-bug rules may be incomplete.`);
      lines.push('');
    }
  }

  if (discoveryRecall.entries.length > 0) {
    lines.push(`## Discovery Recall Lane (${discoveryRecall.entries.length})`);
    lines.push('');
    lines.push('These entries are concrete discoveries that improve recall even when they are not reportable findings yet, usually because source/scope delivery failed or proof remains incomplete.');
    lines.push('');
    for (const entry of discoveryRecall.entries.slice(0, 20)) {
      lines.push(`- **${entry.id}** (${entry.kind}, ${entry.family}, ${entry.status ?? 'unknown'}): ${entry.file}${entry.function ? `:${entry.function}` : ''} — ${entry.reason}`);
    }
    lines.push('');
  }

  if (invariantProbePlans.length > 0 || invariantProbeResults.length > 0 || materializedProbeSet) {
    const resultByPlan = new Map(invariantProbeResults.map((result) => [result.plan.id, result]));
    lines.push(`## Invariant Probe Coverage`);
    lines.push('');
    lines.push('Argus maps invariant targets to executable evidence where possible. Passing probes are limited negative evidence; failing probes are strong leads that still require root-cause minimization.');
    lines.push('');
    lines.push(`| Plan | Kind | Runner | Targets | Status | Source |`);
    lines.push(`|------|------|--------|---------|--------|--------|`);
    for (const plan of invariantProbePlans.slice(0, 24)) {
      const result = resultByPlan.get(plan.id);
      const status = result
        ? result.status
        : plan.executable
          ? 'not-run'
          : 'materialized';
      lines.push(`| ${plan.id} | ${plan.kind} | ${plan.runner} | ${plan.targetIds.join(', ') || 'n/a'} | ${status} | ${plan.source} |`);
    }
    if (materializedProbeSet && materializedProbeSet.artifacts.length > 0) {
      lines.push('');
      lines.push(`Generated probe artifacts: ${materializedProbeSet.dir}`);
      lines.push(`Manifest: ${materializedProbeSet.manifestPath}`);
    }
    lines.push('');
  }

  if (invariantTargets.length > 0) {
    lines.push(`## Invariant Targets (${invariantTargets.length})`);
    lines.push('');
    lines.push('These are normalized safety properties Argus used as bug-search work items. Candidates and promoted findings should map back to one of these targets or explain why the target model is incomplete.');
    lines.push('');
    for (const targetInvariant of invariantTargets.slice(0, 16)) {
      lines.push(`- **${targetInvariant.id}** (${targetInvariant.type}, ${targetInvariant.critical ? 'critical' : 'non-critical'}, ${targetInvariant.source}): ${targetInvariant.property}`);
      const detail = [
        targetInvariant.assets.length > 0 ? `assets=${targetInvariant.assets.join(', ')}` : '',
        targetInvariant.accountingVariables.length > 0 ? `accounting=${targetInvariant.accountingVariables.join(', ')}` : '',
        targetInvariant.expectedProbeType ? `probe=${targetInvariant.expectedProbeType}` : '',
      ].filter(Boolean).join(' | ');
      if (detail) lines.push(`  ${detail}`);
    }
    lines.push('');
  }

  if (scopeWithheldCandidates.evidenceOnly.length > 0 || scopeWithheldCandidates.outOfScope.length > 0) {
    lines.push(`## Withheld by Scope Gate (${scopeWithheldCandidates.evidenceOnly.length + scopeWithheldCandidates.outOfScope.length})`);
    lines.push('');
    lines.push('These candidates were not delivered as originating falsifier findings by the primary-source scope boundary: excluded/evidence-only files can never become reportable primary findings. They remain visible here as scope risk / supporting context, with the reason and the cited file\'s provenance.');
    lines.push('');
    for (const [bucket, list] of [
      ['evidence-only', scopeWithheldCandidates.evidenceOnly],
      ['out-of-scope', scopeWithheldCandidates.outOfScope],
    ] as const) {
      for (const c of list) {
        const prov = c.provenance
          ? ` | provenance: ${c.provenance.corpusRole} sha256:${c.provenance.contentHash.slice(0, 12)}… (scope: ${c.provenance.scopeSource})`
          : ' | provenance: none (bytes never loaded)';
        lines.push(`- **${c.id}** [${bucket}] (${c.hunter}_r${c.round}): ${c.file}${c.function ? `:${c.function}` : ''}${prov}`);
        if (c.promotionReason) lines.push(`  - withheld reason: ${c.promotionReason}`);
      }
    }
    lines.push('');
  }

  if (candidates.length > 0) {
    // Withheld candidates keep their ledger entries too, annotated with the
    // gate outcome so the ledger alone explains why they never promoted.
    const withheldById = new Map<string, string>();
    for (const c of scopeWithheldCandidates.evidenceOnly) withheldById.set(c.id, 'evidence-only');
    for (const c of scopeWithheldCandidates.outOfScope) withheldById.set(c.id, 'out-of-scope');
    lines.push(`## Candidate Ledger (${candidates.length})`);
    lines.push('');
    lines.push('These are concrete attack paths or near-misses preserved independently from their falsification and reportability status, so later rounds and manual review can deepen, mutate, or revisit them without losing the trail.');
    lines.push('');
    for (const c of candidates) {
      const sev = c.severityGuess ? ` | severity guess: ${c.severityGuess}` : '';
      const withheld = withheldById.get(c.id);
      lines.push(`### ${c.id}: ${c.type} (${c.status}${sev}${withheld ? ` | WITHHELD: ${withheld}` : ''})`);
      lines.push('');
      lines.push(`**File:** ${c.file}${c.function ? ` | **Function:** ${c.function}` : ''}`);
      lines.push(`**Hunter:** ${c.hunter}_r${c.round} | **Batch:** ${c.batch}`);
      if (c.provenance) {
        lines.push(`**Provenance:** ${c.provenance.corpusRole} | sha256: \`${c.provenance.contentHash}\` | scope: ${c.provenance.scopeSource}`);
      }
      if (c.promotionReason) {
        lines.push(`**Routing Disposition:** ${c.promotionReason}`);
      }
      if (c.lifecycleStage || c.invariantTargetId) {
        lines.push(`**Lifecycle:** ${c.lifecycleStage ?? 'candidate'}${c.invariantTargetId ? ` | **Invariant Target:** ${c.invariantTargetId}${typeof c.invariantScore === 'number' ? ` (${c.invariantScore})` : ''}` : ''}`);
      }
      lines.push('');
      lines.push(`**Hypothesis:** ${c.hypothesis}`);
      lines.push('');
      lines.push(`**Evidence:** ${c.evidence}`);
      lines.push('');
      lines.push(`**Next Probe:** ${c.nextProbe}`);
      if (c.rootCause) {
        lines.push('');
        lines.push(`**Root Cause Shape:** ${c.rootCause}`);
      }
      if (c.invariant) {
        lines.push('');
        lines.push(`**Invariant:** ${c.invariant}`);
      }
      if (c.invariantTarget) {
        lines.push('');
        lines.push(`**Matched Target:** ${c.invariantTarget}`);
      }
      if (c.nextAction) {
        lines.push('');
        lines.push(`**Next Action:** ${c.nextAction}`);
      }
      if (c.actor || c.impactAsset) {
        lines.push('');
        lines.push(`**Actor/Impact:** ${[c.actor ? `actor: ${c.actor}` : '', c.impactAsset ? `asset: ${c.impactAsset}` : ''].filter(Boolean).join(' | ')}`);
      }
      if (c.falsificationCondition) {
        lines.push('');
        lines.push(`**Falsification Condition:** ${c.falsificationCondition}`);
      }
      if (c.runtimeDependency) {
        lines.push('');
        lines.push(`**Runtime Dependency:** ${c.runtimeDependency}`);
      }
      if (c.severityRationale) {
        lines.push('');
        lines.push(`**Severity Rationale:** ${c.severityRationale}`);
      }
      if (c.duplicateRisk) {
        lines.push('');
        lines.push(`**Duplicate/Scope Risk:** ${c.duplicateRisk}`);
      }
      if (c.blocker) {
        lines.push('');
        lines.push(`**Current Blocker:** ${c.blocker}`);
      }
      lines.push('');
      lines.push('---');
      lines.push('');
    }
  }

  if (pocResults.length > 0) {
    const passed = pocResults.filter((result) => result.success).length;
    lines.push(`## Executable PoC Results (${passed}/${pocResults.length} passed)`);
    lines.push('');
    for (const result of pocResults) {
      lines.push(`- **${result.findingId}**: ${result.success ? 'passed' : 'failed'}${result.failureCategory ? ` (${result.failureCategory})` : ''}${result.failureReason ? ` — ${result.failureReason}` : ''}`);
    }
    lines.push('');
  }

  // Main findings
  if (confirmed.length > 0) {
    lines.push(`## Confirmed Findings`);
    lines.push('');
    lines.push('These findings have executable, fork, invariant, or deterministic proof attached. Model agreement and path hints alone do not appear here.');
    lines.push('');

    for (const f of confirmed) {
      renderFinding(f, lines);
    }
  }

  if (triage.length > 0) {
    lines.push(`## Triage (${triage.length})`);
    lines.push('');
    lines.push('These findings are concrete enough for manual review but do not yet have executable or deterministic proof. They are preserved so proof-first mode does not drop useful leads.');
    lines.push('');
    for (const f of triage) {
      renderFinding(f, lines);
    }
  }

  if (needsContext.length > 0) {
    lines.push(`## Needs Context (${needsContext.length})`);
    lines.push('');
    lines.push('These findings were not disproved, but validator evidence was insufficient to confirm them as live exploitable issues.');
    lines.push('');
    for (const f of needsContext) {
      renderFinding(f, lines);
    }
  }

  if (needsPoc.length > 0) {
    lines.push(`## Needs PoC (${needsPoc.length})`);
    lines.push('');
    lines.push('These findings were not disproved, but the remaining blocker is executable proof rather than more static context. Each item should carry proof obligations and any relevant skipped-probe warnings.');
    lines.push('');
    for (const f of needsPoc) {
      renderFinding(f, lines);
    }
  }

  if (preDeploymentRegression.length > 0) {
    lines.push(`## Pre-Deployment Regression (${preDeploymentRegression.length})`);
    lines.push('');
    lines.push('These findings cite code that exists in the local repo / `main` branch but is OUTSIDE the pre-loaded scope set (treated as a proxy for deployed bytecode). They are F1-class: a real bug pending the next contract upgrade. Preserve and re-evaluate after deployment so the regression can be intercepted before reaching mainnet.');
    lines.push('');
    for (const f of preDeploymentRegression) {
      renderFinding(f, lines);
    }
  }

  if (gateRejected.length > 0) {
    lines.push(`## Evidence Gate Rejections (${gateRejected.length})`);
    lines.push('');
    lines.push('These candidates did not satisfy structural evidence admission. Their validity was not adjudicated; correct the cited evidence or review them manually before rerunning falsification.');
    lines.push('');
    for (const f of gateRejected) {
      renderFinding(f, lines);
    }
  }

  if (validatorError.length > 0) {
    lines.push(`## Validator Errors (${validatorError.length})`);
    lines.push('');
    lines.push('These findings were not meaningfully tested because the validator/provider failed at runtime.');
    lines.push('');
    for (const f of validatorError) {
      renderFinding(f, lines);
    }
  }

  if (validatorParseError.length > 0) {
    lines.push(`## Validator Parse Errors (${validatorParseError.length})`);
    lines.push('');
    lines.push('These findings reached the validator, but the validator response could not be parsed into a trusted verdict.');
    lines.push('');
    for (const f of validatorParseError) {
      renderFinding(f, lines);
    }
  }

  if (validatorInconclusive.length > 0) {
    lines.push(`## Validator Inconclusive (${validatorInconclusive.length})`);
    lines.push('');
    lines.push('These findings received an inconclusive validator response and require rerun or manual review.');
    lines.push('');
    for (const f of validatorInconclusive) {
      renderFinding(f, lines);
    }
  }

  if (unassessed.length > 0) {
    lines.push(`## Unassessed — Provider Refusal/Failure (${unassessed.length})`);
    lines.push('');
    lines.push('These findings were NEVER assessed: the provider refused or failed the falsification call (roadmap §2.4). They are not disproved, not confirmed, and not negative evidence. Rerun the audit or review manually before trusting coverage over their surface.');
    lines.push('');
    for (const f of unassessed) {
      renderFinding(f, lines);
    }
  }

  if (excludedArtifact.length > 0) {
    lines.push(`## Excluded Artifact Findings (${excludedArtifact.length})`);
    lines.push('');
    lines.push('These findings survived or partially survived validation, but were excluded because the scoped evidence is artifact/config/indexing-heavy and does not support exploit-bearing confidence.');
    lines.push('');
    for (const f of excludedArtifact) {
      lines.push(`### ⚠️ ${f.id}: ${f.type} (${f.severity.toUpperCase()}) — EXCLUDED`);
      lines.push('');
      lines.push(`**Status Before Exclusion:** ${effectiveFindingStatus(f)?.toUpperCase() ?? 'UNKNOWN'}`);
      lines.push(`**Reason:** ${f.exclusionReason ?? 'artifact/context exclusion'}`);
      lines.push(`**File:** ${f.file}${f.function ? ` | **Function:** ${f.function}` : ''}`);
      lines.push('');
      lines.push(f.description);
      lines.push('');
      lines.push('---');
      lines.push('');
    }
  }

  if (excludedBreaker.length > 0) {
    lines.push(`## Circuit Breaker Demotions (${excludedBreaker.length})`);
    lines.push('');
    lines.push('These findings survived falsification but were demoted due to high historical false-positive rate for their type.');
    lines.push('');
    for (const f of excludedBreaker) {
      lines.push(`### ⚠️ ${f.id}: ${f.type} (${f.severity.toUpperCase()}) — DEMOTED`);
      lines.push('');
      lines.push(`**Status Before Demotion:** ${effectiveFindingStatus(f)?.toUpperCase() ?? 'UNKNOWN'}`);
      lines.push(`**Reason:** ${f.exclusionReason ?? 'high historical FP rate'}`);
      lines.push(`**File:** ${f.file}${f.function ? ` | **Function:** ${f.function}` : ''}`);
      lines.push('');
      lines.push(f.description);
      lines.push('');
      lines.push('---');
      lines.push('');
    }
  }

  // Disproved findings
  if (disproved.length > 0) {
    lines.push(`## Disproved Findings (${disproved.length})`);
    lines.push('');
    lines.push('These findings were reported by hunters but disproved during falsification.');
    lines.push('');
    for (const f of disproved) {
      lines.push(`- **${f.id}** (${f.type}, ${f.severity}) — ${f.falsification?.attempts.filter(a => a.result === 'disproved').map(a => a.description).join('; ') || 'disproved'}`);
    }
    lines.push('');
  }

  return lines.join('\n');
}

/**
 * Render a single finding with all V2 fields: corroboration, exploit path,
 * falsification attempts.
 */
function renderFinding(f: FindingV2, lines: string[]): void {
  lines.push(`### ${f.id}: ${f.type} (${f.severity.toUpperCase()})`);
  lines.push('');

  // Location + hunter info
  lines.push(`**File:** ${f.file}${f.function ? ` | **Function:** ${f.function}` : ''}`);
  const hunterLine = `**Hunter:** ${f.perspective}`;
  if (f.corroborationCount && f.corroborationCount > 1) {
    lines.push(`${hunterLine} | **Corroborated by:** ${f.corroborationCount} independent sources`);
  } else {
    lines.push(hunterLine);
  }
  if (f.variantTypes && f.variantTypes.length > 1) {
    lines.push(`**Merged Root Cause:** ${f.rootCauseKey ?? 'n/a'} | **Variants:** ${f.variantTypes.join(', ')}`);
  }
  if (f.mergedVariants && f.mergedVariants.length > 1) {
    lines.push(`**Merged Exploit Variants:** ${f.mergedVariants.length}`);
  }
  if (f.invariantTargetId || f.invariantTarget) {
    lines.push(`**Invariant Target:** ${[f.invariantTargetId, f.invariantTarget].filter(Boolean).join(' — ')}`);
  }
  if (f.deploymentStatus) {
    const evidence = f.deploymentEvidence ? ` — ${f.deploymentEvidence}` : '';
    lines.push(`**Deployment Status:** ${f.deploymentStatus}${evidence}`);
  }
  lines.push('');

  // Description
  lines.push(f.description);
  lines.push('');

  // Code snippet
  if (f.codeSnippet) {
    lines.push('```');
    lines.push(f.codeSnippet);
    lines.push('```');
    lines.push('');
  }

  // Structured exploit path (from hunter tool output)
  if (f.hunterExploitPath) {
    const ep = f.hunterExploitPath;
    lines.push('**Exploit Path:**');
    lines.push(`- Entry: \`${ep.entryPoint}\``);
    lines.push(`- Sink: \`${ep.sinkOperation}\``);
    lines.push(`- Attacker control at sink: ${ep.attackerControlAtSink}`);
    if (ep.economicModel) {
      lines.push(`- Capital required: ${ep.economicModel.capitalRequired}`);
      lines.push(`- Extracted value: ${ep.economicModel.extractedValue}`);
      lines.push(`- Net profit: ${ep.economicModel.netProfit}`);
    }
    lines.push('');
  }

  // Exploit scenario (unstructured steps)
  if (f.exploitScenario?.length) {
    lines.push('**Exploit Scenario:**');
    for (let i = 0; i < f.exploitScenario.length; i++) {
      lines.push(`${i + 1}. ${f.exploitScenario[i]}`);
    }
    lines.push('');
  }

  if (f.brokenAssumption) {
    lines.push(`**Broken Assumption:** ${f.brokenAssumption}`);
    lines.push('');
  }

  // Falsification result
  if (f.falsification) {
    lines.push(`**Falsification:** ${(effectiveFindingStatus(f) ?? 'unknown').toUpperCase()} (${f.falsification.attempts.length} attempts)`);
    // H3: a contested finding is not ordinary needs-context — conflicting
    // valid evidence both binds to the current claim. Surface the derived
    // technical state and verdict basis distinctly.
    if (f.derived?.technical === 'contested') {
      lines.push('**Technical State:** ⚖️ CONTESTED — valid positive proof and valid negative evidence both bind to the current claim; requires manual adjudication (see blocker below).');
    }
    if (f.derived?.verdictBasis) {
      lines.push(`**Verdict Basis:** ${f.derived.verdictBasis === 'execution-artifact' ? 'execution artifact (substance-validated)' : 'adjudicated judgment (validator/rule — no execution artifact)'}`);
    }
    lines.push(`**Proof Level:** ${f.falsification.proofLevel ?? f.proofLevel ?? 'none'}`);
    if (f.falsification.reportabilityBlocker ?? f.reportabilityBlocker) {
      lines.push(`**Reportability Blocker:** ${f.falsification.reportabilityBlocker ?? f.reportabilityBlocker}`);
    }
    for (const a of f.falsification.attempts) {
      lines.push(`- [${a.method}] ${a.result}: ${a.description}`);
    }
    if (f.falsification.environmentEvidence?.length) {
      lines.push('');
      lines.push('**Environment Evidence (not proof):**');
      for (const evidence of f.falsification.environmentEvidence) {
        lines.push(`- ${evidence.split('\n')[0]}`);
      }
    }
    if (f.falsification.proofObligations?.length) {
      lines.push('');
      lines.push('**Proof Obligations:**');
      for (const obligation of f.falsification.proofObligations) {
        lines.push(`- ${obligation}`);
      }
    }
    if (f.falsification.coverageWarnings?.length) {
      lines.push('');
      lines.push('**Coverage Warnings:**');
      for (const warning of f.falsification.coverageWarnings) {
        lines.push(`- ${warning}`);
      }
    }
    lines.push('');
  }

  lines.push(`**Recommendation:** ${f.recommendation}`);
  lines.push('');
  lines.push('---');
  lines.push('');
}

// ─── Main Audit Function ────────────────────────────────────────────────────

export interface AuditOptions {
  /** Model provider. `auto` performs credential-aware router selection. */
  provider?: ProviderName;
  /** Explicit provider retry/fallback policy. All defaults are fail-closed. */
  providerRouting?: {
    refusalFallback?: boolean;
    refusalFallbackProvider?: ConcreteProviderName;
    providerFallback?: boolean;
    providerFallbackProvider?: ConcreteProviderName;
    maxAttemptsPerProvider?: number;
    maxFallbackAttempts?: number;
    maxConcurrentAttemptsByProvider?: Partial<Record<ConcreteProviderName, number>>;
    providerOverrides?: Partial<Record<ProviderRole, ProviderName>>;
  };
  /** Per-task model choices scoped to this audit invocation. */
  modelOverrides?: Partial<Record<ModelRole, string>>;
  /** PoC generation options. */
  poc?: {
    rpcUrl: string;
    blockNumber: number;
    chainId: number;
    addresses: Record<string, string>;
    workDir?: string;
  };
  /** Explicit scope file path (overrides auto-detection). */
  scopeFile?: string;
  /** Immunefi bounty URL (e.g., https://immunefi.com/bug-bounty/layerzero/scope/). */
  immunefiUrl?: string;
  /** Optional chain hint supplied by a caller such as MCP. */
  preferredChain?: ChainType;
  /** Optional include globs relative to repo root. */
  scope?: string[];
  /** Optional exclude globs relative to repo root. */
  exclude?: string[];
  /** Audit depth profile. */
  effortProfile?: AuditEffort;
  /** Audit-scoped profile context delivery. Projected mode remains opt-in pending recall parity. */
  protocolContextMode?: 'projected' | 'legacy-full';
  /** Enable/disable local post-run memory indexing. Stored history never affects audits. */
  memoryMode?: 'on' | 'off';
  /** Override recon narrowing. Explicit scopes default to no narrowing. */
  reconNarrow?: boolean;
  /** Force a fresh slot-graph extraction. Thorough mode enables this by default. */
  slotGraphRefresh?: boolean;
  /** Execute target-provided build/test code. Disabled by default for untrusted clones. */
  allowTargetExecution?: boolean;
  /** Operator-authored manifest that seals the target, harness, and toolchain identities. */
  targetExecutionManifestPath?: string;
  /** Audit-scoped verdict store; never carried through ambient process env. */
  verdictStorePath?: string;
  /** Audit-wide cancellation signal. */
  signal?: AbortSignal;
}

const ACTIVE_MODEL_ROLES = [
  'recon',
  'hunter',
  'hunter_adversarial',
  'meta_hunter',
  'falsifier',
] as const satisfies readonly ModelRole[];

const MODEL_ROLE_TO_PROVIDER_ROLE: Record<(typeof ACTIVE_MODEL_ROLES)[number], ProviderRole> = {
  recon: 'recon',
  hunter: 'hunter',
  hunter_adversarial: 'meta_hunter',
  meta_hunter: 'meta_hunter',
  falsifier: 'falsifier',
};

/** Fail locally before scope/acquisition work or any billed provider call. */
async function preflightAuditProviders(): Promise<void> {
  const router = getRouter();
  const routingConfig = router.getConfig();
  const fallbackProviders = new Set([
    routingConfig.refusalFallbackProvider,
    routingConfig.providerFallbackProvider,
  ].filter((provider): provider is ConcreteProviderName => provider !== undefined));
  const portableRequirements = { structuredOutput: true, customTools: true, inspectionAuthority: true };
  const fallbackEligibleRoles = new Map<ConcreteProviderName, number>(
    [...fallbackProviders].map((provider) => [provider, 0]),
  );
  for (const role of ACTIVE_MODEL_ROLES) {
    const providerRole = MODEL_ROLE_TO_PROVIDER_ROLE[role];
    const primary = router.preflightRole(
      providerRole,
      resolveModelForRole(role),
      portableRequirements,
    );
    await primary.prepareConfiguration?.(resolveModelForRole(role), providerRole);
    for (const fallbackProvider of fallbackProviders) {
      if (fallbackProvider === primary.name) continue;
      fallbackEligibleRoles.set(
        fallbackProvider,
        (fallbackEligibleRoles.get(fallbackProvider) ?? 0) + 1,
      );
      const fallback = router.preflightProvider(
        fallbackProvider,
        providerRole,
        resolveModelForProvider(role, fallbackProvider),
        portableRequirements,
      );
      await fallback.prepareConfiguration?.(resolveModelForProvider(role, fallbackProvider), providerRole);
    }
  }
  for (const [fallbackProvider, eligibleRoles] of fallbackEligibleRoles) {
    if (eligibleRoles === 0) {
      throw new Error(
        `Provider preflight failed: fallback '${fallbackProvider}' is already the primary provider for every active role`,
      );
    }
  }
}

function buildEvmRuntimeProtocolSignals(
  loadedFiles: FileContent[],
): { runtimeSignals: string[]; runtimeHeuristics: string[] } {
  const runtimeSignals: string[] = [];
  const runtimeHeuristics: string[] = [];

  const pushRewardFiles = loadedFiles
    .filter((file) =>
      /reward/i.test(file.path) &&
      /onUpdate\s*\(/.test(file.content) &&
      /safeTransfer\(/.test(file.content),
    )
    .map((file) => file.path);

  if (pushRewardFiles.length > 0) {
    runtimeSignals.push(`push_reward_distribution_files=${pushRewardFiles.join(', ')}`);
    runtimeHeuristics.push(
      `Push-based reward settlement detected in: ${pushRewardFiles.join(', ')}. For every reward update hook that transfers tokens synchronously, trace whether a non-transferable or blacklistable reward token can revert deposit, withdraw, or claim.`,
    );
  }

  const amountBasedPoolFiles = loadedFiles
    .filter((file) =>
      /pool/i.test(file.path) &&
      /transferFrom\(/.test(file.content) &&
      /poolBalanceSD\s*\+=/.test(file.content) &&
      !/balanceOf\(/.test(file.content),
    )
    .map((file) => file.path);

  if (amountBasedPoolFiles.length > 0) {
    runtimeSignals.push(`amount_based_inflow_files=${amountBasedPoolFiles.join(', ')}`);
    runtimeHeuristics.push(
      `Amount-based inflow accounting detected in: ${amountBasedPoolFiles.join(', ')}. For token-behavior findings involving fee-on-transfer or rebasing assets, confirm the live scoped token behavior before treating the issue as a live exploit.`,
    );
  }

  return { runtimeSignals, runtimeHeuristics };
}

function scanSiblingPatternCandidates(
  findings: FindingV2[],
  loadedFiles: FileContent[],
): FindingV2[] {
  return findings.map((finding) => {
    let siblingPaths: string[] = [];

    if (/blocklist-token-dos-staking-operations/.test(finding.type)) {
      siblingPaths = loadedFiles
        .filter((file) =>
          /reward/i.test(file.path) &&
          /onUpdate\s*\(/.test(file.content) &&
          /safeTransfer\(/.test(file.content),
        )
        .map((file) => file.path)
        .filter((path) => path !== finding.file);
    } else if (/fee-on-transfer|rebasing|token-fee-on-transfer|token-rebasing/.test(finding.type)) {
      siblingPaths = loadedFiles
        .filter((file) =>
          /pool/i.test(file.path) &&
          /transferFrom\(/.test(file.content) &&
          /poolBalanceSD\s*\+=/.test(file.content) &&
          !/balanceOf\(/.test(file.content),
        )
        .map((file) => file.path)
        .filter((path) => path !== finding.file);
    }

    if (siblingPaths.length === 0) return finding;

    const siblingRefs = siblingPaths.map((path) => `Sibling pattern candidate: ${path}`);
    return {
      ...finding,
      references: [...new Set([...(finding.references ?? []), ...siblingRefs])],
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_for: [
              ...finding.reasoning.evidence_for,
              `Sibling pattern candidates in loaded codebase: ${siblingPaths.join(', ')}`,
            ],
          }
        : finding.reasoning,
    };
  });
}

/**
 * Build-artifact / vendored-dependency handling (BUILD_ARTIFACT_GLOBS,
 * isBuildArtifactOrDependencyPath) lives in context/scope-resolver.ts and is
 * imported above — forge writes `out/`/`cache/`, foundry vendors deps under
 * `lib/`, hardhat/JS emit `artifacts/`, and verified-source snapshots embed
 * solady/openzeppelin/forge-std/uma sub-trees. These pollute the scope (the
 * Polymarket parent: 1323 .sol, only ~30-80 in-scope) and break the
 * slot-graph compile.
 */

async function resolveCallerExclusions(
  repoPath: string,
  patterns: string[],
  availableFiles?: ReadonlySet<string>,
): Promise<ResolvedScope> {
  return resolveScopeDeclaration(repoPath, {
    source: 'caller exclusions',
    kind: 'caller-globs',
    platform: 'unknown',
    includes: [],
    excludes: patterns,
    authoritative: false,
  }, { availableFiles });
}

export interface ExplicitScopeFileResolution {
  /** Existing files matched by positive entries after all exclusions. */
  inScope: string[];
  /** Existing files matched by scope-file negations or caller exclusions. */
  outOfScope: string[];
  /** Normalized positive entries, retained for actionable error messages. */
  includePatterns: string[];
  /** Normalized negated entries, retained for actionable error messages. */
  excludePatterns: string[];
  /**
   * The full unified resolution behind this scope (primary / evidence /
   * excluded + per-pattern diagnostics). Threaded onto DetectedScope so
   * positive docs/config entries land in the authorized evidence corpus
   * and diagnostics surface in the audit trail instead of disappearing.
   */
  resolved: ResolvedScope;
}

/**
 * Resolve an explicit scope-file as a set of positive and negative globs.
 *
 * Adapter over the unified resolver (roadmap §1.1): the caller-file source is
 * reduced to a ScopeDeclaration and resolved by resolveScopeDeclaration(), so
 * containment validation, exclusion subtraction, and the zero-primary
 * fail-closed rule are identical to every other scope source. Keeping this
 * separate from file loading makes the authorization boundary deterministic:
 * unmatched/stale entries are not treated as primary files, and negations are
 * applied before the orchestrator can choose a fallback.
 *
 * @throws {ScopeResolutionError} when the file resolves zero primary files.
 */
export async function resolveExplicitScopeFile(
  repoPath: string,
  content: string,
  callerExcludedPaths: Iterable<string> = [],
  source?: string,
  availableFiles?: ReadonlySet<string>,
): Promise<ExplicitScopeFileResolution> {
  const parsed = parseScopeTxt(content);
  const declaration: ScopeDeclaration = {
    source: source ?? 'explicit scope file',
    kind: 'caller-file',
    platform: 'unknown',
    includes: parsed.inScope,
    excludes: parsed.outOfScope,
    authoritative: true,
  };
  const resolved = await resolveScopeDeclaration(repoPath, declaration, {
    callerExcludes: callerExcludedPaths,
    availableFiles,
  });
  return {
    inScope: resolved.primaryFiles,
    outOfScope: resolved.excludedFiles,
    includePatterns: parsed.inScope,
    excludePatterns: parsed.outOfScope,
    resolved,
  };
}

export interface ExplicitScopeInspectionPreparation {
  resolution: ExplicitScopeFileResolution;
  inspection: TargetInspectionBroker;
  inventory: Set<string>;
  excludedPaths: Set<string>;
}

/**
 * Resolve an explicit scope before granting any inspection authority.
 *
 * An acquisition-group root may contain several independent checkouts, so it
 * is admitted only for a scope file made entirely of exact paths. Resolution
 * uses path containment and regular-file identity checks first; the resulting
 * primary/evidence set then becomes the broker's complete file allowlist.
 * Caller exclusion globs are evaluated only against that finite set.
 */
export async function prepareExplicitScopeInspection(
  repoPath: string,
  content: string,
  options: {
    auditId: string;
    source?: string;
    callerExcludes?: readonly string[];
    vulnerableAcquisitionRoot?: string;
  },
): Promise<ExplicitScopeInspectionPreparation> {
  const acquisitionRoot = resolve(options.vulnerableAcquisitionRoot ?? vulnerableReposDir());
  const acquisitionGroupRoot = acquisitionGroupRootFor(repoPath, acquisitionRoot);
  const isAcquisitionGroupRoot = Boolean(
    acquisitionGroupRoot && resolve(repoPath) === resolve(acquisitionGroupRoot),
  );
  const parsed = parseScopeTxt(content);
  const containsGlob = [...parsed.inScope, ...parsed.outOfScope]
    .some((path) => EXACT_SCOPE_GLOB_MAGIC.test(path));
  if (
    isAcquisitionGroupRoot &&
    containsGlob
  ) {
    throw new CliConfigurationError(
      'An acquisition-group target requires an explicit scope file containing exact file paths; glob patterns are not permitted',
    );
  }

  // Preserve glob support for an exact child checkout, but expand it only
  // against a brokered snapshot. Group roots cannot take this broad path.
  const availableFiles = containsGlob
    ? new Set(await getAllInspectedFiles(createAuditTargetInspection(
      repoPath,
      options.auditId,
      options.vulnerableAcquisitionRoot
        ? { vulnerableAcquisitionRoot: options.vulnerableAcquisitionRoot }
        : {},
    )))
    : undefined;
  const initial = await resolveExplicitScopeFile(
    repoPath,
    content,
    [],
    options.source,
    availableFiles,
  );
  const resolvedCandidates = new Set([
    ...initial.resolved.primaryFiles,
    ...initial.resolved.evidenceFiles,
    ...initial.resolved.excludedFiles,
  ]);
  let callerExcludedPaths = new Set<string>();
  if (options.callerExcludes && options.callerExcludes.length > 0) {
    const callerExclusions = await resolveCallerExclusions(
      repoPath,
      [...options.callerExcludes],
      resolvedCandidates,
    );
    callerExcludedPaths = new Set(callerExclusions.excludedFiles);
  }
  const resolution = await resolveExplicitScopeFile(
    repoPath,
    content,
    callerExcludedPaths,
    options.source,
    resolvedCandidates,
  );
  const allowedFiles = [...new Set([
    ...resolution.resolved.primaryFiles,
    ...resolution.resolved.evidenceFiles,
  ])].sort();
  const inspection = createAuditTargetInspection(repoPath, options.auditId, {
    allowedFiles,
    ...(options.vulnerableAcquisitionRoot
      ? { vulnerableAcquisitionRoot: options.vulnerableAcquisitionRoot }
      : {}),
  });
  const inventory = new Set(await getAllInspectedFiles(inspection));
  if (
    inventory.size !== allowedFiles.length ||
    allowedFiles.some((file) => !inventory.has(file))
  ) {
    throw new Error('Exact scoped inspection inventory did not match the resolved scope');
  }
  return {
    resolution,
    inspection,
    inventory,
    excludedPaths: new Set(resolution.outOfScope),
  };
}

// applyExclusions removed — V2 pipeline applies exclusions directly against
// selectedPaths before loading, so recon's fileSelection is never mutated.

export interface AuditResult {
  /** Unique audit identifier. */
  auditId: string;
  /** Final scope after deterministic filtering/recon narrowing and evidence loading. */
  scopeResolution: ResolvedScope | null;
  /** All findings after falsification (includes survived, demoted, disproved). */
  findings: FindingV2[];
  /** Concrete unconfirmed attack paths preserved from hunter rounds. */
  candidates: CandidateV2[];
  /**
   * Candidates not delivered by the primary-source scope boundary
   * (roadmap §1.3): cited file resolves to the evidence corpus. Visible,
   * never reportable. Empty on whole-repo audits.
   */
  evidenceOnlyCandidates: CandidateV2[];
  /**
   * Candidates not delivered because the cited file is outside the declared
   * scope (undeclared/excluded). Visible as scope risk, never reportable.
   */
  outOfScopeCandidates: CandidateV2[];
  /**
   * Candidates whose cited source is missing (never loaded) or
   * unsafe (roadmap §Phase 4). Forced to needs-context, visible — never
   * silently dropped.
   */
  needsContextCandidates: CandidateV2[];
  /** Canonical candidates merged into equivalent direct findings before falsification. */
  mergedIntoExistingCandidates: CandidateV2[];
  /** Typed deterministic rejections emitted before falsification. */
  preFalsificationRejections: CandidateFalsificationPreparationRejection[];
  /**
   * THE canonical claim set (roadmap §Phase 4): claimIds, fingerprints,
   * representatives, FULL structured contributions (the in-memory list is
   * uncapped — unlike the JSON report's 25-per-claim serialization cap), and
   * the claim-level policy reductions. Exposed so the programmatic result is
   * not weaker than the JSON report.
   */
  canonicalClaims: CanonicalDiscoveryClaim[];
  /** Raw emitted candidate artifacts before the canonical collapse. */
  rawCandidates: CandidateV2[];
  /** Durable discovery leads from hunters and deterministic detectors. */
  leadQueue: LeadQueueEntry[];
  /** Deterministic micro-tasks retained with structured analysis facts. */
  targetedDiscoveryTasks: import('./agents/targeted-discovery.js').DiscoveryTask[];
  /** Full arithmetic analysis, including guarded facts that did not create tasks. */
  arithmeticBoundaryFacts: import('./static-analysis/arithmetic-boundaries.js').ArithmeticBoundaryFact[];
  /** Findings that survived falsification and aren't demoted. */
  confirmedFindings: FindingV2[];
  /** Findings grouped by falsification status for machine consumers. */
  findingsByStatus: {
    confirmed: FindingV2[];
    triage: FindingV2[];
    needsContext: FindingV2[];
    needsPoc: FindingV2[];
    preDeploymentRegression: FindingV2[];
    gateRejected: FindingV2[];
    /** @deprecated Retained empty for compatibility with older consumers. */
    failedValidation: FindingV2[];
    validatorError: FindingV2[];
    validatorParseError: FindingV2[];
    validatorInconclusive: FindingV2[];
    /** Never assessed by the falsifier (provider refusal/failure, §2.4). */
    unassessed: FindingV2[];
    disproved: FindingV2[];
    excludedConfirmed?: FindingV2[];
    excludedTriage?: FindingV2[];
    excludedNeedsPoc?: FindingV2[];
    excludedNeedsContext?: FindingV2[];
    excludedPreDeploymentRegression?: FindingV2[];
    excludedGateRejected?: FindingV2[];
    /** @deprecated Retained empty for compatibility with older consumers. */
    excludedFailedValidation?: FindingV2[];
    excludedValidatorError?: FindingV2[];
    excludedValidatorParseError?: FindingV2[];
    excludedValidatorInconclusive?: FindingV2[];
    excludedUnassessed?: FindingV2[];
    excludedDisproved?: FindingV2[];
  };
  /**
   * Findings grouped by deployment status (orthogonal to falsification
   * status). `deployed` + `both` = immediately submittable; `local-only` =
   * F1-class pre-deployment regressions pending the next contract upgrade.
   */
  findingsByDeploymentStatus: {
    deployed: FindingV2[];
    localOnly: FindingV2[];
    both: FindingV2[];
    unknown: FindingV2[];
  };
  /** Count summary after falsification and dedup. */
  statusSummary: {
    raw: number;
    deduped: number;
    confirmed: number;
    triage: number;
    needsContext: number;
    needsPoc: number;
    preDeploymentRegression: number;
    gateRejected: number;
    /** @deprecated Retained as zero for compatibility with older consumers. */
    failedValidation: number;
    validatorError: number;
    validatorParseError: number;
    validatorInconclusive: number;
    /** Never assessed by the falsifier (provider refusal/failure, §2.4). */
    unassessed?: number;
    disproved: number;
    survivedTotal?: number;
    survivedExcluded?: number;
    demoted: number;
    candidates: number;
    deploymentStatusDeployed: number;
    deploymentStatusLocalOnly: number;
    deploymentStatusBoth: number;
    deploymentStatusUnknown: number;
  };
  /** Hunter output issues that require review even if the run completed. */
  hunterOutputIssues: HunterOutputIssue[];
  /** Provider-health aggregation over the attempt ledger (roadmap §2.5). */
  providerExecution?: ProviderExecutionSummary;
  /** Explicit machine-readable coverage state shared with JSON/metrics. */
  coverage: AuditCoverageSummary;
  /** Path to the markdown report. */
  reportPath: string;
  /** The full markdown report content. */
  reportMarkdown: string;
  /** Total cost in USD. */
  totalCostUsd: number;
  /** Duration in milliseconds. */
  durationMs: number;
  /** Chain detected. */
  chain: ChainType;
  /** Files analyzed count. */
  filesAnalyzed: number;
  /** Non-terminal failures from optional post-run indexing or maintenance. */
  postRunWarnings: string[];
}

export async function audit(
  repoPath: string,
  outputPath?: string,
  options?: AuditOptions,
): Promise<AuditResult> {
  validateAuditScopeOptions(options ?? {});
  const auditId = randomUUID();
  // Liveness canary scoped to this audit. STALL-SUSPECT receipts are retained
  // (bounded) so CLI and MCP callers see them in postRunWarnings instead of
  // only on process stderr.
  const livenessStallReceipts: string[] = [];
  const stopLivenessMonitor = startProviderLivenessMonitor({
    scopeKey: auditId,
    log: (line) => {
      console.error(line);
      if (line.includes('STALL-SUSPECT') && livenessStallReceipts.length < 20) livenessStallReceipts.push(line);
    },
  });
  try {
    const result = await runWithAuditRuntimeState({
      auditId,
      routerEnabled: true,
      accessPolicy: null,
      attemptLedger: null,
      providerState: new Map(),
      modelOverrides: options?.modelOverrides,
      signal: options?.signal,
    }, () => runAudit(repoPath, outputPath, options, auditId));
    result.postRunWarnings.push(...livenessStallReceipts);
    return result;
  } finally {
    stopLivenessMonitor();
    clearProviderLivenessScope(auditId);
  }
}

async function runAudit(
  repoPath: string,
  outputPath?: string,
  _options?: AuditOptions,
  auditId = randomUUID(),
): Promise<AuditResult> {
  const startTime = Date.now();
  throwIfAuditCancelled(_options?.signal);

  // Reject unsupported or incomplete local execution options before provider
  // capability probing or any target/manifest inspection.
  const targetExecutionManifestPath = _options?.targetExecutionManifestPath;
  if (_options?.poc) {
    throw new CliConfigurationError('PoC execution is unavailable until its Forge/fork subprocesses are routed through a separately authorized sandbox runner; refusing the legacy host-process path');
  }
  if (_options?.allowTargetExecution === true && !targetExecutionManifestPath) {
    throw new CliConfigurationError('Target execution requires an explicit --execution-manifest with sealed target, harness, and toolchain identities');
  }

  // Initialize and preflight provider infrastructure before target work.
  const auditRouter = getRouter({
    ..._options?.providerRouting,
    defaultProvider: _options?.provider ?? 'auto',
  });
  try {
    await preflightAuditProviders();
  } catch (error) {
    throw new CliConfigurationError(
      error instanceof Error ? error.message : String(error),
      { cause: error },
    );
  }
  const effortProfile = _options?.effortProfile ?? 'balanced';
  const effortDefaults = auditEffortDefaults(effortProfile);
  const memoryStorageEnabled = _options?.memoryMode
    ? _options.memoryMode === 'on'
    : process.env.ARGUS_MEMORY_MODE
      ? process.env.ARGUS_MEMORY_MODE !== 'off'
      : effortDefaults.useHistoricalMemory;
  const tracer = new Tracer();
  const verdictStore = new VerdictStore(_options?.verdictStorePath);
  // Historical audit material is storage-only. This capability exposes no
  // retrieval or policy methods and is invoked only after report publication.
  const storageMemoryStore = createPostRunMemoryWriter(memoryStorageEnabled);
  const attackMemoryStore = new AttackMemoryStore(memoryStorageEnabled);

  // Root span
  const rootSpanId = tracer.startSpan('audit', `audit_${auditId}`);

  log(`\n${chalk.bold('═'.repeat(60))}`);
  log(chalk.bold(`ARGUS V2 SECURITY AUDIT`));
  log(`Audit ID: ${auditId}`);
  log(`Repository: ${repoPath}`);
  const routingConfig = auditRouter.getConfig();
  const routingOverrides = Object.entries(routingConfig.providerOverrides ?? {})
    .map(([role, provider]) => `${role}=${provider}`)
    .join(', ') || 'none';
  log(
    `Provider routing: default=${routingConfig.defaultProvider}; overrides=${routingOverrides}; ` +
    `refusal fallback=${routingConfig.refusalFallbackProvider ?? (routingConfig.refusalFallback ? 'unbound' : 'off')}; ` +
    `failure fallback=${routingConfig.providerFallbackProvider ?? (routingConfig.providerFallback ? 'unbound' : 'off')}`,
  );
  log(`${chalk.bold('═'.repeat(60))}`);

  // Wrap the entire pipeline in try/catch — if any phase throws, we still
  // end the root span and flush the tracer so partial output is preserved.
  // Roadmap §3.1: the audit-scoped execution context is declared here so the
  // finally below can dispose it on every exit path.
  let executionContext: TargetExecutionContext | undefined;
  let preparedTargetExecution: PreparedTargetExecution | undefined;
  let analyzerSandboxInvoker: import('./static-analysis/slot-graph-loader.js').SandboxedProcessInvoker | undefined;
  try {
    if (_options?.allowTargetExecution === true) {
      try {
        preparedTargetExecution = await prepareTargetExecution(
          repoPath,
          targetExecutionManifestPath!,
          auditId,
        );
      } catch (error) {
        if (isAuditCancellation(error, _options?.signal)) {
          throwIfAuditCancelled(_options?.signal);
          throw error;
        }
        throw new CliConfigurationError(
          error instanceof Error ? error.message : String(error),
          { cause: error },
        );
      }
    }
    await ensureRuntimeScaffold();

    // Roadmap §3.1: one isolated execution context per audit. Every
    // target-affected subprocess (forge, slither, cargo/npm/anchor probes)
    // runs with writable tool homes redirected into this context and
    // credential-bearing host config roots withheld.
    executionContext = await createTargetExecutionContext(process.env, {
      sandboxBackend: preparedTargetExecution?.backend,
      signal: _options?.signal,
    });
    analyzerSandboxInvoker = preparedTargetExecution?.analyzer && preparedTargetExecution.createAnalyzerInvoker
      ? preparedTargetExecution.createAnalyzerInvoker(executionContext)
      : undefined;

    log(memoryStorageEnabled
      ? '\n[MEMORY] Storage-only mode: prior artifacts are excluded from prompts, routing, ranking, and suppression'
      : '\n[MEMORY] Storage disabled: prior artifacts are excluded from all audit decisions');

    // ─── Scope Detection (pre-recon) ────────────────────────────────────
    let detectedScope: DetectedScope | null = null;
    let immunefiProgramPolicy: ImmunefiProgramPolicy | undefined;
    let excludedPaths = new Set<string>();
    let effectiveRepoPath = repoPath;
    let explicitScopePreparation: ExplicitScopeInspectionPreparation | undefined;
    let explicitScopeSourceSha256: string | undefined;
    let targetInspection: TargetInspectionBroker;
    let targetInventory: Set<string>;
    if (_options?.scopeFile) {
      let content: string;
      try {
        content = await readBoundedLocalTextFile(_options.scopeFile, MAX_RECON_CONFIG_BYTES);
      } catch (e) {
        const msg = e instanceof Error ? e.message : String(e);
        throw new Error(`Could not read explicit scope file ${_options.scopeFile}: ${msg}`);
      }
      explicitScopeSourceSha256 = createHash('sha256').update(content).digest('hex');
      explicitScopePreparation = await prepareExplicitScopeInspection(
        effectiveRepoPath,
        content,
        {
          auditId,
          source: _options.scopeFile,
          callerExcludes: _options.exclude ?? [],
        },
      );
      targetInspection = explicitScopePreparation.inspection;
      targetInventory = explicitScopePreparation.inventory;
      excludedPaths = explicitScopePreparation.excludedPaths;
      if (_options.exclude && _options.exclude.length > 0) {
        log(`\n[SCOPE] Applying ${excludedPaths.size} scope-file/caller exclusion(s)`);
      }
    } else {
      targetInspection = createAuditTargetInspection(effectiveRepoPath, auditId);
      targetInventory = new Set(await getAllInspectedFiles(targetInspection));
      if (_options?.exclude && _options.exclude.length > 0) {
        const resolvedExcludes = await resolveCallerExclusions(effectiveRepoPath, _options.exclude, targetInventory);
        excludedPaths = new Set(resolvedExcludes.excludedFiles);
        log(`\n[SCOPE] Applying ${resolvedExcludes.excludedFiles.length} caller-specified exclusions`);
      }
    }
    // Acquisition-manifest evidence (import closure of in-scope entries),
    // captured here when a manifest drives scope and merged into the
    // evidence corpus below. Empty unless a manifest scoped the audit.
    let manifestEvidencePaths: string[] = [];

    // ─── Acquisition-manifest scoping (primary scope fix) ─────────────────
    // A verified-source acquisition writes `argus-acquisition.json` next to
    // each materialized tree, mapping in-scope addresses → entry source.
    // When present, it is the authoritative address→source map: scope the
    // PRIMARY hunt set to the union of `entry` files and load each entry's
    // import closure as evidence/context (NOT primary targets). This OVERRIDES
    // the broad-glob fallback that otherwise pulls in forge `out/` artifacts,
    // vendored `lib/` deps, tests, and embedded solady/openzeppelin/uma trees.
    //
    // Gated behind the manifest's presence (no manifest ⇒ current behavior)
    // and behind the caller NOT having asserted a stronger explicit intent
    // (--scope globs, --scope-file, or --immunefi-url). Respects --exclude.
    const callerAssertedScope = Boolean(
      (_options?.scope && _options.scope.length > 0) ||
      _options?.scopeFile ||
      _options?.immunefiUrl,
    );
    if (!callerAssertedScope) {
      const manifestScope = await resolveManifestScope(effectiveRepoPath, excludedPaths, {
        required: isAcquiredTargetPath(effectiveRepoPath),
      });
      if (manifestScope.found) {
        detectedScope = {
          platform: 'unknown',
          source: 'argus-acquisition.json',
          inScope: manifestScope.primaryFiles,
          outOfScope: [...excludedPaths],
          explicit: true,
          resolved: manifestScope.resolved ?? undefined,
        };
        manifestEvidencePaths = manifestScope.evidenceFiles;
        const dirs = manifestScope.manifests
          .map((m) => m.dirRel || '<root>')
          .join(', ');
        log(`\n[SCOPE] ${describeManifestScope(manifestScope)} [${dirs}]`);
      }
    }

    if (_options?.immunefiUrl) {
      // Acquisition resolves every asset and retains its local-only fast path.
      // A nonempty local subset is not evidence of complete program coverage.
      {
        log(`\n[ACQUIRE] Resolving full in-scope code corpus from Immunefi assets: ${_options.immunefiUrl}`);
        immunefiProgramPolicy = await fetchImmunefiProgramPolicy(
          _options.immunefiUrl,
          _options?.signal,
        );
        const acquisition = await prepareImmunefiCodebase(
          _options.immunefiUrl,
          repoPath,
          auditId,
          (message) => log(message),
          sealedScopeInventory(targetInspection, targetInventory),
          _options?.signal,
          immunefiProgramPolicy,
        );
        effectiveRepoPath = acquisition.effectiveRepoPath;
        targetInspection = createAuditTargetInspection(effectiveRepoPath, auditId);
        targetInventory = new Set(await getAllInspectedFiles(targetInspection));
        detectedScope = acquisition.detectedScope;
        log(`[ACQUIRE] Mode: ${acquisition.mode}. Resolved ${acquisition.resolvedAssets.length} in-scope assets.`);
        log(`[ACQUIRE] Manifest: ${acquisition.manifestPath}`);
        log(`[ACQUIRE] Official policy snapshot: ${acquisition.programPolicyPath}`);
        if (effectiveRepoPath !== repoPath) {
          log(`[ACQUIRE] Using materialized corpus: ${effectiveRepoPath}`);
        }
        if (_options?.exclude && _options.exclude.length > 0) {
          const resolvedExcludes = await resolveCallerExclusions(effectiveRepoPath, _options.exclude, targetInventory);
          excludedPaths = new Set(resolvedExcludes.excludedFiles);
        }
        const acquiredDeclaration: ScopeDeclaration = {
          source: _options.immunefiUrl,
          kind: 'immunefi',
          platform: 'immunefi',
          includes: detectedScope.inScope,
          evidenceIncludes: acquisition.evidenceFiles,
          excludes: detectedScope.outOfScope,
          authoritative: true,
        };
        const acquiredResolved = await resolveScopeDeclaration(
          effectiveRepoPath,
          acquiredDeclaration,
          { callerExcludes: excludedPaths, availableFiles: targetInventory },
        );
        detectedScope = {
          ...detectedScope,
          sourceSha256: immunefiProgramPolicy.sources.scopeSha256,
          inScope: acquiredResolved.primaryFiles,
          outOfScope: acquiredResolved.excludedFiles,
          explicit: true,
          resolved: acquiredResolved,
        };
      }
    }

    // Priority: CLI flags > auto-detection
    if (_options?.scope && _options.scope.length > 0) {
      const resolved = await resolveScopeDeclaration(effectiveRepoPath, {
        source: 'caller scope globs',
        kind: 'caller-globs',
        platform: 'unknown',
        includes: _options.scope,
        excludes: [],
        authoritative: true,
      }, { callerExcludes: excludedPaths, availableFiles: targetInventory });

      detectedScope = {
        platform: 'unknown',
        source: 'caller scope globs',
        inScope: resolved.primaryFiles,
        outOfScope: resolved.excludedFiles,
        explicit: true,
        resolved,
      };
      log(`\n[SCOPE] Using caller-specified scope globs (${detectedScope.inScope.length} files)`);
    } else if (_options?.scopeFile) {
      const resolvedScope = explicitScopePreparation!.resolution;

      // Scope-file negations become first-class exclusions for every later
      // loading/context-expansion path, rather than merely report metadata.
      excludedPaths = new Set(resolvedScope.outOfScope);
      detectedScope = {
        platform: 'unknown',
        source: _options.scopeFile,
        ...(explicitScopeSourceSha256 ? { sourceSha256: explicitScopeSourceSha256 } : {}),
        inScope: resolvedScope.inScope,
        outOfScope: resolvedScope.outOfScope,
        explicit: true,
        // Thread the full unified resolution through: positive docs/config
        // entries land in the authorized evidence corpus (merged into
        // manifestEvidencePaths below) and diagnostics reach the report,
        // instead of being discarded and re-derived as caller-globs.
        resolved: resolvedScope.resolved,
      };
      log(`\n[SCOPE] Using explicit scope file: ${_options.scopeFile} (${detectedScope.inScope.length} files)`);
    } else if (!detectedScope && !isAcquiredTargetPath(effectiveRepoPath)) {
      // Auto-detect from repo
      detectedScope = await detectScope(effectiveRepoPath);
      if (detectedScope?.explicit) {
        log(`\n[SCOPE] Detected ${detectedScope.platform.toUpperCase()} scope: ${detectedScope.inScope.length} in-scope files`);
      }
    }

    // Treat all platform, manifest, and caller-provided scope paths as
    // untrusted input. An explicit scope that contains only escaping paths
    // must fail closed; silently falling back to the whole repository would
    // both cross the target boundary and violate the caller's scope.
    if (detectedScope?.explicit) {
      const declaredInScope = detectedScope.inScope.length;
      const invalidInScope: string[] = [];
      const safeInScope = detectedScope.inScope.flatMap((path) => {
        const safe = normalizeContainedRepoPath(effectiveRepoPath, path);
        if (!safe) invalidInScope.push(path);
        return safe ? [safe] : [];
      });
      const safeOutOfScope = detectedScope.outOfScope.flatMap((path) => {
        const safe = normalizeContainedRepoPath(effectiveRepoPath, path);
        return safe ? [safe] : [];
      });
      detectedScope.inScope = [...new Set(safeInScope)];
      detectedScope.outOfScope = [...new Set(safeOutOfScope)];
      excludedPaths = new Set([...excludedPaths, ...detectedScope.outOfScope]);
      if (invalidInScope.length > 0) {
        log(`[SCOPE] Rejected ${invalidInScope.length} path(s) that escape the audit root`);
      }
      if (detectedScope.inScope.length === 0) {
        throw new Error(
          declaredInScope > 0
            ? 'Explicit scope contained no safe repository-relative paths; refusing whole-repository fallback'
            : 'Explicit scope resolved zero primary files; refusing whole-repository fallback',
        );
      }
    }

    // Surface unified-resolution diagnostics (unmatched / unsafe / ambiguous /
    // non-primary patterns) and route resolver-classified evidence files
    // (docs/config named by an authoritative declaration) into the evidence
    // corpus — context, never primary hunt targets.
    const scopeDiagnostics = detectedScope?.resolved?.diagnostics ?? [];
    const notableDiagnostics = scopeDiagnostics.filter((d) => d.status !== 'matched');
    if (notableDiagnostics.length > 0) {
      log(`[SCOPE] ${notableDiagnostics.length} scope pattern diagnostic(s):`);
      for (const d of notableDiagnostics.slice(0, 10)) {
        log(`  • [${d.status}] ${d.polarity} '${d.pattern}'${d.reason ? ` — ${d.reason}` : ''}`);
      }
      if (notableDiagnostics.length > 10) log(`  ... and ${notableDiagnostics.length - 10} more`);
    }
    if (detectedScope?.resolved && detectedScope.resolved.evidenceFiles.length > 0) {
      manifestEvidencePaths = [
        ...manifestEvidencePaths,
        ...detectedScope.resolved.evidenceFiles.filter((p) => !excludedPaths.has(p)),
      ];
    }

    // One sealed inspection binding owns target inventory and source reads.
    // Acquisition-group roots are categorically invalid inspection roots;
    // callers must identify the exact corpus checkout/materialized directory.
    // ─── Repository access policy (roadmap §1.3) ─────────────────────────
    // Scope now binds model filesystem tools, not just the prompt. Every
    // embedded audit call (recon, hunters, falsifier) inherits this policy
    // through sdk-client; providers replace unrestricted repo tools with
    // scope-enforcing Argus-owned Read/Grep/Glob (or a staged mirror for
    // native Codex). Explicit scopes that don't carry a unified resolution
    // (caller globs, acquisition manifest, Immunefi) are reduced to the same
    // ResolvedScope shape so enforcement is identical. No scope declared ⇒
    // whole-repo policy: only exclusions (and traversal checks) are enforced.
    const policyScope: ResolvedScope | null = detectedScope?.explicit
      ? (detectedScope.resolved ?? {
          primaryFiles: detectedScope.inScope,
          evidenceFiles: manifestEvidencePaths,
          excludedFiles: detectedScope.outOfScope,
          declaration: {
            source: detectedScope.source,
            kind: 'caller-globs',
            platform: detectedScope.platform,
            includes: detectedScope.inScope,
            excludes: detectedScope.outOfScope,
            authoritative: true,
          },
          diagnostics: [],
        })
      : null;
    const repositoryAccessPolicy = buildRepositoryAccessPolicy(
      effectiveRepoPath,
      policyScope,
      excludedPaths,
    );
    setRepositoryAccessPolicy(repositoryAccessPolicy);
    // Roadmap §2.2: install a fresh provider attempt ledger for this audit;
    // every logical model call now records its typed outcome here (aggregated
    // into providerExecution reporting by phase 2b).
    setAttemptLedger(new AttemptLedger());
    // The policy is REBUILT once the evidence corpus is final (see below);
    // downstream consumers must use this binding, not the stale initial one.
    let activeRepositoryAccessPolicy = repositoryAccessPolicy;

    // ─── Step 1: Filesystem Enumeration (deterministic, no LLM) ────────────
    // Enumerate every file in the repo BEFORE any LLM runs.
    // This is the single source of truth for what exists on disk.
    const allRepoFiles = [...targetInventory];
    const allRepoFileSet = new Set(allRepoFiles);

    // ─── Step 2: Build File Set (scope-first, filesystem-first) ──────────
    // Priority: explicit scope → all contract files in repo.
    // The LLM does NOT choose files. It only classifies them later.
    let selectedPaths: string[];

    if (detectedScope?.explicit && detectedScope.inScope.length > 0) {
      // Explicit scope: use ONLY these files. Validate they exist on disk.
      // Two-stage check: the in-memory allRepoFileSet (built once at the top
      // of this phase) can lag behind a corpus that was materialized late
      // OR can miss files that the enumerator skipped (e.g. permissions,
      // glob ordering races). Fall back to a direct fs.existsSync probe
      // before declaring a scoped path stale — the Polygon run reported 18
      // "missing" paths that all existed on disk, polluting the log with a
      // false positive on every materialized-corpus audit.
      const validScope: string[] = [];
      const missingScope: string[] = [];
      for (const p of detectedScope.inScope) {
        if (allRepoFileSet.has(p)) {
          validScope.push(p);
        } else {
          missingScope.push(p);
        }
      }
      if (missingScope.length > 0) {
        log(`[SCOPE] ${missingScope.length} scoped paths not found on disk (stale scope?):`);
        for (const p of missingScope.slice(0, 5)) log(`  ✗ ${p}`);
        if (missingScope.length > 5) log(`  ... and ${missingScope.length - 5} more`);
      }
      selectedPaths = validScope;
      log(`[FILES] Scope-driven selection: ${selectedPaths.length} files from ${detectedScope.platform}`);
    } else {
      // No explicit scope: select all contract source files from the repo.
      // This is the deterministic fallback — monorepo or not, we grab every
      // .sol/.rs/.vy file so that downstream phases (protocol match, context
      // expansion, scope filter) can refine from a complete set.
      //
      // Build artifacts and vendored/embedded deps are NEVER primary hunt
      // targets (forge `out/`, vendored `lib/`, embedded solady/oz/forge-std
      // sub-trees inside verified-source snapshots). The broker inventory
      // skips artifact/dependency directories; this predicate additionally catches embedded
      // dep sub-trees living under `src/` (e.g. `src/.../solady/...`). The
      // excluded matches are routed to the evidence corpus below.
      const allContractFiles = allRepoFiles.filter(isContractFile);
      selectedPaths = allContractFiles.filter((p) => !isBuildArtifactOrDependencyPath(p));
      const demotedToEvidence = allContractFiles.length - selectedPaths.length;
      if (demotedToEvidence > 0) {
        // Surface the embedded-dep contract files as evidence (capped) so the
        // dependency surface stays available as context, not hunt targets.
        manifestEvidencePaths = [
          ...manifestEvidencePaths,
          ...allContractFiles.filter((p) => isBuildArtifactOrDependencyPath(p)).slice(0, 160),
        ];
        log(`[FILES] No explicit scope — selecting ${selectedPaths.length} contract files (demoted ${demotedToEvidence} build-artifact/vendored-dep file(s) to evidence)`);
      } else {
        log(`[FILES] No explicit scope — selecting all ${selectedPaths.length} contract files from repo`);
      }
    }

    // Apply caller exclusions (--exclude flag)
    if (excludedPaths.size > 0) {
      const before = selectedPaths.length;
      selectedPaths = selectedPaths.filter(p => !excludedPaths.has(p));
      if (before !== selectedPaths.length) {
        log(`[FILES] Excluded ${before - selectedPaths.length} files via --exclude`);
      }
    }
    selectedPaths = [...new Set(selectedPaths)];

    // ─── Step 3: Load Files From Disk ────────────────────────────────────
    let loadedFiles: FileContent[] = [];
    let primaryCorpusBytes = 0;
    const initialPrimaryMaterializationOmissions = new Map<
      string,
      SourceMaterializationSummary['omittedPrimaryFiles'][number]
    >();
    for (const filePath of selectedPaths) {
      const remainingBytes = MAX_PRIMARY_CORPUS_BYTES - primaryCorpusBytes;
      if (remainingBytes <= 0) {
        initialPrimaryMaterializationOmissions.set(filePath, {
          path: filePath,
          reason: 'corpus-byte-limit',
        });
        log(`  Warning: Primary corpus reached the ${MAX_PRIMARY_CORPUS_BYTES}-byte materialization limit; skipped ${filePath}`);
        continue;
      }
      const sourceRead = await readInspectedRepositoryText(
        targetInspection,
        filePath,
        Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
      );
      if (sourceRead.ok) {
        loadedFiles.push({ path: filePath, content: sourceRead.content, chars: sourceRead.content.length });
        primaryCorpusBytes += sourceRead.bytes;
      } else {
        initialPrimaryMaterializationOmissions.set(filePath, {
          path: filePath,
          reason: remainingBytes < MAX_SOURCE_FILE_BYTES
            ? 'corpus-byte-limit'
            : sourceRead.reason === 'too-large'
              ? 'per-file-byte-limit'
              : 'inspection-rejected',
        });
        log(`  Warning: Could not load ${filePath}: ${sourceRead.reason} (${sourceRead.detail})`);
      }
    }

    log(`\n[FILES] Loaded ${loadedFiles.length} files (${loadedFiles.reduce((s, f) => s + f.chars, 0).toLocaleString()} chars)`);

    // ─── Step 4: Monorepo Detection (helpful warning, NOT fatal) ─────────
    if (loadedFiles.length === 0) {
      const contractsInPackages = allRepoFiles.filter(f =>
        f.includes('/src/') && isContractFile(f)
      );
      const packagesDir = allRepoFiles.find(f => f.startsWith('packages/'));

      if (packagesDir && contractsInPackages.length > 0) {
        const packageDirs = [...new Set(
          contractsInPackages.map(f => f.split('/').slice(0, 2).join('/'))
        )];
        log(`\n[FILES] This appears to be a monorepo. Found ${contractsInPackages.length} contract files in:`);
        for (const d of packageDirs.slice(0, 5)) log(`  - ${d}`);
        if (packageDirs.length > 5) log(`  ... and ${packageDirs.length - 5} more`);
        log(`\nTip: argus audit ${effectiveRepoPath}/${packageDirs[0]}`);
      }

      throw new Error(
        `No auditable contract files found in ${effectiveRepoPath}.\n` +
        `Searched ${allRepoFiles.length} files, found 0 matching ${CONTRACT_EXTENSIONS.join(', ')} after scope filtering.` +
        (detectedScope?.explicit
          ? `\nExplicit scope (${detectedScope.platform}) resolved ${detectedScope.inScope.length} paths.`
          : '')
      );
    }

    // ─── Step 5: Recon (LLM classifies, does NOT select files) ───────────
    // Recon receives the scope context AND the list of files we already loaded.
    // Its job: detect chain/framework/language, classify priorities, pick hunters.
    // Its file selection is advisory — we validate and merge, never replace.
    const scopeContext = detectedScope ? formatScopeForRecon(detectedScope) : undefined;
    const recon = await runRecon(
      effectiveRepoPath,
      tracer,
      rootSpanId,
      targetInspection,
      scopeContext,
      _options?.preferredChain,
      effortProfile,
      repositoryAccessPolicy,
    );

    // ─── Step 6: Scope Filter (deterministic, needs recon.chain) ─────────
    // Remove non-auditable files: tests, benchmarks, proc-macro crates, etc.
    if (loadedFiles.length > 0) {
      const scopeResult = await filterScope(loadedFiles, effectiveRepoPath, recon.chain as 'solana' | 'evm' | 'stellar', {
        // Curated scope is authoritative — don't let the path-based test/bench
        // heuristics drop files the human explicitly scoped in.
        trustExplicitScope: detectedScope?.explicit === true,
      });
      if (scopeResult.excluded.length > 0) {
        log(`[SCOPE FILTER] Excluded ${scopeResult.excluded.length} non-auditable files:`);
        for (const ex of scopeResult.excluded) log(`  ✗ ${ex.path} — ${ex.reason}`);
      }
      loadedFiles = scopeResult.kept;
      if (loadedFiles.length === 0) {
        throw new Error(
          `No auditable contract files remain after ${recon.chain} scope filtering. ` +
          `The filter excluded ${scopeResult.excluded.length} file(s); refusing to continue with an empty audit.`,
        );
      }
    }

    // Validate recon's file selection against filesystem reality.
    // Hallucinated paths are a warning, never a fatal error.
    const reconSelected = [...recon.fileSelection.priority1, ...recon.fileSelection.priority2];
    const reconValid: string[] = [];
    const reconHallucinated: string[] = [];

    for (const file of reconSelected) {
      if (allRepoFileSet.has(file.path)) {
        reconValid.push(file.path);
      } else {
        reconHallucinated.push(file.path);
      }
    }

    if (reconHallucinated.length > 0) {
      log(`\n[RECON] Warning: ${reconHallucinated.length} non-existent paths (LLM hallucination, ignored):`);
      // "Did you mean?" suggestions reduce future hallucination rounds by
      // letting the operator (or a re-run) feed back the correct path.
      // Filename-basis fuzzy match against the real repo file index:
      // common LLM mistakes are wrong directory (src/periphery/X vs
      // src/ratifiers/X) or wrong subpath casing. The match is cheap —
      // 26-file Midnight took <1ms across all hallucinations.
      const allRepoFileBasenames = new Map<string, string[]>();
      for (const p of allRepoFiles) {
        const base = p.split('/').pop()?.toLowerCase() ?? '';
        if (!base) continue;
        const existing = allRepoFileBasenames.get(base) ?? [];
        existing.push(p);
        allRepoFileBasenames.set(base, existing);
      }
      const findSuggestions = (badPath: string): string[] => {
        const base = badPath.split('/').pop()?.toLowerCase() ?? '';
        const exact = allRepoFileBasenames.get(base);
        if (exact && exact.length > 0) return exact.slice(0, 3);
        // Fallback: substring match on basename (drop extension).
        const stem = base.replace(/\.\w+$/, '');
        if (stem.length < 4) return [];
        const partial: string[] = [];
        for (const [b, paths] of allRepoFileBasenames) {
          if (b.includes(stem) || stem.includes(b.replace(/\.\w+$/, ''))) {
            partial.push(...paths);
            if (partial.length >= 3) break;
          }
        }
        return partial.slice(0, 3);
      };
      for (const p of reconHallucinated.slice(0, 5)) {
        const sug = findSuggestions(p);
        if (sug.length > 0) {
          log(`  ✗ ${p}  → did you mean: ${sug.join(' OR ')}?`);
        } else {
          log(`  ✗ ${p}`);
        }
      }
      if (reconHallucinated.length > 5) log(`  ... and ${reconHallucinated.length - 5} more`);
    }

    const hasExplicitScope = Boolean(detectedScope?.explicit && detectedScope.inScope.length > 0);

    // Merge recon-selected files we didn't already load
    // (recon may find relevant non-contract files: interfaces, configs, etc.)
    // Explicit scope is authoritative — do not widen the file set afterward.
    const loadedPathSet = new Set(loadedFiles.map(f => f.path));
    let reconAdditions = 0;
    if (!hasExplicitScope) {
      for (const p of reconValid) {
        if (!loadedPathSet.has(p) && !excludedPaths.has(p)) {
          const remainingBytes = MAX_PRIMARY_CORPUS_BYTES - primaryCorpusBytes;
          if (remainingBytes <= 0) break;
          const sourceRead = await readInspectedRepositoryText(
            targetInspection,
            p,
            Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
          );
          if (sourceRead.ok) {
            loadedFiles.push({ path: p, content: sourceRead.content, chars: sourceRead.content.length });
            loadedPathSet.add(p);
            primaryCorpusBytes += sourceRead.bytes;
            reconAdditions++;
          }
        }
      }
    }
    if (reconAdditions > 0) {
      log(`[RECON] Merged ${reconAdditions} additional files from recon selection`);
    } else if (hasExplicitScope && reconValid.length > 0) {
      log(`[SCOPE] Explicit scope active — ignored ${reconValid.length} recon-selected file(s) outside the resolved asset set`);
    }

    // ─── Recon narrowing (both scope paths) ──────────────────────────────
    // Previously recon's fileSelection was purely ADDITIVE: a recon that
    // narrowed 522 → 24 implementation-bearing files still left all 522 in
    // the hunted set, so every hunter saw the whole repo (the Polymarket
    // run: recon "Selected 24", final set "522"). That is the context-bloat
    // root cause — hunters hit error_max_turns drowning in out-of-scope code.
    //
    // recon's validated selection becomes a STRONG filter on the loaded set,
    // bounded to the resolved scope:
    //   - NO explicit scope: recon ∩ loaded set narrows the broad-glob set.
    //   - explicit scope: recon ∩ explicit-scope narrows the curated set,
    //     but ONLY when recon's intersection is a STRICT SUBSET of the scope
    //     (recon can never widen an explicit scope — picks outside it are
    //     ignored, logged above). This is the case the operator actually
    //     uses: recon found the right 68 of 774 inside the resolved scope.
    // Files dropped from the PRIMARY set are demoted to EVIDENCE (kept as
    // context, never discarded). Guardrails keep a degenerate recon from
    // wiping the audit:
    //   - require >= ARGUS_RECON_NARROW_MIN valid picks (default 3),
    //   - require the narrowed set to actually shrink the corpus, and
    //   - never drop below ARGUS_RECON_NARROW_FLOOR_RATIO of the original
    //     (default 0.02) — if recon picked implausibly few, keep everything.
    // Set ARGUS_RECON_NARROW=0 to restore the old additive-only behavior.
    const reconNarrowEnabled = _options?.reconNarrow ?? (
      process.env.ARGUS_RECON_NARROW === '1'
        ? true
        : process.env.ARGUS_RECON_NARROW === '0'
          ? false
          : !hasExplicitScope && effortDefaults.narrowAutoScope
    );
    if (reconNarrowEnabled && reconValid.length > 0) {
      const narrowMin = Math.max(1, envNonNegativeInt('ARGUS_RECON_NARROW_MIN') ?? 3);
      const floorRatio = envNonNegativeNumber('ARGUS_RECON_NARROW_FLOOR_RATIO') ?? 0.02;
      // Under explicit scope, recon's effective picks are intersected with
      // the scope (recon can't widen it). Under no scope, recon ∩ loaded.
      const reconKeepSet = new Set(reconValid);
      const narrowed = loadedFiles.filter((f) => reconKeepSet.has(f.path));
      const beforeCount = loadedFiles.length;
      // The true survivor count is the intersection of recon's picks with the
      // loaded/scoped set, not reconValid.length (recon can name files that
      // were filtered out by the scope filter or never loaded).
      const decision = hasExplicitScope
        ? decideReconNarrowUnderScope({
            scopeCount: beforeCount,
            reconInScopeCount: narrowed.length,
            narrowMin,
            floorRatio,
          })
        : decideReconNarrow({
            loadedCount: beforeCount,
            reconValidCount: narrowed.length,
            narrowMin,
            floorRatio,
          });
      const okToNarrow = decision.narrow && narrowed.length >= narrowMin;
      if (okToNarrow) {
        // Demote dropped primaries to evidence — context, not hunt targets.
        const keptPaths = new Set(narrowed.map((f) => f.path));
        const demoted = loadedFiles
          .filter((f) => !keptPaths.has(f.path))
          .map((f) => f.path);
        if (demoted.length > 0) {
          manifestEvidencePaths = [...manifestEvidencePaths, ...demoted];
        }
        loadedFiles = narrowed;
        // Keep loadedPathSet in sync — downstream phases (evidence
        // selection, context expansion) gate on it, so a stale set would
        // re-admit the files we just dropped.
        loadedPathSet.clear();
        for (const f of loadedFiles) loadedPathSet.add(f.path);
        log(
          `[RECON] Narrowed hunt set ${beforeCount} → ${loadedFiles.length} files via recon selection` +
            `${hasExplicitScope ? ' (within explicit scope; rest kept as evidence)' : ' (no explicit scope)'}`,
        );
      } else if (narrowed.length < beforeCount && narrowed.length > 0) {
        log(`[RECON] Skipped narrowing (recon kept ${narrowed.length} valid / floor ${decision.floor} of ${beforeCount}) — auditing full set`);
      }
    }

    let totalChars = loadedFiles.reduce((sum, f) => sum + f.chars, 0);
    log(`[FILES] Final file set: ${loadedFiles.length} files (${totalChars.toLocaleString()} chars)`);

    const evidenceFiles: Array<FileContent & { evidenceClass?: EvidenceClass }> = [];
    const evidenceSeen = new Set<string>();
    let evidenceCorpusBytes = 0;
    // Acquisition-manifest import-closure files come first — they are the
    // direct dependency surface of the in-scope entries (deps as context),
    // already capped by resolveManifestScope. They're loaded as evidence
    // (not primary hunt targets) mirroring the evidence-corpus handling.
    const manifestEvidenceToLoad = manifestEvidencePaths.filter(
      (p) => !loadedPathSet.has(p) && !excludedPaths.has(p),
    );
    for (const evidencePath of [
      ...manifestEvidenceToLoad,
      // A declared scope is an access boundary: do not enumerate/read generic
      // repo-wide evidence merely because its filename looks interesting.
      // Only resolver/manifest-declared evidence (plus later explicitly
      // derived auxiliary evidence) is eligible. Whole-repo audits retain the
      // existing bounded evidence selection.
      ...(policyScope ? [] : selectEvidencePaths(allRepoFiles, loadedPathSet, excludedPaths)),
    ]) {
      if (evidenceSeen.has(evidencePath)) continue;
      evidenceSeen.add(evidencePath);
      const remainingBytes = MAX_EVIDENCE_CORPUS_BYTES - evidenceCorpusBytes;
      if (remainingBytes <= 0) {
        log(`[EVIDENCE] Reached the ${MAX_EVIDENCE_CORPUS_BYTES}-byte materialization limit; skipped ${evidencePath}`);
        continue;
      }
      const evidenceRead = await readInspectedRepositoryText(
        targetInspection,
        evidencePath,
        Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
      );
      if (evidenceRead.ok) {
        evidenceFiles.push({
          path: evidencePath,
          content: evidenceRead.content,
          chars: evidenceRead.content.length,
          evidenceClass: classifyEvidenceClass(evidencePath),
        });
        evidenceCorpusBytes += evidenceRead.bytes;
      } else {
        // Supporting evidence is best-effort; runtime source loading remains authoritative.
        log(`[EVIDENCE] Skipped ${evidencePath}: ${evidenceRead.reason} (${evidenceRead.detail})`);
      }
    }
    if (evidenceFiles.length > 0) {
      log(`[EVIDENCE] Loaded ${evidenceFiles.length} supporting evidence file(s) (${evidenceFiles.reduce((sum, f) => sum + f.chars, 0).toLocaleString()} chars)`);
    }

    let scopeSufficiency = assessScopeSufficiency(loadedFiles);
    if (hasExplicitScope) {
      log(`[SCOPE] Sufficiency: ${scopeSufficiency.implementationFiles} implementation, ${scopeSufficiency.artifactFiles} ABI/artifact, ${scopeSufficiency.docsAndConfigFiles} docs/config`);
      if (scopeSufficiency.artifactHeavy) {
        log('[SCOPE] Artifact-heavy scoped repo: implementation source is absent or minimal, so exploit hunting confidence is limited');
      }
    }

    // ─── Deterministic Context (no API call) ─────────────────────────────
    let deterministicCtx = await extractDeterministic(effectiveRepoPath, loadedFiles);

    // ─── Protocol Match (no API call) ────────────────────────────────────
    // Pass Immunefi URL (when present) so the matcher can do an
    // authoritative slug-based lookup before falling back to fingerprint
    // scoring. Critical for monorepos where workspace-level package.json
    // doesn't expose the protocol's identifying dependencies.
    let protocolMatch = await matchProtocol(deterministicCtx, {
      immunefi: _options?.immunefiUrl,
    });
    if (recon.chain === 'evm') {
      const runtimeProtocolSignals = buildEvmRuntimeProtocolSignals(loadedFiles);
      protocolMatch = {
        ...protocolMatch,
        runtimeSignals: runtimeProtocolSignals.runtimeSignals,
        runtimeHeuristics: runtimeProtocolSignals.runtimeHeuristics,
      };
    }
    protocolMatch = maybeApplySurfaceConditioning(protocolMatch, loadedFiles, hasExplicitScope);

    // Augment the matched profile from the pinned official Immunefi policy and
    // repo-side KNOWN_ISSUES/AUDIT/SECURITY files. The Immunefi snapshot is
    // authoritative and fail-closed; repository notes remain best-effort.
    const notABugBeforeAugment = protocolMatch.entry.notABug.length;
    protocolMatch = await augmentMatchWithPublicSources(protocolMatch, {
      immunefiUrl: _options?.immunefiUrl,
      immunefiPolicy: immunefiProgramPolicy,
      repoRoot: effectiveRepoPath,
      repoAllowedPaths: activeRepositoryAccessPolicy.scoped
        ? new Set([
            ...activeRepositoryAccessPolicy.primary,
            ...activeRepositoryAccessPolicy.evidence,
          ])
        : undefined,
    });
    const notABugAdded = protocolMatch.entry.notABug.length - notABugBeforeAugment;

    log(`[CONTEXT] Protocol match: ${protocolMatch.entry.id} (confidence=${protocolMatch.confidence.toFixed(2)})`);
    log(`[CONTEXT]   reason: ${protocolMatch.matchReason}`);
    log(`[CONTEXT]   not_a_bug rules: ${protocolMatch.entry.notABug.length} (curated: ${notABugBeforeAugment}, auto-fetched: ${notABugAdded})`);
    // Two distinct historical-exploit sources flow into the audit:
    //   - relevantExploits: ExploitEntry[] pulled from the cross-protocol
    //     exploit CATALOG keyed by protocol type (e.g. 'lending') +
    //     '_generic'. Loaded into hunter context.
    //   - entry.historicalExploitClasses: string[] curated on the
    //     protocol-specific profile. Drives the audit-rediscovery gate
    //     (coordinator + falsifier) so already-disclosed bugs are never
    //     promoted to confirmed findings.
    // Logging both prevents the "loaded: 2" confusion where users assume
    // the curated profile classes were silently truncated.
    const profileHistoricalCount = protocolMatch.entry.historicalExploitClasses?.length ?? 0;
    log(
      `[CONTEXT]   historical exploits loaded: ${protocolMatch.relevantExploits.length} from cross-protocol catalog ` +
      `+ ${profileHistoricalCount} class(es) on profile '${protocolMatch.entry.id}' ` +
      `(audit-rediscovery gate reads the profile set; catalog feeds hunter context)`
    );
    if ((protocolMatch.runtimeSignals?.length ?? 0) > 0) {
      log(`[CONTEXT]   runtime signals: ${protocolMatch.runtimeSignals!.length}`);
    }
    let activeSurfaces = inferActiveProtocolSurfaces(protocolMatch.entry, loadedFiles);
    if (activeSurfaces.length > 0) {
      log(`[CONTEXT]   active surfaces: ${activeSurfaces.join(', ')}`);
    }

    // ─── Protocol Synthesis (low confidence → LLM-generated entry) ───────
    if (protocolMatch.confidence < 0.3) {
      log(`[SYNTHESIS] Low confidence match — synthesizing protocol entry from README + code...`);
      const synthesis = await synthesizeProtocolEntry(
        deterministicCtx.readmeSnippet || '',
        deterministicCtx.dependencies,
        deterministicCtx.topLevelDirs,
        deterministicCtx.protocolHints,
        tracer,
        rootSpanId,
      );
      if (synthesis.entry) {
        log(`[SYNTHESIS] Generated: ${synthesis.entry.id} (type=${synthesis.entry.type})`);
        log(`[SYNTHESIS]   invariants: ${synthesis.entry.invariants.length}`);
        log(`[SYNTHESIS]   notABug: ${synthesis.entry.notABug.length}`);
        log(`[SYNTHESIS]   heuristics: ${synthesis.entry.auditorHeuristics.length}`);
        protocolMatch = {
          ...protocolMatch,
          entry: synthesis.entry,
          confidence: 0.2,
          matchReason: `${protocolMatch.matchReason}. Augmented with LLM-synthesized protocol context (DRAFT).`,
        };
        activeSurfaces = inferActiveProtocolSurfaces(protocolMatch.entry, loadedFiles);
      } else {
        // Roadmap §2.4: deterministic fallback is fine, but downstream must
        // KNOW the protocol context is degraded (esp. on provider refusal) —
        // never let the run read as if synthesis succeeded.
        protocolMatch = {
          ...protocolMatch,
          entry: { ...protocolMatch.entry, contextDegraded: true },
          matchReason:
            `${protocolMatch.matchReason}. Protocol synthesis ` +
            (synthesis.failure === 'policy_refusal'
              ? 'was REFUSED by the model provider — protocol context degraded to the generic fallback.'
              : 'failed — protocol context degraded to the generic fallback.'),
        };
        log(`[SYNTHESIS] Failed (${synthesis.failure ?? 'error'}) — proceeding with generic/unknown context (contextDegraded=true)`);
      }
    }

    // ─── Protocol-Aware Scope Correction (from V1) ───────────────────────
    // The curated protocol profile knows which files are critical
    // (from aggressiveSearchAreas). Force-add any profile-targeted files
    // that the deterministic selection or recon missed.
    if (!hasExplicitScope && protocolMatch.entry.aggressiveSearchAreas && protocolMatch.entry.aggressiveSearchAreas.length > 0) {
      const profileFiles = protocolMatch.entry.aggressiveSearchAreas.map(a => a.file);
      let injectedCount = 0;

      for (const profileFile of profileFiles) {
        const alreadyLoaded = [...loadedPathSet].some(p =>
          p === profileFile || p.endsWith('/' + profileFile) || p.endsWith('\\' + profileFile)
        );
        if (alreadyLoaded) continue;

        // Match by suffix — profile uses short names like "StargateStaking.sol"
        // but repo may have "peripheral/StargateStaking.sol"
        const candidates = preferCanonicalCandidates(allRepoFiles.filter(rp =>
          rp === profileFile || rp.endsWith('/' + profileFile) || rp.endsWith('\\' + profileFile)
        ));

        for (const candidate of candidates) {
          if (loadedPathSet.has(candidate) || excludedPaths.has(candidate)) continue;
          const remainingBytes = MAX_PRIMARY_CORPUS_BYTES - primaryCorpusBytes;
          if (remainingBytes <= 0) {
            log(`  Warning: Primary corpus limit prevented profile-targeted load ${candidate}`);
            continue;
          }
          const sourceRead = await readInspectedRepositoryText(
            targetInspection,
            candidate,
            Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
          );
          if (sourceRead.ok) {
            loadedFiles.push({ path: candidate, content: sourceRead.content, chars: sourceRead.content.length });
            loadedPathSet.add(candidate);
            primaryCorpusBytes += sourceRead.bytes;
            injectedCount++;
            log(`  + ${candidate} [profile-scope] — targeted by aggressiveSearchAreas`);
          } else {
            log(`  Warning: Could not load profile-targeted file ${candidate}: ${sourceRead.reason} (${sourceRead.detail})`);
          }
        }
      }

      if (injectedCount > 0) {
        log(`[SCOPE] Protocol profile injected ${injectedCount} files that were missed`);
        totalChars = loadedFiles.reduce((sum, f) => sum + f.chars, 0);
        log(`[FILES] Post-injection file set: ${loadedFiles.length} files (${totalChars.toLocaleString()} chars)`);
        scopeSufficiency = assessScopeSufficiency(loadedFiles);
      }
    } else if (hasExplicitScope && protocolMatch.entry.aggressiveSearchAreas && protocolMatch.entry.aggressiveSearchAreas.length > 0) {
      log('[SCOPE] Explicit scope active — skipped protocol profile file injection');
    }

    if (
      hasExplicitScope &&
      scopeSufficiency.implementationFiles > 0 &&
      protocolMatch.entry.aggressiveSearchAreas &&
      protocolMatch.entry.aggressiveSearchAreas.length > 0
    ) {
      const auxiliaryPaths = collectExplicitScopeAuxiliaryPaths(
        loadedFiles,
        allRepoFiles,
        protocolMatch.entry,
        activeSurfaces,
        excludedPaths,
      );
      // Explicit positive entries are the complete primary allowlist.
      // Related interfaces and tests may inform analysis, but remain evidence
      // so context discovery cannot silently widen the authorized hunt set.
      const auxEvidencePathSet = new Set(evidenceFiles.map((file) => file.path));
      let auxiliaryEvidence = 0;
      for (const auxiliaryPath of auxiliaryPaths) {
        if (loadedPathSet.has(auxiliaryPath) || excludedPaths.has(auxiliaryPath)) continue;
        const remainingBytes = MAX_EVIDENCE_CORPUS_BYTES - evidenceCorpusBytes;
        if (remainingBytes <= 0) {
          log(`  Warning: Evidence corpus limit prevented auxiliary load ${auxiliaryPath}`);
          continue;
        }
        const evidenceRead = await readInspectedRepositoryText(
          targetInspection,
          auxiliaryPath,
          Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
        );
        if (evidenceRead.ok) {
          if (!auxEvidencePathSet.has(auxiliaryPath)) {
            evidenceFiles.push({
              path: auxiliaryPath,
              content: evidenceRead.content,
              chars: evidenceRead.content.length,
              evidenceClass: classifyEvidenceClass(auxiliaryPath),
            });
            evidenceCorpusBytes += evidenceRead.bytes;
            auxEvidencePathSet.add(auxiliaryPath);
            auxiliaryEvidence++;
          }
          log(`  + ${auxiliaryPath} [explicit-scope-aux → evidence] — supporting context only`);
        } else {
          log(`  Warning: Could not load auxiliary scoped evidence ${auxiliaryPath}: ${evidenceRead.reason} (${evidenceRead.detail})`);
        }
      }
      if (auxiliaryEvidence > 0) {
        log(`[SCOPE] Explicit scope auxiliary injection: ${auxiliaryEvidence} supporting file(s) → evidence corpus; primary allowlist unchanged`);
        totalChars = loadedFiles.reduce((sum, f) => sum + f.chars, 0);
        log(`[FILES] Post-auxiliary file set: ${loadedFiles.length} files (${totalChars.toLocaleString()} chars)`);
        scopeSufficiency = assessScopeSufficiency(loadedFiles);
      }
    }

    // ─── Policy refresh (roadmap §1.3, release-blocking) ──────────────────
    // The initial policy was built BEFORE the evidence corpus existed: it
    // only knew resolver-declared / manifest evidence. General evidence
    // selection and explicit-scope auxiliary insertion ran above, so the
    // materialized corpus must now be bound into the policy so
    // every loaded evidence file classifies as 'evidence' (content-hashed
    // provenance, scoped-tool reads allowed, codex mirror inclusion,
    // falsifier evidence labeling) instead of 'undeclared'. Whole-repository
    // audits remain unscoped while still carrying primary/evidence provenance.
    let activeResolvedScope: ResolvedScope | null = policyScope;
    if (policyScope) {
      const finalEvidencePaths = [...new Set(evidenceFiles.map((file) => file.path))].sort();
      const finalEvidenceSet = new Set(finalEvidencePaths);
      const refreshedScope: ResolvedScope = {
        // Files demoted out of the primary hunt set (recon narrowing) were
        // re-loaded as evidence; they must classify as evidence now, not
        // linger as primary-but-unloaded.
        primaryFiles: loadedFiles
          .map((file) => file.path)
          .filter((path) => !finalEvidenceSet.has(path))
          .sort(),
        evidenceFiles: finalEvidencePaths,
        excludedFiles: [...new Set([...policyScope.excludedFiles, ...excludedPaths])].sort(),
        declaration: policyScope.declaration,
        diagnostics: policyScope.diagnostics,
      };
      activeRepositoryAccessPolicy = buildRepositoryAccessPolicy(
        effectiveRepoPath,
        refreshedScope,
        excludedPaths,
      );
      activeResolvedScope = refreshedScope;
      if (detectedScope) {
        detectedScope = {
          ...detectedScope,
          inScope: refreshedScope.primaryFiles,
          outOfScope: refreshedScope.excludedFiles,
          resolved: refreshedScope,
        };
      }
      if (activeRepositoryAccessPolicy.evidence.size !== repositoryAccessPolicy.evidence.size) {
        log(
          `[SCOPE] Repository access policy refreshed with final evidence corpus: ` +
          `${repositoryAccessPolicy.evidence.size} declared → ${activeRepositoryAccessPolicy.evidence.size} loaded evidence file(s) authorized`,
        );
      }
    }
    activeRepositoryAccessPolicy = bindRepositoryAccessPolicyCorpora(
      activeRepositoryAccessPolicy,
      loadedFiles.map((file) => file.path),
      evidenceFiles.map((file) => file.path),
    );
    setRepositoryAccessPolicy(activeRepositoryAccessPolicy);

    // ─── Context Expansion (no API call) ─────────────────────────────────
    // Derived imports/state dependencies may begin outside an explicit
    // declaration's current primary/evidence sets. They are eligible for
    // deterministic discovery only when they remain inside the repository,
    // outside canonical runtime trees, and outside every explicit exclusion;
    // successful materialization is then authorized as evidence below.
    const contextExpansionCandidates = allRepoFiles.filter((path) =>
      !isRuntimeArtifactPath(path) && !activeRepositoryAccessPolicy.excluded.has(path)
    );
    const contextGraph = extractCallGraph([...loadedFiles, ...evidenceFiles]);
    const remainingEvidenceBytes = Math.max(0, MAX_EVIDENCE_CORPUS_BYTES - evidenceCorpusBytes);
    const expansion = await expandContext(
      loadedFiles,
      contextExpansionCandidates,
      async (path, maxBytes) => {
        const result = await readInspectedRepositoryText(targetInspection, path, maxBytes);
        return result.ok
          ? { ok: true as const, content: result.content, bytes: result.bytes }
          : { ok: false as const, reason: result.reason, detail: result.detail };
      },
      contextGraph,
      recon.chain,
      {
        maxAdditionalChars:
          Math.min(
            envNonNegativeInt('ARGUS_CONTEXT_EXPANSION_MAX_CHARS') ?? 250_000,
            remainingEvidenceBytes,
          ),
        maxAdditionalFileBytes: Math.min(MAX_SOURCE_FILE_BYTES, remainingEvidenceBytes),
        maxRing3Depth:
          envNonNegativeInt('ARGUS_CONTEXT_EXPANSION_MAX_DEPTH') ?? 2,
      },
    );
    // Expansion files provide dependency context, not new primary finding
    // origins. Merge their materialized bytes into the supporting-evidence
    // corpus so hunters and falsifiers can inspect them with provenance intact.
    const evidencePathSet = new Set(evidenceFiles.map((file) => file.path));
    for (const file of expansion.additionalFiles) {
      if (evidencePathSet.has(file.path)) continue;
      const fileBytes = Buffer.byteLength(file.content, 'utf8');
      if (evidenceCorpusBytes + fileBytes > MAX_EVIDENCE_CORPUS_BYTES) {
        log(`[CONTEXT] Evidence corpus limit prevented retaining expanded dependency ${file.path}`);
        continue;
      }
      evidencePathSet.add(file.path);
      evidenceFiles.push({
        path: file.path,
        content: file.content,
        chars: file.chars,
        evidenceClass: classifyEvidenceClass(file.path),
      });
      evidenceCorpusBytes += fileBytes;
    }

    // Context expansion is evidence discovery, never primary-scope widening.
    // Make the newly materialized dependencies available to scoped tools and
    // record them in final scope/report provenance before any hunter runs.
    activeRepositoryAccessPolicy = extendRepositoryAccessPolicyEvidence(
      activeRepositoryAccessPolicy,
      evidenceFiles.map((file) => file.path),
    );
    activeRepositoryAccessPolicy = bindRepositoryAccessPolicyCorpora(
      activeRepositoryAccessPolicy,
      loadedFiles.map((file) => file.path),
      evidenceFiles.map((file) => file.path),
    );
    setRepositoryAccessPolicy(activeRepositoryAccessPolicy);
    if (activeResolvedScope) {
      activeResolvedScope = {
        ...activeResolvedScope,
        primaryFiles: [...activeRepositoryAccessPolicy.primary].sort(),
        evidenceFiles: [...activeRepositoryAccessPolicy.evidence].sort(),
        excludedFiles: [...activeRepositoryAccessPolicy.excluded].sort(),
      };
      if (detectedScope) {
        detectedScope = {
          ...detectedScope,
          inScope: activeResolvedScope.primaryFiles,
          outOfScope: activeResolvedScope.excludedFiles,
          resolved: activeResolvedScope,
        };
      }
    }
    if (expansion.additionalFiles.length > 0 || expansion.truncated) {
      log(
        `[CONTEXT] Expanded ${expansion.additionalFiles.length} dependency file(s) ` +
        `(${expansion.totalChars.toLocaleString()} chars)` +
        (expansion.truncated ? ' [budget truncated]' : ''),
      );
    }

    // ─── Semantic Detection (no API call) ─────────────────────────────────
    const protocolHints = protocolMatch?.entry?.historicalExploitClasses ?? [];
    const detectedSemantics = detectSemantics(loadedFiles, protocolHints, protocolMatch?.readmeSnippet);
    const hypotheses = generateHypotheses(detectedSemantics);
    if (hypotheses.length > 0) {
      log(`[SEMANTICS] ${detectedSemantics.length} semantics detected → ${hypotheses.length} vulnerability hypotheses`);
    }

    // ─── Build Audit Context ─────────────────────────────────────────────
    const profile = buildCodebaseProfile(recon);
    let sourceCode = loadedFiles.map(f =>
      `// === ${f.path} ===\n${f.content}`
    ).join('\n\n');

    const profileSurfaceNames = [...new Set([
      ...(protocolMatch?.entry.aggressiveSearchAreas ?? []).map((area) => area.surface).filter((surface): surface is string => Boolean(surface)),
      ...(protocolMatch?.entry.criticalFlows ?? []).map((flow) => flow.surface).filter((surface): surface is string => Boolean(surface)),
    ])];
    const inferredSurfaceContext = inferGenericSurfaceContext(loadedFiles, scopeSufficiency, profileSurfaceNames);
    const reconSurfaceHint = recon.surfaceContext;
    const mergedScopeSufficiency: SurfaceContext['scopeSufficiency'] =
      reconSurfaceHint?.scopeSufficiency === 'artifact-heavy' || inferredSurfaceContext.scopeSufficiency === 'artifact-heavy'
        ? 'artifact-heavy'
        : reconSurfaceHint?.scopeSufficiency === 'mixed' || inferredSurfaceContext.scopeSufficiency === 'mixed'
          ? 'mixed'
          : 'implementation-bearing';
    const surfaceContext: SurfaceContext = {
      surfaceFamilies: [...new Set([
        ...(reconSurfaceHint?.surfaceFamilies ?? []),
        ...inferredSurfaceContext.surfaceFamilies,
      ])],
      evidenceClassesPresent: [...new Set([
        ...(reconSurfaceHint?.evidenceClassesPresent ?? []),
        ...inferredSurfaceContext.evidenceClassesPresent,
      ])],
      scopeSufficiency: mergedScopeSufficiency,
      notes: [...new Set([
        ...(reconSurfaceHint?.notes ?? []),
        ...inferredSurfaceContext.notes,
      ])],
      explicitScope: hasExplicitScope,
    };
    log(`[CONTEXT]   surface families: ${surfaceContext.surfaceFamilies.join(', ') || 'unknown'}`);
    log(`[CONTEXT]   evidence classes: ${surfaceContext.evidenceClassesPresent.join(', ') || 'unknown'}`);
    log(`[CONTEXT]   scope sufficiency: ${surfaceContext.scopeSufficiency}`);
    const testGapHints = extractTestGapHints(loadedFiles);
    if (testGapHints.length > 0) {
      log(`[CONTEXT]   test-gap hints: ${testGapHints.length}`);
    }
    const invariantTargets = buildInvariantTargets({
      protocolMatch,
      reconInvariants: recon.invariants,
      hypotheses,
      profile,
      valueLocations: recon.protocolContext?.valueLocations ?? undefined,
    });
    log(`[CONTEXT]   invariant targets: ${invariantTargets.length}`);

    const routedHunters = routeHuntersBySurface(
      recon.hunters ?? [],
      recon.chain,
      surfaceContext,
      hasExplicitScope,
      loadedFiles,
    );
    let hunterSelectionMode: 'default' | 'guided' | 'strict' = routedHunters.selectionMode;
    if (recon.chain === 'evm') {
      const profileAssignedHunters = (protocolMatch?.entry.hunterAssignments ?? [])
        .map((assignment) => assignment.hunter)
        .filter((hunter) => typeof hunter === 'string' && hunter.length > 0);
      recon.hunters = [...new Set([...routedHunters.hunters, ...profileAssignedHunters])];
      log(`[HUNT] Surface-aware routing selected hunters: ${recon.hunters.join(', ')}`);
      if (profileAssignedHunters.length > 0) {
        log(`[HUNT] Protocol profile required hunters: ${[...new Set(profileAssignedHunters)].join(', ')}`);
      }
    }

    // Slot-graph hunting is selected by default, but compiler-backed graph
    // extraction still requires explicit target-execution authorization.
    // resolveHunters() includes it in the default EVM hunter set; this
    // block just guarantees the override-driven recon.hunters list also
    // contains it when slot-graph isn't explicitly disabled.
    // Foundry build/tests and compiler analyzers are independently routed
    // through the sealed harness below. Analyzer availability is determined
    // only by a successfully prepared manifest and injected sandbox invoker.
    const boundTargetExecutionEnabled = preparedTargetExecution !== undefined;
    const compilerAnalyzerExecutionEnabled = analyzerSandboxInvoker !== undefined;
    const slotGraphOff =
      process.env.ARGUS_SLOT_GRAPH_OFF === '1' || process.env.ARGUS_SLOT_GRAPH_OFF === 'true' || !compilerAnalyzerExecutionEnabled;
    if (slotGraphOff) {
      recon.hunters = (recon.hunters ?? []).filter((hunter) => hunter !== 'slot-graph');
    } else if (!(recon.hunters ?? []).includes('slot-graph')) {
      recon.hunters = [...(recon.hunters ?? []), 'slot-graph'];
    }

    // ─── Relational graph pre-compute (cache → extract → augment → rank) ─
    // One-shot per audit. Produces a repo-wide graph + per-hunter injection
    // slices that the coordinator splices into each hunter prompt. Slither
    // is tried first; we fall back to the regex extractor if Slither isn't
    // installed or fails. Errors are non-fatal — empty graph just means the
    // legacy preamble path is the only relational context.
    let relationalGraph: AuditContext['relationalGraph'];
    let relationalContextByHunter: AuditContext['relationalContextByHunter'];
    let guardAsymmetryLeads: AuditContext['guardAsymmetryLeads'];
    let liabilityOmissionLeads: AuditContext['liabilityOmissionLeads'];
    let valueMovementGuardLeads: AuditContext['valueMovementGuardLeads'];
    let stateMachineTransitionLeads: AuditContext['stateMachineTransitionLeads'];
    let signatureReplayLeads: AuditContext['signatureReplayLeads'];
    let oracleSettlementLeads: AuditContext['oracleSettlementLeads'];
    let callbackValueCompositeLeads: AuditContext['callbackValueCompositeLeads'];
    let relationalAvailable = false;
    let relationalStats: AuditContext['relationalStats'];
    try {
      const hunterTypes: RankableHunter[] = (recon.hunters ?? []).map((h) => h as RankableHunter);
      // Always include chain-hunter so the meta phase has a personalized slice
      // even if recon didn't request it explicitly.
      if (!hunterTypes.includes('chain-hunter')) hunterTypes.push('chain-hunter');
      // Chain-hunter / path-hunter graph injection budget. Default is 4096
      // tokens per hunter slice. For codebases with many nodes/edges (e.g.
      // 90+ file Polygon-class corpora, or any deep call graph), the slice
      // truncates and chain-hunter loses citation surface. Scale via
      // ARGUS_GRAPH_TOKEN_BUDGET. Auto-scale heuristic: floor of 4096,
      // grow by 1024 per 50 additional impl files beyond 30, capped at
      // 16384 (Anthropic prompt budget guardrail).
      const baseGraphBudget = effortDefaults.graphBaseTokens;
      const explicitGraphBudget = envNonNegativeInt('ARGUS_GRAPH_TOKEN_BUDGET') ?? 0;
      const fileCount = loadedFiles.length;
      const autoBudget = baseGraphBudget + Math.floor(Math.max(0, fileCount - 30) / 50) * 1024;
      const graphTokenBudget = Math.min(
        16384,
        Math.max(baseGraphBudget, explicitGraphBudget || autoBudget),
      );
      const pipelineResult = await runRelationalPipeline({
        repoRoot: effectiveRepoPath,
        files: loadedFiles,
        hunters: hunterTypes,
        logger: log,
        tokenBudget: graphTokenBudget,
        allowTargetExecution: compilerAnalyzerExecutionEnabled,
        executionContext,
        analyzer: preparedTargetExecution?.analyzer && analyzerSandboxInvoker
          ? {
              pythonBin: preparedTargetExecution.analyzer.pythonPath,
              slitherPath: preparedTargetExecution.analyzer.slitherPath,
              sandboxInvoker: analyzerSandboxInvoker,
              scopePathMappings: preparedTargetExecution.analyzer.scopePathMappings,
              callgraphScriptPath: preparedTargetExecution.analyzer.scriptPathsByName['slither-callgraph.py']!,
            }
          : undefined,
      });
      relationalGraph = pipelineResult.graph;
      relationalContextByHunter = pipelineResult.contextByHunter;
      // Structural guard-asymmetry leads (name-free): same sink reached by a guarded AND an
      // under-guarded attacker-reachable path. Derived from the merged graph; injected to hunters.
      try {
        guardAsymmetryLeads = findGuardAsymmetries(relationalGraph, { files: loadedFiles });
        if (guardAsymmetryLeads.length > 0) {
          log(`[RELATIONAL] guard-asymmetry: ${guardAsymmetryLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] guard-asymmetry analysis skipped: ${(err as Error).message}`);
      }
      // Liability-omission (NAV-misprice) leads — vault/lending class; name-free, additive.
      try {
        liabilityOmissionLeads = findLiabilityOmissions(relationalGraph);
        if (liabilityOmissionLeads.length > 0) {
          log(`[RELATIONAL] liability-omission: ${liabilityOmissionLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] liability-omission analysis skipped: ${(err as Error).message}`);
      }
      // Value-movement guard leads — same movement operation behind weaker guards than a sibling.
      try {
        valueMovementGuardLeads = findValueMovementGuardLeads(relationalGraph, { files: loadedFiles });
        if (valueMovementGuardLeads.length > 0) {
          log(`[RELATIONAL] value-movement-guard: ${valueMovementGuardLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] value-movement-guard analysis skipped: ${(err as Error).message}`);
      }
      try {
        stateMachineTransitionLeads = findStateMachineTransitionLeads(relationalGraph, { files: loadedFiles });
        if (stateMachineTransitionLeads.length > 0) {
          log(`[RELATIONAL] state-machine-transition: ${stateMachineTransitionLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] state-machine-transition analysis skipped: ${(err as Error).message}`);
      }
      try {
        signatureReplayLeads = findSignatureReplayLeads(relationalGraph);
        if (signatureReplayLeads.length > 0) {
          log(`[RELATIONAL] signature-replay: ${signatureReplayLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] signature-replay analysis skipped: ${(err as Error).message}`);
      }
      try {
        oracleSettlementLeads = findOracleSettlementLeads(relationalGraph);
        if (oracleSettlementLeads.length > 0) {
          log(`[RELATIONAL] oracle-settlement: ${oracleSettlementLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] oracle-settlement analysis skipped: ${(err as Error).message}`);
      }
      try {
        callbackValueCompositeLeads = findCallbackValueCompositeLeads(relationalGraph);
        if (callbackValueCompositeLeads.length > 0) {
          log(`[RELATIONAL] callback-value-composite: ${callbackValueCompositeLeads.length} structural lead(s)`);
        }
      } catch (err) {
        log(`[RELATIONAL] callback-value-composite analysis skipped: ${(err as Error).message}`);
      }
      relationalStats = {
        totalNodes: pipelineResult.stats.totalNodes,
        totalEdges: pipelineResult.stats.totalEdges,
        solidityFiles: pipelineResult.stats.solidityFiles,
        cacheReused: pipelineResult.stats.cacheReused,
        cacheMissed: pipelineResult.stats.cacheMissed,
        extractorCounts: pipelineResult.stats.extractorCounts,
        extractionMs: pipelineResult.stats.extractionMs,
        perHunterTokens: pipelineResult.stats.perHunterTokens,
        quality: pipelineResult.stats.quality,
      };
      // Mark the graph as available only if at least one node was extracted.
      // An empty graph is functionally the same as a pre-flight failure for
      // chain-hunter purposes — its citation surface is gone.
      relationalAvailable = !!relationalGraph && relationalGraph.nodes.size > 0;
      if (!relationalAvailable) {
        log('[GRAPH] Pre-compute produced an empty graph — chain-hunter will fall back to source-reading');
      }
    } catch (err) {
      if (isAuditCancellation(err, _options?.signal)) {
        throwIfAuditCancelled(_options?.signal);
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      log(`[GRAPH] Pre-compute failed (continuing without): ${msg}`);
      relationalAvailable = false;
    }

    // ─── Compiler-backed slot-graph pre-compute ───────────────────────────
    // Tier 2 static-analysis pipeline: slither extracts (W, R) pairs on every
    // storage/transient slot, the ranker scores them, the slot-graph hunter
    // judges each as REAL/REFUTED. This is a core capability — always run
    // when slither is reachable. Slither-missing is handled gracefully:
    // the loader returns a structured failure, the hunter receives the
    // <slot_graph_unavailable> directive, and the rest of the pipeline
    // continues. Disable explicitly with ARGUS_SLOT_GRAPH_OFF=1.
    let slotGraphContext: AuditContext['slotGraphContext'];
    let approvalDrainLeads: AuditContext['approvalDrainLeads'];
    let slotGraphAvailable = false;
    let slotGraphFailureReason: string | undefined;
    const slotGraphDisabled =
      process.env.ARGUS_SLOT_GRAPH_OFF === '1' || process.env.ARGUS_SLOT_GRAPH_OFF === 'true' || !compilerAnalyzerExecutionEnabled;
    if (!compilerAnalyzerExecutionEnabled) {
      log(boundTargetExecutionEnabled
        ? '[SLOT-GRAPH] Skipped: the prepared execution manifest did not provide a sealed analyzer runtime'
        : '[SLOT-GRAPH] Skipped compiler-backed extraction; target execution was not explicitly enabled with a sealed manifest');
    }
    if (!slotGraphDisabled) {
      try {
        const { loadSlotGraphMultiTree } = await import('./static-analysis/slot-graph-loader.js');
        const { rankPairs } = await import('./static-analysis/slot-graph-ranker.js');
        const sgT0 = Date.now();
        // Pass the EXACT loaded-file set as the slither scope. This
        // mirrors what the pattern hunters see — no glob mismatch, no
        // out-of-scope contracts polluting the slot graph. The loader
        // writes the list to a sidecar JSON and points slither at it
        // via --scope-file (no argv-length issues).
        const scopeFiles = loadedFiles
          .map((f) => f.path)
          .filter((p) => p.endsWith('.sol'));
        // Multi-tree aware: when the audit root is NOT a compilable framework
        // project (no foundry.toml/hardhat.config) but holds framework
        // SUBTREES (each `*-deployed/` is its own foundry project), run the
        // extractor PER subtree and merge — crytic-compile rejects a bare
        // parent-dir target ("Expected a Solidity file ..."). For an ordinary
        // single-project repo this is a no-op (defers to single-tree).
        const outcome = await loadSlotGraphMultiTree({
          repoPath: effectiveRepoPath,
          cacheDir: runtimePath('cache', 'slot-graph'),
          scopeFiles,
          executionContext,
          sandboxInvoker: analyzerSandboxInvoker,
          pythonBin: preparedTargetExecution?.analyzer?.pythonPath,
          sandboxIdentity: preparedTargetExecution?.analyzer
            ? `pinned-analyzer:${preparedTargetExecution.analyzer.identitySha256}`
            : undefined,
          scopePathMappings: preparedTargetExecution?.analyzer?.scopePathMappings,
          // Fallback globs apply only when scopeFiles is empty (e.g. a
          // non-Solidity audit where the orchestrator didn't load .sol).
          scopeGlobs: scopeFiles.length === 0 ? ['src/**/*.sol', '**/*.sol'] : undefined,
          forceRefresh: _options?.slotGraphRefresh ?? (
            process.env.ARGUS_SLOT_GRAPH_REFRESH === '1' || effortDefaults.refreshSlotGraph
          ),
          onLog: (msg) => log(msg),
          crossTreeOptions: {
            profile: protocolMatch?.entry?.compositeAttackProfile,
          },
        });
        if (outcome.ok) {
          // Default cap aligns with the slot-graph hunter's "5-15
          // hypotheses per session" budget rule in the prompt. Run9
          // exceeded the model's output budget on a single hypothesis
          // when 25+ were injected; the per-candidate verdict format
          // is tight but cumulative output still scales linearly with
          // the count. 15 keeps the prompt focused on the top-leverage
          // pairs the ranker already surfaced.
          const maxHypotheses = envNonNegativeInt('ARGUS_SLOT_GRAPH_MAX_HYPOTHESES') ??
            effortDefaults.slotGraphHypotheses;
          // Thread the matched protocol's composite-attack profile into the
          // ranker. When a profile defines compositeAttackProfile the ranker
          // applies its value-bearing/dispatcher/snapshot/false-positive slot
          // knowledge; absent (all current profiles) it falls back to generic
          // name-regex rules. Previously rankPairs was always called WITHOUT a
          // profile, so the entire profile-driven branch was dead code.
          const ranked = rankPairs(outcome.result.artifact.pairs, {
            maxHypotheses,
            profile: protocolMatch?.entry?.compositeAttackProfile,
          });
          slotGraphContext = {
            artifact: outcome.result.artifact,
            hypotheses: ranked,
            crossTreeChains: outcome.result.artifact.crossTreeChains,
            stats: {
              totalSlots: outcome.result.artifact.slots.length,
              totalWrites: outcome.result.artifact.writes.length,
              totalReads: outcome.result.artifact.reads.length,
              totalPairs: outcome.result.artifact.pairs.length,
              reentrantPairs: outcome.result.artifact.pairs.filter((p) => p.reentrant).length,
              rankedHypotheses: ranked.length,
              cacheHit: outcome.result.cacheHit,
              extractionMs: outcome.result.extractionMs,
            },
          };
          slotGraphAvailable = ranked.length > 0;
          log(`[SLOT-GRAPH] ${slotGraphContext.stats.totalPairs} pairs (${slotGraphContext.stats.reentrantPairs} reentrant) → ${ranked.length} ranked hypotheses in ${Date.now() - sgT0}ms${outcome.result.cacheHit ? ' (cache hit)' : ''}`);
          // Approval-drain (the dominant 2026 class): public/external functions that dispatch an
          // external call to an attacker-controlled PARAMETER target with no privilege gate.
          try {
            approvalDrainLeads = findApprovalDrains(outcome.result.artifact);
            if (approvalDrainLeads.length > 0) {
              log(`[SLOT-GRAPH] approval-drain: ${approvalDrainLeads.length} structural lead(s)`);
            }
          } catch (err) {
            log(`[SLOT-GRAPH] approval-drain analysis skipped: ${(err as Error).message}`);
          }
        } else {
          slotGraphFailureReason = outcome.failure.reason;
          log(`[SLOT-GRAPH] Pre-compute failed (${outcome.failure.reason}): ${outcome.failure.detail}`);
        }
      } catch (err) {
        if (isAuditCancellation(err, _options?.signal)) {
          throwIfAuditCancelled(_options?.signal);
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        slotGraphFailureReason = 'unexpected-error';
        log(`[SLOT-GRAPH] Pre-compute crashed (continuing without): ${msg}`);
      }
    }

    const context: AuditContext = {
      auditId,
      signal: _options?.signal,
      targetDir: effectiveRepoPath,
      repoPath: effectiveRepoPath,
      files: loadedFiles,
      evidenceFiles,
      sourceCode,
      profile,
      protocolMatch: protocolMatch ?? null,
      protocolScopeFiles: activeRepositoryAccessPolicy.scoped
        ? [...loadedFiles, ...evidenceFiles].map((file) => file.path)
        : undefined,
      protocolRuntimeSignals: protocolMatch?.runtimeSignals,
      surfaceContext,
      testGapHints: testGapHints.length > 0 ? testGapHints : undefined,
      hypotheses,
      invariantTargets,
      stateDependencies: expansion.stateDependencies,
      unresolvedDependencies: expansion.unresolvedDependencies,
      invariants: recon.invariants,
      valueLocations: recon.protocolContext?.valueLocations ?? undefined,
      recon: {
        chain: recon.chain,
        framework: recon.framework,
        language: recon.language,
        programs: recon.programs,
        hunters: recon.hunters ?? [],
        hunterSelectionMode,
      },
      deterministic: {
        callGraph: deterministicCtx.callGraph,
      },
      relationalGraph,
      relationalContextByHunter,
      guardAsymmetryLeads,
      liabilityOmissionLeads,
      valueMovementGuardLeads,
      stateMachineTransitionLeads,
      signatureReplayLeads,
      oracleSettlementLeads,
      callbackValueCompositeLeads,
      relationalAvailable,
      relationalStats,
      slotGraphContext,
      approvalDrainLeads,
      slotGraphAvailable,
      slotGraphFailureReason,
    };

    // ─── Hunter coordinator (multi-run) ──────────────────────────────────
    log(`\n${chalk.bold('[HUNT]')} Running hunters...`);
    throwIfAuditCancelled(_options?.signal);
    const coordResult = await runCoordinator(context, tracer, rootSpanId, {
      effortProfile,
      protocolContextMode: _options?.protocolContextMode,
    });

    // Raw hunter output may cite an exact source path that the provider read
    // through its scoped tools but that was not in the initial prompt corpus.
    // Admit only sealed-inventory code paths through the inspection broker,
    // then refresh deterministic context before any claim is canonicalized.
    const sourceReadFailures = new Map<string, string>();
    const citedPaths = new Set<string>();
    for (const candidate of coordResult.candidates) {
      citedPaths.add(candidate.file);
      for (const premise of candidate.sourcePremises ?? []) citedPaths.add(premise.file);
    }
    for (const finding of coordResult.findings) citedPaths.add(finding.file);

    const inventoryPaths = new Set(
      allRepoFiles.map((path) => path.replace(/\\/g, '/').replace(/^\.\//, '')),
    );
    const primaryPaths = new Set(loadedFiles.map((file) => file.path));
    const evidencePaths = new Set(evidenceFiles.map((file) => file.path));
    let lateMaterialized = 0;
    for (const citedPath of [...citedPaths].sort()) {
      throwIfAuditCancelled(_options?.signal);
      const citedKey = citedPath.replace(/\\/g, '/').replace(/^\.\//, '');
      const normalized = normalizeContainedRepoPath(effectiveRepoPath, citedPath);
      if (!normalized || !inventoryPaths.has(normalized) || !isPrimaryCodeFile(normalized)) {
        sourceReadFailures.set(citedKey, `cited path is not an eligible source file in the sealed repository inventory: ${citedPath}`);
        continue;
      }
      if (primaryPaths.has(normalized) || evidencePaths.has(normalized)) continue;

      const policyClass = classifyPolicyPath(activeRepositoryAccessPolicy, normalized);
      const explicitlyScopedPrimary = activeRepositoryAccessPolicy.scoped &&
        policyClass === 'primary' &&
        isExplicitScopeKind(activeRepositoryAccessPolicy.scopeKind);
      const explicitlyScopedEvidence = activeRepositoryAccessPolicy.scoped && policyClass === 'evidence';
      if (!explicitlyScopedPrimary && !explicitlyScopedEvidence && isCategoricallyNonProductionSourcePath(normalized)) {
        sourceReadFailures.set(normalized, `cited path is categorically non-production source: ${normalized}`);
        continue;
      }
      if (!isPolicyReadAllowed(activeRepositoryAccessPolicy, normalized)) {
        sourceReadFailures.set(normalized, `inspection policy rejected cited source (${policyClass}): ${normalized}`);
        continue;
      }
      const corpusRole = activeRepositoryAccessPolicy.scoped
        ? (policyClass === 'primary' ? 'primary' : policyClass === 'evidence' ? 'evidence' : null)
        : 'primary';
      if (!corpusRole) {
        sourceReadFailures.set(normalized, `cited source is not declared primary or evidence: ${normalized}`);
        continue;
      }
      const remainingBytes = corpusRole === 'primary'
        ? MAX_PRIMARY_CORPUS_BYTES - primaryCorpusBytes
        : MAX_EVIDENCE_CORPUS_BYTES - evidenceCorpusBytes;
      if (remainingBytes <= 0) {
        sourceReadFailures.set(normalized, `${corpusRole} source corpus byte limit prevented materialization: ${normalized}`);
        continue;
      }
      const read = await readInspectedRepositoryText(
        targetInspection,
        normalized,
        Math.min(MAX_SOURCE_FILE_BYTES, remainingBytes),
      );
      if (!read.ok) {
        sourceReadFailures.set(normalized, `inspection broker rejected cited source (${read.reason}: ${read.detail}): ${normalized}`);
        continue;
      }
      const file = { path: normalized, content: read.content, chars: read.content.length };
      if (corpusRole === 'primary') {
        loadedFiles.push(file);
        primaryPaths.add(normalized);
        primaryCorpusBytes += read.bytes;
      } else {
        evidenceFiles.push({ ...file, evidenceClass: classifyEvidenceClass(normalized) });
        evidencePaths.add(normalized);
        evidenceCorpusBytes += read.bytes;
      }
      lateMaterialized++;
    }

    activeRepositoryAccessPolicy = bindRepositoryAccessPolicyCorpora(
      activeRepositoryAccessPolicy,
      loadedFiles.map((file) => file.path),
      evidenceFiles.map((file) => file.path),
    );
    setRepositoryAccessPolicy(activeRepositoryAccessPolicy);
    if (lateMaterialized > 0) {
      deterministicCtx = await extractDeterministic(effectiveRepoPath, loadedFiles);
      const refreshedRelational = await runRelationalPipeline({
        repoRoot: effectiveRepoPath,
        files: loadedFiles,
        hunters: [],
        forceFallback: true,
        logger: log,
      });
      relationalGraph = relationalGraph
        ? mergeGraphs([relationalGraph, refreshedRelational.graph])
        : refreshedRelational.graph;
      relationalAvailable = relationalGraph.nodes.size > 0;
      relationalStats = {
        totalNodes: relationalGraph.nodes.size,
        totalEdges: relationalGraph.edges.length,
        solidityFiles: refreshedRelational.stats.solidityFiles,
        cacheReused: refreshedRelational.stats.cacheReused,
        cacheMissed: refreshedRelational.stats.cacheMissed,
        extractorCounts: refreshedRelational.stats.extractorCounts,
        extractionMs: refreshedRelational.stats.extractionMs,
        quality: summarizeRelationalGraphQuality(relationalGraph),
        perHunterTokens: relationalStats?.perHunterTokens ?? {},
      };
      sourceCode = loadedFiles.map((file) => `// === ${file.path} ===\n${file.content}`).join('\n\n');
      context.files = loadedFiles;
      context.evidenceFiles = evidenceFiles;
      context.sourceCode = sourceCode;
      context.deterministic = { callGraph: deterministicCtx.callGraph };
      context.relationalGraph = relationalGraph;
      context.relationalAvailable = relationalAvailable;
      context.relationalStats = relationalStats;
      context.protocolScopeFiles = activeRepositoryAccessPolicy.scoped
        ? [...loadedFiles, ...evidenceFiles].map((file) => file.path)
        : undefined;
      log(`[SOURCE] Materialized ${lateMaterialized} exact hunter-cited source file(s) and refreshed deterministic context`);
    }
    context.sourceReadFailures = sourceReadFailures;
    const sourceBundleIdentity = buildSourceBundleIdentity(loadedFiles, evidenceFiles);
    // Roadmap §Phase 4 (rework): the coordinator returns RAW candidates — no
    // destructive reduction upstream. Candidate ids are globally unique by
    // construction (namespaced at raw-conversion time with hunter+round+
    // batch, release-blocker fix), so claims, contributions, leads, promoted
    // findings, and serialization all share the same ids — no post-hoc
    // representative-only id rewrite exists anymore.
    //
    // ORDERING INVARIANT (release-blocker fix): canonicalize FIRST on the
    // once-enriched raw set — BASE invariant enrichment only, never
    // lead-feedback enrichment — so raw duplicates and provisional
    // lead-derived targets cannot influence claim identity
    // (invariantTarget/Id, lifecycle, score). Leads and lead-derived
    // invariant targets are derived FROM the canonical claims afterwards and
    // attach via claimId; the post-boundary re-annotation below refreshes
    // representative lifecycle/score/target links but never feeds back into
    // fingerprints or claimIds.
    const rawCandidates = coordResult.candidates;
    const enrichedCandidates = enrichCandidatesWithInvariantLinks(rawCandidates, invariantTargets);
    const canonicalClaims = canonicalizeDiscoveryClaims(enrichedCandidates, {
      policy: activeRepositoryAccessPolicy,
      primaryContents: new Map(loadedFiles.map((file) => [file.path, file.content])),
      evidenceContents: new Map(evidenceFiles.map((file) => [file.path, file.content])),
    });
    coordResult.rawCandidates = rawCandidates;
    coordResult.canonicalClaims = canonicalClaims;
    coordResult.candidates = canonicalClaims.map((claim) => claim.candidate);
    const claimIdByCandidateId = new Map(
      canonicalClaims.map((claim) => [claim.candidate.id, claim.claimId]),
    );
    // Claim-level policy reductions keyed by representative id — the lead
    // queue's known-risk/runtime gates consult the CLAIM reduction, not just
    // the representative (a merged-out contributor's authoritative
    // notABug/audit-rediscovery match still annotates the lead).
    const claimPolicyByCandidateId = new Map(
      canonicalClaims.map((claim) => [claim.candidate.id, claim.policy]),
    );
    // The durable lead queue consumes the canonical claim representatives.
    const leadQueue = buildLeadQueue(context, coordResult.candidates, claimIdByCandidateId, claimPolicyByCandidateId);
    const leadInvariantTargets = leadQueueToInvariantTargets(leadQueue);
    const bugFindingInvariantTargets = [...invariantTargets, ...leadInvariantTargets];
    context.invariantTargets = bugFindingInvariantTargets;
    // Post-boundary representative re-annotation against the FINAL target
    // set (incl. lead-derived targets). Allowed only because its outputs
    // never feed back into claim identity; stale pipeline-assigned target
    // references (absent from the final set) are re-linked.
    reannotateClaimRepresentatives(canonicalClaims, bugFindingInvariantTargets);
    log(`[LEADS] ${leadQueue.length} durable lead(s), ${leadInvariantTargets.length} lead-derived probe target(s)`);
    // Falsifier preparation consumes the canonical claim set directly
    // rework): every claim already carries its resolved SourceEvidenceStatus
    // (primary-source delivery when scoped, with evidence-cited /
    // out-of-scope-cited / missing-or-unsafe-source claims surfaced as
    // VISIBLE typed outcomes on the coordinator result instead of the old
    // silent missing-file drop). No re-dedup, no second canonicalization.
    const candidateFalsificationPrep = prepareCandidatesForFalsification(
      canonicalClaims,
      coordResult.findings,
      context,
      loadedFiles,
      evidenceFiles,
    );
    synchronizeLeadAssessmentLifecycle(leadQueue, candidateFalsificationPrep.assessmentFindings);
    const candidateAssessmentInputs = candidateFalsificationPrep.assessmentFindings;
    coordResult.evidenceOnlyCandidates = candidateFalsificationPrep.evidenceOnlyCandidates;
    coordResult.outOfScopeCandidates = candidateFalsificationPrep.outOfScopeCandidates;
    // Roadmap §Phase 4: missing/unsafe cited sources become visible
    // needs-context candidates — never silently dropped.
    coordResult.needsContextCandidates = candidateFalsificationPrep.needsContextCandidates;
    coordResult.mergedIntoExistingCandidates = candidateFalsificationPrep.mergedIntoExistingCandidates;
    if (candidateFalsificationPrep.evidenceOnlyCandidates.length > 0 || candidateFalsificationPrep.outOfScopeCandidates.length > 0 || candidateFalsificationPrep.needsContextCandidates.length > 0) {
      log(
        `[HUNT] Scope gate: ${candidateFalsificationPrep.evidenceOnlyCandidates.length} evidence-only, ` +
        `${candidateFalsificationPrep.outOfScopeCandidates.length} out-of-scope, ` +
        `${candidateFalsificationPrep.needsContextCandidates.length} needs-context (missing/unsafe source)`
      );
    }
    if (candidateFalsificationPrep.mergedIntoExistingCandidates.length > 0) {
      log(`[HUNT] Merged ${candidateFalsificationPrep.mergedIntoExistingCandidates.length} canonical candidate(s) into equivalent finding(s) already queued for falsification`);
    }
    if (candidateAssessmentInputs.length > 0) {
      coordResult.findings.push(...candidateAssessmentInputs);
      log(`[HUNT] Queued ${candidateAssessmentInputs.length} canonical candidate(s) for falsification`);
    }

    // Aggregate typed failure categories. Completion order is nondeterministic
    // under concurrency, so a "first error" is not a stable diagnostic.
    const hunterStats = new Map<string, {
      count: number; candidates: number; cost: number;
      errors: number; issues: number; firstIssue?: string;
      failureKinds: Map<string, number>; terminationStages: Map<string, number>;
    }>();
    for (const hr of coordResult.hunterResults) {
      const key = hr.hunter;
      const s = hunterStats.get(key) ?? {
        count: 0, candidates: 0, cost: 0, errors: 0, issues: 0,
        failureKinds: new Map<string, number>(), terminationStages: new Map<string, number>(),
      };
      s.count += hr.findingsCount;
      s.candidates += hr.candidatesCount;
      s.cost += hr.costUsd;
      if (hr.outputStatus && hr.outputStatus !== 'ok') {
        s.issues++;
        if (!s.firstIssue) s.firstIssue = hr.outputStatus;
      }
      if (hr.error) {
        s.errors++;
        const kind = hr.failureKind ?? 'unclassified';
        s.failureKinds.set(kind, (s.failureKinds.get(kind) ?? 0) + 1);
        const stage = hr.terminationStage ?? 'unknown';
        s.terminationStages.set(stage, (s.terminationStages.get(stage) ?? 0) + 1);
      }
      hunterStats.set(key, s);
    }
    const ZERO_OUTPUT_COST_WARN_USD = envNonNegativeNumber('ARGUS_HUNTER_ZERO_OUTPUT_COST_WARN_USD') ?? 1.5;
    for (const [hunter, s] of hunterStats) {
      const issueSuffix = s.issues > 0 ? `, ${s.issues} issues${s.firstIssue ? ` (${s.firstIssue})` : ''}` : '';
      const status = s.errors > 0
        ? chalk.red(`${s.count} findings, ${s.candidates} candidates, ${s.errors} errors`)
        : s.issues > 0
          ? chalk.yellow(`${s.count} findings, ${s.candidates} candidates${issueSuffix}`)
        : chalk.green(`${s.count} findings, ${s.candidates} candidates`);
      log(`  [${hunter}] ${status} ($${s.cost.toFixed(4)})`);
      if (s.errors > 0) {
        const renderCounts = (counts: Map<string, number>): string => [...counts]
          .sort((left, right) => right[1] - left[1] || left[0].localeCompare(right[0]))
          .map(([name, count]) => `${name}=${count}`)
          .join(', ');
        log(chalk.red(`     ⮑ failure categories: ${renderCounts(s.failureKinds)}`));
        log(chalk.red(`     ⮑ termination stages: ${renderCounts(s.terminationStages)}`));
      }
      // Protocol-agnostic burn detector: any hunter that spent above the
      // threshold without producing a single finding OR candidate is almost
      // certainly truncating its output budget (or hitting a prompt issue).
      // Surfacing this in-band lets future runs catch silent token bleeds
      // — the Polygon run had the adversarial hunter burn $4.20 for 0
      // outputs and the symptom was buried in the per-hunter line.
      if (s.count === 0 && s.candidates === 0 && s.cost >= ZERO_OUTPUT_COST_WARN_USD) {
        log(chalk.yellow(
          `  [WARN] ${hunter} spent $${s.cost.toFixed(4)} with zero findings AND zero candidates ` +
          `(threshold: $${ZERO_OUTPUT_COST_WARN_USD}). Likely truncated output, prompt failure, ` +
          `or scope mismatch. Investigate the hunter prompt or lower its effort/maxTurns. ` +
          `Tune threshold via ARGUS_HUNTER_ZERO_OUTPUT_COST_WARN_USD.`
        ));
      }
    }

    const directFindingInputs = coordResult.findings.length - candidateAssessmentInputs.length;
    log(`\n[HUNT] Discovery: ${directFindingInputs} unique direct finding(s) (${coordResult.totalFindingsRaw} raw), ${coordResult.candidates.length} canonical candidate(s) from ${hunterStats.size} hunter(s)`);
    log(`[HUNT] Falsifier intake: ${coordResult.findings.length} total (${directFindingInputs} direct finding(s), ${candidateAssessmentInputs.length} independent candidate assessment(s), ${candidateFalsificationPrep.mergedIntoExistingCandidates.length} candidate contribution(s) merged into direct finding inputs)`);

    // ─── Verification and falsification ──────────────────────────────────
    const postHunt = await executePostHuntPhases({
      auditId,
      repoPath: effectiveRepoPath,
      chain: recon.chain,
      framework: recon.framework,
      files: loadedFiles,
      // In a declared-scope audit, invariant tests are evidence and must obey
      // the same policy as model reads. Passing the full repository inventory
      // here allowed an excluded/undeclared red test to confirm an in-scope
      // finding merely through a filename overlap.
      allRepoFiles: activeRepositoryAccessPolicy.scoped
        ? allRepoFiles.filter((file) => isPolicyReadAllowed(activeRepositoryAccessPolicy, file))
        : allRepoFiles,
      findings: coordResult.findings,
      invariantTargets: bugFindingInvariantTargets,
      protocolMatch,
      surfaceContext,
      immunefiUrl: _options?.immunefiUrl,
      immunefiPolicy: immunefiProgramPolicy,
      callGraph: deterministicCtx.callGraph,
      relationalGraph,
      tracer,
      rootSpanId,
      logger: log,
      poc: _options?.poc,
      scanSiblingPatternCandidates,
      reconInvariants: recon.invariants,
      protocolRuntimeSignals: protocolMatch?.runtimeSignals,
      protocolContextRouting: context.protocolContextRouting,
      allowTargetExecution: boundTargetExecutionEnabled,
      executionContext,
      sandboxHarness: preparedTargetExecution?.harness,
      accessPolicy: activeRepositoryAccessPolicy,
      evidenceFiles,
      sourceReadFailures,
      signal: _options?.signal,
    });
    const {
      enrichedFindings,
      partitions,
      activeConfirmed,
      pocResults,
      invariantProbePlans,
      admittedInvariantProbePlanIds,
      invariantProbeResults,
      invariantProbeExecutionSkippedReason,
      executionProbe,
      materializedProbeSet,
    } = postHunt;
    throwIfAuditCancelled(_options?.signal);

    // ─── Report Generation ───────────────────────────────────────────────
    log(`\n${chalk.bold('[REPORT]')} Generating report...`);

    // Roadmap §2.5: aggregate the audit-scoped attempt ledger into the
    // providerExecution health block consumed by the JSON report, the trace
    // root span, the metrics file, and the markdown coverage section.
    const providerExecution = summarizeAttemptLedger(
      getAttemptLedger(),
      auditRouter.getConfig(),
    );
    const auditTotalCostUsd = providerExecution.knownCostUsd;
    const protocolContextDegraded = protocolMatch?.entry.contextDegraded === true;
    if (providerExecution.refused + providerExecution.failed > 0) {
      log(
        `[REPORT] Provider health: ${providerExecution.calls} calls — ` +
        `${providerExecution.completed} completed, ${providerExecution.refused} refused, ` +
        `${providerExecution.failed} failed (${providerExecution.retried} retried, ` +
        `${providerExecution.fallbackSucceeded} fallback-succeeded)`,
      );
    }

    const scopeReportMetadata = buildScopeReportMetadata(detectedScope, evidenceFiles, activeResolvedScope);
    const protocolContextRouting = context.protocolContextRouting?.mode === 'projected'
      ? context.protocolContextRouting.tracker.coverage()
      : undefined;
    const selectedPrimaryPathSet = new Set(selectedPaths);
    const finalPrimaryPathSet = new Set(loadedFiles.map((file) => file.path));
    const omittedPrimaryFiles = selectedPaths
      .filter((path) => !finalPrimaryPathSet.has(path))
      .map((path) => initialPrimaryMaterializationOmissions.get(path) ?? {
        path,
        reason: 'not-primary-at-report' as const,
      });
    const sourceMaterialization: SourceMaterializationSummary = {
      schemaVersion: 1,
      explicitScope: hasExplicitScope,
      selectedPrimaryFiles: selectedPaths.length,
      materializedPrimaryFiles: selectedPaths.length - omittedPrimaryFiles.length,
      materializedPrimaryBytes: loadedFiles.reduce((bytes, file) =>
        selectedPrimaryPathSet.has(file.path)
          ? bytes + Buffer.byteLength(file.content, 'utf8')
          : bytes,
      0),
      perFileByteLimit: MAX_SOURCE_FILE_BYTES,
      corpusByteLimit: MAX_PRIMARY_CORPUS_BYTES,
      omittedPrimaryFiles,
    };
    const coverage = deriveAuditCoverage({
      providerExecution,
      hunterOutputIssues: coordResult.hunterOutputIssues,
      protocolContextDegraded,
      protocolContextRouting,
      protocolContextRoutingExpected: context.protocolContextRouting?.mode === 'projected',
      protocolContextScope: context.protocolContextScope,
      scopeDiagnostics: activeResolvedScope?.diagnostics,
      repositoryExecutionProbe: executionProbe,
      invariantProbePlans,
      admittedInvariantProbePlanIds,
      invariantProbeResults,
      invariantProbeExecutionSkippedReason,
      slotGraphFailureReason: context.slotGraphFailureReason,
      sourceMaterialization,
      findings: enrichedFindings,
    });

    const markdown = generateMarkdownReport(
      auditId,
      effectiveRepoPath,
      enrichedFindings,
      profile,
      coordResult.totalFindingsRaw,
      coordResult.candidates,
      bugFindingInvariantTargets,
      invariantProbePlans,
      invariantProbeResults,
      materializedProbeSet,
      pocResults,
      {
        evidenceOnly: coordResult.evidenceOnlyCandidates ?? [],
        outOfScope: coordResult.outOfScopeCandidates ?? [],
        needsContext: coordResult.needsContextCandidates ?? [],
        mergedIntoExisting: coordResult.mergedIntoExistingCandidates ?? [],
      },
      {
        execution: providerExecution,
        hunterOutputIssues: coordResult.hunterOutputIssues,
        protocolContextDegraded,
      },
      canonicalClaims,
      coordResult.rawCandidates,
      coverage,
    );

    // Build severity and type breakdowns
    const bySeverity: Record<string, number> = {};
    const byType: Record<string, number> = {};
    for (const f of activeConfirmed) {
      bySeverity[f.severity] = (bySeverity[f.severity] || 0) + 1;
      byType[f.type] = (byType[f.type] || 0) + 1;
    }
    const demotedCount = partitions.excludedArtifact.length + partitions.excludedBreaker.length;

    // End root span
    tracer.endSpan(rootSpanId, {
      target: repoPath,
      chain: profile.chain,
      raw_findings: coordResult.totalFindingsRaw,
      candidates: coordResult.candidates.length,
      deduped_findings: enrichedFindings.length,
      total_findings: activeConfirmed.length,
      findings_survived_total: partitions.survivedTotal.length,
      findings_survived_excluded: partitions.survivedExcluded.length,
      findings_triage: partitions.triage.length,
      findings_needs_context: partitions.needsContext.length,
      findings_needs_poc: partitions.needsPoc.length,
      findings_pre_deployment_regression: partitions.preDeploymentRegression.length,
      findings_gate_rejected: partitions.gateRejected.length,
      findings_failed_validation: 0,
      findings_validator_error: partitions.validatorError.length,
      findings_validator_parse_error: partitions.validatorParseError.length,
      findings_validator_inconclusive: partitions.validatorInconclusive.length,
      findings_unassessed: partitions.unassessed.length + partitions.excludedUnassessed.length,
      findings_disproved: partitions.disproved.length + partitions.excludedDisproved.length,
      deployment_status_deployed: partitions.deploymentDeployed.length,
      deployment_status_local_only: partitions.deploymentLocalOnly.length,
      deployment_status_both: partitions.deploymentBoth.length,
      deployment_status_unknown: partitions.deploymentUnknown.length,
      excluded_artifact_findings: partitions.excludedArtifact.length,
      excluded_breaker_findings: partitions.excludedBreaker.length,
      hunter_output_issues: coordResult.hunterOutputIssues.length,
      total_cost_usd: auditTotalCostUsd,
      hunters_used: [...hunterStats.keys()],
      duration_ms: Date.now() - startTime,
      invariant_probe_plans: invariantProbePlans.length,
      invariant_probe_results: invariantProbeResults.length,
      invariant_probe_artifacts: materializedProbeSet?.artifacts.length ?? 0,
      // Roadmap §2.5 provider-health summary on the trace root span.
      provider_execution: providerExecution,
      coverage_status: coverage.status,
      coverage_gaps: coverage.gaps.length,
      source_materialization_selected: sourceMaterialization.selectedPrimaryFiles,
      source_materialization_materialized: sourceMaterialization.materializedPrimaryFiles,
      source_materialization_omitted: sourceMaterialization.omittedPrimaryFiles.length,
      source_bundle_sha256: sourceBundleIdentity.sha256,
    });

    // ─── Output ──────────────────────────────────────────────────────────
    // Roadmap §Phase 4: recall accounting reads the canonical claim set
    // (computed once after the hunt) so emitted-artifact vs canonical-claim
    // metrics split correctly. Computed before metrics so the v2 summary
    // lands in the metrics file too.
    const discoveryRecall = summarizeDiscoveryRecall(coordResult.candidates, enrichedFindings, canonicalClaims, { rawCandidates: coordResult.rawCandidates });

    // Build metrics
    const metrics = await buildAuditMetrics(
      auditId,
      repoPath,
      tracer,
      coordResult.hunterResults,
      coordResult.totalFindingsRaw,
      coordResult.findings.length, // deduped count from coordinator
      partitions.survivedTotal.length,
      bySeverity,
      byType,
      demotedCount,
      partitions.survivedExcluded.length,
      partitions.excludedArtifact.length,
      partitions.excludedBreaker.length,
      auditTotalCostUsd,
      verdictStore,
      // Historical breaker state is reporting/storage data only. It must not
      // enter an active audit's metrics or decision path.
      undefined,
      providerExecution,
      discoveryRecall.v2,
      coverage,
      sourceBundleIdentity,
    );

    const reportTimestamp = new Date().toISOString();
    const jsonReportBody = {
      audit_id: auditId,
      target: repoPath,
      source_bundle_identity: sourceBundleIdentity,
      timestamp: reportTimestamp,
      // Unified scope resolution metadata (roadmap §1.1): which declaration
      // drove scope, what it resolved to, and per-pattern diagnostics
      // (unmatched / unsafe / ambiguous / non-primary) for the audit trail.
      scope: scopeReportMetadata,
      // [CORR-1] Serialize the protocol match so memory's inferProtocolType reads a real
      // protocol_type instead of falling back to normalizeProtocolId(target) (which made
      // protocol_type === protocol_id for every persisted finding, degenerating the
      // 0.25-weight type signal + all cross-protocol thresholds).
      protocolMatch: protocolMatch
        ? { id: protocolMatch.entry.id, type: protocolMatch.entry.type, confidence: protocolMatch.confidence, contextDegraded: protocolMatch.entry.contextDegraded === true }
        : null,
      // Roadmap §2.5 provider-health aggregation over the attempt ledger.
      providerExecution,
      summary: {
        raw: coordResult.totalFindingsRaw,
        deduped: enrichedFindings.length,
        confirmed: activeConfirmed.length,
        triage: partitions.triage.length,
        needs_context: partitions.needsContext.length,
        needs_poc: partitions.needsPoc.length,
        pre_deployment_regression: partitions.preDeploymentRegression.length,
        gate_rejected: partitions.gateRejected.length,
        failed_validation: 0,
        validator_error: partitions.validatorError.length,
        validator_parse_error: partitions.validatorParseError.length,
        validator_inconclusive: partitions.validatorInconclusive.length,
        // Roadmap §2.4: falsifier never assessed these (provider refusal /
        // failure) — tracked separately from disproved and validator errors.
        unassessed: partitions.unassessed.length + partitions.excludedUnassessed.length,
        disproved: partitions.disproved.length + partitions.excludedDisproved.length,
        survived_total: partitions.survivedTotal.length,
        survived_excluded: partitions.survivedExcluded.length,
        demoted: demotedCount,
        demoted_artifact: partitions.excludedArtifact.length,
        demoted_breaker: partitions.excludedBreaker.length,
        candidates: coordResult.candidates.length,
        // Scoped routing accounting: candidates not delivered by the
        // primary-source boundary, kept VISIBLE — never silently
        // dropped. Zero on whole-repo audits.
        evidence_only_candidates: coordResult.evidenceOnlyCandidates?.length ?? 0,
        out_of_scope_candidates: coordResult.outOfScopeCandidates?.length ?? 0,
        // Roadmap §Phase 4: missing/unsafe cited sources → needs-context
        // lane (visible, never silently dropped).
        needs_context_source_candidates: coordResult.needsContextCandidates?.length ?? 0,
        candidate_assessments_queued: candidateAssessmentInputs.length,
        candidates_merged_into_existing_falsifier_inputs: coordResult.mergedIntoExistingCandidates?.length ?? 0,
        pre_falsification_rejections: candidateFalsificationPrep.preFalsificationRejections.length,
        discovery_concrete_candidates: discoveryRecall.concreteCandidates,
        discovery_harness_ready_candidates: discoveryRecall.harnessReadyCandidates,
        discovery_non_reportable_concrete_candidates: discoveryRecall.nonReportableConcreteCandidates,
        // Roadmap §Phase 4: emitted-artifact vs canonical-claim split.
        discovery_duplicates_collapsed: discoveryRecall.v2.duplicatesCollapsed,
        discovery_unresolved_source_candidates: discoveryRecall.v2.unresolvedSourceCandidates,
        invariant_targets: bugFindingInvariantTargets.length,
        original_invariant_targets: invariantTargets.length,
        lead_queue: leadQueue.length,
        lead_probe_targets: leadInvariantTargets.length,
        invariant_probe_plans: invariantProbePlans.length,
        invariant_probe_executable: admittedInvariantProbePlanIds.length,
        invariant_probe_recipe: invariantProbePlans.filter((plan) => !plan.executable).length,
        invariant_probe_executed: invariantProbeResults.length,
        invariant_probe_artifacts: materializedProbeSet?.artifacts.length ?? 0,
        // Deployment-status counters — orthogonal to falsification status.
        // `deployed` + `both` = immediately submittable; `local-only` =
        // pending the next contract upgrade (F1-class regressions).
        deployment_status_deployed: partitions.deploymentDeployed.length,
        deployment_status_local_only: partitions.deploymentLocalOnly.length,
        deployment_status_both: partitions.deploymentBoth.length,
        deployment_status_unknown: partitions.deploymentUnknown.length,
      },
      discovery_recall: discoveryRecall,
      findings_by_status: {
        confirmed: activeConfirmed.map(f => f.id),
        triage: partitions.triage.map(f => f.id),
        needs_context: partitions.needsContext.map(f => f.id),
        needs_poc: partitions.needsPoc.map(f => f.id),
        pre_deployment_regression: partitions.preDeploymentRegression.map(f => f.id),
        gate_rejected: partitions.gateRejected.map(f => f.id),
        failed_validation: [],
        validator_error: partitions.validatorError.map(f => f.id),
        validator_parse_error: partitions.validatorParseError.map(f => f.id),
        validator_inconclusive: partitions.validatorInconclusive.map(f => f.id),
        unassessed: partitions.unassessed.map(f => f.id),
        disproved: [...partitions.disproved, ...partitions.excludedDisproved].map(f => f.id),
        excluded_needs_context: partitions.excludedNeedsContext.map(f => f.id),
        excluded_needs_poc: partitions.excludedNeedsPoc.map(f => f.id),
        excluded_triage: partitions.excludedTriage.map(f => f.id),
        excluded_confirmed: partitions.excludedConfirmed.map(f => f.id),
        excluded_pre_deployment_regression: partitions.excludedPreDeploymentRegression.map(f => f.id),
        excluded_gate_rejected: partitions.excludedGateRejected.map(f => f.id),
        excluded_failed_validation: [],
        excluded_validator_error: partitions.excludedValidatorError.map(f => f.id),
        excluded_validator_parse_error: partitions.excludedValidatorParseError.map(f => f.id),
        excluded_validator_inconclusive: partitions.excludedValidatorInconclusive.map(f => f.id),
        excluded_unassessed: partitions.excludedUnassessed.map(f => f.id),
        excluded_artifact: partitions.excludedArtifact.map(f => f.id),
        excluded_breaker: partitions.excludedBreaker.map(f => f.id),
      },
      findings_by_deployment_status: {
        deployed: partitions.deploymentDeployed.map(f => f.id),
        local_only: partitions.deploymentLocalOnly.map(f => f.id),
        both: partitions.deploymentBoth.map(f => f.id),
        unknown: partitions.deploymentUnknown.map(f => f.id),
      },
      invariant_targets: bugFindingInvariantTargets,
      lead_queue: leadQueue,
      pre_falsification_rejections: candidateFalsificationPrep.preFalsificationRejections.map((rejection) => ({
        candidate_id: rejection.candidate.id,
        code: rejection.code,
        reason: rejection.reason,
      })),
      lead_probe_targets: leadInvariantTargets,
      invariant_probe_coverage: {
        plans: invariantProbePlans,
        admittedPlanIds: admittedInvariantProbePlanIds,
        results: invariantProbeResults,
        materialized: materializedProbeSet,
      },
      targeted_discovery: {
        tasks: coordResult.targetedDiscoveryTasks.map((task) => ({
          id: task.id,
          source: task.source,
          hunter: task.hunter,
          score: task.score,
          primaryFile: task.primaryFile,
          primaryFunction: task.primaryFunction,
          factIds: task.analysisFacts?.map((fact) => fact.id) ?? [],
        })),
        arithmeticFacts: coordResult.arithmeticBoundaryFacts,
      },
      findings: enrichedFindings,
      candidates: coordResult.candidates,
      // Lists behind the summary counters above: which candidates the
      // primary-only promotion gate withheld, and why (promotionReason).
      evidence_only_candidates: (coordResult.evidenceOnlyCandidates ?? []).map((c) => ({
        id: c.id, file: c.file, hunter: c.hunter, reason: c.promotionReason,
      })),
      out_of_scope_candidates: (coordResult.outOfScopeCandidates ?? []).map((c) => ({
        id: c.id, file: c.file, hunter: c.hunter, reason: c.promotionReason,
      })),
      // Roadmap §Phase 4: candidates whose cited source was missing/unsafe —
      // forced to needs-context, listed here instead of disappearing.
      needs_context_candidates: (coordResult.needsContextCandidates ?? []).map((c) => ({
        id: c.id, file: c.file, hunter: c.hunter, reason: c.promotionReason,
      })),
      candidates_merged_into_existing_falsifier_inputs: (coordResult.mergedIntoExistingCandidates ?? []).map((c) => ({
        id: c.id, file: c.file, hunter: c.hunter, reason: c.promotionReason,
      })),
      // Roadmap §Phase 4 (rework): THE canonical claim set — claimId,
      // fingerprint identity, representative, structured contributions with
      // per-contribution source status, and concrete-vs-semantic merge
      // rationale, so operators can audit every collapse decision.
      canonical_claims: serializeCanonicalClaims(canonicalClaims),
      hunters: coordResult.hunterResults,
      hunter_output_issues: coordResult.hunterOutputIssues,
      poc_results: pocResults,
    };
    const jsonReport = buildAuditReportV3({
      auditId,
      target: repoPath,
      timestamp: reportTimestamp,
      protocolContextMode: _options?.protocolContextMode ?? 'legacy-full',
      scopeResolution: scopeReportMetadata,
      coverage,
      findings: enrichedFindings,
      body: jsonReportBody,
    });
    const outputArtifacts = await writeAuditOutputs({
      auditId,
      outputPath,
      markdown,
      jsonReport,
      metrics,
      tracer,
    });
    const outputBase = outputArtifacts.markdownPath;
    const jsonPath = outputArtifacts.jsonPath;
    const tracePath = outputArtifacts.tracePath;
    const rawProviderOutputPath = outputArtifacts.rawProviderOutputPath;

    const postRunMemory = await runPostRunMemoryIndexing({
      enabled: memoryStorageEnabled,
      auditId,
      target: repoPath,
      candidates: coordResult.candidates,
      findings: enrichedFindings,
      attackMemoryStore,
      storageMemoryStore,
      verdictStore,
      log,
    });

    log(`\n${chalk.bold('═'.repeat(60))}`);
    log(chalk.bold(`AUDIT COMPLETE`));
    log(`Findings: ${activeConfirmed.length} proof-confirmed (${partitions.triage.length} triage, ${partitions.needsPoc.length} need PoC, ${partitions.needsContext.length} need context, ${partitions.preDeploymentRegression.length} pre-deployment regression, ${partitions.gateRejected.length} gate-rejected, ${partitions.validatorError.length} validator error, ${partitions.validatorParseError.length} validator parse error, ${partitions.validatorInconclusive.length} validator inconclusive, ${partitions.unassessed.length + partitions.excludedUnassessed.length} unassessed, ${partitions.disproved.length + partitions.excludedDisproved.length} disproved, ${partitions.survivedExcluded.length} survived-but-excluded)`);
    {
      const deployedButUnreviewed = (partitions.deploymentDeployed.length + partitions.deploymentBoth.length) - partitions.submittableNow.length;
      const suffix = deployedButUnreviewed > 0 ? ` [${deployedButUnreviewed} on deployed code but not submittable after validation/exclusion]` : '';
      log(`Deployment: ${partitions.submittableNow.length} immediately submittable${suffix} (${partitions.deploymentDeployed.length} deployed, ${partitions.deploymentBoth.length} both), ${partitions.deploymentLocalOnly.length} pending deployment (local-only/F1-class), ${partitions.deploymentUnknown.length} unknown`);
    }
    log(`Candidates: ${coordResult.candidates.length}`);
    log(
      `Coverage: ${coverage.status.toUpperCase()} (${coverage.gaps.length} gap class${coverage.gaps.length === 1 ? '' : 'es'}); ` +
      `primary source ${sourceMaterialization.materializedPrimaryFiles}/${sourceMaterialization.selectedPrimaryFiles} materialized ` +
      `(${sourceMaterialization.omittedPrimaryFiles.length} omitted)`,
    );
    log(
      `Cost: $${auditTotalCostUsd.toFixed(4)} known` +
      (providerExecution.unpricedAttempts > 0
        ? ` (${providerExecution.unpricedAttempts} physical attempt(s) returned no price)`
        : ''),
    );
    log(`Duration: ${((Date.now() - startTime) / 1000).toFixed(1)}s`);
    log(`\nReport: ${outputBase}`);
    log(`Trace:  ${tracePath}`);
    log(`Raw provider output: ${rawProviderOutputPath}`);
    log(`JSON:   ${jsonPath}`);
    log(`\nTo add verdicts: argus verdict ${jsonPath}`);
    log(`${chalk.bold('═'.repeat(60))}`);

    // Return structured result for programmatic use (MCP, etc.)
    return {
      auditId,
      scopeResolution: activeResolvedScope,
      findings: enrichedFindings,
      candidates: coordResult.candidates,
      evidenceOnlyCandidates: coordResult.evidenceOnlyCandidates ?? [],
      outOfScopeCandidates: coordResult.outOfScopeCandidates ?? [],
      needsContextCandidates: coordResult.needsContextCandidates ?? [],
      mergedIntoExistingCandidates: coordResult.mergedIntoExistingCandidates ?? [],
      preFalsificationRejections: candidateFalsificationPrep.preFalsificationRejections,
      canonicalClaims,
      rawCandidates: coordResult.rawCandidates ?? [],
      leadQueue,
      targetedDiscoveryTasks: coordResult.targetedDiscoveryTasks,
      arithmeticBoundaryFacts: coordResult.arithmeticBoundaryFacts,
      confirmedFindings: activeConfirmed,
      findingsByStatus: {
        confirmed: activeConfirmed,
        triage: partitions.triage,
        needsContext: partitions.needsContext,
        needsPoc: partitions.needsPoc,
        preDeploymentRegression: partitions.preDeploymentRegression,
        gateRejected: partitions.gateRejected,
        failedValidation: [],
        validatorError: partitions.validatorError,
        validatorParseError: partitions.validatorParseError,
        validatorInconclusive: partitions.validatorInconclusive,
        unassessed: partitions.unassessed,
        disproved: [...partitions.disproved, ...partitions.excludedDisproved],
        excludedConfirmed: partitions.excludedConfirmed,
        excludedTriage: partitions.excludedTriage,
        excludedNeedsPoc: partitions.excludedNeedsPoc,
        excludedNeedsContext: partitions.excludedNeedsContext,
        excludedPreDeploymentRegression: partitions.excludedPreDeploymentRegression,
        excludedGateRejected: partitions.excludedGateRejected,
        excludedFailedValidation: [],
        excludedValidatorError: partitions.excludedValidatorError,
        excludedValidatorParseError: partitions.excludedValidatorParseError,
        excludedValidatorInconclusive: partitions.excludedValidatorInconclusive,
        excludedUnassessed: partitions.excludedUnassessed,
        excludedDisproved: partitions.excludedDisproved,
      },
      findingsByDeploymentStatus: {
        deployed: partitions.deploymentDeployed,
        localOnly: partitions.deploymentLocalOnly,
        both: partitions.deploymentBoth,
        unknown: partitions.deploymentUnknown,
      },
      statusSummary: {
        raw: coordResult.totalFindingsRaw,
        deduped: enrichedFindings.length,
        confirmed: activeConfirmed.length,
        triage: partitions.triage.length,
        needsContext: partitions.needsContext.length,
        needsPoc: partitions.needsPoc.length,
        preDeploymentRegression: partitions.preDeploymentRegression.length,
        gateRejected: partitions.gateRejected.length,
        failedValidation: 0,
        validatorError: partitions.validatorError.length,
        validatorParseError: partitions.validatorParseError.length,
        validatorInconclusive: partitions.validatorInconclusive.length,
        unassessed: partitions.unassessed.length + partitions.excludedUnassessed.length,
        disproved: partitions.disproved.length + partitions.excludedDisproved.length,
        survivedTotal: partitions.survivedTotal.length,
        survivedExcluded: partitions.survivedExcluded.length,
        demoted: demotedCount,
        candidates: coordResult.candidates.length,
        deploymentStatusDeployed: partitions.deploymentDeployed.length,
        deploymentStatusLocalOnly: partitions.deploymentLocalOnly.length,
        deploymentStatusBoth: partitions.deploymentBoth.length,
        deploymentStatusUnknown: partitions.deploymentUnknown.length,
      },
      hunterOutputIssues: coordResult.hunterOutputIssues,
      providerExecution,
      coverage,
      reportPath: outputBase,
      reportMarkdown: markdown,
      totalCostUsd: auditTotalCostUsd,
      durationMs: Date.now() - startTime,
      chain: profile.chain,
      filesAnalyzed: loadedFiles.length,
      postRunWarnings: postRunMemory.warnings,
    };

  } catch (err) {
    // Pipeline failed — end root span with error, flush trace for debugging
    const errorMsg = err instanceof Error ? err.message : String(err);
    // Roadmap §2.4: when the crash IS a typed provider terminal failure
    // (e.g. recon policy refusal), preserve the classification on the root
    // span so the crash summary shows the refusal kind, not just a string.
    const terminalFailure = extractProviderFailure(err);
    tracer.endSpan(rootSpanId, {
      target: repoPath,
      error: errorMsg,
      ...(terminalFailure
        ? {
            provider_failure_kind: terminalFailure.kind,
            provider_failure_provider: terminalFailure.provider,
            provider_failure_model: terminalFailure.model,
          }
        : {}),
      duration_ms: Date.now() - startTime,
    });

    // Best-effort trace flush so partial spans are preserved for debugging.
    // If tracer was already flushed (error in post-flush output section),
    // skip — the trace is already saved at the normal path.
    const attemptChain = providerAttemptChain();
    const failureSuffix = attemptChain
      ? ` [provider chain: ${attemptChain}]`
      : terminalFailure
        ? ` [provider ${terminalFailure.kind}: ${terminalFailure.provider}/${terminalFailure.model}]`
        : '';
    const hasSpans = tracer.getSpanCount() > 0;
    if (hasSpans) {
      const crashTracePath = planAuditCrashTracePath(auditId, outputPath);
      const crashRawProviderOutputPath = planAuditCrashRawProviderOutputPath(auditId, outputPath);
      const crashTraceDir = resolve(dirname(crashTracePath));
      try {
        const rawArtifactCount = tracer.getRawArtifactCount();
        if (!existsSync(crashTraceDir)) {
          await mkdir(crashTraceDir, { recursive: true });
        }
        await tracer.flush(crashTracePath, true, crashRawProviderOutputPath);
        log(`\n[ERROR] Pipeline failed: ${errorMsg}${failureSuffix}`);
        log(`[ERROR] Partial trace saved: ${crashTracePath}`);
        log(rawArtifactCount > 0
          ? `[ERROR] Raw provider output saved separately: ${crashRawProviderOutputPath}`
          : '[ERROR] Raw provider output unavailable: no terminal provider bytes were captured');
      } catch {
        log(`\n[ERROR] Pipeline failed: ${errorMsg}${failureSuffix}`);
        log(`[ERROR] Could not save crash trace`);
      }
    } else {
      log(`\n[ERROR] Pipeline failed: ${errorMsg}${failureSuffix}`);
      log(`[ERROR] Trace already flushed to normal output path`);
    }

    throw err; // re-throw so CLI exit code is non-zero
  } finally {
    // Clear this audit's async-local repository policy on every exit path.
    // Concurrent audits have independent bindings and are unaffected.
    clearRepositoryAccessPolicy();
    // Same lifetime as the access policy: clear only this audit's ledger.
    clearAttemptLedger();
    // Roadmap §3.1: remove the audit-scoped execution context (per-audit
    // HOME/scratch and any tool caches target builds wrote) on every exit
    // path. Best-effort: disposal failure must not mask a pipeline error.
    if (executionContext) await executionContext.dispose().catch(() => {});
    if (preparedTargetExecution) await preparedTargetExecution.dispose().catch(() => {});
  }
}

// ─── Verdict CLI Subcommand ──────────────────────────────────────────────────

export async function verdictCommand(args: string[], storePath?: string): Promise<void> {
  const store = new VerdictStore(storePath);

  if (args[0] === 'stats') {
    const stats = await store.getStats();
    log(`\n${chalk.bold('Argus Verdict Stats')}`);
    log(`Total verdicts: ${stats.total}`);
    log(`FP rate: ${(stats.fp_rate * 100).toFixed(1)}%`);
    log(`Acceptance rate: ${(stats.acceptance_rate * 100).toFixed(1)}%`);
    log(`Total bounty: $${stats.total_bounty_usd.toLocaleString()}`);
    log('');
    log('By status:');
    for (const [status, count] of Object.entries(stats.by_status)) {
      if (count > 0) log(`  ${status}: ${count}`);
    }
    log('');
    log('By type (sorted by FP rate):');
    const sorted = Object.entries(stats.by_type).sort((a, b) => b[1].fp_rate - a[1].fp_rate);
    for (const [type, s] of sorted) {
      log(`  ${type}: ${s.total} total, ${(s.fp_rate * 100).toFixed(0)}% FP`);
    }
    return;
  }

  if (args[0] === 'repair') {
    const result = await store.repair();
    if (!result.repaired) {
      log(`Verdict store is valid (${result.retained} record(s)); no repair needed.`);
      return;
    }
    log(`Verdict store repaired: retained ${result.retained}, discarded ${result.discarded}.`);
    log(`Original quarantined at: ${result.quarantinePath}`);
    return;
  }

  // argus verdict <report.json> --finding <id> --status <status> [--reason <text>]
  const reportPath = args[0];
  if (!reportPath || !existsSync(reportPath)) {
    throw new CliUsageError('Usage: argus verdict <report.json> --finding <id> --status <status> [--reason <text>]');
  }

  let findingId: string | undefined;
  let status: VerdictStatus | undefined;
  let reason: string | undefined;

  for (let i = 1; i < args.length; i++) {
    if (args[i] === '--finding') findingId = args[++i];
    if (args[i] === '--status') status = args[++i] as VerdictStatus;
    if (args[i] === '--reason') reason = args[++i];
  }

  if (!findingId || !status) {
    throw new CliUsageError('Required: --finding <id> --status <status>');
  }
  if (!VERDICT_STATUS_VALUES.includes(status)) {
    throw new CliUsageError(`--status must be one of: ${VERDICT_STATUS_VALUES.join(', ')}`);
  }

  const reportData = JSON.parse(await readFile(reportPath, 'utf-8'));
  const finding = reportData.findings?.find((f: FindingV2) => f.id === findingId);

  if (!finding) {
    throw new CliUsageError(`Finding ${findingId} not found in report`);
  }

  const verdict: Verdict = {
    finding_id: findingId,
    audit_id: reportData.audit_id,
    trace_id: finding.trace_id ?? '',
    status,
    reason,
    timestamp: new Date().toISOString(),
    finding_type: finding.type,
  };

  await store.addVerdict(verdict);
  log(`Verdict recorded: ${findingId} → ${status}`);
}

// ─── Breaker CLI Subcommand ──────────────────────────────────────────────────

export async function breakerCommand(storePath?: string): Promise<void> {
  const store = new VerdictStore(storePath);
  const breaker = new CircuitBreaker();
  await breaker.refresh(store);

  const states = breaker.getAllStates();

  if (states.length === 0) {
    log('No breaker data yet. Run some audits and add verdicts first.');
    return;
  }

  log(`\n${chalk.bold('Circuit Breaker Status')}\n`);
  for (const s of states) {
    const statusColor = s.status === 'demoted' ? chalk.red : s.status === 'active' ? chalk.green : chalk.gray;
    log(`  ${statusColor(s.status.toUpperCase().padEnd(8))} ${s.finding_type}`);
    log(`    Rejections: ${s.consecutive_rejections} consecutive, ${s.total_rejections} total`);
    log(`    Confirmations: ${s.total_confirmations}`);
    log('');
  }
}

// Note: CLI entry point is now in src/cli.ts
// This module exports audit(), verdictCommand(), breakerCommand() for programmatic use
