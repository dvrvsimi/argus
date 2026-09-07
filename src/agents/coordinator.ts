/**
 * Hunter coordination.
 *
 * Architecture:
 *   - Role prompt: loaded byte-for-byte from tuned .md files, then prefixed
 *     centrally with Argus's shared authorized-research context at dispatch
 *   - User prompt: structured audit context + batched source code
 *   - Batching: bounded source batches, files never split
 *
 * Progressive rounds:
 *   Round 1: Fresh sweep, base effort
 *   Round 2: Prior findings+rejections injected, effort escalated
 *   Round 3: Full cumulative context, max effort
 *
 * Sequential BY ROUND, parallel WITHIN a round.
 */

import { readFile } from 'fs/promises';
import { createHash } from 'node:crypto';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

import {
  resolveHunters,
  buildConfig,
  partitionHunters,
  batchFilesSemantically,
  formatBatchCode,
  promptSourceRange,
  splitPromptSourceFile,
  buildRoundConfigs,
  formatPriorRoundContext,
  HUNTER_ROUNDS,
  type HunterConfig,
  type FileContent,
  type PromptSourceFile,
  type RoundConfig,
  type PriorFinding,
  type PriorRejection,
  type PriorCandidate,
} from './hunters.js';
import {
  buildChainHunterRelationalSegment,
  buildDirectOutputSystemPrompt,
  buildHunterPayload,
  buildLegacyTargetedProtocolContextSegment,
  maximumInlineEvidenceCorpusBytes,
  buildMetaHunterSynthesisDirective,
  buildProtocolInvariantsSegment,
  buildSlotGraphCompositionSeedsSegment,
  buildSlotGraphSegment,
  stripLegacyGraphBlocks,
} from './coordinator-prompts.js';
import { buildPathHunterPreamble } from '../context/hunter-preamble.js';
import { type HunterType } from './hunters.js';
import type { CallGraph } from '../context/deterministic.js';
import {
  buildHunterSurfaceIntent,
  inferFileSurfaceFamilies,
  selectFilesForHunter,
} from '../context/surface-context.js';
import {
  buildTargetedDiscoveryTasks,
  formatDiscoveryTaskPrompt,
  type DiscoveryTask,
} from './targeted-discovery.js';
import {
  analyzeArithmeticBoundaryFacts,
  type ArithmeticBoundaryFact,
} from '../static-analysis/arithmetic-boundaries.js';
import {
  agentCallAuto,
  agentCallSystemPrefixBytes,
  previewAgentCallRoutes,
  DEFAULT_EFFORT,
  type AgentCallResult,
  type EffortLevel,
} from '../engine/sdk-client.js';
import { isPolicyRefusalReason, isPolicyRefusalText } from '../providers/refusal.js';
import { extractProviderFailure } from '../providers/outcomes.js';
import { getAttemptLedger } from '../providers/attempt-ledger.js';
import { resolveModelContextBudget, type PromptBudgetPolicy } from '../providers/model-context-limits.js';
import { kimiRoleCeiling } from '../providers/kimi-config.js';
import { envNonNegativeInt, envPositiveInt } from '../utils/env.js';
import { auditEffortDefaults } from '../config/audit-effort.js';
import { getRouter } from '../providers/index.js';
import { CandidateSchema, FindingSchema, type RawCandidate, type RawFinding } from '../engine/tools.js';
import type { Tracer } from '../trace/tracer.js';
import type { AuditContext, FindingV2, SourceProvenance } from '../types/index.js';
import type { SourcePremise, SourcePremiseValidationSummary } from '../verify/source-premises.js';
import { inferReasoningFromRawFinding } from '../reasoning/chains.js';
import { citedGraphNodes } from '../verify/static-checks.js';
import { preserveForTrace } from '../trace/tracer.js';
import { isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';
import {
  matchesHistoricalExploitClass,
  matchNotABugRules,
  pickActiveMatch,
  citesAuthoritativeDocumentation,
} from '../verify/notabug-matcher.js';
import {
  canonicalizeDiscoveryClaims,
  normalizeClaimPath,
  normalizeLineRange,
  type CanonicalDiscoveryClaim,
} from '../phases/canonical-claims.js';
import {
  buildProtocolContextCatalog,
  scopeProtocolContextCatalog,
  scopeProtocolContextCatalogToAvailableHunters,
  scopeProtocolMatchForProvider,
  bindProtocolContextPrompt,
  normalizeProtocolRoutingPath,
  projectProtocolContext,
  ProtocolContextRoutingTracker,
  type ProtocolContextProjection,
  type BudgetBlockedSourceWork,
} from '../context/protocol-context-router.js';
import { PromptBudgetEstimator, type PromptBudgetDecision } from '../context/prompt-budget.js';
import { promptBudgetComponent, promptUsageCalibrationTokens } from '../context/prompt-budget.js';

function formatSettledError(reason: unknown, stackLines = 3): string {
  if (!(reason instanceof Error)) return String(reason);

  const parts = [reason.message];
  const diagnostics = (reason as Error & { diagnostics?: unknown }).diagnostics;
  if (diagnostics && typeof diagnostics === 'object') {
    const record = diagnostics as Record<string, unknown>;
    const providerStatus = typeof record.providerStatus === 'string' ? record.providerStatus : '';
    const progressEvents = typeof record.progressEvents === 'number' ? record.progressEvents : undefined;

    const summary: Record<string, unknown> = {};
    for (const key of ['nativeRepoInspection', 'schemaMode', 'exitCode', 'signal', 'stdoutDigest', 'stderrDigest', 'rawOutputDigest', 'hadPartialOutput']) {
      if (key in record) summary[key] = record[key];
    }
    if (providerStatus) summary.providerStatus = providerStatus;
    if (progressEvents !== undefined) summary.progressEvents = progressEvents;
    if (Object.keys(summary).length > 0) parts.push(`diagnostics=${JSON.stringify(summary)}`);
  }

  if (reason.stack) {
    const stack = reason.stack.split('\n').slice(1, 1 + stackLines).join('\n');
    if (stack) parts.push(stack);
  }
  return parts.join('\n');
}

function protocolProjectionForCall(
  context: AuditContext,
  callName: string,
  phase: 'hunter' | 'meta',
  hunter: HunterType,
  round: number,
  batch: readonly FileContent[],
  checkIds: readonly string[],
  candidates: readonly PriorCandidate[],
  record = true,
): ProtocolContextProjection | undefined {
  const routing = context.protocolContextRouting;
  if (!routing || routing.mode !== 'projected') return undefined;
  const batchPaths = new Set(batch.map((file) => normalizeProtocolRoutingPath(file.path)));
  const graph = context.deterministic?.callGraph as CallGraph | undefined;
  const batchFunctions = (graph?.functions ?? [])
    .filter((fn) => batchPaths.has(normalizeProtocolRoutingPath(fn.file)))
    .map((fn) => fn.name);
  const projection = projectProtocolContext(routing.catalog, {
    phase,
    hunter,
    round,
    batchFiles: batch.map((file) => file.path),
    completeBatchFiles: projectedCompleteSourcePaths(batch),
    batchFunctions,
    surfaces: protocolSurfacesForFiles(context, hunter, batch.map((file) => file.path)),
    checkIds,
    candidates,
  });
  if (record) routing.tracker.recordProjection(callName, projection.manifest);
  return projection;
}

function protocolSurfacesForFiles(
  context: AuditContext,
  hunter: HunterType,
  paths: readonly string[],
): string[] {
  const normalizedPaths = new Set(paths.map(normalizeProtocolRoutingPath));
  const files = context.files.filter((file) =>
    normalizedPaths.has(normalizeProtocolRoutingPath(file.path)),
  );
  if (files.length > 0) {
    return [...new Set(files.flatMap((file) => inferFileSurfaceFamilies(file.path)))];
  }
  return context.hunterSurfaceIntents?.[hunter]?.targetSurfaces ?? [];
}

function projectedSpecificCheckUnitsForHunter(
  context: AuditContext,
  hunter: HunterType,
) {
  const routing = context.protocolContextRouting;
  if (!routing || routing.mode !== 'projected') return [];
  const aliases = hunter === 'chain-hunter' || hunter === 'path-hunter'
    ? new Set(['chain-hunter', 'path-hunter'])
    : new Set([hunter]);
  return routing.catalog.units.filter((unit) =>
    unit.consumer === 'provider' &&
    unit.kind === 'specific-check' &&
    unit.files.length > 0 &&
    (
      unit.hunters.length === 0 ||
      unit.hunters.some((assignedHunter) => aliases.has(assignedHunter))
    ),
  );
}

function projectedSpecificCheckIdsForHunter(
  context: AuditContext,
  hunter: HunterType,
  selectedFiles: readonly FileContent[],
): string[] {
  const selectedPaths = new Set(selectedFiles.map((file) =>
    normalizeProtocolRoutingPath(file.path)
  ));
  return [...new Set(projectedSpecificCheckUnitsForHunter(context, hunter)
    .filter((unit) =>
      unit.hunters.length > 0 || unit.files.some((file) => selectedPaths.has(file))
    )
    .flatMap((unit) => unit.claimIds.length > 0 ? unit.claimIds : [unit.id]))];
}

function projectedSpecificCheckFilesForHunter(
  context: AuditContext,
  hunter: HunterType,
  selectedFiles: readonly FileContent[],
): string[] {
  const selectedPaths = new Set(selectedFiles.map((file) =>
    normalizeProtocolRoutingPath(file.path)
  ));
  return [...new Set(projectedSpecificCheckUnitsForHunter(context, hunter)
    .filter((unit) =>
      unit.hunters.length > 0 || unit.files.some((file) => selectedPaths.has(file))
    )
    .flatMap((unit) => unit.files))];
}

export interface ProjectedHunterBatch {
  files: FileContent[];
  checkIds: string[];
}

/**
 * Give every assigned, file-bound profile check one complete source bundle.
 * Existing semantic batches are expanded when possible; otherwise a dedicated
 * bundle is appended. A missing or individually over-budget bundle is not
 * partially scheduled, so terminal routing coverage records the check as a gap.
 */
export function ensureProjectedSpecificCheckBundles(
  context: AuditContext,
  hunter: HunterType,
  baseBatches: readonly FileContent[][],
  maxChars: number | undefined,
): ProjectedHunterBatch[] {
  if (context.protocolContextRouting?.mode !== 'projected') {
    return baseBatches.map((batch) => ({ files: [...batch], checkIds: [] }));
  }

  const limit = maxChars ?? Number.POSITIVE_INFINITY;
  const sourceByPath = new Map(context.files.map((file) => [
    normalizeProtocolRoutingPath(file.path),
    file,
  ]));
  const batches: ProjectedHunterBatch[] = baseBatches.map((batch) => ({
    files: [...batch],
    checkIds: [],
  }));
  const initiallySelectedPaths = new Set(baseBatches
    .flat()
    .map((file) => normalizeProtocolRoutingPath(file.path)));

  for (const unit of projectedSpecificCheckUnitsForHunter(context, hunter)) {
    if (
      unit.hunters.length === 0 &&
      !unit.files.some((file) => initiallySelectedPaths.has(file))
    ) continue;
    const requiredFiles = unit.files.map((path) => sourceByPath.get(path));
    if (requiredFiles.some((file) => file === undefined)) continue;
    const completeFiles = requiredFiles as FileContent[];
    const requiredChars = completeFiles.reduce((sum, file) => sum + file.chars, 0);
    if (requiredChars > limit) continue;

    let bestIndex = -1;
    let bestOverlap = -1;
    let bestMergedChars = Number.POSITIVE_INFINITY;
    for (let index = 0; index < batches.length; index++) {
      const paths = new Set(batches[index].files.map((file) => normalizeProtocolRoutingPath(file.path)));
      const missing = completeFiles.filter((file) => !paths.has(normalizeProtocolRoutingPath(file.path)));
      const mergedChars = batches[index].files.reduce((sum, file) => sum + file.chars, 0) +
        missing.reduce((sum, file) => sum + file.chars, 0);
      if (mergedChars > limit) continue;
      const overlap = completeFiles.length - missing.length;
      if (
        overlap > bestOverlap ||
        (overlap === bestOverlap && mergedChars < bestMergedChars)
      ) {
        bestIndex = index;
        bestOverlap = overlap;
        bestMergedChars = mergedChars;
      }
    }

    if (bestIndex === -1) {
      batches.push({
        files: [...completeFiles],
        checkIds: unit.claimIds.length > 0 ? [...unit.claimIds] : [unit.id],
      });
      continue;
    }
    const present = new Set(batches[bestIndex].files.map((file) => normalizeProtocolRoutingPath(file.path)));
    for (const file of completeFiles) {
      const normalized = normalizeProtocolRoutingPath(file.path);
      if (present.has(normalized)) continue;
      batches[bestIndex].files.push(file);
      present.add(normalized);
    }
    batches[bestIndex].checkIds = [...new Set([
      ...batches[bestIndex].checkIds,
      ...(unit.claimIds.length > 0 ? unit.claimIds : [unit.id]),
    ])];
  }

  return batches;
}

export interface ProjectedBatchAdmissionPlan {
  batches: ProjectedHunterBatch[];
  omittedCheckIds: string[];
  unsplittableBatches: number;
  blockedWork: BudgetBlockedSourceWork[];
}

export interface ProjectedBatchRecoveryOptions {
  lane?: string;
  /** Audit-owned cache: unchanged blocked work is never scheduled again. */
  blockedDecisions?: Map<string, BudgetBlockedSourceWork['reason']>;
  maxSourceUnits?: number;
}

// Keep only a digest tied to this decision's lifetime, never reusable prompt content.
const projectedPromptInputHashes = new WeakMap<PromptBudgetDecision, string>();

function projectedPromptDecisionHash(decision: PromptBudgetDecision): string {
  return projectedPromptInputHashes.get(decision)
    ?? createHash('sha256').update(JSON.stringify(decision)).digest('hex');
}

export function projectedBatchSourceKey(files: readonly FileContent[]): string {
  return files.map((file) => {
    const range = promptSourceRange(file);
    return `${file.path}:${range.sourceSha256}:${range.startOffset}:${range.endOffset}`;
  }).join('\0');
}

/** Only whole source views can satisfy a complete-file check in this prompt. */
export function projectedCompleteSourcePaths(files: readonly FileContent[]): string[] {
  return [...new Set(files.filter((file) => {
    const range = (file as PromptSourceFile).promptSourceRange;
    return !range || (range.startOffset === 0 && range.endOffset === range.totalSourceChars &&
      file.content.length === range.totalSourceChars);
  }).map((file) => normalizeProtocolRoutingPath(file.path)))];
}

function blockedBudgetWork(
  files: readonly FileContent[],
  decision: PromptBudgetDecision,
  lane: string,
  reason: BudgetBlockedSourceWork['reason'],
): BudgetBlockedSourceWork[] {
  const decisionSha256 = projectedPromptDecisionHash(decision);
  return files.map((file) => {
    const range = promptSourceRange(file);
    const identity = `${lane}:${file.path}:${range.sourceSha256}:${range.startOffset}:${range.endOffset}`;
    return {
      taskId: `source-${createHash('sha256').update(identity).digest('hex')}`,
      lane, file: normalizeProtocolRoutingPath(file.path), sourceSha256: range.sourceSha256,
      startLine: range.startLine, endLine: range.endLine,
      startOffset: range.startOffset, endOffset: range.endOffset, totalSourceChars: range.totalSourceChars,
      reason, decisionSha256, estimatedTokens: decision.estimatedTokens,
      admissionTargetTokens: decision.admissionTargetTokens,
    };
  });
}

function completeCheckBudgetLane(lane: string, checkIds: readonly string[]): string {
  return `${lane}-checks-${createHash('sha256').update([...checkIds].sort().join('\0')).digest('hex').slice(0, 16)}`;
}

function targetedSourceLane(task: DiscoveryTask): string {
  return `targeted-${task.hunter}-${createHash('sha256').update(task.id).digest('hex').slice(0, 16)}`;
}

function splitFilesNearHalf(files: readonly FileContent[]): [FileContent[], FileContent[]] {
  const target = files.reduce((sum, file) => sum + file.chars, 0) / 2;
  const left: FileContent[] = [];
  const right: FileContent[] = [];
  let leftChars = 0;
  for (const file of files) {
    if (left.length === 0 || leftChars < target) {
      left.push(file);
      leftChars += file.chars;
    } else {
      right.push(file);
    }
  }
  if (right.length === 0 && left.length > 1) right.unshift(left.pop()!);
  return [left, right];
}

function specificCheckFilesForIds(
  context: AuditContext,
  checkIds: readonly string[],
): Map<string, FileContent[]> {
  const catalog = context.protocolContextRouting?.catalog;
  if (!catalog || checkIds.length === 0) return new Map();
  const sourceByPath = new Map(context.files.map((file) => [
    normalizeProtocolRoutingPath(file.path),
    file,
  ]));
  const result = new Map<string, FileContent[]>();
  for (const checkId of checkIds) {
    const unit = catalog.units.find((candidate) =>
      candidate.kind === 'specific-check' &&
      (candidate.id === checkId || candidate.claimIds.includes(checkId))
    );
    if (!unit) continue;
    const files = unit.files
      .map((path) => sourceByPath.get(path))
      .filter((file): file is FileContent => file !== undefined);
    if (files.length === unit.files.length) result.set(checkId, files);
  }
  return result;
}

/**
 * Refine heuristic source batches using the exact prompt assembled for the
 * current round. Specific-check bundles stay intact whenever they fit; a
 * bundle that cannot fit is deliberately de-selected so terminal routing
 * coverage reports it instead of silently sending a partial check.
 */
export function fitProjectedBatchesToPromptBudget(
  context: AuditContext,
  initialBatches: readonly ProjectedHunterBatch[],
  decide: (batch: ProjectedHunterBatch, batchIndex: number) => PromptBudgetDecision | undefined,
  options: ProjectedBatchRecoveryOptions = {},
): ProjectedBatchAdmissionPlan {
  if (context.protocolContextRouting?.mode !== 'projected') {
    return { batches: [...initialBatches], omittedCheckIds: [], unsplittableBatches: 0, blockedWork: [] };
  }

  const queue = initialBatches.map((batch) => ({
    files: [...batch.files],
    checkIds: [...batch.checkIds],
  }));
  const admitted: ProjectedHunterBatch[] = [];
  const omittedCheckIds = new Set<string>();
  let unsplittableBatches = 0;
  const blockedWork: BudgetBlockedSourceWork[] = [];
  const splitCounts = new Map<string, number>();
  const maxUnits = Number.isFinite(options.maxSourceUnits ?? 256)
    ? Math.max(1, Math.min(256, Math.floor(options.maxSourceUnits ?? 256))) : 256;
  const initialRanges = new Set<string>();
  for (const file of initialBatches.flatMap((batch) => batch.files)) {
    const key = projectedBatchSourceKey([file]);
    if (initialRanges.has(key)) continue;
    initialRanges.add(key);
    const origin = `${file.path}:${promptSourceRange(file).sourceSha256}`;
    splitCounts.set(origin, (splitCounts.get(origin) ?? 0) + 1);
  }
  const lane = options.lane ?? 'projected-source';
  const block = (batch: ProjectedHunterBatch, decision: PromptBudgetDecision, reason: BudgetBlockedSourceWork['reason']) => {
    context.protocolContextRouting?.tracker.recordBudgetDecision(decision);
    const work = blockedBudgetWork(batch.files, decision,
      reason === 'specific-check-bundle-too-large' ? completeCheckBudgetLane(lane, batch.checkIds) : lane, reason);
    blockedWork.push(...work);
    for (const item of work) context.protocolContextRouting?.tracker.recordBudgetBlockedWork(item);
    return work;
  };

  while (queue.length > 0) {
    const batch = queue.shift()!;
    const decision = decide(batch, admitted.length + queue.length);
    if (!decision || decision.admitted) {
      admitted.push(batch);
      continue;
    }

    if (batch.checkIds.length > 0) {
      const checkFiles = specificCheckFilesForIds(context, batch.checkIds);
      const requiredPaths = new Set(
        [...checkFiles.values()].flat().map((file) => normalizeProtocolRoutingPath(file.path)),
      );
      const required = batch.files.filter((file) =>
        requiredPaths.has(normalizeProtocolRoutingPath(file.path))
      );
      const optional = batch.files.filter((file) =>
        !requiredPaths.has(normalizeProtocolRoutingPath(file.path))
      );

      if (required.length > 0 && optional.length > 0) {
        queue.unshift(
          { files: required, checkIds: [...batch.checkIds] },
          { files: optional, checkIds: [] },
        );
        continue;
      }

      const groups = new Map<string, ProjectedHunterBatch>();
      for (const [checkId, files] of checkFiles) {
        const signature = files.map((file) => normalizeProtocolRoutingPath(file.path)).sort().join('\0');
        const existing = groups.get(signature);
        if (existing) existing.checkIds.push(checkId);
        else groups.set(signature, { files: [...files], checkIds: [checkId] });
      }
      if (groups.size > 1) {
        queue.unshift(...groups.values());
        continue;
      }

      for (const checkId of batch.checkIds) omittedCheckIds.add(checkId);
      block(batch, decision, 'specific-check-bundle-too-large');
      queue.unshift({ files: batch.files, checkIds: [] });
      continue;
    }

    if (batch.files.length <= 1) {
      const file = batch.files[0];
      const decisionHash = projectedPromptDecisionHash(decision);
      const blockedKey = `${lane}:${projectedBatchSourceKey(batch.files)}:${decisionHash}`;
      const cachedReason = options.blockedDecisions?.get(blockedKey);
      const identity = file ? promptSourceRange(file) : undefined;
      const originKey = file ? `${file.path}:${identity!.sourceSha256}` : '';
      const fixed = cachedReason || !file ? undefined : decide({
        files: [{ ...file, content: '', chars: 0 }], checkIds: [],
      }, admitted.length + queue.length);
      const functions = (context.deterministic?.callGraph as CallGraph | undefined)?.functions
        .filter((fn) => file && normalizeProtocolRoutingPath(fn.file) === normalizeProtocolRoutingPath(file.path)) ?? [];
      const parts = !cachedReason && file && fixed?.admitted !== false && (splitCounts.get(originKey) ?? 1) < maxUnits
        ? splitPromptSourceFile(file, functions) : undefined;
      if (parts) {
        splitCounts.set(originKey, (splitCounts.get(originKey) ?? 1) + 1);
        queue.unshift(...parts.map((part) => ({ files: [part], checkIds: [] })));
      } else {
        const reason = cachedReason ?? (fixed?.admitted === false ? 'mandatory-context-too-large' : 'source-unit-too-large');
        options.blockedDecisions?.set(blockedKey, reason);
        block(batch, decision, reason);
        unsplittableBatches++;
      }
      continue;
    }
    const [left, right] = splitFilesNearHalf(batch.files);
    queue.unshift(
      { files: left, checkIds: [] },
      { files: right, checkIds: [] },
    );
  }

  return {
    batches: admitted,
    omittedCheckIds: [...omittedCheckIds].sort(),
    unsplittableBatches,
    blockedWork,
  };
}

export function projectedSourceBatchCharacterLimit(
  context: AuditContext,
  hunter: HunterType,
  phase: 'hunter' | 'meta',
  selectedFiles: readonly FileContent[],
  surfaces: readonly string[],
  model?: string,
): number | undefined {
  const routing = context.protocolContextRouting;
  if (!routing) return undefined;
  const selectedPaths = new Set(selectedFiles.map((file) => normalizeProtocolRoutingPath(file.path)));
  const graph = context.deterministic?.callGraph as CallGraph | undefined;
  const batchFunctions = (graph?.functions ?? [])
    .filter((fn) => selectedPaths.has(normalizeProtocolRoutingPath(fn.file)))
    .map((fn) => fn.name);
  const projection = projectProtocolContext(routing.catalog, {
    phase,
    hunter,
    round: 0,
    batchFiles: [...new Set([
      ...selectedFiles.map((file) => file.path),
      ...projectedSpecificCheckFilesForHunter(context, hunter, selectedFiles),
    ])],
    batchFunctions,
    surfaces,
    checkIds: projectedSpecificCheckIdsForHunter(context, hunter, selectedFiles),
  });
  const projectedProfileBytes = projection.manifest.stableBytes + projection.manifest.variableBytes;
  const inlineEvidenceBytes = maximumInlineEvidenceCorpusBytes(context);
  // Reserve for the lane's actual maximum projection plus system/schema,
  // deterministic context, and variable round state. Per-call admission is
  // still authoritative; the 25K floor covers candidate/prior-state tails.
  const reservedTokens = Math.min(
    65_000,
    Math.max(25_000, 12_000 + Math.ceil((projectedProfileBytes + inlineEvidenceBytes) / 3)),
  );
  const policy = model ? projectedHunterBudgetPolicy(context, {
    model, role: phase === 'meta' ? 'meta_hunter' : 'hunter',
    callName: phase === 'meta' ? `hunter_${hunter}_meta_budget` : `hunter_${hunter}_budget`,
  }) : undefined;
  return routing.budgetEstimator.sourceBatchCharacterLimit(reservedTokens, policy);
}

interface HunterBudgetRoute {
  model: string;
  role: 'hunter' | 'meta_hunter';
  callName: string;
}

/** Budget for the most constrained route the existing runner may select. */
export function projectedHunterBudgetPolicy(context: AuditContext, route: HunterBudgetRoute): Readonly<PromptBudgetPolicy> {
  const routes = previewAgentCallRoutes({
    model: route.model, providerRole: route.role, callName: route.callName,
    prompt: '', systemPrompt: '', cwd: context.repoPath,
    outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
  });
  const policies = (routes.length ? routes : [{ provider: 'unknown', model: route.model, contextCapacityTrusted: false }])
    .map(({ provider, model, contextCapacityTrusted }) => {
      if (!contextCapacityTrusted) {
        // A model name alone cannot bind a custom endpoint, managed SDK
        // model override, or subscription-specific context entitlement.
        const conservative = resolveModelContextBudget({ provider: 'unverified-runtime', model });
        return Object.freeze({ ...conservative, provider, provenance: Object.freeze({
          ...conservative.provenance,
          note: 'Effective runtime model/context capacity is unverified; expanded vendor-model admission is disabled.',
        }) });
      }
      return resolveModelContextBudget({
        provider, model,
        ...(provider === 'kimi' ? { outputReserveTokens: kimiRoleCeiling(route.callName) } : {}),
      });
    });
  return policies.sort((a, b) => a.admissionTargetTokens - b.admissionTargetTokens
    || a.logicalCeilingTokens - b.logicalCeilingTokens
    || a.provider.localeCompare(b.provider) || a.model.localeCompare(b.model))[0];
}

export function hunterPromptBudgetDecision(
  context: AuditContext,
  systemPrompt: string,
  payload: { cacheablePrefix: string; variableTail: string; prompt: string },
  route?: HunterBudgetRoute,
): PromptBudgetDecision | undefined {
  const estimator = context.protocolContextRouting?.budgetEstimator;
  if (!estimator) return undefined;
  const decision = estimator.decision([
    { name: 'engine_system_prefix', contentClass: 'prose-xml', bytes: context.protocolContextRouting?.systemPrefixBytes ?? 0 },
    promptBudgetComponent('system_prompt', 'prose-xml', systemPrompt),
    promptBudgetComponent('output_schema', 'json-schema', JSON.stringify(DIRECT_HUNTER_OUTPUT_SCHEMA)),
    promptBudgetComponent('cacheable_prefix', 'unknown', payload.cacheablePrefix),
    promptBudgetComponent('variable_tail', 'prose-xml', payload.variableTail),
  ], route ? projectedHunterBudgetPolicy(context, route) : undefined);
  projectedPromptInputHashes.set(decision, createHash('sha256').update(JSON.stringify({
    systemPrompt,
    cacheablePrefix: payload.cacheablePrefix,
    variableTail: payload.variableTail,
    fallbackPrompt: payload.variableTail ? undefined : payload.prompt,
    outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
    // Includes policy, calibration and the cached engine prefix byte count.
    // Incidental call names do not change input identity or inhibit dedupe.
    decision,
  })).digest('hex'));
  return decision;
}

export class ProjectedSourceBudgetError extends Error {
  readonly code = 'context-budget-exceeded';
  constructor(readonly promptBudgetDecision: PromptBudgetDecision) {
    super(`protocol-context prompt budget exceeded: estimated ${promptBudgetDecision.estimatedTokens} tokens exceeds ${promptBudgetDecision.admissionTargetTokens}`);
  }
}

function assertPromptBudgetAdmission(decision: PromptBudgetDecision | undefined, context?: AuditContext, files: readonly FileContent[] = [], lane = 'projected-source'): void {
  if (!decision || decision.admitted) return;
  context?.protocolContextRouting?.tracker.recordBudgetDecision(decision);
  for (const work of blockedBudgetWork(files, decision, lane, 'source-unit-too-large')) {
    context?.protocolContextRouting?.tracker.recordBudgetBlockedWork(work);
  }
  throw new ProjectedSourceBudgetError(decision);
}

/**
 * A valid empty response or accepted structured salvage consumed this source.
 * Local accounting is a separate coverage obligation: a bookkeeping error
 * must not discard parsed artifacts or rewrite the physical provider outcome.
 */
export function recordProjectedSourceDelivery(context: AuditContext, files: readonly FileContent[], lane: string, status: string, records: number, checkIds: readonly string[] = []): void {
  if (status !== 'ok' && !(records > 0 && ['partial-invalid', 'provider-failure', 'content-filter'].includes(status))) return;
  if (checkIds.length) recordProjectedSourceDelivery(context, files, completeCheckBudgetLane(lane, checkIds), status, records);
  const tracker = context.protocolContextRouting?.tracker;
  if (!tracker) return;
  for (const file of files) {
    try {
      const range = promptSourceRange(file);
      const identity = `${lane}:${file.path}:${range.sourceSha256}:${range.startOffset}:${range.endOffset}`;
      tracker.recordBudgetWorkDelivered({
        taskId: `source-${createHash('sha256').update(identity).digest('hex')}`,
        lane, file: normalizeProtocolRoutingPath(file.path), sourceSha256: range.sourceSha256,
        startLine: range.startLine, endLine: range.endLine,
        startOffset: range.startOffset, endOffset: range.endOffset, totalSourceChars: range.totalSourceChars,
      });
    } catch {
      // Never attach raw exceptions: provider diagnostics or paths may carry
      // sensitive data. This bounded, sticky fault prevents clean reporting.
      tracker.recordAccountingFailure({ code: 'invalid-metadata', resource: 'delivered-source-intervals' });
    }
  }
}

function calibrateHunterPromptBudget(
  context: AuditContext,
  callName: string,
  lane: string,
  decision: PromptBudgetDecision | undefined,
): void {
  const estimator = context.protocolContextRouting?.budgetEstimator;
  if (!estimator || !decision) return;
  const record = getAttemptLedger()?.getAll().filter((entry) => entry.callName === callName).at(-1);
  const observed = record?.outcome.attempts
    .flatMap((attempt) => (attempt.requests ?? []).map((request) => ({ attempt, request })))
    .find(({ request }) => request.visibility === 'direct' && (request.usage?.input_tokens ?? 0) > 0);
  if (!observed?.request.usage) return;
  const usage = observed.request.usage;
  const calibrationTokens = promptUsageCalibrationTokens(usage);
  estimator.queueCalibration(callName, {
    provider: observed.attempt.provider,
    model: observed.attempt.model,
    lane,
    components: decision.components,
    estimatedTokens: decision.estimatedTokens,
    ...calibrationTokens,
    basisCharsPerToken: decision.effectiveCharsPerToken,
  });
}

function ledgerIdentityForCall(callName: string): Pick<SingleRunResult, 'callId' | 'promptManifestId'> {
  const record = getAttemptLedger()?.getAll().filter((entry) => entry.callName === callName).at(-1);
  return {
    callId: record?.callId,
    promptManifestId: record?.promptManifest?.id,
  };
}

export function pushPolicyRefusalHunterResult(
  results: HunterRunResult[],
  issues: HunterOutputIssue[],
  params: { hunter: string; round: number; batch: number; reason?: unknown; callName?: string },
): void {
  // Roadmap §2.4: a refused hunter lane must preserve provider/model/
  // duration/attempt metadata — never an anonymous zero-cost placeholder.
  // The thrown error carries the typed ProviderFailure (part 2a); duration,
  // attempt count, and cost come from the audit attempt ledger (keyed by
  // callName).
  const failure = extractProviderFailure(params.reason);
  const ledgerRecord = params.callName
    ? getAttemptLedger()?.getAll().filter((r) => r.callName === params.callName).at(-1)
    : undefined;
  const provider = failure?.provider ?? ledgerRecord?.outcome.attempts.at(-1)?.provider;
  const model = failure?.model ?? ledgerRecord?.outcome.attempts.at(-1)?.model ?? 'unknown';
  const durationMs = ledgerRecord?.durationMs ?? 0;
  const attemptCount = ledgerRecord?.outcome.attempts.length ?? 0;
  const costUsd = ledgerRecord?.outcome.attempts.reduce(
    (sum, attempt) => sum + (attempt.costUsd ?? 0),
    0,
  ) ?? 0;
  const detail =
    `provider refused this defensive-review prompt; no hunter output was produced` +
    ` (provider=${provider ?? 'unknown'}, model=${model}, attempts=${attemptCount}, durationMs=${durationMs})`;

  results.push({
    hunter: params.hunter,
    round: params.round,
    batch: params.batch,
    model,
    findingsCount: 0,
    candidatesCount: 0,
    rejectionsCount: 0,
    costUsd,
    durationMs,
    effort: 'unknown',
    outputStatus: 'policy-refusal',
    provider,
    failureKind: failure?.kind ?? 'policy_refusal',
    attemptCount,
    callName: params.callName,
    callId: ledgerRecord?.callId,
    promptManifestId: ledgerRecord?.promptManifest?.id,
    terminationStage: failure?.terminationStage,
  });
  issues.push({
    hunter: params.hunter,
    round: params.round,
    batch: params.batch,
    model,
    outputStatus: 'policy-refusal',
    invalidCandidates: 0,
    normalizationWarnings: [detail],
    rawOutputChars: 0,
    provider,
    failureKind: failure?.kind ?? 'policy_refusal',
    attemptCount,
    callName: params.callName,
    callId: ledgerRecord?.callId,
    promptManifestId: ledgerRecord?.promptManifest?.id,
    terminationStage: failure?.terminationStage,
  });
}

/**
 * Roadmap §2.4: a NON-refusal hunter failure (transport, rate limit,
 * provider internal, …) must keep the same metadata discipline as the
 * refusal path — provider/model/failureKind/duration/attempts from the typed
 * failure + attempt ledger — and must record a HunterOutputIssue so the lane
 * shows up in the Coverage & Provider Health report section instead of
 * vanishing into a bare `error:` string.
 */
export function pushFailedHunterResult(
  results: HunterRunResult[],
  issues: HunterOutputIssue[],
  params: { hunter: string; round: number; batch: number; reason?: unknown; callName?: string; error: string },
): void {
  // Admission was blocked locally and already recorded as source-work coverage.
  // No physical provider request happened, so do not fabricate provider health.
  if (params.reason instanceof ProjectedSourceBudgetError) return;
  const failure = extractProviderFailure(params.reason);
  const ledgerRecord = params.callName
    ? getAttemptLedger()?.getAll().filter((r) => r.callName === params.callName).at(-1)
    : undefined;
  const provider = failure?.provider ?? ledgerRecord?.outcome.attempts.at(-1)?.provider;
  const model = failure?.model ?? ledgerRecord?.outcome.attempts.at(-1)?.model ?? 'unknown';
  const durationMs = ledgerRecord?.durationMs ?? 0;
  const attemptCount = ledgerRecord?.outcome.attempts.length ?? 0;
  const costUsd = ledgerRecord?.outcome.attempts.reduce(
    (sum, attempt) => sum + (attempt.costUsd ?? 0),
    0,
  ) ?? 0;
  const failureKind = failure?.kind;
  const outputStatus: HunterOutputStatus = failureKind === 'content_filter'
    ? 'content-filter'
    : 'provider-failure';
  const detail =
    `${failureKind === 'content_filter' ? 'provider platform filtered this lane' : 'provider call failed'}; no hunter output was produced` +
    ` (provider=${provider ?? 'unknown'}, model=${model}, kind=${failureKind ?? 'unknown'}, attempts=${attemptCount}, durationMs=${durationMs})`;

  results.push({
    hunter: params.hunter,
    round: params.round,
    batch: params.batch,
    model,
    findingsCount: 0,
    candidatesCount: 0,
    rejectionsCount: 0,
    costUsd,
    durationMs,
    effort: 'unknown',
    outputStatus,
    error: params.error,
    provider,
    failureKind,
    attemptCount,
    callName: params.callName,
    callId: ledgerRecord?.callId,
    promptManifestId: ledgerRecord?.promptManifest?.id,
    terminationStage: failure?.terminationStage,
  });
  issues.push({
    hunter: params.hunter,
    round: params.round,
    batch: params.batch,
    model,
    outputStatus,
    invalidCandidates: 0,
    normalizationWarnings: [detail],
    rawOutputChars: 0,
    provider,
    failureKind,
    attemptCount,
  });
}

export {
  RELATIONAL_UNAVAILABLE_DIRECTIVE,
  buildChainHunterRelationalSegment,
  buildHunterPayload,
  buildSlotGraphCompositionSeedsSegment,
  buildSlotGraphSegment,
  formatApprovalDrain,
  formatCompositeChains,
  formatCallbackValueComposite,
  formatDeploymentFrontier,
  formatGuardAsymmetry,
  formatLiabilityOmission,
  formatOracleSettlement,
  formatSignatureReplay,
  formatStateMachineTransitions,
  formatValueMovementGuard,
  selectRelevantEvidenceFiles,
  stripLegacyGraphBlocks,
} from './coordinator-prompts.js';

/**
 * Emit chain-hunter citation telemetry: how many of the graph nodes we
 * injected into the chain-hunter's slice actually got cited back in its
 * findings. Log shape:
 *
 *   [CHAIN-HUNTER] cited X of Y graph nodes in N findings (Z findings cited none)
 *
 * Where X = unique cited node ids, Y = injected node ids, N = findings
 * total, Z = findings that cited zero nodes. Called from both the meta
 * dispatch and the single-call dispatch paths.
 */
function logChainHunterCitations(
  context: AuditContext,
  hunterType: string,
  findings: FindingV2[],
): void {
  if (hunterType !== 'chain-hunter' && hunterType !== 'path-hunter') return;
  const slice = context.relationalContextByHunter?.[hunterType];
  const includedNodes = slice?.includedNodes ?? [];
  const Y = includedNodes.length;
  const N = findings.length;
  // Citation telemetry only makes sense when findings exist. "0 of N cited
  // across 0 findings" is trivially correct and reads as a graph-injection
  // failure to humans skimming the log.
  if (N === 0) return;
  const includedSet = new Set<string>(includedNodes);
  const { uniqueCitedIds, perFindingCounts } = citedGraphNodes(findings, includedSet);
  const X = uniqueCitedIds.size;
  const Z = perFindingCounts.filter((c) => c === 0).length;
  console.error(`[CHAIN-HUNTER] cited ${X} of ${Y} graph nodes in ${N} findings (${Z} findings cited none)`);
}

// ─── Types ───────────────────────────────────────────────────────────────────

export interface CoordinatorResult {
  findings: FindingV2[];
  /**
   * Roadmap §Phase 4 (rework): RAW emitted candidates — the coordinator
   * deliberately does NOT reduce these to deduplicated representatives.
   * The single canonicalization boundary lives in the orchestrator, AFTER
   * invariant enrichment (sink/invariantTarget fields stable) and with the
   * audit's source context; the orchestrator replaces this field with the
   * canonical claim representatives and preserves the raw set on
   * `rawCandidates`.
   */
  candidates: CandidateV2[];
  /**
   * Raw emitted candidate artifacts, preserved by the orchestrator before it
   * replaces `candidates` with canonical claim representatives. Recall
   * accounting (duplicatesCollapsed, candidateArtifactFamilies) reads this.
   */
  rawCandidates?: CandidateV2[];
  /**
   * THE canonical claim set for this audit (complete contributing records,
   * per-contribution source status, merge rationale). Populated by the
   * orchestrator at the single canonicalization boundary.
   */
  canonicalClaims?: CanonicalDiscoveryClaim[];
  /**
   * Scoped-audit promotion outcome (roadmap §1.3): promotable candidates
   * whose cited file resolves to the EVIDENCE corpus. Visible, never
   * promoted — evidence can support a primary claim but cannot originate
   * a reportable primary finding. Populated by the orchestrator after
   * candidate promotion; undefined for whole-repo audits.
   */
  evidenceOnlyCandidates?: CandidateV2[];
  /**
   * Scoped-audit promotion outcome: promotable candidates citing files
   * outside the declared scope (undeclared/excluded). Visible as scope
   * risk, never promoted.
   */
  outOfScopeCandidates?: CandidateV2[];
  /**
   * Promotion outcome (roadmap §Phase 4): promotable candidates whose cited
   * source is missing (never loaded) or unsafe (containment-failing path).
   * Forced to needs-context, kept visible — never silently dropped.
   * Populated by the orchestrator after candidate promotion.
   */
  needsContextCandidates?: CandidateV2[];
  /** Canonical candidates whose evidence was merged into an equivalent direct finding before falsification. */
  mergedIntoExistingCandidates?: CandidateV2[];
  /** Deterministic micro-tasks, including their structured analysis facts. */
  targetedDiscoveryTasks: DiscoveryTask[];
  /** Full structured arithmetic fact set, including guarded/non-actionable facts. */
  arithmeticBoundaryFacts: ArithmeticBoundaryFact[];
  /** Pre-dedup count (sum across all rounds). */
  totalFindingsRaw: number;
  hunterResults: HunterRunResult[];
  hunterOutputIssues: HunterOutputIssue[];
  totalCostUsd: number;
}

export interface CoordinatorOptions {
  effortProfile?: 'fast' | 'balanced' | 'thorough';
  /** Audit-scoped comparison control; projected remains opt-in pending recall parity. */
  protocolContextMode?: 'projected' | 'legacy-full';
}

export interface HunterRunResult {
  hunter: string;
  round: number;
  batch: number;
  model: string;
  findingsCount: number;
  candidatesCount: number;
  rejectionsCount: number;
  costUsd: number;
  durationMs: number;
  effort: string;
  outputStatus?: HunterOutputStatus;
  invalidCandidates?: number;
  normalizationWarnings?: string[];
  rawOutputChars?: number;
  error?: string;
  /** Roadmap §2.4 refusal accounting: set on provider-refusal/failure lanes. */
  provider?: string;
  failureKind?: string;
  attemptCount?: number;
  /** Exact logical call identity; required for runner-produced rows. */
  callName?: string;
  callId?: string;
  promptManifestId?: string;
  taskId?: string;
  terminationStage?: 'before_output' | 'after_partial_output' | 'terminal_validation' | 'unknown';
}

type HunterOutputStatus = 'ok' | 'partial-invalid' | 'parse-failed' | 'truncated' | 'policy-refusal' | 'content-filter' | 'empty-suspicious' | 'provider-failure';

export interface CandidateV2 {
  id: string;
  type: string;
  status: RawCandidate['status'];
  severityGuess?: RawCandidate['severityGuess'];
  file: string;
  function?: string;
  lines?: [number, number];
  hypothesis: string;
  evidence: string;
  nextProbe: string;
  blocker?: string;
  rootCause?: string;
  invariant?: string;
  invariantTargetId?: string;
  invariantTarget?: string;
  invariantScore?: number;
  lifecycleStage?: string;
  nextAction?: string;
  promotionReason?: string;
  sourcePremises?: SourcePremise[];
  sourcePremiseValidation?: SourcePremiseValidationSummary;
  actor?: string;
  controlledVariables?: string[];
  impactAsset?: string;
  falsificationCondition?: string;
  probeType?: RawCandidate['probeType'];
  runtimeDependency?: string;
  severityRationale?: string;
  duplicateRisk?: string;
  hunter: string;
  round: number;
  batch: number;
  /**
   * Set when a deterministic match against the protocol profile's
   * `historicalExploitClasses` succeeds. The annotation follows the
   * candidate into falsification, where reportability is reduced into the
   * AUDIT-REDISCOVERY bucket. Caller-set in postprocessCandidates after hunter
   * output is parsed — independent of the hunter's own status verdict
   * (a hunter can mark a candidate `unproven` while still re-discovering
   * a published audit finding; we don't want to trust the hunter to
   * always self-falsify).
   */
  auditRediscoveryMatch?: {
    matchedClass: string;
    phraseHits: number;
    overlapCount: number;
    overlapRatio: number;
  };
  /**
   * Set when a typed `notABugRule` from the protocol profile matches the
   * candidate AND the rule cites authoritative documentation (protocol
   * docs, audit README, Immunefi exclusion, GHSA/CVE). Symmetric to the
   * falsifier's typed not-a-bug disposition path. It is evidence for the
   * falsifier, not a hunter-stage assessment gate.
   */
  notABugRuleMatch?: {
    ruleId: string;
    killReason: string;
    score: number;
    confidence: string;
  };
  /**
   * Source provenance of the cited file (roadmap §1.3), resolved at
   * promotion time against the repository access policy. Optional for
   * backward compatibility: candidates constructed outside a scoped audit
   * (tests, whole-repo runs) carry none.
   */
  provenance?: SourceProvenance;
}

export interface HunterOutputIssue {
  hunter: string;
  round: number;
  batch: number;
  model: string;
  outputStatus: HunterOutputStatus;
  invalidCandidates: number;
  normalizationWarnings: string[];
  rawOutputChars: number;
  /** Roadmap §2.4 refusal accounting: set on provider-refusal lanes. */
  provider?: string;
  failureKind?: string;
  attemptCount?: number;
  callName?: string;
  callId?: string;
  promptManifestId?: string;
  taskId?: string;
  terminationStage?: 'before_output' | 'after_partial_output' | 'terminal_validation' | 'unknown';
}

// Per-wave parallel-call caps. Membership-backed Kimi is deliberately lower:
// request quota, rather than token billing, is the scarce resource there.
// Every hunter wave (pattern, targeted, and meta) must pass through the same
// limiter so a graph-heavy meta phase cannot bypass the protection.
//
// The Anthropic default was 2,
// then 8 — but polymarket-run1 dispatched 14 hunters and the trace shows the
// cap throttling "14 requested → 8 actual", serializing the round and adding
// wall-clock. Raised 8 → 14 so a full hunter slate runs in one wave. The
// actual ceiling is the user's Anthropic-tier RPM/TPM limit, not this number;
// lower ARGUS_PARALLEL_LIMIT if you hit 429s on a smaller tier.
const ANTHROPIC_PARALLEL_LIMIT = envPositiveInt('ARGUS_PARALLEL_LIMIT') ?? 14;

function providerParallelLimit(provider: string, requested: number): number {
  const configured = envPositiveInt('ARGUS_PARALLEL_LIMIT');
  const defaultLimit = provider === 'anthropic'
    ? 14
    : provider === 'kimi'
      ? 4
      : 8;
  return Math.max(1, Math.min(requested || 1, configured ?? defaultLimit));
}
// ─── Prompt Loading ─────────────────────────────────────────────────────────

/**
 * Load a hunter role prompt file byte-for-byte. These are the tuned .md files
 * that took weeks of iteration. The dispatch layer prepends the shared Argus
 * research context without modifying this role-specific prompt.
 */
async function loadPrompt(name: string): Promise<string> {
  let baseDir = import.meta.dirname;
  if (baseDir.includes('/dist/')) {
    baseDir = baseDir.replace(/\/dist\/src\/agents\b/, '/src');
  } else {
    baseDir = resolve(baseDir, '..');
  }
  const promptPath = resolve(baseDir, `prompts/${name}.md`);
  return readFile(promptPath, 'utf-8');
}

export function hunterMaxTurns(): number {
  const configured = Number(process.env.ARGUS_HUNTER_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    return Math.max(1, Math.floor(configured));
  }
  // Default raised 5 → 40. The polymarket-run1 trace shows EVERY round-2/3
  // pattern hunter dying with `error_max_turns / Reached maximum number of
  // turns (10)` — the prior default of 5 was floored to 10 in the SDK client
  // and a real Read+Grep+trace analysis on a 30+ file multi-contract scope
  // cannot finish in 10 turns. 40 gives a hunter the headroom to inspect,
  // refine across several files, and emit structured findings without a
  // spurious turn-cap death. Lower-effort hunters still finish in 1-3 turns,
  // so this only raises the CEILING, not typical cost. Override:
  // ARGUS_HUNTER_MAX_TURNS.
  return 40;
}

export function metaHunterMaxTurns(): number {
  const configured = Number(process.env.ARGUS_META_HUNTER_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    const requested = Math.max(1, Math.floor(configured));
    // SDK-client floor caveat: engine/sdk-client.ts:276 enforces a minimum
    // of 10 for tool-using calls regardless of what we return here.
    // Setting the env var below 10 would silently produce 10 at dispatch time.
    if (requested < 10) {
      console.warn(
        `[WARN] ARGUS_META_HUNTER_MAX_TURNS=${requested} is below the SDK ` +
          `client floor of 10. Effective value will be 10. Set >=10 to override.`,
      );
    }
    return requested;
  }
  // Meta hunters (chain-hunter, slot-graph, adversarial) do MORE tool-call
  // work than pattern hunters: chain-hunter traces 4-hop paths across the
  // relational graph with citation discipline; slot-graph judges 15
  // pre-computed hypotheses with one Read per write/read site; adversarial
  // reasons backward from profit over the full prior-finding set.
  // polymarket-run1 saw slot-graph/chain meta hunters exit with `Reached
  // maximum number of turns (20)`. Raised 20 → 70 so the composition stages
  // can finish a deep cross-contract trace. Override:
  // ARGUS_META_HUNTER_MAX_TURNS.
  return 70;
}

function targetedDiscoveryMaxTurns(): number {
  const configured = Number(process.env.ARGUS_TARGETED_DISCOVERY_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    return Math.max(1, Math.floor(configured));
  }
  return 16;
}

function targetedDiscoveryEffort(score: number): EffortLevel {
  const configured = (process.env.ARGUS_TARGETED_DISCOVERY_EFFORT ?? '').toLowerCase();
  if (
    configured === 'low' ||
    configured === 'medium' ||
    configured === 'high' ||
    configured === 'xhigh' ||
    configured === 'max'
  ) {
    return configured;
  }
  return score >= 0.8 ? 'high' : 'medium';
}

const DIRECT_HUNTER_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  additionalProperties: false,
  required: ['findings'],
  properties: {
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'type', 'severity', 'location', 'evidence', 'recommendation'],
        properties: {
          id: { type: 'string' },
          type: { type: 'string' },
          severity: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low', 'info'],
          },
          location: {
            type: 'object',
            additionalProperties: false,
            required: ['file'],
            properties: {
              file: { type: 'string' },
              function: { type: ['string', 'null'] },
              line: { type: 'number' },
              endLine: { type: 'number' },
            },
          },
          evidence: {
            type: 'object',
            additionalProperties: false,
            required: ['description', 'codeSnippet'],
            properties: {
              description: { type: 'string' },
              codeSnippet: { type: 'string' },
              brokenAssumption: { type: ['string', 'null'] },
              exploitScenario: {
                type: 'array',
                items: { type: 'string' },
              },
              prerequisites: {
                type: 'array',
                items: { type: 'string' },
              },
            },
          },
          exploitPath: {
            type: 'object',
            additionalProperties: false,
            properties: {
              entryPoint: { type: 'string' },
              sinkOperation: { type: 'string' },
              attackerControlAtSink: { type: 'string' },
              economicModel: {
                type: 'object',
                additionalProperties: false,
                required: ['capitalRequired', 'extractedValue', 'cost', 'netProfit'],
                properties: {
                  capitalRequired: { type: 'string' },
                  extractedValue: { type: 'string' },
                  cost: { type: 'string' },
                  netProfit: { type: 'string' },
                },
              },
            },
          },
          recommendation: { type: 'string' },
          references: {
            type: 'array',
            items: { type: 'string' },
          },
        },
      },
    },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['id', 'type', 'status', 'location', 'hypothesis', 'evidence', 'nextProbe', 'sourcePremises'],
        properties: {
          id: { type: 'string' },
          type: { type: 'string' },
          status: {
            type: 'string',
            enum: ['unproven', 'needs-poc', 'needs-context', 'likely-low', 'likely-qa', 'scope-risk', 'falsified'],
          },
          severityGuess: {
            type: 'string',
            enum: ['critical', 'high', 'medium', 'low', 'info'],
          },
          location: {
            type: 'object',
            additionalProperties: false,
            required: ['file'],
            properties: {
              file: { type: 'string' },
              function: { type: ['string', 'null'] },
              line: { type: 'number' },
              endLine: { type: 'number' },
            },
          },
          hypothesis: { type: 'string' },
          evidence: { type: 'string' },
          nextProbe: { type: 'string' },
          blocker: { type: ['string', 'null'] },
          rootCause: { type: ['string', 'null'] },
          invariant: { type: ['string', 'null'] },
          invariantTargetId: { type: ['string', 'null'] },
          actor: { type: ['string', 'null'] },
          controlledVariables: {
            type: 'array',
            items: { type: 'string' },
          },
          impactAsset: { type: ['string', 'null'] },
          falsificationCondition: { type: ['string', 'null'] },
          probeType: {
            type: ['string', 'null'],
            enum: ['unit', 'fuzz', 'invariant', 'fork', 'live-runtime', 'manual', 'static', null],
          },
          runtimeDependency: { type: ['string', 'null'] },
          severityRationale: { type: ['string', 'null'] },
          duplicateRisk: { type: ['string', 'null'] },
          sourcePremises: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              required: ['kind', 'file', 'line', 'endLine', 'subject', 'expectation'],
              properties: {
                kind: { type: 'string', enum: ['source-span', 'guard-presence', 'modifier-presence', 'declaration-value', 'call-edge', 'state-access'] },
                file: { type: 'string' },
                line: { type: 'number' },
                endLine: { type: 'number' },
                subject: { type: 'string' },
                expectation: { type: 'string', enum: ['present', 'absent', 'equals', 'read', 'write'] },
                expectedValue: { type: ['string', 'null'] },
                snippet: { type: ['string', 'null'] },
              },
            },
          },
        },
      },
    },
  },
};

function stripMarkdownFences(text: string): string {
  const trimmed = text.trim();
  if (!trimmed.startsWith('```')) return trimmed;

  const lines = trimmed.split('\n');
  lines.shift();
  while (lines.length > 0 && lines[lines.length - 1].trim().startsWith('```')) {
    lines.pop();
  }
  return lines.join('\n').trim();
}

interface ParsedHunterOutput {
  findings: RawFinding[];
  candidates: RawCandidate[];
  invalidCandidates: number;
  normalizationWarnings: string[];
  outputStatus: HunterOutputStatus;
}

function isImplementationFile(path: string): boolean {
  return /\.(sol|rs|vy)$/i.test(path);
}

function isOperationalArtifactFinding(raw: RawFinding, hunterType: string): boolean {
  if (isImplementationFile(raw.location.file)) return false;

  const text = [
    raw.type,
    raw.location.file,
    raw.evidence.description,
    raw.evidence.brokenAssumption ?? '',
    ...(raw.references ?? []),
  ].join(' ').toLowerCase();

  const operationalMarkers = [
    'startblock',
    'start block',
    'implementation not proxy',
    'address inconsistency',
    'indexes implementation',
    'missed events',
    'monitoring',
    'observability',
  ];

  return hunterType === 'proxy-upgrade' && operationalMarkers.some((marker) => text.includes(marker));
}

const PRECISION_BOUNDARY_EVIDENCE =
  /\b(decimals?|scale|rescale|round(?:ing)?|truncate|precision|basis points?|bps|vunits?|packed|uint(?:8|16|32|64|96|128|160|192|224)|int(?:8|16|32|64|96|128|160|192|224)|safecast|touint|toint|abi\.encode|abi\.decode|encodepacked|bytes\d*|division|divide|denominator|divisor|zero[- ]?denominator|divide[- ]?by[- ]?zero|muldiv|ceil|floor|fixed[- ]?point|accumulator|index|maxwithdraw|maxredeem|previewwithdraw|previewredeem)\b/i;

const TOKEN_BEHAVIOR_ONLY =
  /\b(fee[- ]?on[- ]?transfer|rebasing|no[- ]?return|non[- ]?standard erc20|usdt[- ]?style|return[- ]?value|transferfrom|safeerc20|erc20 return)\b/i;

function precisionBoundaryTextFromFinding(raw: RawFinding): string {
  return [
    raw.type,
    raw.location.file,
    raw.location.function ?? '',
    raw.evidence.description,
    raw.evidence.brokenAssumption ?? '',
    raw.evidence.codeSnippet,
    ...(raw.evidence.exploitScenario ?? []),
    ...(raw.evidence.prerequisites ?? []),
  ].join(' ');
}

function precisionBoundaryTextFromCandidate(candidate: RawCandidate): string {
  return [
    candidate.type,
    candidate.location.file,
    candidate.location.function ?? '',
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause ?? '',
    candidate.invariant ?? '',
    candidate.nextProbe,
    candidate.blocker ?? '',
  ].join(' ');
}

export function isPrecisionBoundaryMisfit(text: string): boolean {
  const hasBoundaryEvidence = PRECISION_BOUNDARY_EVIDENCE.test(text);
  if (!hasBoundaryEvidence) return true;

  // ERC20 behavioral compatibility is a token-behavior/integration class, not
  // a precision-boundary class unless it is tied to a concrete amount/scale/cast
  // boundary. This prevents precision rounds from re-labeling token assumptions.
  if (TOKEN_BEHAVIOR_ONLY.test(text) && !/\b(decimals?|scale|rescale|uint\d+|int\d+|round|truncate|packed|vunits?|bps|basis points?)\b/i.test(text)) {
    return true;
  }

  return false;
}

function normalizeStringArray(
  value: unknown,
  fieldName: string,
  warnings: string[],
): string[] | undefined {
  if (value == null) return undefined;

  if (Array.isArray(value)) {
    const normalized = value
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter(Boolean);
    if (normalized.length === 0) return undefined;
    if (normalized.length !== value.length) {
      warnings.push(`${fieldName}: dropped non-string entries`);
    }
    return normalized;
  }

  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) return undefined;
    warnings.push(`${fieldName}: coerced string to single-item array`);
    return [trimmed];
  }

  warnings.push(`${fieldName}: dropped invalid non-array value`);
  return undefined;
}

function normalizeEconomicModel(
  value: unknown,
  warnings: string[],
): RawFinding['exploitPath'] extends { economicModel?: infer T } ? T | undefined : undefined {
  if (value == null) return undefined as RawFinding['exploitPath'] extends { economicModel?: infer T } ? T | undefined : undefined;
  if (typeof value === 'object' && !Array.isArray(value)) {
    const record = value as Record<string, unknown>;
    const normalized = {
      capitalRequired: record.capitalRequired,
      extractedValue: record.extractedValue,
      cost: record.cost,
      netProfit: record.netProfit,
    };
    if (
      typeof normalized.capitalRequired === 'string' &&
      typeof normalized.extractedValue === 'string' &&
      typeof normalized.cost === 'string' &&
      typeof normalized.netProfit === 'string'
    ) {
      return normalized as RawFinding['exploitPath'] extends { economicModel?: infer T } ? T : never;
    }
    warnings.push('exploitPath.economicModel: dropped incomplete object');
    return undefined as RawFinding['exploitPath'] extends { economicModel?: infer T } ? T | undefined : undefined;
  }
  if (typeof value === 'string' && value.trim()) {
    warnings.push('exploitPath.economicModel: converted legacy string into unknown-valued model');
    return {
      capitalRequired: 'unknown',
      extractedValue: value.trim(),
      cost: 'unknown',
      netProfit: 'unknown',
    } as RawFinding['exploitPath'] extends { economicModel?: infer T } ? T : never;
  }
  warnings.push('exploitPath.economicModel: dropped invalid value');
  return undefined as RawFinding['exploitPath'] extends { economicModel?: infer T } ? T | undefined : undefined;
}

function normalizeAttackerControlAtSink(value: unknown, warnings: string[]): 'full' | 'partial' | undefined {
  if (value === 'full' || value === 'partial') return value;
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  if (!trimmed) return undefined;
  warnings.push('exploitPath.attackerControlAtSink: coerced descriptive string to enum');
  if (/\b(full|complete|arbitrary|attacker controls all)\b/i.test(trimmed)) return 'full';
  return 'partial';
}

function normalizeRawFindingCandidate(
  item: unknown,
  hunterType: string,
  warnings: string[],
): RawFinding | null {
  if (!item || typeof item !== 'object') return null;

  const candidate = item as Record<string, unknown>;
  const location = candidate.location && typeof candidate.location === 'object'
    ? candidate.location as Record<string, unknown>
    : {};
  const evidence = candidate.evidence && typeof candidate.evidence === 'object'
    ? candidate.evidence as Record<string, unknown>
    : {};
  const exploitPath = candidate.exploitPath && typeof candidate.exploitPath === 'object'
    ? candidate.exploitPath as Record<string, unknown>
    : undefined;

  const normalized = {
    id: candidate.id,
    type: candidate.type,
    severity: candidate.severity,
    location: {
      file: location.file,
      function: typeof location.function === 'string' ? location.function : undefined,
      line: typeof location.line === 'number' ? location.line : undefined,
      endLine: typeof location.endLine === 'number' ? location.endLine : undefined,
    },
    evidence: {
      description: evidence.description,
      codeSnippet: evidence.codeSnippet,
      brokenAssumption: evidence.brokenAssumption,
      exploitScenario: normalizeStringArray(evidence.exploitScenario, 'evidence.exploitScenario', warnings),
      prerequisites: normalizeStringArray(evidence.prerequisites, 'evidence.prerequisites', warnings),
    },
    exploitPath: exploitPath
	      ? {
	          entryPoint: exploitPath.entryPoint,
	          sinkOperation: exploitPath.sinkOperation,
	          attackerControlAtSink: normalizeAttackerControlAtSink(exploitPath.attackerControlAtSink, warnings),
	          economicModel: normalizeEconomicModel(exploitPath.economicModel, warnings),
	        }
	      : undefined,
    recommendation: candidate.recommendation,
    references: normalizeStringArray(candidate.references, 'references', warnings),
  };

  const parsed = FindingSchema.safeParse(normalized);
  if (!parsed.success) return null;
  if (hunterType === 'precision-boundaries' && isPrecisionBoundaryMisfit(precisionBoundaryTextFromFinding(parsed.data))) {
    warnings.push(`finding:${parsed.data.id}: dropped precision-boundary misfit without concrete cast/scale/rounding/encoding boundary`);
    return null;
  }
  if (isOperationalArtifactFinding(parsed.data, hunterType)) {
    warnings.push(`finding:${parsed.data.id}: dropped operational artifact/config issue from ${hunterType}`);
    return null;
  }
  return parsed.data;
}

function normalizeRawAttackCandidate(
  item: unknown,
  hunterType: string,
  warnings: string[],
): RawCandidate | null {
  if (!item || typeof item !== 'object') return null;

  const candidate = item as Record<string, unknown>;
  const location = candidate.location && typeof candidate.location === 'object'
    ? candidate.location as Record<string, unknown>
    : {};

  const normalized = {
    id: candidate.id,
    type: candidate.type,
    status: candidate.status,
    severityGuess: typeof candidate.severityGuess === 'string' ? candidate.severityGuess : undefined,
    location: {
      file: location.file,
      function: typeof location.function === 'string' ? location.function : undefined,
      line: typeof location.line === 'number' ? location.line : undefined,
      endLine: typeof location.endLine === 'number' ? location.endLine : undefined,
    },
    hypothesis: candidate.hypothesis,
    evidence: candidate.evidence,
    nextProbe: candidate.nextProbe,
    blocker: typeof candidate.blocker === 'string' ? candidate.blocker : undefined,
    rootCause: typeof candidate.rootCause === 'string' ? candidate.rootCause : undefined,
    invariant: typeof candidate.invariant === 'string' ? candidate.invariant : undefined,
    invariantTargetId: typeof candidate.invariantTargetId === 'string' ? candidate.invariantTargetId : undefined,
    actor: typeof candidate.actor === 'string' ? candidate.actor : undefined,
    controlledVariables: normalizeStringArray(candidate.controlledVariables, 'candidate.controlledVariables', warnings),
    impactAsset: typeof candidate.impactAsset === 'string' ? candidate.impactAsset : undefined,
    falsificationCondition: typeof candidate.falsificationCondition === 'string' ? candidate.falsificationCondition : undefined,
    probeType: typeof candidate.probeType === 'string' ? candidate.probeType : undefined,
    runtimeDependency: typeof candidate.runtimeDependency === 'string' ? candidate.runtimeDependency : undefined,
    severityRationale: typeof candidate.severityRationale === 'string' ? candidate.severityRationale : undefined,
    duplicateRisk: typeof candidate.duplicateRisk === 'string' ? candidate.duplicateRisk : undefined,
  };

  const parsed = CandidateSchema.safeParse(normalized);
  if (!parsed.success) {
    warnings.push('candidate: dropped invalid candidate ledger entry');
    return null;
  }
  if (hunterType === 'precision-boundaries' && isPrecisionBoundaryMisfit(precisionBoundaryTextFromCandidate(parsed.data))) {
    warnings.push(`candidate:${parsed.data.id}: downgraded precision-boundary misfit without concrete cast/scale/rounding/encoding boundary`);
    return {
      ...parsed.data,
      status: 'falsified',
      severityGuess: 'low',
      blocker: [
        parsed.data.blocker,
        'Precision-boundaries gate failed: no concrete cast, scale, rounding, width, encoding, or accumulator boundary supports this candidate.',
      ].filter(Boolean).join(' '),
      duplicateRisk: [
        parsed.data.duplicateRisk,
        'Likely belongs to token-behavior/integration compatibility rather than precision-boundaries.',
      ].filter(Boolean).join(' '),
    };
  }
  validateCandidateQuality(parsed.data, warnings);
  return parsed.data;
}

function validateCandidateQuality(candidate: RawCandidate, warnings: string[]): void {
  const id = candidate.id || 'unknown';
  if (candidate.nextProbe.trim().length < 20 || !/(test|poc|fuzz|invariant|fork|live|call|simulate|assert|prove|verify|check)/i.test(candidate.nextProbe)) {
    warnings.push(`candidate:${id}: nextProbe is not concrete enough for durable memory`);
  }
  if (candidate.status === 'needs-poc' && !candidate.falsificationCondition) {
    warnings.push(`candidate:${id}: needs-poc candidate missing falsificationCondition`);
  }
  if (
    candidate.status === 'needs-context' &&
    /(runtime|live|testnet|mainnet|bridge|oracle|precompile|keeper|external)/i.test([candidate.hypothesis, candidate.evidence, candidate.nextProbe, candidate.blocker].join(' ')) &&
    !candidate.runtimeDependency
  ) {
    warnings.push(`candidate:${id}: external-context candidate missing runtimeDependency`);
  }
  if (
    (candidate.severityGuess === 'high' || candidate.severityGuess === 'medium') &&
    (!candidate.impactAsset || !candidate.severityRationale)
  ) {
    warnings.push(`candidate:${id}: ${candidate.severityGuess} severity guess missing impactAsset or severityRationale`);
  }
}

export function parseDirectHunterFindings(
  text: string,
  hunterType: string,
  meta?: { stopReason?: string | null; outputTokens?: number; toolCalls?: number },
): ParsedHunterOutput {
  const stopReason = meta?.stopReason?.replace(/-/gu, '_');
  const budgetExhausted = ['max_turns', 'error_max_turns', 'max_tokens', 'max_output_tokens', 'length'].includes(stopReason ?? '');
  const contentFiltered = meta?.stopReason === 'content_filter' || meta?.stopReason === 'content-filter';
  const providerInterrupted =
    meta?.stopReason === 'transport_interrupted' || meta?.stopReason === 'transport-interrupted';
  if (meta?.stopReason === 'refusal' || isPolicyRefusalText(text)) {
    return {
      findings: [],
      candidates: [],
      invalidCandidates: 0,
      normalizationWarnings: ['provider refused this defensive-review prompt; no hunter output was produced'],
      outputStatus: 'policy-refusal',
    };
  }
  const stripped = stripMarkdownFences(text);
  if (!stripped) {
    if (contentFiltered) {
      return {
        findings: [],
        candidates: [],
        invalidCandidates: 0,
        normalizationWarnings: ['provider platform filtered this lane; no complete parseable output was available'],
        outputStatus: 'content-filter',
      };
    }
    if (providerInterrupted) {
      return {
        findings: [],
        candidates: [],
        invalidCandidates: 0,
        normalizationWarnings: [
          'provider transport was interrupted after completed turns; no complete parseable terminal output was available',
        ],
        outputStatus: 'provider-failure',
      };
    }
    const likelyTruncated =
      budgetExhausted ||
      (meta?.outputTokens ?? 0) >= 4000;
    // Inspection tool activity does not fulfill the direct hunter's terminal
    // JSON contract. Empty output is never a clean lane.
    return {
      findings: [],
      candidates: [],
      invalidCandidates: 0,
      normalizationWarnings: likelyTruncated
        ? ['output: model exhausted turn/output budget before emitting parseable JSON']
        : [`output: provider returned empty text (stopReason=${meta?.stopReason ?? 'null'}, toolCalls=${meta?.toolCalls ?? 0}) — lane treated as degraded, not clean`],
      outputStatus: likelyTruncated ? 'truncated' : 'empty-suspicious',
    };
  }

  const startIdx = Math.min(
    ...['[', '{']
      .map((token) => stripped.indexOf(token))
      .filter((idx) => idx >= 0),
  );
  const candidate = Number.isFinite(startIdx) ? stripped.slice(startIdx) : stripped;

  const normalizationWarnings: string[] = [];
  if (budgetExhausted) {
    normalizationWarnings.push('provider exhausted its turn/output budget; retained output requires triage and lane coverage remains degraded');
  }
  if (contentFiltered) {
    normalizationWarnings.push(
      'provider platform filtered a later turn; complete prior output was retained for triage and lane coverage remains degraded',
    );
  }
  if (providerInterrupted) {
    normalizationWarnings.push(
      'provider transport was interrupted after completed turns; retained output requires triage and lane coverage remains degraded',
    );
  }

  try {
    const repaired = jsonrepair(candidate);
    const parsed = JSON.parse(repaired) as unknown;
    const hasFindingCollection = Array.isArray(parsed) || Boolean(
      parsed &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as { findings?: unknown }).findings),
    );
    if (!hasFindingCollection) {
      return {
        findings: [],
        candidates: [],
        invalidCandidates: 0,
        normalizationWarnings: [
          'output: parsed JSON did not contain the required findings array',
          ...normalizationWarnings,
        ],
        outputStatus: contentFiltered
          ? 'content-filter'
          : providerInterrupted
            ? 'provider-failure'
            : budgetExhausted ? 'truncated' : 'parse-failed',
      };
    }
    const findingsArr = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { findings?: unknown[] }).findings)
        ? (parsed as { findings: unknown[] }).findings
        : [];
    const candidatesArr =
      parsed && typeof parsed === 'object' && Array.isArray((parsed as { candidates?: unknown[] }).candidates)
        ? (parsed as { candidates: unknown[] }).candidates
        : [];
    const invalidCandidateCollection = Boolean(
      parsed &&
      typeof parsed === 'object' &&
      !Array.isArray(parsed) &&
      Object.prototype.hasOwnProperty.call(parsed, 'candidates') &&
      !Array.isArray((parsed as { candidates?: unknown }).candidates),
    );
    if (invalidCandidateCollection) {
      normalizationWarnings.push('candidates: expected an array when present');
    }

    const findings: RawFinding[] = [];
    const candidates: RawCandidate[] = [];
    let invalidCandidates = invalidCandidateCollection ? 1 : 0;
    for (const item of findingsArr) {
      const normalized = normalizeRawFindingCandidate(item, hunterType, normalizationWarnings);
      if (normalized) {
        findings.push(normalized);
      } else {
        invalidCandidates++;
      }
    }
    for (const item of candidatesArr) {
      const normalized = normalizeRawAttackCandidate(item, hunterType, normalizationWarnings);
      if (normalized) {
        candidates.push(normalized);
      } else {
        invalidCandidates++;
      }
    }

    return {
      findings,
      candidates,
      invalidCandidates,
      normalizationWarnings,
      outputStatus: contentFiltered
        ? 'content-filter'
        : providerInterrupted
          ? 'provider-failure'
          : budgetExhausted ? 'truncated' : invalidCandidates > 0 ? 'partial-invalid' : 'ok',
    };
  } catch {
    const likelyTruncated =
      budgetExhausted ||
      (meta?.outputTokens ?? 0) >= 4000;
    return {
      findings: [],
      candidates: [],
      invalidCandidates: 0,
      normalizationWarnings: [
        likelyTruncated
          ? 'output: model likely exhausted output budget before finishing direct JSON'
          : 'output: failed to parse direct hunter JSON',
      ],
      outputStatus: contentFiltered
        ? 'content-filter'
        : providerInterrupted
          ? 'provider-failure'
          : likelyTruncated ? 'truncated' : 'parse-failed',
    };
  }
}

function escapeXml(text: string | undefined | null): string {
  if (text == null) return '';
  return String(text)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function truncateText(text: string | undefined | null, maxLength: number): string {
  if (text == null) return '';
  const s = String(text);
  return s.length > maxLength ? `${s.slice(0, maxLength - 3)}...` : s;
}

function buildRootCauseContext(
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
): string {
  if (priorFindings.length === 0 && priorRejections.length === 0) return '';

  const rootCauses = new Map<string, {
    files: Set<string>;
    functions: Set<string>;
    types: Set<string>;
    descriptions: string[];
  }>();

  for (const finding of priorFindings) {
    const key = deriveRootCauseKey({
      type: finding.type,
      file: finding.file,
      function: finding.function,
      description: finding.description,
    });
    const entry = rootCauses.get(key) ?? {
      files: new Set<string>(),
      functions: new Set<string>(),
      types: new Set<string>(),
      descriptions: [],
    };
    entry.files.add(finding.file);
    if (finding.function) entry.functions.add(finding.function);
    entry.types.add(finding.type);
    if (entry.descriptions.length < 2) {
      entry.descriptions.push(truncateText(finding.description, 240));
    }
    rootCauses.set(key, entry);
  }

  const lines: string[] = ['<root_cause_context>'];
  for (const [key, value] of rootCauses) {
    lines.push(
      `  <root_cause key="${escapeXml(key)}">`,
      `    <files>${escapeXml([...value.files].join(' | '))}</files>`,
      `    <functions>${escapeXml([...value.functions].join(' | '))}</functions>`,
      `    <variant_types>${escapeXml([...value.types].join(' | '))}</variant_types>`,
      `    <descriptions>${escapeXml(value.descriptions.join(' || '))}</descriptions>`,
      '  </root_cause>',
    );
  }
  if (priorRejections.length > 0) {
    lines.push(`  <rejections count="${priorRejections.length}">`);
    for (const rejection of priorRejections.slice(0, 20)) {
      lines.push(
        `    <rejection type="${escapeXml(rejection.type)}" file="${escapeXml(rejection.file)}"${rejection.function ? ` function="${escapeXml(rejection.function)}"` : ''}>${escapeXml(truncateText(rejection.reason, 220))}</rejection>`,
      );
    }
    lines.push('  </rejections>');
  }
  lines.push('</root_cause_context>');
  return lines.join('\n');
}

const MAX_DETAILED_PRIOR_FINDINGS = 16;
const MAX_DETAILED_PRIOR_REJECTIONS = 16;
const MAX_DETAILED_PRIOR_CANDIDATES = 24;
const MAX_PRIOR_INDEX_ITEMS = 256;

export interface RoutedPriorState {
  findings: PriorFinding[];
  rejections: PriorRejection[];
  candidates: PriorCandidate[];
  rendered: string;
}

function priorItemMatchesBatch(file: string | undefined, batchPaths: ReadonlySet<string>): boolean {
  return Boolean(file && batchPaths.has(normalizeProtocolRoutingPath(file)));
}

function severityPriority(value: string | undefined): number {
  switch ((value ?? '').toLowerCase()) {
    case 'critical': return 4;
    case 'high': return 3;
    case 'medium': return 2;
    case 'low': return 1;
    default: return 0;
  }
}

function renderPriorStateIndex(
  allFindings: readonly PriorFinding[],
  allRejections: readonly PriorRejection[],
  allCandidates: readonly PriorCandidate[],
  detailedIds: ReadonlySet<string>,
): string {
  const items = [
    ...allFindings.map((item) => ({ kind: 'finding', item })),
    ...allCandidates.map((item) => ({ kind: 'candidate', item })),
    ...allRejections.map((item) => ({ kind: 'rejection', item })),
  ].filter(({ item }) => !detailedIds.has(item.id));
  if (items.length === 0) return '';

  const shown = items.slice(0, MAX_PRIOR_INDEX_ITEMS);
  const lines = [
    `<prior_audit_index total="${items.length}" shown="${shown.length}" omitted="${items.length - shown.length}">`,
    '  <instruction>Compact pointers only. Detailed evidence is routed with its matching source batch; do not treat an index entry as confirmation.</instruction>',
  ];
  for (const { kind, item } of shown) {
    const status = 'status' in item ? ` status="${escapeXml(item.status)}"` : '';
    const severity = 'severity' in item
      ? ` severity="${escapeXml(item.severity)}"`
      : 'severityGuess' in item && item.severityGuess
        ? ` severity="${escapeXml(item.severityGuess)}"`
        : '';
    lines.push(
      `  <${kind} id="${escapeXml(item.id)}" type="${escapeXml(item.type)}" ` +
      `file="${escapeXml(item.file)}"${item.function ? ` function="${escapeXml(item.function)}"` : ''}` +
      `${status}${severity} />`,
    );
  }
  lines.push('</prior_audit_index>');
  return lines.join('\n');
}

/**
 * Keep detailed prior evidence next to the source that can verify it while
 * retaining a bounded audit-wide index for cross-batch composition. This
 * prevents cumulative state from being copied in full into every later call.
 */
export function routePriorStateForBatch(
  context: AuditContext,
  hunter: HunterType,
  batch: readonly FileContent[],
  findings: readonly PriorFinding[],
  rejections: readonly PriorRejection[],
  candidates: readonly PriorCandidate[],
  completedRounds: number,
): RoutedPriorState {
  if (context.protocolContextRouting?.mode !== 'projected') {
    return {
      findings: [...findings],
      rejections: [...rejections],
      candidates: [...candidates],
      rendered: formatPriorRoundContext(
        [...findings],
        [...rejections],
        [...candidates],
        completedRounds,
      ),
    };
  }

  const batchPaths = new Set(batch.map((file) => normalizeProtocolRoutingPath(file.path)));
  const selectedFindings = [...findings]
    .sort((left, right) => {
      const leftMatch = priorItemMatchesBatch(left.file, batchPaths) ? 1 : 0;
      const rightMatch = priorItemMatchesBatch(right.file, batchPaths) ? 1 : 0;
      return rightMatch - leftMatch || severityPriority(right.severity) - severityPriority(left.severity);
    })
    .filter((finding) =>
      priorItemMatchesBatch(finding.file, batchPaths) || severityPriority(finding.severity) >= 3
    )
    .slice(0, MAX_DETAILED_PRIOR_FINDINGS);
  const selectedRejections = [...rejections]
    .filter((rejection) => priorItemMatchesBatch(rejection.file, batchPaths))
    .slice(0, MAX_DETAILED_PRIOR_REJECTIONS);
  const selectedCandidates = [...candidates]
    .sort((left, right) => {
      const leftFileMatch = priorItemMatchesBatch(left.file, batchPaths) ? 2 : 0;
      const rightFileMatch = priorItemMatchesBatch(right.file, batchPaths) ? 2 : 0;
      const leftHunterMatch = left.hunter === hunter ? 1 : 0;
      const rightHunterMatch = right.hunter === hunter ? 1 : 0;
      return (rightFileMatch + rightHunterMatch) - (leftFileMatch + leftHunterMatch) ||
        severityPriority(right.severityGuess) - severityPriority(left.severityGuess);
    })
    .filter((candidate) =>
      priorItemMatchesBatch(candidate.file, batchPaths) ||
      candidate.hunter === hunter ||
      severityPriority(candidate.severityGuess) >= 3
    )
    .slice(0, MAX_DETAILED_PRIOR_CANDIDATES);
  const detailedIds = new Set([
    ...selectedFindings.map(({ id }) => id),
    ...selectedRejections.map(({ id }) => id),
    ...selectedCandidates.map(({ id }) => id),
  ]);
  const detailed = formatPriorRoundContext(
    selectedFindings,
    selectedRejections,
    selectedCandidates,
    completedRounds,
  );
  const index = renderPriorStateIndex(findings, rejections, candidates, detailedIds);
  return {
    findings: selectedFindings,
    rejections: selectedRejections,
    candidates: selectedCandidates,
    rendered: [detailed, index].filter(Boolean).join('\n\n'),
  };
}

function normalizeTypeToken(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '');
}

const ROOT_CAUSE_STOPWORDS = new Set([
  'the', 'and', 'with', 'from', 'into', 'that', 'this', 'when', 'where', 'while', 'under', 'over',
  'after', 'before', 'during', 'between', 'through', 'leads', 'lead', 'allows', 'allow', 'using',
  'used', 'user', 'users', 'attacker', 'attackers', 'token', 'tokens', 'contract', 'contracts',
  'protocol', 'system', 'state', 'value', 'values', 'normal', 'abnormal', 'specific', 'operations',
  'operation', 'logic', 'path', 'paths', 'flows', 'flow', 'finding', 'issue', 'issues', 'code',
  'check', 'checks', 'missing', 'invalid', 'possible', 'potential', 'generic', 'incorrect', 'their',
  'there', 'have', 'having', 'across', 'because', 'causes', 'caused',
]);

function normalizeIdentifier(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .replace(/-{2,}/g, '-');
}

function normalizePathScope(file: string): string {
  const segments = file
    .split('/')
    .filter(Boolean)
    .slice(-2)
    .map((segment, index, arr) => {
      if (index === arr.length - 1) {
        return segment.replace(/\.[a-z0-9]+$/i, '');
      }
      return segment;
    });
  return normalizeIdentifier(segments.join('-')) || 'unknown-file';
}

function tokenizeFingerprintText(text: string): string[] {
  return text
    .toLowerCase()
    .split(/[^a-z0-9]+/g)
    .map((token) => token.trim())
    .filter((token) =>
      token.length >= 4 &&
      !/^\d+$/.test(token) &&
      !ROOT_CAUSE_STOPWORDS.has(token),
    );
}

function classifyImpactClass(text: string): string {
  if (/(denial|dos|freeze|frozen|stuck|block|blocked|unusable|revert|grief)/.test(text)) return 'availability';
  if (/(drain|steal|loss|theft|mint|burn|extract|profit)/.test(text)) return 'value-loss';
  if (/(overcount|undercount|desync|mismatch|imbalance|deficit|accounting)/.test(text)) return 'accounting';
  if (/(upgrade|admin|owner|governance|permission|access|auth)/.test(text)) return 'authorization';
  if (/(replay|duplicate|nonce|ordering|sequencing)/.test(text)) return 'ordering';
  if (/(oracle|price|slippage|quote|rate)/.test(text)) return 'pricing';
  return 'generic-impact';
}

function classifyMechanismFamily(type: string, text: string): string {
  const normalizedType = normalizeTypeToken(type);
  if (normalizedType.includes('reentrancy')) return 'reentrancy';
  if (normalizedType.includes('flash-loan')) return 'flash-loan';
  if (normalizedType.includes('access-control') || /(access|auth|permission|role|owner)/.test(text)) return 'access-control';
  if (normalizedType.includes('proxy') || /(upgrade|implementation|delegatecall|initializer)/.test(text)) return 'upgradeability';
  if (/(fee-on-transfer|rebasing|rebase|deflationary|inflationary|blacklist|blocklist|non-transferable)/.test(text)) return 'token-behavior';
  if (/(reward|staking|claim|emission)/.test(text)) return 'reward-settlement';
  if (/(accounting|balance|tvl|deficit|surplus|inflow|outflow)/.test(text)) return 'accounting';

  const tokens = normalizedType.split('-').filter(Boolean);
  return tokens.slice(0, 2).join('-') || 'generic-mechanism';
}

function normalizeSinkScope(
  f: {
    function?: string;
    hunterExploitPath?: FindingV2['hunterExploitPath'];
  },
): string {
  const rawSink = f.hunterExploitPath?.sinkOperation ?? f.function ?? '';
  if (!rawSink) return 'global';

  const compact = rawSink
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim();
  if (!compact) return 'global';

  const tokens = compact
    .split(/\s+/)
    .filter((token) => token.length >= 3)
    .slice(0, 3);
  return normalizeIdentifier(tokens.join('-')) || 'global';
}

function deriveRootCauseKey(f: {
  type: string;
  file: string;
  function?: string;
  description: string;
  brokenAssumption?: string;
  hunterExploitPath?: FindingV2['hunterExploitPath'];
}): string {
  const combinedText = [f.type, f.description, f.brokenAssumption ?? '']
    .join(' ')
    .toLowerCase();
  const component = normalizePathScope(f.file);
  const sink = normalizeSinkScope(f);
  const mechanism = classifyMechanismFamily(f.type, combinedText);
  const impact = classifyImpactClass(combinedText);
  const discriminators = tokenizeFingerprintText(combinedText)
    .filter((token) =>
      token !== component &&
      token !== sink &&
      token !== mechanism &&
      token !== impact,
    )
    .slice(0, 2);
  const discriminator = normalizeIdentifier(discriminators.join('-')) || 'generic-signal';
  return `${component}::${sink}::${mechanism}::${impact}::${discriminator}`;
}

function extractVariantToken(text: string, patterns: RegExp[]): string {
  for (const pattern of patterns) {
    const match = text.match(pattern);
    const value = match?.[2] ?? match?.[1];
    if (value) return normalizeIdentifier(value).slice(0, 48);
  }
  return 'unspecified';
}

export function variantAwareFindingKey(f: FindingV2): string {
  const root = f.rootCauseKey ?? deriveRootCauseKey(f);
  const text = [
    f.description,
    f.brokenAssumption ?? '',
    f.exploitScenario?.join(' ') ?? '',
    f.prerequisites?.join(' ') ?? '',
    f.hunterExploitPath?.sinkOperation ?? '',
  ].join(' ').toLowerCase();
  const actor = extractVariantToken(text, [
    /\b(actor|attacker|caller|user|owner|admin|keeper|liquidator|borrower|depositor|staker)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(anyone|owner|admin|keeper|liquidator|borrower|depositor|staker|attacker)\b/i,
  ]);
  const asset = extractVariantToken(text, [
    /\b(asset|token|collateral|debt|reward|share|underlying)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(usdc|usdt|dai|weth|eth|wbtc|share|reward|collateral|debt)\b/i,
  ]);
  const dependency = extractVariantToken(text, [
    /\b(oracle|dex|pool|bridge|route|external protocol|market)\s*[:=]\s*([a-z0-9_\-]{2,48})\b/i,
    /\b(chainlink|pyth|uniswap|curve|aave|compound|bridge|oracle|pool|router)\b/i,
  ]);
  const sink = normalizeSinkScope(f);
  const variantParts = [
    actor !== 'unspecified' ? `actor=${actor}` : '',
    asset !== 'unspecified' ? `asset=${asset}` : '',
    dependency !== 'unspecified' ? `dep=${dependency}` : '',
    sink !== 'unknown-sink' ? `sink=${sink}` : '',
  ].filter(Boolean);
  return variantParts.length > 0 ? `${root}::${variantParts.join('::')}` : root;
}

async function runWithConcurrencyLimit<T>(
  tasks: Array<() => Promise<T>>,
  limit: number,
  signal?: AbortSignal,
): Promise<PromiseSettledResult<T>[]> {
  if (tasks.length === 0) return [];

  const results: PromiseSettledResult<T>[] = new Array(tasks.length);
  let nextIndex = 0;

  async function worker(): Promise<void> {
    while (nextIndex < tasks.length) {
      throwIfAuditCancelled(signal);
      const current = nextIndex++;
      try {
        results[current] = {
          status: 'fulfilled',
          value: await tasks[current](),
        };
      } catch (error) {
        if (isAuditCancellation(error, signal)) {
          throwIfAuditCancelled(signal);
          throw error;
        }
        results[current] = {
          status: 'rejected',
          reason: error,
        };
      }
    }
  }

  const workerCount = Math.min(limit, tasks.length);
  const workers = await Promise.allSettled(
    Array.from({ length: workerCount }, () => worker()),
  );
  throwIfAuditCancelled(signal);
  const rejectedWorker = workers.find((result): result is PromiseRejectedResult => result.status === 'rejected');
  if (rejectedWorker) throw rejectedWorker.reason;
  return results;
}

// ─── Coordinator ─────────────────────────────────────────────────────────────

/**
 * Run all hunters using progressive rounds with context passing.
 *
 * Execution:
 *   1. Resolve hunters (recon-driven, chain-validated)
 *   2. Batch source files within the prompt admission budget
 *   3. For each round (1..HUNTER_ROUNDS):
 *      a. Inject prior rounds' findings + rejections into user prompt
 *      b. Escalate effort level
 *      c. Fire all hunters × all batches in parallel within this round
 *      d. Collect findings + rejections for next round
 *   4. Dedup all findings across all rounds
 */
export async function runCoordinator(
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
  options: CoordinatorOptions = {},
): Promise<CoordinatorResult> {
  const phaseSpanId = tracer.startSpan('phase', 'hunt', parentSpanId);
  const effortProfile = options.effortProfile ?? 'balanced';
  const protocolContextMode = options.protocolContextMode ?? 'legacy-full';
  let providerCatalog = context.protocolMatch
    ? buildProtocolContextCatalog(context.protocolMatch)
    : undefined;
  if (context.protocolMatch && context.protocolScopeFiles) {
    const scoped = scopeProtocolContextCatalog(providerCatalog!, context.protocolScopeFiles);
    providerCatalog = scoped.catalog;
    context.protocolContextScope = scoped.alignment;
    if (scoped.alignment.excludedFromProvider > 0) {
      console.error(
        `[PROTOCOL CONTEXT] Explicit scope excluded ${scoped.alignment.excludedFromProvider} ` +
        `file-bound profile unit(s) from provider prompts; retained as manual-only coverage accounting.`,
      );
    }
    context.protocolMatch = scopeProtocolMatchForProvider(
      context.protocolMatch,
      context.protocolScopeFiles,
    );
  } else {
    delete context.protocolContextScope;
  }
  const roundsToRun = effortProfile === 'fast' ? 2 : HUNTER_ROUNDS;
  const runMetaHunters = effortProfile !== 'fast';
  // 1. Resolve hunters from recon
  const allConfigs = resolveHunters(
    context.recon.hunters,
    context.profile.chain,
    context.recon.hunterSelectionMode ?? 'default',
  );
  const { pattern, meta: _meta } = partitionHunters(allConfigs);
  const metaConfigs = _meta;
  const reconSelectedHunters = new Set(context.recon.hunters);
  if (context.protocolMatch && protocolContextMode === 'projected') {
    const scheduledConfigs = runMetaHunters ? allConfigs : pattern;
    const providerUnitIds = new Set(providerCatalog!.units
      .filter(({ consumer }) => consumer === 'provider')
      .map(({ id }) => id));
    const catalog = scopeProtocolContextCatalogToAvailableHunters(
      providerCatalog!,
      scheduledConfigs.map(({ type }) => type),
    );
    const unavailableHunterUnitIds = catalog.units
      .filter(({ id, consumer }) => providerUnitIds.has(id) && consumer === 'manual')
      .map(({ id }) => id);
    if (unavailableHunterUnitIds.length > 0) {
      console.error(
        `[PROTOCOL CONTEXT] ${unavailableHunterUnitIds.length} unit(s) assigned only to unavailable hunters ` +
        `were retained as manual-only: ${unavailableHunterUnitIds.join(', ')}`,
      );
    }
    const budgetEstimator = new PromptBudgetEstimator();
    context.protocolContextRouting = {
      mode: 'projected',
      catalog,
      tracker: new ProtocolContextRoutingTracker(catalog, budgetEstimator),
      budgetEstimator,
      systemPrefixBytes: await agentCallSystemPrefixBytes(),
    };
  } else {
    // A controlled legacy-full comparison must retain the historical batching
    // and admission behavior, including when an AuditContext is reused in a test.
    delete context.protocolContextRouting;
  }

  // 2. Batch source files per hunter using surface-aware narrowing
  const hunterBatches = new Map<string, ProjectedHunterBatch[]>();
  const hunterSelectedFiles = new Map<string, FileContent[]>();
  const hunterSurfaceIntents = new Map<string, ReturnType<typeof buildHunterSurfaceIntent>>();
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  for (const config of allConfigs) {
    const selectedFiles = selectFilesForHunter(
      context.files,
      context.surfaceContext,
      config.type as HunterType,
      callGraph,
      context.stateDependencies,
    );
    hunterSelectedFiles.set(config.type, selectedFiles);
    const surfaceIntent = buildHunterSurfaceIntent(
      config.type as HunterType,
      selectedFiles,
      context.surfaceContext,
    );
    const sourceBatchLimit = projectedSourceBatchCharacterLimit(
      context,
      config.type as HunterType,
      metaConfigs.includes(config) ? 'meta' : 'hunter',
      selectedFiles,
      surfaceIntent.targetSurfaces,
      config.model,
    );
    const semanticBatches = selectedFiles.length > 0
      ? batchFilesSemantically(selectedFiles, callGraph, sourceBatchLimit)
      : [];
    hunterBatches.set(
      config.type,
      ensureProjectedSpecificCheckBundles(
        context,
        config.type as HunterType,
        semanticBatches,
        sourceBatchLimit,
      ),
    );
    hunterSurfaceIntents.set(config.type, surfaceIntent);
    // Log top-3 files by size so operators can see at a glance whether the
    // hunter is looking at the right targets (e.g., precision-boundaries on
    // Midnight previously got 1 file / 188 chars — the IOracle interface —
    // and never saw Midnight.sol). Verbosity controlled via
    // ARGUS_HUNTER_SCOPE_LOG_FILES (default 3, set to 0 to disable).
    const topFilesLogCount = envNonNegativeInt('ARGUS_HUNTER_SCOPE_LOG_FILES') ?? 3;
    const totalChars = selectedFiles.reduce((sum, file) => sum + file.chars, 0);
    console.error(
      `[HUNT] Hunter scope ${config.type}: ${selectedFiles.length} file(s), ${totalChars.toLocaleString()} chars`,
    );
    if (topFilesLogCount > 0 && selectedFiles.length > 0) {
      const top = [...selectedFiles]
        .sort((a, b) => b.chars - a.chars)
        .slice(0, topFilesLogCount);
      const sample = top
        .map((f) => `${f.path.split('/').slice(-2).join('/')} (${f.chars.toLocaleString()}c)`)
        .join(', ');
      const overflow = selectedFiles.length > topFilesLogCount
        ? `, +${selectedFiles.length - topFilesLogCount} more`
        : '';
      console.error(`[HUNT] Hunter scope ${config.type} top: ${sample}${overflow}`);
    }
  }
  context.hunterSurfaceIntents = Object.fromEntries(hunterSurfaceIntents);

  const batchCount = Math.max(...[...hunterBatches.values()].map((batches) => batches.length), 0);
  const hunterProvider = getRouter().getProviderForRole('hunter').name;
  const requestedParallelism = pattern.reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0);
  const perRoundParallelism = hunterProvider === 'anthropic'
    ? Math.max(1, Math.min(requestedParallelism || 1, ANTHROPIC_PARALLEL_LIMIT))
    : providerParallelLimit(hunterProvider, requestedParallelism);
  const metaProvider = getRouter().getProviderForRole('meta_hunter').name;
  const requestedMetaParallelism = metaConfigs.reduce(
    (sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0),
    0,
  );
  const metaParallelism = providerParallelLimit(metaProvider, requestedMetaParallelism);

  const estimatedTotalCalls =
    pattern.reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0) +
    Math.max(0, roundsToRun - 1) *
      pattern
        .filter((config) => reconSelectedHunters.size === 0 || reconSelectedHunters.has(config.type))
        .reduce((sum, config) => sum + (hunterBatches.get(config.type)?.length ?? 0), 0);
  console.error(
    `[HUNT] ${pattern.length} hunters × ${roundsToRun} rounds × ${batchCount} batch${batchCount > 1 ? 'es' : ''} = ~${estimatedTotalCalls} pattern calls (${perRoundParallelism} parallel per round)`,
  );
  if (perRoundParallelism < requestedParallelism) {
    console.error(
      `[HUNT] Provider '${hunterProvider}' concurrency cap active: ${requestedParallelism} requested → ${perRoundParallelism} actual`,
    );
  }

  // Pre-load all system prompts (one per hunter type, shared across rounds).
  // Includes both pattern AND meta hunters so meta calls don't block on loadPrompt().
  const systemPrompts = new Map<string, string>();
  await Promise.all(
    allConfigs.map(async (config) => {
      if (!systemPrompts.has(config.type)) {
        systemPrompts.set(config.type, await loadPrompt(config.promptPath));
      }
    }),
  );

  // 3. Progressive rounds
  const allFindings: FindingV2[] = [];
  const allCandidates: CandidateV2[] = [];
  const allHunterResults: HunterRunResult[] = [];
  const hunterOutputIssues: HunterOutputIssue[] = [];
  const blockedSourceDecisions = new Map<string, BudgetBlockedSourceWork['reason']>();
  let totalCost = 0;

  // Cumulative context passed between rounds
  let cumulativeFindings: PriorFinding[] = [];
  let cumulativeRejections: PriorRejection[] = [];
  let cumulativeCandidates: PriorCandidate[] = [];

  const arithmeticBoundaryFacts = analyzeArithmeticBoundaryFacts(context.files);
  const targetedTasks = buildTargetedDiscoveryTasks(
    context,
    context.files,
    {
      ...auditEffortDefaults(effortProfile).targetedDiscovery,
      analysisFacts: arithmeticBoundaryFacts,
    },
  );
  if (targetedTasks.length > 0) {
    const targetedSpanId = tracer.startSpan('phase', 'hunt_targeted_discovery', phaseSpanId);
    const targetedParallelism = Math.max(
      1,
      envPositiveInt('ARGUS_TARGETED_DISCOVERY_PARALLEL') ?? Math.min(4, perRoundParallelism || 1),
    );
    console.error(
      `\n[HUNT] Targeted discovery: ${targetedTasks.length} deterministic micro-task(s) (${targetedParallelism} parallel)`,
    );
    const configByType = new Map(allConfigs.map((config) => [config.type, config]));
    const taskFns: Array<() => Promise<SingleRunResult>> = [];
    const taskKeys: string[] = [];
    for (let taskIdx = 0; taskIdx < targetedTasks.length; taskIdx++) {
      const task = targetedTasks[taskIdx];
      const config = configByType.get(task.hunter) ?? buildConfig(task.hunter, context.profile.chain);
      const prompt = systemPrompts.get(config.type) ?? await loadPrompt(config.promptPath);
      systemPrompts.set(config.type, prompt);
      if (!config || !prompt) {
        console.error(`[HUNT] Targeted discovery skipped ${task.id}: no hunter config/prompt for ${task.hunter}`);
        continue;
      }
      const sourceFiles = context.protocolContextRouting?.mode === 'projected'
        ? targetedPromptSourceFiles(task, context.files) : undefined;
      const deliveries = sourceFiles ? fitProjectedBatchesToPromptBudget(
        context, [{ files: sourceFiles, checkIds: [] }],
        (batch) => {
          const index = taskFns.length;
          const prepared = prepareTargetedDiscoveryPrompt(task, config, index, prompt, context, batch.files);
          return hunterPromptBudgetDecision(context, prepared.directSystemPrompt, {
            cacheablePrefix: prepared.targetedPrefix, variableTail: prepared.targetedPrompt,
            prompt: [prepared.targetedPrefix, prepared.targetedPrompt].filter(Boolean).join('\n\n'),
          }, { model: config.model, role: 'hunter', callName: `targeted_${task.hunter}_${index}` });
        }, { lane: targetedSourceLane(task), blockedDecisions: blockedSourceDecisions },
      ).batches.map((batch) => batch.files) : [undefined];
      for (const delivery of deliveries) {
        const deliveryIdx = taskFns.length;
        taskKeys.push(`${task.hunter}::${deliveryIdx}::${task.id}`);
        taskFns.push(() => runTargetedDiscoveryCall(
          task, config, deliveryIdx, prompt, context, tracer, targetedSpanId, delivery,
        ));
      }
    }

    const targetedResults = await runWithConcurrencyLimit(taskFns, targetedParallelism, context.signal);
    let targetedFindingsCount = 0;
    let targetedCandidatesCount = 0;
    for (let i = 0; i < targetedResults.length; i++) {
      const settled = targetedResults[i];
      const [hunterType, taskIdxStr, taskId] = (taskKeys[i] ?? 'unknown::0::unknown').split('::');
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: 0,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          candidatesCount: r.candidates.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
          outputStatus: r.outputStatus,
          invalidCandidates: r.invalidCandidates,
          normalizationWarnings: r.normalizationWarnings,
          rawOutputChars: r.rawOutputChars,
          callName: r.callName,
          callId: r.callId,
          promptManifestId: r.promptManifestId,
          taskId: r.taskId,
        });
        if (r.outputStatus !== 'ok') {
          hunterOutputIssues.push({
            hunter: r.hunterType,
            round: 0,
            batch: r.batch,
            model: r.model,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
            callName: r.callName,
            callId: r.callId,
            promptManifestId: r.promptManifestId,
            taskId: r.taskId,
          });
        }
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        allCandidates.push(...r.candidates);
        for (const f of r.findings) {
          cumulativeFindings.push({
            id: f.id,
            type: f.type,
            severity: f.severity,
            file: f.file,
            function: f.function,
            description: f.description,
            identityKey: variantAwareFindingKey(f),
          });
        }
        for (const candidate of r.candidates) {
          cumulativeCandidates.push(candidateToPriorCandidate(candidate));
        }
        targetedFindingsCount += r.findings.length;
        targetedCandidatesCount += r.candidates.length;
      } else if (isPolicyRefusalReason(settled.reason)) {
        pushPolicyRefusalHunterResult(allHunterResults, hunterOutputIssues, {
          hunter: hunterType || 'unknown',
          round: 0,
          batch: Number(taskIdxStr) || 0,
          reason: settled.reason,
          callName: `targeted_${hunterType}_${taskIdxStr}`,
        });
      } else {
        // Roadmap §2.4: non-refusal failures keep provider/kind/attempt
        // metadata and land in hunterOutputIssues (Coverage & Provider
        // Health), never an anonymous zero-cost error row.
        pushFailedHunterResult(allHunterResults, hunterOutputIssues, {
          hunter: hunterType || 'unknown',
          round: 0,
          batch: Number(taskIdxStr) || 0,
          reason: settled.reason,
          callName: `targeted_${hunterType}_${taskIdxStr}`,
          error: `[targeted ${taskId}] ${formatSettledError(settled.reason)}`,
        });
      }
    }
    cumulativeFindings = deduplicatePriorFindings(cumulativeFindings);
    cumulativeCandidates = deduplicatePriorCandidates(cumulativeCandidates);
    tracer.endSpan(targetedSpanId, {
      tasks: targetedTasks.length,
      findings: targetedFindingsCount,
      candidates: targetedCandidatesCount,
    });
    console.error(`[HUNT] Targeted discovery: ${targetedFindingsCount} findings, ${targetedCandidatesCount} candidates`);
  }

  // Track which (hunter, batch) pairs were clean across rounds.
  // "Clean" = zero findings, candidates, and rejections (hunter had nothing to say).
  // Only skip in round 3+ — each pair gets at least a fresh sweep (round 1)
  // plus one pass with prior context (round 2) before being declared barren.
  const cleanBatches = new Set<string>();
  const promotedHunters = new Set<string>();
  let roundOneWasBarren = false;
  let endedEarlyAfterBarrenRoundOne = false;

  for (let roundNum = 1; roundNum <= roundsToRun; roundNum++) {
    context.protocolContextRouting?.budgetEstimator.flushCalibration();
    const roundSpanId = tracer.startSpan('phase', `hunt_round_${roundNum}`, phaseSpanId);

    let skippedCount = 0;

    // Recompute batch admission from the recorded calibration sequence.
    // Underestimation can therefore split a later round conservatively; it
    // never merges prior batches because estimator calibration only tightens.
    for (const config of pattern) {
      const selectedFiles = hunterSelectedFiles.get(config.type) ?? [];
      const surfaceIntent = hunterSurfaceIntents.get(config.type);
      const roundSourceBatchLimit = projectedSourceBatchCharacterLimit(
        context,
        config.type as HunterType,
        metaConfigs.includes(config) ? 'meta' : 'hunter',
        selectedFiles,
        surfaceIntent?.targetSurfaces ?? [],
        config.model,
      );
      const semanticBatches = selectedFiles.length > 0
        ? batchFilesSemantically(selectedFiles, callGraph, roundSourceBatchLimit)
        : [];
      const initialRoundBatches = ensureProjectedSpecificCheckBundles(
        context,
        config.type as HunterType,
        semanticBatches,
        roundSourceBatchLimit,
      );
      const roundConfig = buildRoundConfigs(config)[roundNum - 1];
      const admissionPlan = fitProjectedBatchesToPromptBudget(
        context,
        initialRoundBatches,
        (batch, batchIndex) => {
          const routedPrior = routePriorStateForBatch(
            context,
            config.type as HunterType,
            batch.files,
            cumulativeFindings,
            cumulativeRejections,
            cumulativeCandidates,
            roundNum - 1,
          );
          const prepared = prepareSingleHunterPrompt(
            config,
            roundConfig,
            batchIndex,
            batch.files,
            batch.checkIds,
            systemPrompts.get(config.type)!,
            routedPrior.rendered,
            cumulativeCandidates,
            context,
            false,
          );
          return hunterPromptBudgetDecision(context, prepared.directSystemPrompt, prepared.payload, {
            model: config.model, role: 'hunter', callName: `hunter_${config.type}_round${roundNum}_b${batchIndex}`,
          });
        },
        { lane: `hunter-${config.type}`, blockedDecisions: blockedSourceDecisions },
      );
      hunterBatches.set(config.type, admissionPlan.batches);
      if (admissionPlan.omittedCheckIds.length > 0) {
        console.error(
          `[PROTOCOL CONTEXT] ${config.type} round ${roundNum}: ` +
          `${admissionPlan.omittedCheckIds.length} specific check(s) could not fit as complete bundles; ` +
          `retained as blocking routing gaps: ${admissionPlan.omittedCheckIds.join(', ')}`,
        );
      }
      if (admissionPlan.unsplittableBatches > 0) {
        console.error(
          `[HUNT] ${config.type} round ${roundNum}: ${admissionPlan.unsplittableBatches} ` +
          'source unit(s) blocked before dispatch by the projected prompt budget',
        );
      }
    }

    console.error(
      `\n[HUNT] Round ${roundNum}/${roundsToRun}` +
      (roundNum === 1
        ? ' (fresh sweep)'
        : cumulativeFindings.length > 0 || cumulativeCandidates.length > 0 || cumulativeRejections.length > 0
          ? ` (${cumulativeFindings.length} prior findings, ${cumulativeCandidates.length} candidates, ${cumulativeRejections.length} rejections)`
          : ' (no prior context)'),
    );

    // Fire all hunters × all batches in parallel within this round.
    // Track the batch key for each promise so we can identify clean batches.
    const roundTasks: Array<() => Promise<SingleRunResult>> = [];
    const promiseBatchKeys: string[] = []; // parallel array — same index as roundPromises
    const promiseCleanKeys: string[] = [];

    for (const config of pattern) {
      if (
        roundNum > 1 &&
        reconSelectedHunters.size > 0 &&
        !reconSelectedHunters.has(config.type) &&
        !promotedHunters.has(config.type)
      ) {
        skippedCount += hunterBatches.get(config.type)?.length ?? 0;
        continue;
      }

      const roundConfigs = buildRoundConfigs(config);
      const rc = roundConfigs[roundNum - 1];
      const batches = hunterBatches.get(config.type) ?? [];

      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        // Skip batches that were clean in prior rounds for this hunter.
        // "Clean" = hunter had nothing to say (0 findings, candidates, or rejections).
        // Only kicks in for round 3+ — round 2 always runs because the prior
        // context from other hunters/batches might reveal new angles.
        const batchKey = `${config.type}::${batchIdx}`;
        const cleanKey = `${config.type}::${projectedBatchSourceKey(batches[batchIdx].files)}`;
        const hunterIntent = context.hunterSurfaceIntents?.[config.type];
        const earlySkipForThinScope =
          roundNum > 1 &&
          cleanBatches.has(cleanKey) &&
          hunterIntent?.scopePolicy === 'implementation-first' &&
          context.surfaceContext?.scopeSufficiency === 'artifact-heavy';
        if ((roundNum > 2 && cleanBatches.has(cleanKey)) || earlySkipForThinScope) {
          skippedCount++;
          continue;
        }

        promiseBatchKeys.push(batchKey);
        promiseCleanKeys.push(cleanKey);
        const routedPrior = routePriorStateForBatch(
          context,
          config.type as HunterType,
          batches[batchIdx].files,
          cumulativeFindings,
          cumulativeRejections,
          cumulativeCandidates,
          roundNum - 1,
        );
        roundTasks.push(() =>
          runSingleHunterCall(
            config,
            rc,
            batchIdx,
            batches[batchIdx].files,
            batches[batchIdx].checkIds,
            systemPrompts.get(config.type)!,
            routedPrior.rendered,
            cumulativeCandidates,
            context,
            tracer,
            roundSpanId,
          ),
        );
      }
    }

    if (skippedCount > 0) {
      console.error(`[HUNT] Round ${roundNum}: skipped ${skippedCount} clean batch(es) from prior round`);
    }

    const roundResults = await runWithConcurrencyLimit(roundTasks, Math.max(1, perRoundParallelism), context.signal);

    // Collect this round's results
    let roundFindingsCount = 0;
    let roundCandidatesCount = 0;
    let roundRejectionsCount = 0;

    for (let i = 0; i < roundResults.length; i++) {
      const settled = roundResults[i];
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: roundNum,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          candidatesCount: r.candidates.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
          outputStatus: r.outputStatus,
          invalidCandidates: r.invalidCandidates,
          normalizationWarnings: r.normalizationWarnings,
          rawOutputChars: r.rawOutputChars,
          callName: r.callName,
          callId: r.callId,
          promptManifestId: r.promptManifestId,
        });
        if (r.outputStatus !== 'ok') {
          hunterOutputIssues.push({
            hunter: r.hunterType,
            round: roundNum,
            batch: r.batch,
            model: r.model,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
            callName: r.callName,
            callId: r.callId,
            promptManifestId: r.promptManifestId,
          });
        }
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        allCandidates.push(...r.candidates);

        // Accumulate for next round's context
        for (const f of r.findings) {
          cumulativeFindings.push({
            id: f.id,
            type: f.type,
            severity: f.severity,
            file: f.file,
            function: f.function,
            description: f.description,
            identityKey: variantAwareFindingKey(f),
          });
        }
        for (const rej of r.rejections) {
          cumulativeRejections.push(rej);
        }
        for (const candidate of r.candidates) {
          cumulativeCandidates.push(candidateToPriorCandidate(candidate));
        }

        roundFindingsCount += r.findings.length;
        roundCandidatesCount += r.candidates.length;
        roundRejectionsCount += r.rejections.length;

        if (
          roundNum === 1 &&
          reconSelectedHunters.size > 0 &&
          !reconSelectedHunters.has(r.hunterType) &&
          (
            (
              context.hunterSurfaceIntents?.[r.hunterType]?.scopePolicy === 'implementation-first'
                ? (r.findings.length > 0 || r.candidates.length > 0)
                : (r.findings.length > 0 || r.candidates.length > 0 || r.rejections.length > 0)
            )
          )
        ) {
          promotedHunters.add(r.hunterType);
        }
      } else {
        // Recover the hunter identity from promiseBatchKeys[i] (parallel array
        // built during dispatch as "${config.type}::${batchIdx}") so the
        // record isn't attributed to 'unknown' — that makes failed pattern-
        // hunter batches invisible in per-hunter aggregation and hides which
        // hunter actually crashed. Include 3 lines of stack so the next
        // debug pass doesn't have to instrument from scratch.
        const batchKey = promiseBatchKeys[i] ?? 'unknown::0';
        const [hunterType, batchIdxStr] = batchKey.split('::');
        if (isPolicyRefusalReason(settled.reason)) {
          pushPolicyRefusalHunterResult(allHunterResults, hunterOutputIssues, {
            hunter: hunterType || 'unknown',
            round: roundNum,
            batch: Number(batchIdxStr) || 0,
            reason: settled.reason,
            callName: `hunter_${hunterType}_round${roundNum}_b${batchIdxStr}`,
          });
          continue;
        }
        const err = formatSettledError(settled.reason);
        // Roadmap §2.4: same metadata discipline as the refusal path —
        // provider/kind/attempts survive and the lane is visible in
        // hunterOutputIssues instead of a bare anonymous error row.
        pushFailedHunterResult(allHunterResults, hunterOutputIssues, {
          hunter: hunterType || 'unknown',
          round: roundNum,
          batch: Number(batchIdxStr) || 0,
          reason: settled.reason,
          callName: `hunter_${hunterType}_round${roundNum}_b${batchIdxStr}`,
          error: err,
        });
      }
    }

    // Populate cleanBatches: if a (hunter, batch) pair produced nothing
    // (0 findings, candidates, or rejections), mark it clean so subsequent rounds skip it.
    for (let i = 0; i < roundResults.length; i++) {
      const settled = roundResults[i];
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        if (r.outputStatus === 'ok' && r.findings.length === 0 && r.candidates.length === 0 && r.rejections.length === 0) {
          cleanBatches.add(promiseCleanKeys[i]);
        }
      }
      // Failed calls are NOT marked clean — they should be retried next round.
    }

    // Dedup cumulative findings between rounds so subsequent rounds
    // don't get bloated context with duplicates
    cumulativeFindings = deduplicatePriorFindings(cumulativeFindings);
    cumulativeRejections = deduplicatePriorRejections(cumulativeRejections);
    cumulativeCandidates = deduplicatePriorCandidates(cumulativeCandidates);

    tracer.endSpan(roundSpanId, {
      round: roundNum,
      findings_this_round: roundFindingsCount,
      candidates_this_round: roundCandidatesCount,
      rejections_this_round: roundRejectionsCount,
      cumulative_findings: cumulativeFindings.length,
      cumulative_candidates: cumulativeCandidates.length,
      cumulative_rejections: cumulativeRejections.length,
    });

    console.error(
      `[HUNT] Round ${roundNum}: ${roundFindingsCount} findings, ${roundCandidatesCount} candidates, ${roundRejectionsCount} rejections`,
    );

    // A rejected task is a coverage failure, not evidence that the surface
    // was clean. In particular, do not let the opt-in barren-round escape
    // hatch terminate an audit after every provider lane threw/refused.
    const roundHadOutputIssues = roundResults.some(
      (settled) => settled.status === 'rejected' || settled.value.outputStatus !== 'ok',
    );

    if (roundNum === 1 && roundFindingsCount === 0 && roundCandidatesCount === 0 && roundRejectionsCount === 0 && !roundHadOutputIssues) {
      roundOneWasBarren = true;
    }

    // BARREN-ROUND-1 HANDLING (2026-06-03 reversal).
    //
    // The legacy behavior was: if round 1 produced nothing, break out of
    // the round loop entirely. The reasoning ("no findings and no
    // rejections to build on") is wrong — round 2 + round 3 run at
    // ESCALATED effort and re-process the same code with a "refute or
    // build on prior candidates" directive. Even with no candidates
    // from round 1, a stronger effort pass can still surface novel
    // findings that the round-1 budget didn't allow. Skipping rounds
    // 2-3 on a barren round 1 is exactly the wrong move on a well-
    // defended protocol where round-1 low effort can't crack the surface.
    //
    // New behavior: always continue to rounds 2-3. The earlier "fresh
    // path-hunter pass" fallback was a workaround for the same root
    // cause; with the round loop continuing, the meta-hunter dispatch
    // at the END of the round loop handles synthesis correctly.
    //
    // Opt back into the legacy break via
    // ARGUS_BREAK_ON_BARREN_ROUND1=1 — defensive escape hatch for the
    // rare case where round 1 truly indicates a wrong scope and rounds
    // 2-3 will only waste tokens.
    if (
      roundOneWasBarren &&
      roundNum === 1 &&
      roundsToRun > 1 &&
      process.env.ARGUS_BREAK_ON_BARREN_ROUND1 === '1'
    ) {
      console.error(
        '[HUNT] Round 1 barren AND ARGUS_BREAK_ON_BARREN_ROUND1=1 set; stopping. Default behavior would continue to round 2-3 at escalated effort.',
      );
      endedEarlyAfterBarrenRoundOne = true;
      break;
    }
    if (roundOneWasBarren && roundNum === 1 && roundsToRun > 1) {
      console.error(
        '[HUNT] Round 1 barren — continuing to round 2 at escalated effort. ' +
        'Rounds 2-3 re-run with refute-or-build directive; LLMs sometimes ' +
        'surface novel findings from re-reading the same code at higher effort.',
      );
    }

    // ROUND-1-SUFFICIENT EARLY EXIT (2026-06-03 reversal).
    //
    // The legacy default was: if round 1 produced ≥ 6 findings+candidates,
    // skip rounds 2-3. The reasoning was "keep falsifier busy, dodge SDK
    // idle-timeouts on long round 2-3 thinking windows". Observed in the
    // polygon-run3 trace as `8 candidates ≥ 6; skipping follow-on pattern
    // rounds` — which directly contradicts the user's standing directive
    // "i don't care if resources are wasted, don't leave out any valuable
    // thing". A round-1 batch at LOW effort cannot exhaustively reason;
    // rounds 2-3 at escalated effort have a chance to surface findings
    // round 1 missed, especially with the audit-rediscovery tagger now
    // suppressing known-issue noise so rounds 2-3 don't grind on the
    // already-disclosed surface.
    //
    // New default: 0 = gate disabled, ALL rounds run. Opt back into the
    // legacy savings via ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES=6 (or
    // any positive integer) for cost-bounded scoped runs.
    const sufficientThreshold = Number(process.env.ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES ?? 0);
    if (
      roundNum === 1 &&
      sufficientThreshold > 0 &&
      roundsToRun > 1 &&
      (roundFindingsCount + roundCandidatesCount) >= sufficientThreshold
    ) {
      console.error(
        `[HUNT] Round 1 produced ${roundFindingsCount} findings + ${roundCandidatesCount} candidates (≥ ${sufficientThreshold}); skipping follow-on pattern rounds — opt-in via ARGUS_HUNT_ROUND1_SUFFICIENT_CANDIDATES=${sufficientThreshold}. Unset (or =0) to force all rounds.`,
      );
      break;
    }
  }

  context.protocolContextRouting?.budgetEstimator.flushCalibration();
  // Admission is a decision about one payload, not the durable work list.
  // Retain full source/check bundles so a changed wave can recover a range
  // that an earlier preflight could not admit (including split-cap residuals).
  const originalMetaBatches = new Map<string, ProjectedHunterBatch[]>();
  for (const config of metaConfigs) {
    const selectedFiles = hunterSelectedFiles.get(config.type) ?? [];
    const metaSourceBatchLimit = projectedSourceBatchCharacterLimit(
      context,
      config.type as HunterType,
      'meta',
      selectedFiles,
      hunterSurfaceIntents.get(config.type)?.targetSurfaces ?? [],
      config.model,
    );
    const semanticBatches = selectedFiles.length > 0
      ? batchFilesSemantically(selectedFiles, callGraph, metaSourceBatchLimit)
      : [];
    const initialMetaBatches = ensureProjectedSpecificCheckBundles(
      context,
      config.type as HunterType,
      semanticBatches,
      metaSourceBatchLimit,
    );
    originalMetaBatches.set(config.type, initialMetaBatches);
    const admissionPlan = fitProjectedBatchesToPromptBudget(
      context,
      initialMetaBatches,
      (batch, batchIndex) => {
        const prepared = prepareMetaHunterPrompt(
          config,
          batchIndex,
          batch.files,
          batch.checkIds,
          systemPrompts.get(config.type)!,
          cumulativeFindings,
          cumulativeRejections,
          cumulativeCandidates,
          context,
          false,
        );
        return hunterPromptBudgetDecision(context, prepared.directSystemPrompt, prepared.payload, {
          model: config.model, role: 'meta_hunter', callName: `hunter_${config.type}_meta_b${batchIndex}`,
        });
      },
      { lane: `meta-${config.type}`, blockedDecisions: blockedSourceDecisions },
    );
    hunterBatches.set(config.type, admissionPlan.batches);
    if (admissionPlan.omittedCheckIds.length > 0) {
      console.error(
        `[PROTOCOL CONTEXT] ${config.type} meta: ` +
        `${admissionPlan.omittedCheckIds.length} specific check(s) could not fit as complete bundles; ` +
        `retained as blocking routing gaps: ${admissionPlan.omittedCheckIds.join(', ')}`,
      );
    }
    if (admissionPlan.unsplittableBatches > 0) {
      console.error(
        `[HUNT] ${config.type} meta: ${admissionPlan.unsplittableBatches} ` +
        'source unit(s) blocked before dispatch by the projected prompt budget',
      );
    }
  }

  // 4. Run meta-hunters (chain-hunter / path-hunter) with cumulative context.
  //
  // Plan #3 (chain-hunter gate inversion, 2026-05-31): meta dispatch USED to
  // require `cumulativeFindings>0 || cumulativeCandidates>0`. That gate
  // silently starved chain-hunter whenever pattern hunters produced clean
  // output — exactly what happens on heavily-gated audits (Optimism with
  // the source-read gate + typed rules killing the noise floor). Now we
  // accept THREE valid input sources:
  //   (a) prior pattern findings
  //   (b) prior pattern candidates
  //   (c) the relational graph alone (when available + non-empty)
  // The graph IS evidence; chain-hunter's prompt already treats it as
  // ground truth via the injected `<relational_context>` slice.
  const relationalHasContent =
    context.relationalAvailable !== false &&
    (context.relationalGraph?.nodes.size ?? 0) > 0;
  if (
    runMetaHunters &&
    metaConfigs.length > 0 &&
    (cumulativeFindings.length > 0 || cumulativeCandidates.length > 0 || relationalHasContent)
  ) {
    const metaSpanId = tracer.startSpan('phase', 'hunt_meta', phaseSpanId);
    console.error(`\n[HUNT] Running ${metaConfigs.length} meta-hunter(s) with ${cumulativeFindings.length} prior findings and ${cumulativeCandidates.length} candidates...`);

    // Track which (hunterType, batchIdx) each promise corresponds to so we
    // can attribute rejections correctly. Without this, the catch-side
    // hardcoded `hunter: 'path-hunter'`, mislabeling every chain-hunter /
    // adversarial crash as a path-hunter error.
    type PromiseMeta = { hunterType: string; batchIdx: number };
    let metaFindingsCount = 0;

    // Inline helper: dispatch a wave of meta configs in parallel, collect
    // their results into cumulative + global aggregates, and return the
    // candidates produced by this wave so the next wave can see them.
    // Used to split the meta phase into two sub-waves (slot-graph first,
    // then chain-hunter + adversarial) so slot-graph's REAL verdicts flow
    // into chain-hunter as `<slot_graph_composition_seeds>`. Without this
    // split, all meta hunters run in parallel and chain-hunter sees only
    // pattern-hunter candidates as priorCandidates.
    const dispatchMetaWave = async (
      configs: HunterConfig[],
      priorFindings: PriorFinding[],
      priorRejections: PriorRejection[],
      priorCandidates: PriorCandidate[],
    ): Promise<CandidateV2[]> => {
      const tasks: Array<() => Promise<SingleRunResult>> = [];
      const owners: PromiseMeta[] = [];
      for (const metaConfig of configs) {
        const currentBatches = originalMetaBatches.get(metaConfig.type) ?? [];
        const admissionPlan = fitProjectedBatchesToPromptBudget(
          context,
          currentBatches,
          (batch, batchIndex) => {
            const prepared = prepareMetaHunterPrompt(
              metaConfig,
              batchIndex,
              batch.files,
              batch.checkIds,
              systemPrompts.get(metaConfig.type)!,
              priorFindings,
              priorRejections,
              priorCandidates,
              context,
              false,
            );
            return hunterPromptBudgetDecision(context, prepared.directSystemPrompt, prepared.payload, {
              model: metaConfig.model, role: 'meta_hunter', callName: `hunter_${metaConfig.type}_meta_b${batchIndex}`,
            });
          },
          { lane: `meta-${metaConfig.type}`, blockedDecisions: blockedSourceDecisions },
        );
        const batches = admissionPlan.batches;
        hunterBatches.set(metaConfig.type, batches);
        if (admissionPlan.omittedCheckIds.length > 0) {
          console.error(
            `[PROTOCOL CONTEXT] ${metaConfig.type} meta wave: ` +
            `${admissionPlan.omittedCheckIds.length} specific check(s) could not fit as complete bundles; ` +
            `retained as blocking routing gaps: ${admissionPlan.omittedCheckIds.join(', ')}`,
          );
        }
        if (admissionPlan.unsplittableBatches > 0) {
          console.error(
            `[HUNT] ${metaConfig.type} meta wave: ${admissionPlan.unsplittableBatches} ` +
            'source unit(s) blocked before dispatch by the projected prompt budget',
          );
        }
        for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
          tasks.push(
            () => runMetaHunterCall(
              metaConfig,
              batchIdx,
              batches[batchIdx].files,
              batches[batchIdx].checkIds,
              systemPrompts.get(metaConfig.type)!,
              priorFindings,
              priorRejections,
              priorCandidates,
              context,
              tracer,
              metaSpanId,
            ),
          );
          owners.push({ hunterType: metaConfig.type, batchIdx });
        }
      }

      const settledList = await runWithConcurrencyLimit(
        tasks,
        metaParallelism,
        context.signal,
      );
      const waveCandidates: CandidateV2[] = [];

      for (let i = 0; i < settledList.length; i++) {
        const settled = settledList[i];
        const owner = owners[i] ?? { hunterType: 'unknown', batchIdx: 0 };
        if (settled.status === 'fulfilled') {
          const r = settled.value;
          allHunterResults.push({
            hunter: r.hunterType,
            round: 0, // meta-round
            batch: r.batch,
            model: r.model,
            findingsCount: r.findings.length,
            candidatesCount: r.candidates.length,
            rejectionsCount: r.rejections.length,
            costUsd: r.costUsd,
            durationMs: r.durationMs,
            effort: r.effort,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
            callName: r.callName,
            callId: r.callId,
            promptManifestId: r.promptManifestId,
          });
          if (r.outputStatus !== 'ok') {
            hunterOutputIssues.push({
              hunter: r.hunterType,
              round: 0,
              batch: r.batch,
              model: r.model,
              outputStatus: r.outputStatus,
              invalidCandidates: r.invalidCandidates,
              normalizationWarnings: r.normalizationWarnings,
              rawOutputChars: r.rawOutputChars,
              callName: r.callName,
              callId: r.callId,
              promptManifestId: r.promptManifestId,
            });
          }
          totalCost += r.costUsd;
          allFindings.push(...r.findings);
          allCandidates.push(...r.candidates);
          waveCandidates.push(...r.candidates);
          metaFindingsCount += r.findings.length;
        } else {
          if (isPolicyRefusalReason(settled.reason)) {
            pushPolicyRefusalHunterResult(allHunterResults, hunterOutputIssues, {
              hunter: owner.hunterType,
              round: 0,
              batch: owner.batchIdx,
              reason: settled.reason,
              callName: `hunter_${owner.hunterType}_meta_b${owner.batchIdx}`,
            });
            continue;
          }
          const err = formatSettledError(settled.reason);
          pushFailedHunterResult(allHunterResults, hunterOutputIssues, {
            hunter: owner.hunterType,
            round: 0,
            batch: owner.batchIdx,
            reason: settled.reason,
            callName: `hunter_${owner.hunterType}_meta_b${owner.batchIdx}`,
            error: err,
          });
        }
      }

      return waveCandidates;
    };

    // Wave 1: slot-graph alone. Runs FIRST so its surviving candidates can
    // be injected as composition seeds for wave 2's chain-hunter.
    const wave1Configs = metaConfigs.filter((c) => c.type === 'slot-graph');
    const wave2Configs = metaConfigs.filter((c) => c.type !== 'slot-graph');

    let wave1Candidates: CandidateV2[] = [];
    if (wave1Configs.length > 0) {
      wave1Candidates = await dispatchMetaWave(
        wave1Configs,
        cumulativeFindings,
        cumulativeRejections,
        cumulativeCandidates,
      );
    }

    // Wave 2: everyone else (chain-hunter, adversarial, path-hunter alias).
    // Sees the wave-1 slot-graph candidates as part of priorCandidates so
    // `buildSlotGraphCompositionSeedsSegment` can render them in chain-
    // hunter's payload. Wave-1 returns `CandidateV2[]` (raw hunter output);
    // convert to `PriorCandidate[]` to match the dispatch signature.
    if (wave2Configs.length > 0) {
      const wave1AsPrior = wave1Candidates.map(candidateToPriorCandidate);
      await dispatchMetaWave(
        wave2Configs,
        cumulativeFindings,
        cumulativeRejections,
        [...cumulativeCandidates, ...wave1AsPrior],
      );
    }

    tracer.endSpan(metaSpanId, { meta_findings: metaFindingsCount });
    console.error(`[HUNT] Meta-hunters: ${metaFindingsCount} findings`);
  } else if (
    runMetaHunters &&
    endedEarlyAfterBarrenRoundOne &&
    metaConfigs.some((config) => config.type === 'path-hunter' || config.type === 'chain-hunter') &&
    context.surfaceContext?.scopeSufficiency === 'implementation-bearing' &&
    (context.recon.hunterSelectionMode ?? 'default') === 'guided'
  ) {
    const metaSpanId = tracer.startSpan('phase', 'hunt_meta_fallback', phaseSpanId);
    const fallbackConfigs = metaConfigs.filter(
      (config) => config.type === 'path-hunter' || config.type === 'chain-hunter',
    );
    console.error('\n[HUNT] Running fallback chain/path-hunter pass after barren round 1...');

    type PromiseMeta = { hunterType: string; batchIdx: number };
    const metaTasks: Array<() => Promise<SingleRunResult>> = [];
    const metaPromiseOwners: PromiseMeta[] = [];
    for (const metaConfig of fallbackConfigs) {
      const batches = fitProjectedBatchesToPromptBudget(
        context,
        originalMetaBatches.get(metaConfig.type) ?? [],
        (batch, batchIndex) => {
          const prepared = prepareMetaHunterPrompt(
            metaConfig, batchIndex, batch.files, batch.checkIds,
            systemPrompts.get(metaConfig.type)!, [], [], [], context, false,
          );
          return hunterPromptBudgetDecision(context, prepared.directSystemPrompt, prepared.payload, {
            model: metaConfig.model, role: 'meta_hunter', callName: `hunter_${metaConfig.type}_meta_b${batchIndex}`,
          });
        },
        { lane: `meta-${metaConfig.type}`, blockedDecisions: blockedSourceDecisions },
      ).batches;
      hunterBatches.set(metaConfig.type, batches);
      for (let batchIdx = 0; batchIdx < batches.length; batchIdx++) {
        metaTasks.push(
          () => runMetaHunterCall(
            metaConfig,
            batchIdx,
            batches[batchIdx].files,
            batches[batchIdx].checkIds,
            systemPrompts.get(metaConfig.type)!,
            [],
            [],
            [],
            context,
            tracer,
            metaSpanId,
          ),
        );
        metaPromiseOwners.push({ hunterType: metaConfig.type, batchIdx });
      }
    }

    const metaResults = await runWithConcurrencyLimit(metaTasks, metaParallelism, context.signal);
    let metaFindingsCount = 0;

    for (let i = 0; i < metaResults.length; i++) {
      const settled = metaResults[i];
      const owner = metaPromiseOwners[i] ?? { hunterType: 'chain-hunter', batchIdx: 0 };
      if (settled.status === 'fulfilled') {
        const r = settled.value;
        allHunterResults.push({
          hunter: r.hunterType,
          round: 0,
          batch: r.batch,
          model: r.model,
          findingsCount: r.findings.length,
          candidatesCount: r.candidates.length,
          rejectionsCount: r.rejections.length,
          costUsd: r.costUsd,
          durationMs: r.durationMs,
          effort: r.effort,
          outputStatus: r.outputStatus,
          invalidCandidates: r.invalidCandidates,
          normalizationWarnings: r.normalizationWarnings,
          rawOutputChars: r.rawOutputChars,
          callName: r.callName,
          callId: r.callId,
          promptManifestId: r.promptManifestId,
        });
        if (r.outputStatus !== 'ok') {
          hunterOutputIssues.push({
            hunter: r.hunterType,
            round: 0,
            batch: r.batch,
            model: r.model,
            outputStatus: r.outputStatus,
            invalidCandidates: r.invalidCandidates,
            normalizationWarnings: r.normalizationWarnings,
            rawOutputChars: r.rawOutputChars,
            callName: r.callName,
            callId: r.callId,
            promptManifestId: r.promptManifestId,
          });
        }
        totalCost += r.costUsd;
        allFindings.push(...r.findings);
        allCandidates.push(...r.candidates);
        metaFindingsCount += r.findings.length;
      } else {
        if (isPolicyRefusalReason(settled.reason)) {
          pushPolicyRefusalHunterResult(allHunterResults, hunterOutputIssues, {
            hunter: owner.hunterType,
            round: 0,
            batch: owner.batchIdx,
            reason: settled.reason,
            callName: `hunter_${owner.hunterType}_meta_b${owner.batchIdx}`,
          });
          continue;
        }
        const err = formatSettledError(settled.reason);
        pushFailedHunterResult(allHunterResults, hunterOutputIssues, {
          hunter: owner.hunterType,
          round: 0,
          batch: owner.batchIdx,
          reason: settled.reason,
          callName: `hunter_${owner.hunterType}_meta_b${owner.batchIdx}`,
          error: err,
        });
      }
    }

    tracer.endSpan(metaSpanId, { meta_findings: metaFindingsCount });
    console.error(`[HUNT] Fallback chain/path-hunter: ${metaFindingsCount} findings`);
  } else if (runMetaHunters && _meta.length > 0) {
    console.error(metaConfigs.length === 0
      ? '\n[HUNT] Skipping meta-hunters: disabled by memory policy'
      : '\n[HUNT] Skipping meta-hunters: no prior findings, no candidates, and no relational graph');
  }

  // Reconcile from the terminal lane records instead of incrementing only
  // fulfilled promises. Refused/failed lanes carry the sum of every priced
  // runner attempt, so retry spend cannot disappear from hunter totals.
  totalCost = allHunterResults.reduce((sum, result) => sum + result.costUsd, 0);

  // 5. Deduplicate all findings across all rounds + meta
  const deduped = deduplicateFindings(allFindings);

  tracer.endSpan(phaseSpanId, {
    total_findings_raw: allFindings.length,
    total_findings_deduped: deduped.length,
    total_candidates: allCandidates.length,
    hunters_used: [...pattern, ...metaConfigs].map(c => c.type),
    rounds: roundsToRun,
    batches: batchCount,
    total_cost_usd: totalCost,
  });

  // AUDIT-REDISCOVERY CANDIDATE TAGGING (protocol-agnostic). Runs after
  // all hunter output is collected but BEFORE candidate-promotion sees the
  // candidate ledger. Every candidate is checked against the matched
  // protocol profile's `historicalExploitClasses` regardless of the
  // hunter-assigned status — we don't trust the hunter to always
  // self-falsify a re-discovery.
  //
  // Tagged candidates carry the matched class so candidate-promotion can
  // refuse to promote them to findings, and the report layer can bucket
  // them into an explicit AUDIT-REDISCOVERY section.
  //
  // FINDINGS are tagged elsewhere: the falsifier audit-rediscovery gate
  // (src/verify/falsifier.ts) handles already-elevated findings during
  // falsification, recording a triage/needs-context adjudication that the
  // evidence reducer publishes with an AUDIT-REDISCOVERY blocker. Doing it twice
  // here would double-prefix the blocker string. Single source of truth
  // per finding.
  const protocolEntry = context.protocolMatch?.entry;
  const historicalClasses = protocolEntry?.historicalExploitClasses ?? [];
  const typedRules = protocolEntry?.notABugRules ?? [];
  const protocolId = protocolEntry?.id ?? 'unknown';
  // Roadmap §Phase 4 (rework): NO destructive candidate reduction here. Raw
  // emitted candidates flow to the orchestrator, which canonicalizes ONCE
  // after invariant enrichment with the audit's source context — so
  // mergedCandidateIds, contributing evidence records, and per-candidate
  // source status survive on the canonical claims instead of being lost at
  // a pre-enrichment dedup. Tagging runs per raw candidate (idempotent).
  const rawCandidates = allCandidates;
  let auditRediscoveryTagged = 0;
  let notABugRuleTagged = 0;

  // Convert a candidate to the FindingV2 shape the matcher consumes.
  // Hoist out of the loop so we only build the shim object once per
  // candidate even when both matchers run.
  const candidateToFindingShape = (c: CandidateV2): FindingV2 => ({
    id: c.id,
    type: c.type as FindingV2['type'],
    severity: (c.severityGuess ?? 'medium') as FindingV2['severity'],
    confidence: 0,
    chain: 'evm' as FindingV2['chain'],
    file: c.file,
    lines: c.lines ?? [1, 1],
    function: c.function,
    codeSnippet: '',
    description: c.hypothesis,
    brokenAssumption: c.rootCause ?? c.invariant,
    exploitScenario: [c.evidence, c.nextProbe].filter(Boolean) as string[],
    prerequisites: [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: '',
    perspective: c.hunter,
  });

  if (historicalClasses.length > 0 || typedRules.length > 0) {
    for (const candidate of rawCandidates) {
      // (a) historicalExploitClasses match — already-public exploit class.
      if (historicalClasses.length > 0) {
        const match = matchesHistoricalExploitClass(
          {
            type: candidate.type,
            description: candidate.hypothesis,
            brokenAssumption: candidate.rootCause ?? candidate.invariant,
            exploitScenario: [candidate.evidence, candidate.nextProbe].filter(Boolean) as string[],
          },
          historicalClasses,
        );
        if (match) {
          candidate.auditRediscoveryMatch = {
            matchedClass: match.class,
            phraseHits: match.phraseHits,
            overlapCount: match.overlapCount,
            overlapRatio: match.overlapRatio,
          };
          auditRediscoveryTagged++;
        }
      }

      // (b) typed notABugRule match with authoritative-docs gating.
      // Mirrors falsifier.ts:1018-1063 auto-reject logic for findings,
      // applied symmetrically at candidate stage. Only rules that cite
      // authoritative documentation (Spearbit/Blackthorn/Immunefi/CVE/
      // protocol docs) trigger the block — softer "convention" rules are
      // left for the falsifier's severity-aware downgrade path.
      if (typedRules.length > 0 && !candidate.notABugRuleMatch) {
        const matches = matchNotABugRules(
          candidateToFindingShape(candidate),
          typedRules,
          { protocolId },
          { validateAtLoad: false },
        );
        // pickActiveMatch with score >= 0.6 + confidence >= medium mirrors
        // the active threshold used in falsifier.ts:999.
        const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'medium');
        const authoritativeText = [
          active?.rule.killReason,
          active?.rule.rationale,
          active?.rule.evidenceSource,
        ].filter(Boolean).join(' ');
        if (active && citesAuthoritativeDocumentation(authoritativeText)) {
          candidate.notABugRuleMatch = {
            ruleId: active.rule.id,
            killReason: preserveForTrace(active.rule.killReason ?? ''),
            score: active.score,
            confidence: active.rule.confidence ?? 'medium',
          };
          notABugRuleTagged++;
        }
      }
    }

    if (auditRediscoveryTagged > 0 || notABugRuleTagged > 0) {
      console.error(
        `[HUNT] Candidate audit-rediscovery tagger: ` +
        `${auditRediscoveryTagged} historicalExploitClass match(es) ` +
        `(of ${historicalClasses.length} class entries), ` +
        `${notABugRuleTagged} authoritative-docs notABugRule match(es) ` +
        `(of ${typedRules.length} typed rules) ` +
        `against protocol '${protocolId}'. ` +
        `Tagged candidates will NOT be promoted to findings.`
      );
    }
  }

  context.protocolContextRouting?.budgetEstimator.flushCalibration();
  return {
    findings: deduped,
    candidates: rawCandidates,
    targetedDiscoveryTasks: targetedTasks,
    arithmeticBoundaryFacts,
    totalFindingsRaw: allFindings.length,
    hunterResults: allHunterResults,
    hunterOutputIssues,
    totalCostUsd: totalCost,
  };
}

// ─── Meta-Hunter Call ────────────────────────────────────────────────────────

interface PreparedMetaHunterPrompt {
  payload: ReturnType<typeof buildHunterPayload>;
  protocolProjection?: ProtocolContextProjection;
  directSystemPrompt: string;
  priorContext: string;
  codeContent: string;
  relationalSlice: string;
  synthesisDirective: string;
}

function prepareMetaHunterPrompt(
  config: HunterConfig,
  batchIdx: number,
  batch: FileContent[],
  checkIds: readonly string[],
  systemPrompt: string,
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
  priorCandidates: PriorCandidate[],
  context: AuditContext,
  recordProjection = true,
): PreparedMetaHunterPrompt {
  const callName = `hunter_${config.type}_meta_b${batchIdx}`;
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  const routedPrior = routePriorStateForBatch(
    context,
    config.type as HunterType,
    batch,
    priorFindings,
    priorRejections,
    priorCandidates,
    HUNTER_ROUNDS,
  );
  const priorFindingSummary = routedPrior.findings.map((finding) => ({
    id: finding.id,
    type: finding.type,
    location: { file: finding.file, function: finding.function },
  }));
  let preamble = '';
  const isChainOrPath = config.type === 'chain-hunter' || config.type === 'path-hunter';
  if (isChainOrPath && context.protocolMatch && callGraph) {
    preamble = buildPathHunterPreamble(
      context.protocolMatch,
      callGraph,
      context.valueLocations ?? [],
      priorFindingSummary,
      context.hypotheses,
      context.invariants,
      context.profile.chain,
      context.stateDependencies,
      context.unresolvedDependencies,
      { includeProtocolProfileContext: context.protocolContextRouting?.mode !== 'projected' },
    );
    preamble = stripLegacyGraphBlocks(preamble);
  }

  const { directive: unavailableDirective, slice: relationalSlice } =
    buildChainHunterRelationalSegment(config.type, context);
  const invariantsSegment = buildProtocolInvariantsSegment(config.type, context, {
    includeProfile: context.protocolContextRouting?.mode !== 'projected' && !preamble,
    includeRecon: !preamble,
  });
  const slotGraphSegment = buildSlotGraphSegment(config.type, context);
  const slotGraphSeedsSegment = buildSlotGraphCompositionSeedsSegment(config.type, routedPrior.candidates);
  const priorContext = [
    buildRootCauseContext(routedPrior.findings, routedPrior.rejections),
    routedPrior.rendered,
  ].filter(Boolean).join('\n\n');
  const codeContent = formatBatchCode(batch, context.profile.language);
  const synthesisDirective = buildMetaHunterSynthesisDirective(config.type);
  const protocolProjection = protocolProjectionForCall(
    context,
    callName,
    'meta',
    config.type as HunterType,
    0,
    batch,
    checkIds,
    priorCandidates,
    recordProjection,
  );
  const payload = buildHunterPayload(
    priorContext,
    context,
    config.type as HunterType,
    [
      context.protocolContextRouting?.mode === 'projected' ? '' : synthesisDirective,
      unavailableDirective,
      invariantsSegment,
      slotGraphSegment,
      slotGraphSeedsSegment,
      relationalSlice,
      preamble,
      codeContent,
    ].filter(Boolean).join('\n\n'),
    {
      protocolProjection,
      protocolContextMode: context.protocolContextRouting?.mode ?? 'legacy-full',
      roundDirective: context.protocolContextRouting?.mode === 'projected'
        ? synthesisDirective
        : undefined,
    },
  );
  return {
    payload,
    protocolProjection,
    directSystemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
    priorContext,
    codeContent,
    relationalSlice,
    synthesisDirective,
  };
}

/**
 * Run a meta-hunter after all pattern rounds complete.
 * Path-hunter receives a call-graph-driven preamble; adversarial gets
 * profit-first framing grounded in the same prior audit context.
 */
async function runMetaHunterCall(
  config: HunterConfig,
  batchIdx: number,
  batch: FileContent[],
  checkIds: readonly string[],
  systemPrompt: string,
  priorFindings: PriorFinding[],
  priorRejections: PriorRejection[],
  priorCandidates: PriorCandidate[],
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<SingleRunResult> {
  const callName = `hunter_${config.type}_meta_b${batchIdx}`;
  const spanId = tracer.startSpan(
    'phase',
    `meta_${config.type}_b${batchIdx}`,
    parentSpanId,
  );

  // Meta-hunter effort is split per type, NOT a single 'max' hardcode.
  // History: the original line was `const effort = 'max' as const` and the
  // Fix #3 from 2026-06-02 attempted to dial adversarial down via
  // DEFAULT_EFFORT.hunter_adversarial — that field is never consulted on
  // this path, so the change had ZERO runtime effect. Result observed in
  // the post-fix run: `[adversarial] 0 findings, 0 candidates ($4.0919)`
  // because at `max` on Opus 4.7 the extended-thinking budget swallows
  // the output budget and the model exits before emitting structured JSON.
  //
  //   - adversarial: 'high' — reasoning capacity remains substantial on the
  //     audit-selected provider while preserving output budget. The hunter's
  //     job is composition, not exhaustive proof.
  //   - chain-hunter / path-hunter: 'max' kept — these genuinely benefit
  //     from deep synthesis of the relational graph and prior candidates;
  //     they tend to emit terse single-line citations so the output budget
  //     isn't strained the same way.
  //
  // Configuration is audit-scoped rather than read from ambient environment.
  // Graph-heavy chain/path composition retains max effort; adversarial and
  // slot-graph composition use the high baseline so output remains available.
  const effort = config.type === 'chain-hunter' || config.type === 'path-hunter'
    ? 'max' as const
    : DEFAULT_EFFORT.meta_hunter;
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[HUNTER ${config.type} meta b${batchIdx}] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  const {
    payload,
    protocolProjection,
    directSystemPrompt,
    priorContext,
    codeContent,
    relationalSlice,
    synthesisDirective,
  } = prepareMetaHunterPrompt(
    config,
    batchIdx,
    batch,
    checkIds,
    systemPrompt,
    priorFindings,
    priorRejections,
    priorCandidates,
    context,
  );

  try {
    const promptBudget = hunterPromptBudgetDecision(context, directSystemPrompt, payload, {
      model: config.model, role: 'meta_hunter', callName,
    });
    if (protocolProjection && promptBudget) {
      bindProtocolContextPrompt(protocolProjection, payload.cacheablePrefix, promptBudget);
    }
    assertPromptBudgetAdmission(promptBudget, context, batch, `meta-${config.type}`);
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: payload.variableTail.length > 0 ? payload.variableTail : payload.prompt,
        cacheableUserPrefix: payload.variableTail.length > 0 ? payload.cacheablePrefix : undefined,
        model: config.model,
        systemPrompt: directSystemPrompt,
        callName,
        providerRole: 'meta_hunter',
        maxTurns: metaHunterMaxTurns(),
        effort,
        cwd: context.repoPath,
        outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
        promptComponents: {
          protocol_context_stable: protocolProjection?.stableContent ?? '',
          protocol_context_variable: protocolProjection?.variableContent ?? '',
          prior_context: priorContext,
          source_bundle: codeContent,
          relational_context: relationalSlice,
          meta_directive: synthesisDirective,
        },
        onProgress,
      },
      tracer,
      spanId,
    );
    calibrateHunterPromptBudget(context, callName, config.type, promptBudget);

    const parsedOutput = parseDirectHunterFindings(result.text, config.type, {
      stopReason: result.stopReason,
      outputTokens: result.usage.output_tokens,
      toolCalls: result.toolCalls.length,
    });
    const findings = parsedOutput.findings.map(raw =>
      rawFindingToV2(raw, context, config.type, 0),
    );
    const candidates = rawCandidatesToV2(parsedOutput.candidates, config.type, 0, batchIdx, 'm');
    recordProjectedSourceDelivery(context, batch, `meta-${config.type}`, parsedOutput.outputStatus, findings.length + candidates.length, checkIds);
    const rejections: PriorRejection[] = [];
    context.protocolContextRouting?.tracker.recordOutcome(
      callName,
      parsedOutput.outputStatus,
      findings.length + candidates.length + rejections.length,
    );

    for (const f of findings) {
      const findingSpanId = tracer.startSpan('finding', f.id, spanId);
      tracer.endSpan(findingSpanId, {
        finding_id: f.id,
        type: f.type,
        severity: f.severity,
        file: f.file,
        function: f.function,
        hunter: config.type,
        round: 0,
        batch: batchIdx,
      });
      f.trace_id = findingSpanId;
    }

    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      batch: batchIdx,
      effort,
      findings_count: findings.length,
      candidates_count: candidates.length,
      invalid_candidates: parsedOutput.invalidCandidates,
      normalization_warnings: parsedOutput.normalizationWarnings,
      output_status: parsedOutput.outputStatus,
      raw_output_chars: result.text.length,
      // Preserve the FULL raw model output in the trace. When a hunter
      // emits 0 findings + 0 candidates (e.g., the polygon-run3
      // adversarial $2.65 zero-output case), the only forensic signal
      // left is the raw text — without it we can't tell whether the
      // model produced no output, malformed JSON, an error message, or
      // ran out of budget mid-emit. Disk space is cheaper than re-running.
      // Cap via ARGUS_TRACE_TRUNCATE_CHARS (default unlimited).
      raw_output_ref: tracer.captureRawArtifact(result.text),
      cost_usd: result.costUsd,
    });

    // C4: emit graph-citation telemetry for chain-hunter (and path-hunter
    // alias). Reveals how many of the nodes we injected actually got cited
    // back, so we can tell whether the slice is doing useful work.
    logChainHunterCitations(context, config.type, findings);

    return {
      hunterType: config.type,
      round: 0,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      candidates,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
      outputStatus: parsedOutput.outputStatus,
      invalidCandidates: parsedOutput.invalidCandidates,
      normalizationWarnings: parsedOutput.normalizationWarnings,
      rawOutputChars: result.text.length,
      callName,
      ...ledgerIdentityForCall(callName),
    };
  } catch (err) {
    if (!(err instanceof ProjectedSourceBudgetError)) context.protocolContextRouting?.tracker.recordOutcome(callName, 'provider-failure', 0);
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, { error: errorMsg });
    throw err;
  }
}

export function targetedPromptSourceFiles(task: DiscoveryTask, files: readonly FileContent[]): PromptSourceFile[] {
  return task.sourceSlices.map((slice) => {
    const source = files.find((file) => file.path === slice.file);
    if (!source) throw new Error('targeted source identity unavailable');
    const lines = source.content.split('\n');
    const startOffset = lines.slice(0, slice.startLine - 1).reduce((sum, line) => sum + line.length + 1, 0);
    if (source.content.slice(startOffset, startOffset + slice.content.length) !== slice.content) {
      throw new Error('targeted source range does not match current source');
    }
    const contentLines = slice.content.split('\n');
    return { ...source, content: slice.content, chars: slice.content.length, promptSourceRange: {
      sourceSha256: promptSourceRange(source).sourceSha256,
      startOffset, endOffset: startOffset + slice.content.length, totalSourceChars: source.content.length,
      startLine: slice.startLine, endLine: slice.startLine + contentLines.length - 1,
      startColumn: 1, endColumn: contentLines.at(-1)!.length + 1,
    } };
  });
}

export function prepareTargetedDiscoveryPrompt(
  task: DiscoveryTask,
  config: HunterConfig,
  taskIdx: number,
  systemPrompt: string,
  context: AuditContext,
  sourceFiles?: readonly FileContent[],
  recordProjection = false,
) {
  const callName = `targeted_${task.hunter}_${taskIdx}`;
  const isChainOrPathTargeted = config.type === 'chain-hunter' || config.type === 'path-hunter';
  const { directive: unavailableDirective, slice: relationalSlice } =
    buildChainHunterRelationalSegment(config.type, context);
  const targetedSupportContext = [
    context.protocolContextRouting?.mode === 'projected'
      ? ''
      : buildLegacyTargetedProtocolContextSegment(config.type as HunterType, context.protocolMatch),
    buildProtocolInvariantsSegment(config.type, context, {
      includeProfile: context.protocolContextRouting?.mode !== 'projected',
      includeRecon: true,
    }),
    buildSlotGraphSegment(config.type, context),
    isChainOrPathTargeted ? unavailableDirective : '',
    isChainOrPathTargeted ? relationalSlice : '',
    isChainOrPathTargeted
      ? '<prior_audit_context rounds_completed="0"><targeted_note>Pattern hunter rounds have not run for this microtask. Compose only from the deterministic targeted task, protocol invariants, slot graph seeds, and relational context supplied here.</targeted_note></prior_audit_context>'
      : '',
  ].filter(Boolean).join('\n\n');

  const targetedTaskPrompt = sourceFiles
    ? [formatDiscoveryTaskPrompt({ ...task, sourceSlices: [] }, context.profile.language),
        'This delivery may contain only part of the task source. Unseen proof obligations remain unresolved, never disproved by absence.',
        ...task.sourceSlices.map((slice) => `Source role ${slice.file}:${slice.startLine}-${slice.endLine}: ${slice.reason}`),
        formatBatchCode([...sourceFiles], context.profile.language)].join('\n\n')
    : formatDiscoveryTaskPrompt(task, context.profile.language);

  const prompt = [
    '<targeted_audit_context>',
    `chain=${context.recon.chain}`,
    `framework=${context.recon.framework}`,
    `language=${context.recon.language}`,
    `protocol=${context.protocolMatch?.entry.displayName ?? 'unknown'}`,
    `hunter=${task.hunter}`,
    `related_files=${task.relatedFiles.join(', ')}`,
    '</targeted_audit_context>',
    '',
    targetedSupportContext,
    targetedSupportContext ? '' : '',
    targetedTaskPrompt,
  ].join('\n');
  const protocolProjection = context.protocolContextRouting?.mode === 'projected'
    ? projectProtocolContext(context.protocolContextRouting.catalog, {
        phase: 'hunter',
        hunter: task.hunter,
        round: 0,
        batchFiles: sourceFiles ? sourceFiles.map((file) => file.path) : [task.primaryFile, ...task.relatedFiles],
        completeBatchFiles: projectedCompleteSourcePaths(sourceFiles ?? []),
        checkIds: [],
        batchFunctions: task.primaryFunction ? [task.primaryFunction] : [],
        surfaces: protocolSurfacesForFiles(
          context,
          task.hunter,
          [task.primaryFile, ...task.relatedFiles],
        ),
      })
    : undefined;
  if (protocolProjection && recordProjection) {
    context.protocolContextRouting?.tracker.recordProjection(callName, protocolProjection.manifest);
  }
  const targetedPrefix = protocolProjection?.stableContent ?? '';
  const targetedPrompt = [protocolProjection?.variableContent, prompt].filter(Boolean).join('\n\n');
  const directSystemPrompt = buildDirectOutputSystemPrompt(systemPrompt);
  return { targetedPrefix, targetedPrompt, targetedTaskPrompt, directSystemPrompt, protocolProjection, relationalSlice, targetedSupportContext };
}

async function runTargetedDiscoveryCall(
  task: DiscoveryTask,
  config: HunterConfig,
  taskIdx: number,
  systemPrompt: string,
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
  sourceFiles?: readonly FileContent[],
): Promise<SingleRunResult> {
  const callName = `targeted_${task.hunter}_${taskIdx}`;
  const spanId = tracer.startSpan('phase', `targeted_${task.hunter}_${task.id}`, parentSpanId);
  const effort = targetedDiscoveryEffort(task.score);
  const { targetedPrefix, targetedPrompt, targetedTaskPrompt, directSystemPrompt, protocolProjection, relationalSlice, targetedSupportContext } =
    prepareTargetedDiscoveryPrompt(task, config, taskIdx, systemPrompt, context, sourceFiles, true);
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0 ? ` ${Math.round(progress * 100)}%` : '';
    const line = `[TARGET ${task.hunter} ${task.id}][codex] ${phase}${normalized}${message ? ` ${message}` : ''}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };
  try {
    const promptBudget = hunterPromptBudgetDecision(context, directSystemPrompt, {
      cacheablePrefix: targetedPrefix,
      variableTail: targetedPrompt,
      prompt: [targetedPrefix, targetedPrompt].filter(Boolean).join('\n\n'),
    }, { model: config.model, role: 'hunter', callName });
    if (protocolProjection && promptBudget) {
      bindProtocolContextPrompt(protocolProjection, targetedPrefix, promptBudget);
    }
    assertPromptBudgetAdmission(promptBudget, context, sourceFiles, targetedSourceLane(task));
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: targetedPrompt,
        ...(targetedPrefix ? { cacheableUserPrefix: targetedPrefix } : {}),
        model: config.model,
        systemPrompt: directSystemPrompt,
        callName,
        maxTurns: targetedDiscoveryMaxTurns(),
        effort,
        cwd: context.repoPath,
        outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
        promptComponents: {
          protocol_context_stable: protocolProjection?.stableContent ?? '',
          protocol_context_variable: protocolProjection?.variableContent ?? '',
          targeted_task: targetedTaskPrompt,
          relational_context: relationalSlice,
          support_context: targetedSupportContext,
        },
        onProgress,
      },
      tracer,
      spanId,
    );
    calibrateHunterPromptBudget(context, callName, config.type, promptBudget);

    const parsedOutput = parseDirectHunterFindings(result.text, config.type, {
      stopReason: result.stopReason,
      outputTokens: result.usage.output_tokens,
      toolCalls: result.toolCalls.length,
    });
    const findings = parsedOutput.findings.map(raw =>
      rawFindingToV2(raw, context, config.type, 0),
    );
    const candidates = rawCandidatesToV2(parsedOutput.candidates, config.type, 0, taskIdx, 't');
    recordProjectedSourceDelivery(context, sourceFiles ?? [], targetedSourceLane(task), parsedOutput.outputStatus, findings.length + candidates.length);
    const rejections: PriorRejection[] = [];
    context.protocolContextRouting?.tracker.recordOutcome(
      callName,
      parsedOutput.outputStatus,
      findings.length + candidates.length + rejections.length,
    );

    for (const f of findings) {
      const findingSpanId = tracer.startSpan('finding', f.id, spanId);
      tracer.endSpan(findingSpanId, {
        finding_id: f.id,
        type: f.type,
        severity: f.severity,
        file: f.file,
        function: f.function,
        hunter: config.type,
        round: 0,
        batch: taskIdx,
        targeted_task: task.id,
      });
      f.trace_id = findingSpanId;
    }

    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      task_id: task.id,
      task_source: task.source,
      effort,
      findings_count: findings.length,
      candidates_count: candidates.length,
      invalid_candidates: parsedOutput.invalidCandidates,
      normalization_warnings: parsedOutput.normalizationWarnings,
      output_status: parsedOutput.outputStatus,
      raw_output_chars: result.text.length,
      raw_output_ref: tracer.captureRawArtifact(result.text),
      cost_usd: result.costUsd,
      token_usage: result.usage,
    });

    return {
      hunterType: config.type,
      round: 0,
      batch: taskIdx,
      model: config.model,
      effort,
      findings,
      candidates,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
      outputStatus: parsedOutput.outputStatus,
      invalidCandidates: parsedOutput.invalidCandidates,
      normalizationWarnings: parsedOutput.normalizationWarnings,
      rawOutputChars: result.text.length,
      callName,
      taskId: task.id,
      ...ledgerIdentityForCall(callName),
    };
  } catch (err) {
    if (!(err instanceof ProjectedSourceBudgetError)) context.protocolContextRouting?.tracker.recordOutcome(callName, 'provider-failure', 0);
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      task_id: task.id,
      effort,
      error: errorMsg,
    });
    throw err;
  }
}

// ─── Single Hunter Call ─────────────────────────────────────────────────────

interface SingleRunResult {
  hunterType: string;
  round: number;
  batch: number;
  model: string;
  effort: string;
  findings: FindingV2[];
  candidates: CandidateV2[];
  rejections: PriorRejection[];
  costUsd: number;
  durationMs: number;
  outputStatus: HunterOutputStatus;
  invalidCandidates: number;
  normalizationWarnings: string[];
  rawOutputChars: number;
  callName: string;
  callId?: string;
  promptManifestId?: string;
  taskId?: string;
}

interface PreparedSingleHunterPrompt {
  payload: ReturnType<typeof buildHunterPayload>;
  protocolProjection?: ProtocolContextProjection;
  directSystemPrompt: string;
  codeContent: string;
  relationalSlice: string;
}

function prepareSingleHunterPrompt(
  config: HunterConfig,
  roundConfig: RoundConfig,
  batchIdx: number,
  batch: FileContent[],
  checkIds: readonly string[],
  systemPrompt: string,
  priorContext: string,
  routingCandidates: PriorCandidate[],
  context: AuditContext,
  recordProjection = true,
): PreparedSingleHunterPrompt {
  const callName = `hunter_${config.type}_round${roundConfig.round}_b${batchIdx}`;
  const codeContent = formatBatchCode(batch, context.profile.language);
  const callGraph = context.deterministic?.callGraph as CallGraph | undefined;
  const isChainOrPath = config.type === 'chain-hunter' || config.type === 'path-hunter';
  let preamble =
    isChainOrPath && context.protocolMatch && callGraph
      ? buildPathHunterPreamble(
          context.protocolMatch,
          callGraph,
          context.valueLocations ?? [],
          [],
          context.hypotheses,
          context.invariants,
          context.profile.chain,
          context.stateDependencies,
          context.unresolvedDependencies,
          { includeProtocolProfileContext: context.protocolContextRouting?.mode !== 'projected' },
        )
      : '';
  if (isChainOrPath && preamble) preamble = stripLegacyGraphBlocks(preamble);

  const { directive: unavailableDirective, slice: relationalSlice } =
    buildChainHunterRelationalSegment(config.type, context);
  const invariantsSegment = buildProtocolInvariantsSegment(config.type, context, {
    includeProfile: context.protocolContextRouting?.mode !== 'projected' && !preamble,
    includeRecon: !preamble,
  });
  const slotGraphSegment = buildSlotGraphSegment(config.type, context);
  const protocolProjection = protocolProjectionForCall(
    context,
    callName,
    'hunter',
    config.type as HunterType,
    roundConfig.round,
    batch,
    checkIds,
    routingCandidates,
    recordProjection,
  );
  const payload = buildHunterPayload(
    priorContext,
    context,
    config.type as HunterType,
    [
      unavailableDirective,
      invariantsSegment,
      slotGraphSegment,
      relationalSlice,
      preamble,
      codeContent,
    ].filter(Boolean).join('\n\n'),
    {
      protocolProjection,
      protocolContextMode: context.protocolContextRouting?.mode ?? 'legacy-full',
      roundDirective: context.protocolContextRouting?.mode === 'projected'
        ? roundConfig.directive
        : undefined,
    },
  );
  return {
    payload,
    protocolProjection,
    directSystemPrompt: buildDirectOutputSystemPrompt(systemPrompt),
    codeContent,
    relationalSlice,
  };
}

/**
 * Execute one hunter call: one type, one round, one batch.
 *
 * Prompt assembly:
 *   - System prompt: tuned .md file, byte-for-byte, with a minimal
 *     transport shim that asks for direct JSON output
 *   - User prompt: structured context + source code only
 */
async function runSingleHunterCall(
  config: HunterConfig,
  roundConfig: RoundConfig,
  batchIdx: number,
  batch: FileContent[],
  checkIds: readonly string[],
  systemPrompt: string,
  priorContext: string,
  routingCandidates: PriorCandidate[],
  context: AuditContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<SingleRunResult> {
  const { round } = roundConfig;
  const callName = `hunter_${config.type}_round${round}_b${batchIdx}`;
  const effort = roundConfig.effortOverride ?? config.effort;
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[HUNTER ${config.type} r${round} b${batchIdx}][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  const spanId = tracer.startSpan(
    'phase',
    `hunter_${config.type}_round${round}_b${batchIdx}`,
    parentSpanId,
  );
  const {
    payload,
    protocolProjection,
    directSystemPrompt,
    codeContent,
    relationalSlice: relationalSliceSingle,
  } = prepareSingleHunterPrompt(
    config,
    roundConfig,
    batchIdx,
    batch,
    checkIds,
    systemPrompt,
    priorContext,
    routingCandidates,
    context,
  );

  try {
    const promptBudget = hunterPromptBudgetDecision(context, directSystemPrompt, payload, {
      model: config.model, role: 'hunter', callName,
    });
    if (protocolProjection && promptBudget) {
      bindProtocolContextPrompt(protocolProjection, payload.cacheablePrefix, promptBudget);
    }
    assertPromptBudgetAdmission(promptBudget, context, batch, `hunter-${config.type}`);
    const result: AgentCallResult = await agentCallAuto(
      {
        prompt: payload.variableTail.length > 0 ? payload.variableTail : payload.prompt,
        cacheableUserPrefix: payload.variableTail.length > 0 ? payload.cacheablePrefix : undefined,
        model: config.model,
        systemPrompt: directSystemPrompt,
        callName,
        maxTurns: hunterMaxTurns(),
        effort,
        cwd: context.repoPath,
        outputSchema: DIRECT_HUNTER_OUTPUT_SCHEMA,
        promptComponents: {
          protocol_context_stable: protocolProjection?.stableContent ?? '',
          protocol_context_variable: protocolProjection?.variableContent ?? '',
          prior_context: priorContext,
          source_bundle: codeContent,
          relational_context: relationalSliceSingle,
          round_directive: roundConfig.directive,
        },
        onProgress,
      },
      tracer,
      spanId,
    );
    calibrateHunterPromptBudget(context, callName, config.type, promptBudget);

    const parsedOutput = parseDirectHunterFindings(result.text, config.type, {
      stopReason: result.stopReason,
      outputTokens: result.usage.output_tokens,
      toolCalls: result.toolCalls.length,
    });
    const findings = parsedOutput.findings.map(raw =>
      rawFindingToV2(raw, context, config.type, round),
    );
    const candidates = rawCandidatesToV2(parsedOutput.candidates, config.type, round, batchIdx, 'h');
    recordProjectedSourceDelivery(context, batch, `hunter-${config.type}`, parsedOutput.outputStatus, findings.length + candidates.length, checkIds);
    const rejections: PriorRejection[] = [];
    context.protocolContextRouting?.tracker.recordOutcome(
      callName,
      parsedOutput.outputStatus,
      findings.length + candidates.length + rejections.length,
    );

    // Log each finding as a span
    for (const f of findings) {
      const findingSpanId = tracer.startSpan('finding', f.id, spanId);
      tracer.endSpan(findingSpanId, {
        finding_id: f.id,
        type: f.type,
        severity: f.severity,
        file: f.file,
        function: f.function,
        hunter: config.type,
        round,
        batch: batchIdx,
      });
      f.trace_id = findingSpanId;
    }

    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      round,
      batch: batchIdx,
      effort,
      findings_count: findings.length,
      candidates_count: candidates.length,
      rejections_count: rejections.length,
      invalid_candidates: parsedOutput.invalidCandidates,
      normalization_warnings: parsedOutput.normalizationWarnings,
      output_status: parsedOutput.outputStatus,
      raw_output_chars: result.text.length,
      // Full raw model output — see the meta-hunter span for rationale.
      raw_output_ref: tracer.captureRawArtifact(result.text),
      cost_usd: result.costUsd,
      token_usage: result.usage,
    });

    // C4: emit chain-hunter graph-citation telemetry from the single-call
    // path too (covers fallback path-hunter pass + any future direct
    // chain-hunter dispatch outside the meta path).
    logChainHunterCitations(context, config.type, findings);

    return {
      hunterType: config.type,
      round,
      batch: batchIdx,
      model: config.model,
      effort,
      findings,
      candidates,
      rejections,
      costUsd: result.costUsd,
      durationMs: result.durationMs,
      outputStatus: parsedOutput.outputStatus,
      invalidCandidates: parsedOutput.invalidCandidates,
      normalizationWarnings: parsedOutput.normalizationWarnings,
      rawOutputChars: result.text.length,
      callName,
      ...ledgerIdentityForCall(callName),
    };
  } catch (err) {
    if (!(err instanceof ProjectedSourceBudgetError)) context.protocolContextRouting?.tracker.recordOutcome(callName, 'provider-failure', 0);
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, {
      model: config.model,
      hunter: config.type,
      round,
      batch: batchIdx,
      effort,
      error: errorMsg,
    });
    throw err;
  }
}

// ─── Finding Conversion ─────────────────────────────────────────────────────

function rawFindingToV2(
  raw: RawFinding,
  context: AuditContext,
  hunterType: string,
  round: number,
): FindingV2 {
  const finding: FindingV2 = {
    // Base Finding fields
    id: raw.id,
    type: raw.type as FindingV2['type'],
    severity: raw.severity as FindingV2['severity'],
    confidence: 0, // deprecated in v2 — use reasoning chain instead
    chain: context.profile.chain,
    file: normalizeClaimPath(raw.location.file),
    lines: [raw.location.line ?? 0, raw.location.endLine ?? raw.location.line ?? 0],
    function: raw.location.function,
    codeSnippet: raw.evidence.codeSnippet,
    description: raw.evidence.description,
    brokenAssumption: raw.evidence.brokenAssumption,
    exploitScenario: raw.evidence.exploitScenario,
    prerequisites: raw.evidence.prerequisites,
    recommendation: raw.recommendation,
    references: raw.references ?? [],
    validated: false,
    excluded: false,

    // V2 extensions
    trace_id: '', // set after span creation
    audit_id: context.auditId,
    perspective: `${hunterType}_r${round}`,
    reasoning: inferReasoningFromRawFinding(raw.evidence, hunterType),

    // Carry exploit path through for falsifier path tracing
    hunterExploitPath: raw.exploitPath
      ? {
          entryPoint: raw.exploitPath.entryPoint,
          sinkOperation: raw.exploitPath.sinkOperation,
          attackerControlAtSink: raw.exploitPath.attackerControlAtSink as 'full' | 'partial',
          economicModel: raw.exploitPath.economicModel,
        }
      : undefined,
  };
  finding.rootCauseKey = deriveRootCauseKey({
    type: finding.type,
    file: finding.file,
    function: finding.function,
    description: finding.description,
    brokenAssumption: finding.brokenAssumption,
    hunterExploitPath: finding.hunterExploitPath,
  });
  return finding;
}

/**
 * Raw → V2 candidate conversion (release-blocker fix): candidate IDs are
 * namespaced AT CONVERSION TIME with hunter + round + batch
 * (`${hunter}_r${round}_b${batch}_${emittedId}`). Hunters all emit
 * unnamespaced ids ('CAND-001', …) that collide across hunters/rounds;
 * assigning globally-unique artifact ids HERE — before the single
 * canonicalization boundary — means every downstream reference (canonical
 * claims, contributions, leads, promoted findings, serialization) shares the
 * same unique id and no post-hoc representative-only rewrite can desync
 * claims from pipeline candidates.
 *
 * Line ranges are also normalized at conversion (positive integers, ordered
 * bounds, non-finite rejected) so every downstream consumer sees clean spans.
 */
function rawCandidateToV2(
  raw: RawCandidate,
  hunterType: string,
  round: number,
  batch: number,
  /** Occurrence index of this emitted id within the batch — 0 unless the
   * model repeated the same emitted id in one batch. */
  occurrence = 0,
  /** Lane discriminator (review fix): round 0 is shared by lanes with
   * INDEPENDENT batch counters — targeted discovery passes the global
   * taskIdx while meta hunters pass a per-hunter batchIdx, and a targeted
   * task can itself be typed 'chain-hunter'. Without the lane letter both
   * lanes emit `chain-hunter_r0_b0_CAND-001` and the id-keyed
   * claimId/policy maps silently overwrite. */
  lane: 'm' | 't' | 'h' = 'h',
): CandidateV2 {
  const range = normalizeLineRange(
    raw.location.line ? [raw.location.line, raw.location.endLine ?? raw.location.line] : undefined,
  );
  return {
    id: `${hunterType}_r${round}_b${lane}${batch}_${raw.id}${occurrence > 0 ? `~${occurrence + 1}` : ''}`,
    type: raw.type,
    status: raw.status,
    severityGuess: raw.severityGuess,
    file: normalizeClaimPath(raw.location.file),
    function: raw.location.function,
    lines: range ? [range.start, range.end] : undefined,
    hypothesis: raw.hypothesis,
    evidence: raw.evidence,
    nextProbe: raw.nextProbe,
    blocker: raw.blocker,
    rootCause: raw.rootCause,
    invariant: raw.invariant,
    invariantTargetId: raw.invariantTargetId,
    actor: raw.actor,
    controlledVariables: raw.controlledVariables,
    impactAsset: raw.impactAsset,
    falsificationCondition: raw.falsificationCondition,
    probeType: raw.probeType,
    runtimeDependency: raw.runtimeDependency,
    severityRationale: raw.severityRationale,
    duplicateRisk: raw.duplicateRisk,
    sourcePremises: raw.sourcePremises?.map((premise) => ({
      ...premise,
      file: normalizeClaimPath(premise.file),
    })),
    hunter: hunterType,
    round,
    batch,
  };
}

/**
 * Convert one hunter call's raw candidates with globally-unique ids.
 * Emitted ids are unique per (hunter, round, batch) after namespacing; a
 * model that repeats an id WITHIN one batch gets a `~N` occurrence suffix so
 * uniqueness holds even against malformed output.
 *
 * Exported for tests that verify the raw-conversion identity contract
 * (release-blocker fix 1).
 */
export function rawCandidatesToV2(
  raws: RawCandidate[],
  hunterType: string,
  round: number,
  batch: number,
  lane: 'm' | 't' | 'h' = 'h',
): CandidateV2[] {
  const occurrences = new Map<string, number>();
  return raws.map((raw) => {
    const occurrence = occurrences.get(raw.id) ?? 0;
    occurrences.set(raw.id, occurrence + 1);
    return rawCandidateToV2(raw, hunterType, round, batch, occurrence, lane);
  });
}

function candidateToPriorCandidate(candidate: CandidateV2): PriorCandidate {
  return {
    id: candidate.id,
    type: candidate.type,
    status: candidate.status,
    severityGuess: candidate.severityGuess,
    file: candidate.file,
    function: candidate.function,
    lines: candidate.lines,
    hypothesis: candidate.hypothesis,
    evidence: candidate.evidence,
    nextProbe: candidate.nextProbe,
    blocker: candidate.blocker,
    rootCause: candidate.rootCause,
    invariant: candidate.invariant,
    invariantTargetId: candidate.invariantTargetId,
    actor: candidate.actor,
    controlledVariables: candidate.controlledVariables,
    impactAsset: candidate.impactAsset,
    falsificationCondition: candidate.falsificationCondition,
    probeType: candidate.probeType,
    runtimeDependency: candidate.runtimeDependency,
    severityRationale: candidate.severityRationale,
    duplicateRisk: candidate.duplicateRisk,
    hunter: candidate.hunter,
    sourcePremises: candidate.sourcePremises?.map((premise) => ({
      kind: premise.kind,
      file: normalizeClaimPath(premise.file),
      line: premise.line,
      endLine: premise.endLine,
      subject: premise.subject,
      expectation: premise.expectation,
      expectedValue: premise.expectedValue,
    })),
  };
}

function ensureUniqueFindingIds(findings: FindingV2[]): FindingV2[] {
  const seen = new Map<string, number>();
  return findings.map((finding) => {
    const count = seen.get(finding.id) ?? 0;
    seen.set(finding.id, count + 1);
    if (count === 0) return finding;
    return {
      ...finding,
      originalFindingId: finding.originalFindingId ?? finding.id,
      id: `${finding.id}-${count + 1}`,
    };
  });
}

// ─── Prior-Round Dedup Helpers ──────────────────────────────────────────────

/**
 * Dedup prior findings so the context injected into subsequent rounds
 * isn't bloated with duplicates from parallel hunter calls in the same round.
 */
export function deduplicatePriorFindings(findings: PriorFinding[]): PriorFinding[] {
  const seen = new Map<string, { finding: PriorFinding; count: number }>();
  for (const f of findings) {
    const key = f.identityKey ??
      `${f.file}::${f.function ?? ''}::${f.type}::${normalizeIdentifier(f.description).slice(0, 160)}`;
    const existing = seen.get(key);
    if (!existing) {
      seen.set(key, { finding: f, count: f.corroborationCount ?? 1 });
    } else {
      existing.count += (f.corroborationCount ?? 1);
      // Keep the longer description (more detail)
      if (f.description.length > existing.finding.description.length) {
        existing.finding = f;
      }
    }
  }
  return Array.from(seen.values()).map(({ finding, count }) => ({
    ...finding,
    corroborationCount: count,
  }));
}

function deduplicatePriorRejections(rejections: PriorRejection[]): PriorRejection[] {
  const seen = new Map<string, PriorRejection>();
  for (const r of rejections) {
    const key = `${r.type.toLowerCase()}::${r.file}::${r.function}`;
    if (!seen.has(key)) {
      seen.set(key, r);
    }
  }
  return Array.from(seen.values());
}

function deduplicatePriorCandidates(candidates: PriorCandidate[]): PriorCandidate[] {
  const seen = new Map<string, PriorCandidate>();
  for (const c of candidates) {
    const key = `${c.type.toLowerCase()}::${c.file}::${c.function ?? ''}::${normalizeIdentifier(c.hypothesis).slice(0, 80)}`;
    const existing = seen.get(key);
    if (!existing || c.evidence.length + c.nextProbe.length > existing.evidence.length + existing.nextProbe.length) {
      seen.set(key, c);
    }
  }
  return Array.from(seen.values());
}

/**
 * Roadmap §Phase 4: the keyed identity dedup (candidateDiscoveryIdentityKey
 * / candidateDiscoveryFamilyKey) is replaced by the shared canonical-claim
 * comparator in ../phases/canonical-claims.js. Winner selection keeps the
 * historical evidence-based score; the duplicateRisk merge annotation is now
 * applied inside canonicalizeDiscoveryClaims itself so every
 * canonicalization boundary annotates identically.
 *
 * NOTE (Phase 4 rework): the pipeline no longer calls this — runCoordinator
 * returns RAW candidates and the orchestrator canonicalizes once, after
 * invariant enrichment, with source context. Retained as an exported
 * utility for standalone callers/tests that need a representative-only view.
 *
 * Release-blocker fix: the post-hoc `ensureUniqueCandidateIds` rewrite was
 * REMOVED — suffixing representative ids after canonicalization desynced
 * them from canonicalClaims[].candidate / mergedCandidateIds / contribution
 * ids. Candidate ids are globally unique by construction now (namespaced at
 * raw-conversion time with hunter+round+batch); standalone callers should
 * pass pipeline-produced candidates.
 */
export function deduplicateCandidates(candidates: CandidateV2[]): CandidateV2[] {
  const claims = canonicalizeDiscoveryClaims(candidates, undefined, { rank: candidateDedupScore });
  return claims.map((claim) => claim.candidate);
}

function candidateDedupScore(candidate: CandidateV2): number {
  const severityRank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const statusRank: Record<string, number> = {
    unproven: 5,
    'needs-poc': 4,
    'needs-context': 3,
    'likely-low': 2,
    'likely-qa': 1,
    falsified: 0,
    'scope-risk': 0,
  };
  return (severityRank[candidate.severityGuess ?? ''] ?? 0) * 100 +
    (statusRank[candidate.status] ?? 0) * 10 +
    (candidate.evidence.length + candidate.nextProbe.length) / 1_000 +
    (candidate.rootCause ? 1 : 0) +
    (candidate.invariant ? 1 : 0) +
    (candidate.falsificationCondition ? 1 : 0);
}

// ─── Final Deduplication ────────────────────────────────────────────────────

/**
 * Deduplicate findings by a protocol-agnostic root-cause fingerprint.
 * When duplicates exist, keep the one with better evidence.
 *
 * Evidence quality heuristic: score = concrete fields present + exploit step count.
 * Severity is a tiebreaker, not the primary selector — a detailed medium
 * beats a vague critical because the falsifier needs evidence to work with.
 * Corroboration count and merged provenance are recorded.
 */
export function deduplicateFindings(findings: FindingV2[]): FindingV2[] {
  const severityOrder: Record<string, number> = {
    critical: 4,
    high: 3,
    medium: 2,
    low: 1,
    info: 0,
  };

  const seen = new Map<string, {
    finding: FindingV2;
    sources: Set<string>;
    ids: Set<string>;
    types: Set<string>;
    variants: Set<string>;
  }>();

  for (const f of findings) {
    const key = variantAwareFindingKey(f);
    const existing = seen.get(key);
    const variant = [
      f.hunterExploitPath?.sinkOperation ?? f.function ?? 'unknown-sink',
      f.exploitScenario?.join(' -> ') ?? f.description.slice(0, 160),
    ].join(' | ');

    if (!existing) {
      seen.set(key, {
        finding: f,
        sources: new Set([f.perspective]),
        ids: new Set([f.id]),
        types: new Set([f.type]),
        variants: new Set([variant]),
      });
    } else {
      existing.sources.add(f.perspective);
      existing.ids.add(f.id);
      existing.types.add(f.type);
      existing.variants.add(variant);
      // Keep the better-evidenced version; severity is tiebreaker
      const newScore = evidenceScore(f);
      const oldScore = evidenceScore(existing.finding);
      if (
        newScore > oldScore ||
        (newScore === oldScore &&
          severityOrder[f.severity] > severityOrder[existing.finding.severity])
      ) {
        existing.finding = f;
      }
    }
  }

  // Annotate findings with corroboration count (structured field + reasoning prose)
  const primaryDeduped = ensureUniqueFindingIds(Array.from(seen.entries()).map(([rootCauseKey, { finding, sources, ids, types, variants }]) => ({
    ...finding,
    rootCauseKey,
    corroborationCount: sources.size,
    mergedFindingIds: [...ids].sort(),
    variantTypes: [...types].sort(),
    mergedVariants: [...variants].sort(),
    sourcePerspectives: [...sources].sort(),
    reasoning: finding.reasoning
      ? {
          ...finding.reasoning,
          evidence_for: [
            ...finding.reasoning.evidence_for,
            ...(sources.size > 1
              ? [`Corroborated by ${sources.size} independent sources: ${[...sources].join(', ')}`]
              : []),
            ...(types.size > 1
              ? [`Merged duplicate variants into root cause ${rootCauseKey}: ${[...types].join(', ')}`]
              : []),
          ],
        }
      : undefined,
  })));

  return primaryDeduped;
}

/**
 * Score how much concrete evidence a finding carries.
 * Each present field = +1, exploit scenario steps add fractional credit.
 * This is a heuristic — the point is "detailed medium > vague critical".
 */
function evidenceScore(f: FindingV2): number {
  let score = 0;
  if (f.codeSnippet) score += 1;
  if (f.brokenAssumption) score += 1;
  if (f.prerequisites?.length) score += 1;
  if (f.exploitScenario?.length) score += Math.min(f.exploitScenario.length, 3) * 0.5;
  if (f.description && f.description.length > 100) score += 0.5;
  return score;
}
