import { basename } from 'path';

import type { CallGraph } from '../context/deterministic.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import {
  assessScopeSufficiency,
  classifyEvidenceClass,
  inferGenericSurfaceContext,
} from '../context/surface-context.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { MaterializedProbeSet } from '../invariants/probe-materializer.js';
import { formatValidationMemoryContext, type MemoryStore } from '../memory/store.js';
import type { FileContent, FindingV2, RelationalGraph, SurfaceContext } from '../types/index.js';
import type { FalsificationContext } from '../verify/falsifier.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from '../verify/execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import { extractLedgerModel } from '../verify/ledger.js';
import {
  extractExcludedAttackClasses,
  fetchImmunefiKnownIssues,
  type ExcludedAttackClass,
} from '../context/scope-detector.js';

export interface BuildFalsificationContextInput {
  repoPath: string;
  chain: string;
  files: FileContent[];
  findings: FindingV2[];
  protocolMatch?: ProtocolMatch | null;
  protocolRuntimeSignals?: string[];
  reconInvariants?: FalsificationContext['invariants'];
  invariantTargets?: InvariantTarget[];
  callGraph?: CallGraph;
  executionProbe?: ExecutionProbeResult;
  invariantProbeResults?: InvariantExecutionProbeResult[];
  invariantProbePlans?: InvariantProbePlan[];
  materializedProbeSet?: MaterializedProbeSet | null;
  surfaceContext?: SurfaceContext;
  memoryStore: MemoryStore;
  /**
   * Pre-computed relational graph (call/storage/trust map). Used by the
   * chain-hunter citation validator to reject findings that cite graph
   * node ids not in the actual graph (invented-graph-citation gate).
   */
  relationalGraph?: RelationalGraph;
  /**
   * Immunefi bounty URL — when present, the categorical out-of-scope
   * attack-class filter is populated for the falsifier pre-filter.
   */
  immunefiUrl?: string;
  /**
   * Scoped repository access policy (roadmap §1.3) + the loaded evidence
   * corpus. Forwarded into the falsification context so the static gate can
   * type evidence-only / out-of-scope citations as needs-context and attach
   * provenance.
   */
  accessPolicy?: RepositoryAccessPolicy | null;
  evidenceFiles?: FileContent[];
  logger?: (message: string) => void;
}

export interface BuildFalsificationContextResult {
  context: FalsificationContext;
  genericLessons: number;
  genericFindings: number;
  perFindingContexts: number;
}

function normalizeProtocolIdFromTarget(target: string): string {
  if (!target) return 'unknown';
  const leaf = basename(target).toLowerCase();
  return leaf.replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'unknown';
}

export async function buildFalsificationContext(
  input: BuildFalsificationContextInput,
): Promise<BuildFalsificationContextResult> {
  const fileContentMap = new Map<string, string>();
  for (const file of input.files) {
    fileContentMap.set(file.path, file.content);
  }

  // Extract program-published out-of-scope attack classes for the
  // categorical pre-filter. Best-effort — no network or no key = empty
  // list, falsifier proceeds without class-level filtering.
  let excludedAttackClasses: ExcludedAttackClass[] = [];
  if (input.immunefiUrl) {
    try {
      const exclusions = await fetchImmunefiKnownIssues(input.immunefiUrl);
      excludedAttackClasses = extractExcludedAttackClasses(exclusions);
      if (excludedAttackClasses.length > 0) {
        input.logger?.(
          `[FALSIFY] Loaded ${excludedAttackClasses.length} out-of-scope attack class(es) ` +
          `for categorical pre-filter: ${excludedAttackClasses.map((c) => c.label).join(', ')}`
        );
      }
    } catch (err) {
      input.logger?.(`[FALSIFY] Out-of-scope class extraction failed (continuing): ${(err as Error).message}`);
    }
  }

  const context: FalsificationContext = {
    fileContentMap,
    repoPath: input.repoPath,
    protocolMatch: input.protocolMatch ?? undefined,
    protocolRuntimeSignals: input.protocolRuntimeSignals,
    invariants: input.reconInvariants,
    invariantTargets: input.invariantTargets,
    callGraph: input.callGraph,
    executionProbe: input.executionProbe,
    invariantProbeResults: input.invariantProbeResults,
    invariantProbePlans: input.invariantProbePlans,
    materializedProbeSet: input.materializedProbeSet,
    excludedAttackClasses,
    ledgerModel: extractLedgerModel(input.files),
    relationalGraph: input.relationalGraph,
    accessPolicy: input.accessPolicy ?? undefined,
    evidenceContentMap: input.evidenceFiles?.length
      ? new Map(input.evidenceFiles.map((file) => [file.path, file.content]))
      : undefined,
  };

  const protocolId = normalizeProtocolIdFromTarget(input.repoPath);
  const genericValidationMemory = await input.memoryStore.retrieveForFalsification({
    chain: input.chain,
    protocolId,
    protocolType: input.protocolMatch?.entry.type,
    surfaceFamilies: input.surfaceContext?.surfaceFamilies,
    evidenceClasses: input.surfaceContext?.evidenceClassesPresent,
  });

  const memoryContextByFindingId = new Map<string, string>();
  for (const finding of input.findings) {
    const findingFiles = input.files.filter((file) => file.path === finding.file);
    const findingSurfaceFamilies =
      findingFiles.length > 0
        ? inferGenericSurfaceContext(findingFiles, assessScopeSufficiency(findingFiles)).surfaceFamilies
        : input.surfaceContext?.surfaceFamilies;
    const perFindingMemory = await input.memoryStore.retrieveForFalsification({
      chain: input.chain,
      protocolId,
      protocolType: input.protocolMatch?.entry.type,
      surfaceFamilies: findingSurfaceFamilies,
      evidenceClasses: [classifyEvidenceClass(finding.file)],
      findingType: finding.type,
      rootCauseKey: finding.rootCauseKey,
      filePath: finding.file,
      functionName: finding.function,
    });
    const specificContext = formatValidationMemoryContext(perFindingMemory);
    if (specificContext) {
      memoryContextByFindingId.set(finding.id, specificContext);
    }
  }

  context.memoryContext = formatValidationMemoryContext(genericValidationMemory) || undefined;
  context.memoryContextByFindingId = memoryContextByFindingId;

  const result = {
    context,
    genericLessons: genericValidationMemory.lessons.length,
    genericFindings: genericValidationMemory.findings.length,
    perFindingContexts: memoryContextByFindingId.size,
  };

  if (result.genericLessons > 0 || result.genericFindings > 0 || result.perFindingContexts > 0) {
    input.logger?.(`[MEMORY] Falsify retrieval: ${result.genericLessons} lessons, ${result.genericFindings} similar findings, ${result.perFindingContexts} per-finding contexts`);
  }

  return result;
}
