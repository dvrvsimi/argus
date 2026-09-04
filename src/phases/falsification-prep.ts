import type { CallGraph } from '../context/deterministic.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { MaterializedProbeSet } from '../invariants/probe-materializer.js';
import type { AuditContext, FileContent, FindingV2, RelationalGraph, SurfaceContext } from '../types/index.js';
import type { FalsificationContext } from '../verify/falsifier.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from '../verify/execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import { extractLedgerModel } from '../verify/ledger.js';
import {
  extractExcludedAttackClasses,
  fetchImmunefiKnownIssues,
  type ExcludedAttackClass,
} from '../context/scope-detector.js';
import { isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';

export interface BuildFalsificationContextInput {
  repoPath: string;
  chain: string;
  files: FileContent[];
  findings: FindingV2[];
  protocolMatch?: ProtocolMatch | null;
  protocolRuntimeSignals?: string[];
  protocolContextRouting?: NonNullable<AuditContext['protocolContextRouting']>;
  reconInvariants?: FalsificationContext['invariants'];
  invariantTargets?: InvariantTarget[];
  callGraph?: CallGraph;
  executionProbe?: ExecutionProbeResult;
  invariantProbeResults?: InvariantExecutionProbeResult[];
  invariantProbePlans?: InvariantProbePlan[];
  materializedProbeSet?: MaterializedProbeSet | null;
  surfaceContext?: SurfaceContext;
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
  sourceReadFailures?: ReadonlyMap<string, string>;
  signal?: AbortSignal;
  logger?: (message: string) => void;
}

export interface BuildFalsificationContextResult {
  context: FalsificationContext;
  genericLessons: number;
  genericFindings: number;
  perFindingContexts: number;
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
      const exclusions = await fetchImmunefiKnownIssues(input.immunefiUrl, input.signal);
      excludedAttackClasses = extractExcludedAttackClasses(exclusions);
      if (excludedAttackClasses.length > 0) {
        input.logger?.(
          `[FALSIFY] Loaded ${excludedAttackClasses.length} out-of-scope attack class(es) ` +
          `for categorical pre-filter: ${excludedAttackClasses.map((c) => c.label).join(', ')}`
        );
      }
    } catch (err) {
      if (isAuditCancellation(err, input.signal)) {
        throwIfAuditCancelled(input.signal);
        throw err;
      }
      input.logger?.(`[FALSIFY] Out-of-scope class extraction failed (continuing): ${(err as Error).message}`);
    }
  }

  const context: FalsificationContext = {
    fileContentMap,
    repoPath: input.repoPath,
    protocolMatch: input.protocolMatch ?? undefined,
    protocolRuntimeSignals: input.protocolRuntimeSignals,
    protocolContextRouting: input.protocolContextRouting,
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
    sourceReadFailures: input.sourceReadFailures,
    signal: input.signal,
  };

  return {
    context,
    genericLessons: 0,
    genericFindings: 0,
    perFindingContexts: 0,
  };
}
