import type { ResolvedScope } from '../context/scope-resolver.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import type { ProviderExecutionSummary } from '../providers/attempt-ledger.js';
import type { FindingV2 } from '../types/index.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from '../verify/execution.js';
import { effectiveFindingExcluded, effectiveFindingStatus } from '../verify/evidence-ledger.js';

export const AUDIT_REPORT_SCHEMA_VERSION = '3.0' as const;

export type AuditCoverageStatus = 'complete' | 'partial' | 'degraded';

export interface AuditCoverageGap {
  code:
    | 'provider-failure'
    | 'hunter-output-issue'
    | 'protocol-context-degraded'
    | 'finding-unassessed'
    | 'scope-resolution-diagnostic'
    | 'repository-execution-not-run'
    | 'invariant-probe-not-run'
    | 'probe-identity-mismatch'
    | 'finding-context-unresolved'
    | 'invalid-proof-artifact'
    | 'stale-proof-binding';
  phase: 'scope' | 'provider' | 'hunt' | 'verification' | 'reportability';
  blocking: boolean;
  count: number;
  detail: string;
}

export interface AuditCoverageSummary {
  status: AuditCoverageStatus;
  gaps: AuditCoverageGap[];
  providerCalls: {
    logical: number;
    completed: number;
    refused: number;
    failed: number;
  };
  invariantProbes: {
    planned: number;
    executable: number;
    executed: number;
    proofCapable: number;
    identityVerified: number;
  };
  findings: {
    total: number;
    unassessed: number;
    needsContext: number;
    invalidArtifacts: number;
    staleBindings: number;
  };
}

export interface DeriveAuditCoverageInput {
  providerExecution?: ProviderExecutionSummary | null;
  hunterOutputIssues?: ReadonlyArray<unknown>;
  protocolContextDegraded?: boolean;
  scopeDiagnostics?: ResolvedScope['diagnostics'];
  repositoryExecutionProbe?: ExecutionProbeResult | null;
  invariantProbePlans?: readonly InvariantProbePlan[];
  invariantProbeResults?: readonly InvariantExecutionProbeResult[];
  invariantProbeExecutionSkippedReason?: string;
  findings: readonly FindingV2[];
}

function pushGap(gaps: AuditCoverageGap[], gap: AuditCoverageGap): void {
  if (gap.count > 0) gaps.push(gap);
}

export function deriveAuditCoverage(input: DeriveAuditCoverageInput): AuditCoverageSummary {
  const provider = input.providerExecution;
  const plans = input.invariantProbePlans ?? [];
  const results = input.invariantProbeResults ?? [];
  const executablePlans = plans.filter((plan) => plan.executable && plan.artifactKind === 'executable-test');
  const executablePlanIds = new Set(executablePlans.map((plan) => plan.id));
  const executedPlanIds = new Set(
    results
      .map((result) => result.plan.id)
      .filter((planId) => executablePlanIds.has(planId)),
  );
  const proofCapable = results.filter((result) => result.verification?.proofCapable).length;
  const identityVerified = results.filter((result) => result.verification?.identityVerified).length;
  const identityMismatch = results.filter((result) => result.verification?.verdict === 'identity-mismatch').length;
  const unassessed = input.findings.filter((finding) => effectiveFindingStatus(finding) === 'unassessed').length;
  const needsContext = input.findings.filter((finding) =>
    effectiveFindingStatus(finding) === 'needs-context' || finding.derived?.reportability === 'needs-context',
  ).length;
  const invalidArtifacts = input.findings.reduce((sum, finding) => sum + (finding.derived?.invalidArtifacts.length ?? 0), 0);
  const staleBindings = input.findings.reduce((sum, finding) => sum + (finding.derived?.staleAttemptIds.length ?? 0), 0);
  const gaps: AuditCoverageGap[] = [];

  pushGap(gaps, {
    code: 'provider-failure', phase: 'provider', blocking: true,
    count: (provider?.refused ?? 0) + (provider?.failed ?? 0),
    detail: 'One or more logical model calls ended in refusal or terminal failure.',
  });
  pushGap(gaps, {
    code: 'hunter-output-issue', phase: 'hunt', blocking: true,
    count: input.hunterOutputIssues?.length ?? 0,
    detail: 'One or more hunter lanes returned incomplete, invalid, or unavailable output.',
  });
  pushGap(gaps, {
    code: 'protocol-context-degraded', phase: 'provider', blocking: true,
    count: input.protocolContextDegraded ? 1 : 0,
    detail: 'Protocol-context synthesis was degraded and deterministic fallback context was used.',
  });
  pushGap(gaps, {
    code: 'finding-unassessed', phase: 'verification', blocking: true, count: unassessed,
    detail: 'Findings remain unassessed because their falsification lane did not complete.',
  });
  const scopeDiagnosticCount = (input.scopeDiagnostics ?? []).filter((diagnostic) => diagnostic.status !== 'matched').length;
  pushGap(gaps, {
    code: 'scope-resolution-diagnostic', phase: 'scope', blocking: false, count: scopeDiagnosticCount,
    detail: 'The authoritative scope contains unmatched, unsafe, ambiguous, or non-primary declarations.',
  });
  const missingProbeExecutions = plans.filter((plan) => !executedPlanIds.has(plan.id)).length;
  pushGap(gaps, {
    code: 'invariant-probe-not-run', phase: 'verification', blocking: false, count: missingProbeExecutions,
    detail: input.invariantProbeExecutionSkippedReason ??
      'Planned invariant work did not all execute; blueprint-only plans remain explicit verification work items.',
  });
  const repositoryExecutionNotRun = executablePlans.length > 0 &&
    (!input.repositoryExecutionProbe || input.repositoryExecutionProbe.status === 'skipped')
    ? 1
    : 0;
  pushGap(gaps, {
    code: 'repository-execution-not-run', phase: 'verification', blocking: false, count: repositoryExecutionNotRun,
    detail: input.repositoryExecutionProbe?.reason ?? 'Repository execution was not run.',
  });
  pushGap(gaps, {
    code: 'probe-identity-mismatch', phase: 'verification', blocking: false, count: identityMismatch,
    detail: 'A proof-capable probe failed without identifying its declared test and assertion.',
  });
  pushGap(gaps, {
    code: 'finding-context-unresolved', phase: 'reportability', blocking: false, count: needsContext,
    detail: 'One or more findings still require source, deployment, or exploitability context.',
  });
  pushGap(gaps, {
    code: 'invalid-proof-artifact', phase: 'verification', blocking: false, count: invalidArtifacts,
    detail: 'Proof-shaped artifacts failed substance validation and were excluded from verdict reduction.',
  });
  pushGap(gaps, {
    code: 'stale-proof-binding', phase: 'verification', blocking: false, count: staleBindings,
    detail: 'Proof attempts no longer bind to the current claim/source/harness identity.',
  });

  const status: AuditCoverageStatus = gaps.some((gap) => gap.blocking)
    ? 'degraded'
    : gaps.length > 0
      ? 'partial'
      : 'complete';
  return {
    status,
    gaps,
    providerCalls: {
      logical: provider?.calls ?? 0,
      completed: provider?.completed ?? 0,
      refused: provider?.refused ?? 0,
      failed: provider?.failed ?? 0,
    },
    invariantProbes: {
      planned: plans.length,
      executable: executablePlans.length,
      executed: executedPlanIds.size,
      proofCapable,
      identityVerified,
    },
    findings: {
      total: input.findings.length,
      unassessed,
      needsContext,
      invalidArtifacts,
      staleBindings,
    },
  };
}

export interface ProofLedgerEntry {
  findingId: string;
  claimId?: string;
  invariantTargetId?: string;
  technicalStatus: NonNullable<FindingV2['derived']>['technical'];
  reportability: NonNullable<FindingV2['derived']>['reportability'];
  proofLevel: NonNullable<FindingV2['derived']>['proofLevel'];
  verdictBasis?: NonNullable<FindingV2['derived']>['verdictBasis'];
  excluded: boolean;
  attemptIds: string[];
  attempts: NonNullable<FindingV2['proofAttempts']>;
  staleAttemptIds: string[];
  invalidArtifacts: NonNullable<FindingV2['derived']>['invalidArtifacts'];
}

function reportProofLevel(finding: FindingV2): ProofLedgerEntry['proofLevel'] {
  if (finding.derived) return finding.derived.proofLevel;
  const legacy = finding.proofLevel ?? 'none';
  // A legacy strong label without reducer output is not a normalized proof
  // ledger entry. Preserve its static prioritization signal without claiming
  // execution-grade evidence that report v3 cannot substantiate.
  return legacy === 'executable' || legacy === 'fork' || legacy === 'invariant' || legacy === 'deterministic'
    ? 'static'
    : legacy;
}

export function buildProofLedger(findings: readonly FindingV2[]): ProofLedgerEntry[] {
  return findings.map((finding) => ({
    findingId: finding.id,
    ...(finding.claimId ? { claimId: finding.claimId } : {}),
    ...(finding.invariantTargetId ? { invariantTargetId: finding.invariantTargetId } : {}),
    technicalStatus: finding.derived?.technical ?? 'candidate',
    reportability: finding.derived?.reportability ?? 'needs-context',
    proofLevel: reportProofLevel(finding),
    ...(finding.derived?.verdictBasis ? { verdictBasis: finding.derived.verdictBasis } : {}),
    excluded: effectiveFindingExcluded(finding),
    attemptIds: (finding.proofAttempts ?? []).map((attempt) => attempt.id),
    attempts: [...(finding.proofAttempts ?? [])],
    staleAttemptIds: [...(finding.derived?.staleAttemptIds ?? [])],
    invalidArtifacts: [...(finding.derived?.invalidArtifacts ?? [])],
  }));
}

export interface BuildAuditReportV3Input<TBody extends Record<string, unknown>> {
  auditId: string;
  target: string;
  timestamp: string;
  scopeResolution: unknown;
  coverage: AuditCoverageSummary;
  findings: readonly FindingV2[];
  body: TBody;
}

/** Attach the stable v3 envelope to the existing detailed report body. */
export function buildAuditReportV3<TBody extends Record<string, unknown>>(
  input: BuildAuditReportV3Input<TBody>,
): TBody & {
  schemaVersion: typeof AUDIT_REPORT_SCHEMA_VERSION;
  audit_id: string;
  target: string;
  timestamp: string;
  scopeResolution: unknown;
  coverageStatus: AuditCoverageStatus;
  coverage: AuditCoverageSummary;
  proofLedger: ProofLedgerEntry[];
  findings: readonly FindingV2[];
} {
  return {
    ...input.body,
    schemaVersion: AUDIT_REPORT_SCHEMA_VERSION,
    audit_id: input.auditId,
    target: input.target,
    timestamp: input.timestamp,
    scopeResolution: input.scopeResolution,
    coverageStatus: input.coverage.status,
    coverage: input.coverage,
    proofLedger: buildProofLedger(input.findings),
    findings: input.findings,
  };
}
