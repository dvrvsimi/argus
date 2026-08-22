import type { ResolvedScope } from '../context/scope-resolver.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import type { ProviderExecutionSummary } from '../providers/attempt-ledger.js';
import type { FindingV2, ProofLevel } from '../types/index.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from '../verify/execution.js';
import { effectiveFindingExcluded, effectiveFindingStatus } from '../verify/evidence-ledger.js';
import { z } from 'zod';

export const AUDIT_REPORT_SCHEMA_VERSION = '3.0' as const;

export type AuditCoverageStatus = 'complete' | 'partial' | 'degraded';

export interface AuditCoverageGap {
  code:
    | 'no-audit-work'
    | 'provider-failure'
    | 'hunter-output-issue'
    | 'protocol-context-degraded'
    | 'finding-unassessed'
    | 'scope-resolution-diagnostic'
    | 'repository-execution-not-run'
    | 'invariant-probe-not-run'
    | 'invariant-probe-no-work'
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
  const noWorkProbeExecutions = results.filter((result) => result.failureKind === 'no-test-work').length;
  const unassessed = input.findings.filter((finding) => effectiveFindingStatus(finding) === 'unassessed').length;
  const needsContext = input.findings.filter((finding) =>
    effectiveFindingStatus(finding) === 'needs-context' || finding.derived?.reportability === 'needs-context',
  ).length;
  const invalidArtifacts = input.findings.reduce((sum, finding) => sum + (finding.derived?.invalidArtifacts.length ?? 0), 0);
  const staleBindings = input.findings.reduce((sum, finding) => sum + (finding.derived?.staleAttemptIds.length ?? 0), 0);
  const gaps: AuditCoverageGap[] = [];

  const repositoryProbeRan = input.repositoryExecutionProbe !== undefined &&
    input.repositoryExecutionProbe !== null && input.repositoryExecutionProbe.status !== 'skipped';
  const noAuditWork = (provider?.calls ?? 0) === 0 && plans.length === 0 &&
    results.length === 0 && input.findings.length === 0 && !repositoryProbeRan;
  pushGap(gaps, {
    code: 'no-audit-work', phase: 'hunt', blocking: true,
    count: noAuditWork ? 1 : 0,
    detail: 'No provider lane, invariant probe, repository execution, or finding assessment ran; zero findings cannot establish complete coverage.',
  });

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
  pushGap(gaps, {
    code: 'invariant-probe-no-work', phase: 'verification', blocking: true, count: noWorkProbeExecutions,
    detail: 'One or more invariant probe processes completed without selecting any test; they provide no verification coverage.',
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

export interface ReportScopeResolution {
  source: string;
  platform: ResolvedScope['declaration']['platform'];
  explicit: boolean;
  declaration_kind: ResolvedScope['declaration']['kind'] | null;
  in_scope: string[];
  out_of_scope: string[];
  evidence_files: string[];
  diagnostics: ResolvedScope['diagnostics'];
}

const scopePatternDiagnosticSchema = z.object({
  pattern: z.string(),
  polarity: z.enum(['include', 'exclude']),
  matches: z.array(z.string()),
  status: z.enum(['matched', 'unmatched', 'unsafe', 'ambiguous', 'non-primary']),
  reason: z.string().optional(),
}).strict();

export const reportScopeResolutionSchema = z.object({
  source: z.string(),
  platform: z.enum(['code4rena', 'sherlock', 'codehawks', 'immunefi', 'unknown']),
  explicit: z.boolean(),
  declaration_kind: z.enum([
    'caller-globs', 'caller-file', 'auto-text', 'auto-markdown',
    'contest-json', 'acquisition-manifest', 'immunefi',
  ]).nullable(),
  in_scope: z.array(z.string()),
  out_of_scope: z.array(z.string()),
  evidence_files: z.array(z.string()),
  diagnostics: z.array(scopePatternDiagnosticSchema),
}).strict();

export interface ProofLedgerEntry {
  findingId: string;
  affectedAsset?: FindingV2['affectedAsset'];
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

export interface ReportProofCeiling {
  level: ProofLevel;
  confirmationGradeEvidence: boolean;
  basis: 'normalized-proof-ledger';
  detail: string;
}

const REPORT_PROOF_RANK: Record<ProofLevel, number> = {
  none: 0,
  'path-hint': 1,
  static: 2,
  executable: 3,
  fork: 4,
  invariant: 5,
  deterministic: 6,
};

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
    ...(finding.affectedAsset ? { affectedAsset: finding.affectedAsset } : {}),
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

/**
 * Declare the strongest proof class the normalized report actually supports.
 * A provider judgment, model falsification pass, or successful repository
 * build cannot lift this ceiling without fresh claim-bound evidence in the
 * proof ledger.
 */
export function deriveReportProofCeiling(findings: readonly FindingV2[]): ReportProofCeiling {
  const strongest = buildProofLedger(findings).reduce<ProofLevel>((level, entry) =>
    REPORT_PROOF_RANK[entry.proofLevel] > REPORT_PROOF_RANK[level]
      ? entry.proofLevel
      : level,
  'static');
  const confirmationGradeEvidence = REPORT_PROOF_RANK[strongest] > REPORT_PROOF_RANK.static;
  return {
    level: strongest,
    confirmationGradeEvidence,
    basis: 'normalized-proof-ledger',
    detail: confirmationGradeEvidence
      ? `The normalized proof ledger contains fresh evidence through the ${strongest} proof class.`
      : 'No fresh claim-bound executable evidence is recorded; model and source-level conclusions cannot exceed static support.',
  };
}

export interface BuildAuditReportV3Input<TBody extends Record<string, unknown>> {
  auditId: string;
  target: string;
  timestamp: string;
  scopeResolution: ReportScopeResolution | null;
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
  scopeResolution: ReportScopeResolution | null;
  coverageStatus: AuditCoverageStatus;
  coverage: AuditCoverageSummary;
  proofCeiling: ReportProofCeiling;
  proofLedger: ProofLedgerEntry[];
  findings: readonly FindingV2[];
} {
  const report = {
    ...input.body,
    schemaVersion: AUDIT_REPORT_SCHEMA_VERSION,
    audit_id: input.auditId,
    target: input.target,
    timestamp: input.timestamp,
    scopeResolution: input.scopeResolution,
    coverageStatus: input.coverage.status,
    coverage: input.coverage,
    proofCeiling: deriveReportProofCeiling(input.findings),
    proofLedger: buildProofLedger(input.findings),
    findings: input.findings,
  };
  parseAuditReportV3(report);
  return report;
}

const auditCoverageGapSchema = z.object({
  code: z.enum([
    'no-audit-work', 'provider-failure', 'hunter-output-issue',
    'protocol-context-degraded', 'finding-unassessed',
    'scope-resolution-diagnostic', 'repository-execution-not-run',
    'invariant-probe-not-run', 'invariant-probe-no-work', 'probe-identity-mismatch',
    'finding-context-unresolved', 'invalid-proof-artifact',
    'stale-proof-binding',
  ]),
  phase: z.enum(['scope', 'provider', 'hunt', 'verification', 'reportability']),
  blocking: z.boolean(), count: z.number().int().nonnegative(), detail: z.string(),
}).strict();

const auditCoverageSchema = z.object({
  status: z.enum(['complete', 'partial', 'degraded']),
  gaps: z.array(auditCoverageGapSchema),
  providerCalls: z.object({
    logical: z.number().int().nonnegative(), completed: z.number().int().nonnegative(),
    refused: z.number().int().nonnegative(), failed: z.number().int().nonnegative(),
  }).strict(),
  invariantProbes: z.object({
    planned: z.number().int().nonnegative(), executable: z.number().int().nonnegative(),
    executed: z.number().int().nonnegative(), proofCapable: z.number().int().nonnegative(),
    identityVerified: z.number().int().nonnegative(),
  }).strict(),
  findings: z.object({
    total: z.number().int().nonnegative(), unassessed: z.number().int().nonnegative(),
    needsContext: z.number().int().nonnegative(), invalidArtifacts: z.number().int().nonnegative(),
    staleBindings: z.number().int().nonnegative(),
  }).strict(),
}).strict();

const reportProofCeilingSchema = z.object({
  level: z.enum(['none', 'path-hint', 'static', 'executable', 'fork', 'invariant', 'deterministic']),
  confirmationGradeEvidence: z.boolean(),
  basis: z.literal('normalized-proof-ledger'),
  detail: z.string().min(1),
}).strict();

export const auditReportV3Schema = z.object({
  schemaVersion: z.literal(AUDIT_REPORT_SCHEMA_VERSION),
  audit_id: z.string().min(1),
  target: z.string().min(1),
  timestamp: z.string().datetime(),
  scopeResolution: reportScopeResolutionSchema.nullable(),
  coverageStatus: z.enum(['complete', 'partial', 'degraded']),
  coverage: auditCoverageSchema,
  proofCeiling: reportProofCeilingSchema,
  proofLedger: z.array(z.object({ findingId: z.string().min(1) }).passthrough()),
  findings: z.array(z.object({ id: z.string().min(1) }).passthrough()),
}).passthrough().superRefine((report, ctx) => {
  if (report.coverageStatus !== report.coverage.status) {
    ctx.addIssue({ code: 'custom', path: ['coverageStatus'], message: 'coverageStatus must match coverage.status' });
  }
});

export type ParsedAuditReportV3 = z.infer<typeof auditReportV3Schema>;

/** Runtime report-wire validation for persisted or externally supplied v3 data. */
export function parseAuditReportV3(value: unknown): ParsedAuditReportV3 {
  return auditReportV3Schema.parse(value);
}
