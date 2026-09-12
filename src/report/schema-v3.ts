import type { ResolvedScope } from '../context/scope-resolver.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import type { ProviderExecutionSummary } from '../providers/attempt-ledger.js';
import type { FindingV2, ProofLevel } from '../types/index.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from '../verify/execution.js';
import { effectiveFindingExcluded, effectiveFindingStatus, reduceFindingEvidence, seedEvidenceFromFalsification } from '../verify/evidence-ledger.js';
import { z } from 'zod';
import { budgetBlockedSourceWorkSchema, promptBudgetPolicySchema, protocolContextAccountingFailureSchema } from '../context/protocol-context-router.js';
import type {
  ProtocolContextRoutingCoverage,
  ProtocolContextScopeAlignment,
} from '../context/protocol-context-router.js';

export const AUDIT_REPORT_SCHEMA_VERSION = '3.0' as const;
export type ProtocolContextMode = 'projected' | 'legacy-full';

export type AuditCoverageStatus = 'complete' | 'partial' | 'degraded';

export type SourceMaterializationOmissionReason =
  | 'corpus-byte-limit'
  | 'per-file-byte-limit'
  | 'inspection-rejected'
  | 'not-primary-at-report';

export interface SourceMaterializationSummary {
  schemaVersion: 1;
  explicitScope: boolean;
  selectedPrimaryFiles: number;
  materializedPrimaryFiles: number;
  materializedPrimaryBytes: number;
  perFileByteLimit: number;
  corpusByteLimit: number;
  omittedPrimaryFiles: Array<{
    path: string;
    reason: SourceMaterializationOmissionReason;
  }>;
}

export interface AuditCoverageGap {
  code:
    | 'no-audit-work'
    | 'provider-failure'
    | 'hunter-output-issue'
    | 'protocol-context-degraded'
    | 'protocol-context-never-routed'
    | 'protocol-context-delivery-failed'
    | 'protocol-context-budget-rejected'
    | 'source-work-budget-blocked'
    | 'protocol-context-accounting-failed'
    | 'protocol-context-manifest-incomplete'
    | 'protocol-context-scope-filtered'
    | 'primary-source-materialization-incomplete'
    | 'finding-unassessed'
    | 'scope-resolution-diagnostic'
    | 'repository-execution-not-run'
    | 'slot-graph-extraction-failed'
    | 'invariant-probe-not-run'
    | 'invariant-probe-no-work'
    | 'probe-identity-mismatch'
    | 'finding-context-unresolved'
    | 'finding-gate-rejected'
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
    gateRejected?: number;
    invalidArtifacts: number;
    staleBindings: number;
  };
  sourceMaterialization?: SourceMaterializationSummary;
  protocolContext?: ProtocolContextRoutingCoverage;
  protocolScope?: ProtocolContextScopeAlignment;
}

export interface DeriveAuditCoverageInput {
  providerExecution?: ProviderExecutionSummary | null;
  hunterOutputIssues?: ReadonlyArray<unknown>;
  protocolContextDegraded?: boolean;
  protocolContextRouting?: ProtocolContextRoutingCoverage;
  protocolContextRoutingExpected?: boolean;
  protocolContextScope?: ProtocolContextScopeAlignment;
  sourceMaterialization?: SourceMaterializationSummary;
  scopeDiagnostics?: ResolvedScope['diagnostics'];
  repositoryExecutionProbe?: ExecutionProbeResult | null;
  invariantProbePlans?: readonly InvariantProbePlan[];
  /** Exact plan ids admitted by the sealed harness for this run. */
  admittedInvariantProbePlanIds?: readonly string[];
  invariantProbeResults?: readonly InvariantExecutionProbeResult[];
  invariantProbeExecutionSkippedReason?: string;
  /** Set only when compiler-backed slot-graph extraction was attempted and failed. */
  slotGraphFailureReason?: string;
  findings: readonly FindingV2[];
}

function pushGap(gaps: AuditCoverageGap[], gap: AuditCoverageGap): void {
  if (gap.count > 0) gaps.push(gap);
}

export function deriveAuditCoverage(input: DeriveAuditCoverageInput): AuditCoverageSummary {
  const provider = input.providerExecution;
  const plans = input.invariantProbePlans ?? [];
  const results = input.invariantProbeResults ?? [];
  const declaredExecutablePlans = plans.filter((plan) =>
    plan.executable && plan.artifactKind === 'executable-test'
  );
  const admittedPlanIds = input.admittedInvariantProbePlanIds === undefined
    ? new Set(declaredExecutablePlans.map((plan) => plan.id))
    : new Set(input.admittedInvariantProbePlanIds);
  const executablePlans = declaredExecutablePlans.filter((plan) => admittedPlanIds.has(plan.id));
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
  const gateRejected = input.findings.filter((finding) => effectiveFindingStatus(finding) === 'gate-rejected').length;
  const terminalNegativeStatuses = new Set(['disproved', 'excluded_notabug']);
  const needsContext = input.findings.filter((finding) => {
    const status = effectiveFindingStatus(finding);
    if (status === 'gate-rejected') return false; // separately reported below
    if (effectiveFindingExcluded(finding) || finding.derived?.technical === 'disproved') return false;
    if (status && terminalNegativeStatuses.has(status)) return false;
    return status === 'needs-context' || finding.derived?.reportability === 'needs-context';
  }).length;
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
    code: 'protocol-context-never-routed', phase: 'hunt', blocking: true,
    count: input.protocolContextRouting?.neverRouted ?? 0,
    detail: 'One or more provider-eligible protocol-profile units were never routed; this is a profile-metadata triage obligation, not evidence of irrelevance.',
  });
  pushGap(gaps, {
    code: 'protocol-context-delivery-failed', phase: 'provider', blocking: true,
    count: input.protocolContextRouting?.failedDeliveryOnly ?? 0,
    detail: 'One or more protocol-profile units were projected only into calls that produced no consumable output.',
  });
  pushGap(gaps, {
    code: 'protocol-context-manifest-incomplete', phase: 'hunt', blocking: true,
    count: input.protocolContextRoutingExpected && !input.protocolContextRouting ? 1 : 0,
    detail: 'Projected protocol context was expected but no terminal catalog-bound routing aggregation was produced.',
  });
  pushGap(gaps, {
    code: 'protocol-context-budget-rejected', phase: 'hunt', blocking: true,
    count: input.protocolContextRouting?.budgetRejectedOnly ?? 0,
    detail: 'Required protocol context was selected only for prompts rejected before provider dispatch.',
  });
  pushGap(gaps, {
    code: 'source-work-budget-blocked', phase: 'hunt', blocking: true,
    count: input.protocolContextRouting?.budgetBlockedWork?.length ?? 0,
    detail: 'Mandatory source work could not fit the resolved prompt budget; these ranges remain unaudited.',
  });
  pushGap(gaps, {
    code: 'protocol-context-accounting-failed', phase: 'hunt', blocking: true,
    count: input.protocolContextRouting?.accountingFailures?.length ?? 0,
    detail: 'Local source or prompt-budget accounting is incomplete; valid provider output is retained but coverage cannot be declared complete.',
  });
  pushGap(gaps, {
    code: 'protocol-context-scope-filtered', phase: 'scope', blocking: false,
    count: input.protocolContextScope?.excludedFromProvider ?? 0,
    detail: 'File-bound protocol-profile units outside the explicit audit scope were excluded from provider prompts and retained as manual-only accounting.',
  });
  pushGap(gaps, {
    code: 'primary-source-materialization-incomplete', phase: 'scope', blocking: true,
    count: input.sourceMaterialization?.omittedPrimaryFiles.length ?? 0,
    detail: 'One or more selected primary files were not materialized as primary audit input; omitted files remain unaudited.',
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
    code: 'slot-graph-extraction-failed', phase: 'verification', blocking: true,
    count: input.slotGraphFailureReason ? 1 : 0,
    detail: input.slotGraphFailureReason
      ? `Compiler-backed slot-graph extraction failed (${input.slotGraphFailureReason}); the empty slot-graph lane is not clean audit evidence.`
      : 'Compiler-backed slot-graph extraction completed or was not requested.',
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
    code: 'finding-gate-rejected', phase: 'verification', blocking: false, count: gateRejected,
    detail: 'One or more candidates failed evidence eligibility checks; this is not a disproof of their validity.',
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
      gateRejected,
      invalidArtifacts,
      staleBindings,
    },
    ...(input.sourceMaterialization ? { sourceMaterialization: input.sourceMaterialization } : {}),
    ...(input.protocolContextRouting ? { protocolContext: input.protocolContextRouting } : {}),
    ...(input.protocolContextScope ? { protocolScope: input.protocolContextScope } : {}),
  };
}

export interface ReportScopeResolution {
  source: string;
  source_sha256?: string;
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
  source_sha256: z.string().regex(/^[a-f0-9]{64}$/u).optional(),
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
  return findings.map((original) => {
    // Old reports may already carry a derived negative for an eligibility
    // gate. Re-reduce the original evidence instead of trusting that label.
    const finding = effectiveFindingStatus(original) === 'gate-rejected'
      ? { ...original, derived: reduceFindingEvidence(original, original.proofAttempts ?? seedEvidenceFromFalsification(original)) }
      : original;
    return {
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
    };
  });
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
  'none');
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
  protocolContextMode: ProtocolContextMode;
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
  protocolContextMode: ProtocolContextMode;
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
    protocolContextMode: input.protocolContextMode,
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
    'protocol-context-never-routed', 'protocol-context-delivery-failed',
    'protocol-context-budget-rejected', 'source-work-budget-blocked',
    'protocol-context-accounting-failed',
    'protocol-context-manifest-incomplete',
    'protocol-context-scope-filtered',
    'primary-source-materialization-incomplete',
    'scope-resolution-diagnostic', 'repository-execution-not-run',
    'slot-graph-extraction-failed',
    'invariant-probe-not-run', 'invariant-probe-no-work', 'probe-identity-mismatch',
    'finding-context-unresolved', 'finding-gate-rejected', 'invalid-proof-artifact',
    'stale-proof-binding',
  ]),
  phase: z.enum(['scope', 'provider', 'hunt', 'verification', 'reportability']),
  blocking: z.boolean(), count: z.number().int().nonnegative(), detail: z.string(),
}).strict();

const tokenCountSchema = z.number().int().positive().safe();
const nonnegativeTokenCountSchema = z.number().int().nonnegative().safe();
const sourceMaterializationSchema = z.object({
  schemaVersion: z.literal(1),
  explicitScope: z.boolean(),
  selectedPrimaryFiles: z.number().int().nonnegative().safe(),
  materializedPrimaryFiles: z.number().int().nonnegative().safe(),
  materializedPrimaryBytes: z.number().int().nonnegative().safe(),
  perFileByteLimit: z.number().int().positive().safe(),
  corpusByteLimit: z.number().int().positive().safe(),
  omittedPrimaryFiles: z.array(z.object({
    path: z.string().min(1).max(4_096),
    reason: z.enum([
      'corpus-byte-limit',
      'per-file-byte-limit',
      'inspection-rejected',
      'not-primary-at-report',
    ]),
  }).strict()).max(10_000),
}).strict().superRefine((summary, ctx) => {
  if (summary.materializedPrimaryFiles + summary.omittedPrimaryFiles.length !== summary.selectedPrimaryFiles) {
    ctx.addIssue({
      code: 'custom',
      path: ['selectedPrimaryFiles'],
      message: 'selected primary count must equal materialized plus omitted primary files',
    });
  }
  if (summary.materializedPrimaryBytes > summary.corpusByteLimit) {
    ctx.addIssue({
      code: 'custom',
      path: ['materializedPrimaryBytes'],
      message: 'materialized primary bytes exceed the declared corpus limit',
    });
  }
  if (new Set(summary.omittedPrimaryFiles.map((entry) => entry.path)).size !== summary.omittedPrimaryFiles.length) {
    ctx.addIssue({
      code: 'custom',
      path: ['omittedPrimaryFiles'],
      message: 'omitted primary paths must be unique',
    });
  }
});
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
    gateRejected: z.number().int().nonnegative().optional(),
    staleBindings: z.number().int().nonnegative(),
  }).strict(),
  sourceMaterialization: sourceMaterializationSchema.optional(),
  protocolContext: z.object({
    schemaVersion: z.literal(1),
    profileId: z.string().min(1),
    profileSha256: z.string().regex(/^[a-f0-9]{64}$/u),
    catalogSha256: z.string().regex(/^[a-f0-9]{64}$/u),
    totalUnits: z.number().int().nonnegative(),
    delivered: z.number().int().nonnegative(),
    failedDeliveryOnly: z.number().int().nonnegative(),
    budgetRejectedOnly: z.number().int().nonnegative().optional(),
    budgetBlockedWork: z.array(budgetBlockedSourceWorkSchema).max(10_000).optional(),
    accountingFailures: z.array(protocolContextAccountingFailureSchema).max(4).optional(),
    neverRouted: z.number().int().nonnegative(),
    deterministicConsumer: z.number().int().nonnegative(),
    manualOnly: z.number().int().nonnegative(),
    routingMetadataCoverage: z.number().min(0).max(1),
    promptBudget: z.object({
      estimatorVersion: z.literal('1'),
      logicalCeilingTokens: tokenCountSchema,
      admissionTargetTokens: nonnegativeTokenCountSchema,
      policies: z.array(promptBudgetPolicySchema).max(256).optional(),
      calibrationSamples: z.array(z.object({
        callName: z.string().min(1),
        provider: z.string(),
        model: z.string(),
        lane: z.string(),
        requestNumber: z.number().int().positive(),
        components: z.array(z.object({
          name: z.string(),
          contentClass: z.enum(['source', 'json-schema', 'prose-xml', 'unknown']),
          bytes: z.number().int().nonnegative(),
        }).strict()),
        estimatedTokens: z.number().int().nonnegative(),
        actualInputTokens: z.number().int().nonnegative(),
        cachedTokens: z.number().int().nonnegative(),
        basisCharsPerToken: z.object({
          source: z.number().positive(),
          'json-schema': z.number().positive(),
          'prose-xml': z.number().positive(),
          unknown: z.number().positive(),
        }).strict(),
        priorSampleChainSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        sampleSha256: z.string().regex(/^[a-f0-9]{64}$/u),
      }).strict()),
    }).strict().refine((value) => value.admissionTargetTokens <= value.logicalCeilingTokens,
      'prompt admission target exceeds logical ceiling').optional(),
    projections: z.array(z.object({
      callName: z.string().min(1),
      manifest: z.object({
        schemaVersion: z.literal(1),
        selectorVersion: z.literal('1'),
        profileId: z.string().min(1),
        profileSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        catalogSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        stableRoutingKeySha256: z.string().regex(/^[a-f0-9]{64}$/u),
        routingInputSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        projectionSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        stableSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        variableSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        phase: z.enum(['hunter', 'meta', 'validator']),
        hunter: z.string().optional(),
        round: z.number().int().nonnegative().optional(),
        stableBytes: z.number().int().nonnegative(),
        variableBytes: z.number().int().nonnegative(),
        selected: z.array(z.object({
          unitId: z.string().min(1),
          reason: z.enum(['mandatory-core', 'hunter-assignment', 'surface-match', 'file-match', 'function-match', 'candidate-match', 'phase-fallback', 'consumer-excluded', 'lane-excluded', 'lifecycle-excluded', 'no-projection', 'no-routing-match']),
          bytes: z.number().int().nonnegative(),
          layer: z.enum(['stable', 'variable']),
        }).strict()),
        omitted: z.array(z.object({
          unitId: z.string().min(1),
          reason: z.enum(['mandatory-core', 'hunter-assignment', 'surface-match', 'file-match', 'function-match', 'candidate-match', 'phase-fallback', 'consumer-excluded', 'lane-excluded', 'lifecycle-excluded', 'no-projection', 'no-routing-match']),
        }).strict()),
        promptBudget: z.object({
          schemaVersion: z.literal(1),
          estimatorVersion: z.literal('1'),
          logicalCeilingTokens: tokenCountSchema,
          admissionTargetTokens: nonnegativeTokenCountSchema,
          policy: promptBudgetPolicySchema.optional(),
          components: z.array(z.object({
            name: z.string(),
            contentClass: z.enum(['source', 'json-schema', 'prose-xml', 'unknown']),
            bytes: z.number().int().nonnegative(),
          }).strict()),
          estimatedTokens: z.number().int().nonnegative(),
          admitted: z.boolean(),
          effectiveCharsPerToken: z.object({
            source: z.number().positive(),
            'json-schema': z.number().positive(),
            'prose-xml': z.number().positive(),
            unknown: z.number().positive(),
          }).strict(),
          calibrationChainSha256: z.string().regex(/^[a-f0-9]{64}$/u),
        }).strict().refine((value) => value.admissionTargetTokens <= value.logicalCeilingTokens &&
          value.admitted === (value.admissionTargetTokens > 0 && value.estimatedTokens <= value.admissionTargetTokens) &&
          (!value.policy || (value.logicalCeilingTokens === value.policy.logicalCeilingTokens &&
           value.admissionTargetTokens === value.policy.admissionTargetTokens)),
        'prompt decision must match its policy limits').optional(),
        cacheablePrefixSha256: z.string().regex(/^[a-f0-9]{64}$/u).optional(),
        cacheablePrefixBytes: z.number().int().nonnegative().optional(),
      }).strict(),
    }).strict()),
    units: z.array(z.object({
      unitId: z.string().min(1),
      disposition: z.enum(['delivered', 'failed-delivery-only', 'budget-rejected-only', 'never-routed', 'deterministic-consumer', 'manual-only']),
      selectedCallNames: z.array(z.string()),
      deliveredCallNames: z.array(z.string()),
      degradedCallNames: z.array(z.string()),
      omissionReasons: z.array(z.enum(['mandatory-core', 'hunter-assignment', 'surface-match', 'file-match', 'function-match', 'candidate-match', 'phase-fallback', 'consumer-excluded', 'lane-excluded', 'lifecycle-excluded', 'no-projection', 'no-routing-match'])),
    }).strict()),
  }).strict().optional(),
  protocolScope: z.object({
    schemaVersion: z.literal(1),
    explicitlyScoped: z.literal(true),
    allowedFiles: z.array(z.string()),
    fileBoundProviderUnits: z.number().int().nonnegative(),
    inScopeProviderUnits: z.number().int().nonnegative(),
    excludedFromProvider: z.number().int().nonnegative(),
    excludedUnitIds: z.array(z.string()),
  }).strict().optional(),
}).strict().superRefine((coverage, ctx) => {
  const materializationGaps = coverage.gaps.filter((gap) =>
    gap.code === 'primary-source-materialization-incomplete');
  const omitted = coverage.sourceMaterialization?.omittedPrimaryFiles.length ?? 0;
  if (omitted === 0 && materializationGaps.length > 0) {
    ctx.addIssue({
      code: 'custom',
      path: ['gaps'],
      message: 'source-materialization gap requires at least one omitted primary file',
    });
  }
  if (omitted > 0 && (
    materializationGaps.length !== 1 ||
    materializationGaps[0].count !== omitted ||
    materializationGaps[0].blocking !== true ||
    coverage.status !== 'degraded'
  )) {
    ctx.addIssue({
      code: 'custom',
      path: ['sourceMaterialization'],
      message: 'omitted primary files require one matching blocking gap and degraded coverage',
    });
  }
});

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
  // Optional only for backwards compatibility with already-persisted v3
  // reports. Every new buildAuditReportV3 call writes the explicit mode.
  protocolContextMode: z.enum(['projected', 'legacy-full']).optional(),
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
