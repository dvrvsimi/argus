/**
 * Execution-based falsification.
 *
 * GPTScan (ICSE 2024): asking "can I prove this is NOT exploitable?"
 * instead of "is this valid?" reduces false positives by ~66%.
 *
 * Claude Code verification agent pattern:
 * "reading is not verification. Run it."
 *
 * V1 validator: "Is this finding valid?" (confirmation bias)
 * V2 falsifier: "Can I prove this is NOT exploitable?" (falsification)
 *
 * V2.1 improvements:
 *   - Parallel execution (Promise.allSettled)
 *   - Protocol context injection (notABug auto-disproval, trustModel, invariants)
 *   - Corroboration signal (multi-hunter findings need stronger disproval)
 *   - exploitPath tracing (structured attack path falsification)
 *   - Per-file targeting (only the relevant file(s), not 200KB of source)
 *   - notABug pre-filter (zero-cost disproval before calling model)
 */

import { readFile } from 'fs/promises';
import { resolve } from 'path';
import { jsonrepair } from 'jsonrepair';

import { agentCallAuto, DEFAULT_EFFORT, resolveModelForRole } from '../engine/sdk-client.js';
import { isPolicyRefusalReason, isPolicyRefusalStopReason } from '../providers/refusal.js';
import { errorFromFailure, extractProviderFailure, refusalFailureFromResult } from '../providers/outcomes.js';
import { getAttemptLedger } from '../providers/attempt-ledger.js';
import type { CallGraph } from '../context/deterministic.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { resolveCandidateProvenance } from '../context/source-provenance.js';
import { preserveForTrace, type Tracer } from '../trace/tracer.js';
import { envPositiveInt } from '../utils/env.js';
import type { AuditedSnapshotStatus, DeploymentStatus, FindingV2, FalsificationResult, FalsificationAttempt, ProofLevel } from '../types/index.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import {
  promptBudgetComponent,
  promptUsageCalibrationTokens,
  type PromptBudgetDecision,
} from '../context/prompt-budget.js';
import type { InvariantTarget } from '../invariants/targets.js';
import { buildValidatorContextBlock } from '../context/hunter-preamble.js';
import {
  detectDeploymentStatus,
  runStaticFindingChecks,
  validateGraphCitations,
} from './static-checks.js';
import { runSourceReadGate } from './source-read-gate.js';
import {
  canAutoDisproveNotABug as canAutoDisproveNotABugCore,
  citesAuthoritativeDocumentation,
  containsAny,
  matchesHistoricalExploitClass,
  matchNotABugRules,
  matchesNotABug,
  MATERIAL_IMPACT_TERMS,
  phraseHits,
  pickActiveMatch,
  tokenOverlapScore,
} from './notabug-matcher.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from './execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import { probeBindingMatchesFinding } from '../invariants/probe-binding.js';
import type { MaterializedProbeSet } from '../invariants/probe-materializer.js';
import { formatExecutionProbeEvidence, formatInvariantProbeEvidence } from './execution.js';
import {
  finalizeFalsificationOutcome,
  effectiveFindingStatus,
  invariantProbeAttemptRecord,
  type ProofAttemptRecord,
} from './evidence-ledger.js';
import { formatLedgerModel, type LedgerModel } from './ledger.js';
import { analyzeTaintTrace, type TaintTraceResult } from './taint.js';
import { matchesExcludedAttackClass, type ExcludedAttackClass } from '../context/scope-detector.js';
import {
  projectProtocolContext,
  bindProtocolContextPrompt,
  type ProtocolContextProjection,
  type ProtocolContextCatalog,
  type ProtocolContextRoutingTracker,
} from '../context/protocol-context-router.js';
import type { PromptBudgetEstimator } from '../context/prompt-budget.js';
import { isAuditCancellation, throwIfAuditCancelled } from '../runtime/cancellation.js';

// ─── Types ──────────────────────────────────────────────────────────────────

/** Protocol context relevant to falsification decisions. */
export interface FalsificationContext {
  /** File content map — keyed by file path, for targeted injection. */
  fileContentMap: Map<string, string>;
  /** Exact broker/materialization blockers for unloaded cited sources. */
  sourceReadFailures?: ReadonlyMap<string, string>;
  signal?: AbortSignal;
  /** Preserved for compatibility with callers; not used in validator-style mode. */
  repoPath?: string;
  /** Protocol match from knowledge base. */
  protocolMatch?: ProtocolMatch | null;
  protocolContextRouting?: {
    mode: 'projected' | 'legacy-full';
    catalog: ProtocolContextCatalog;
    tracker: ProtocolContextRoutingTracker;
    budgetEstimator: PromptBudgetEstimator;
  };
  /** Recon-extracted invariants. */
  invariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  /** Normalized invariant targets used as falsification work items. */
  invariantTargets?: InvariantTarget[];
  /** Runtime EVM protocol signals derived from the loaded code/config. */
  protocolRuntimeSignals?: string[];
  /** @deprecated Historical material is never injected into falsifier prompts. */
  memoryContext?: string;
  /** @deprecated Historical material is never injected into falsifier prompts. */
  memoryContextByFindingId?: Map<string, string>;
  /**
   * Categorical out-of-scope attack classes derived from the program's
   * Immunefi-published customOutOfScopeInformation. Used as a zero-token
   * pre-filter on candidate findings BEFORE the LLM validator — saves
   * the cost of validating candidates whose class is explicitly excluded.
   * Different from notABug (fuzzy phrase match): this is binary class
   * matching on attack-type keywords.
   */
  excludedAttackClasses?: ExcludedAttackClass[];
  /** Deterministic call graph/state-access map used for pre-model evidence gates. */
  callGraph?: CallGraph;
  /** One bounded repo-level execution probe result for this audit. */
  executionProbe?: ExecutionProbeResult;
  /** Bounded invariant-target probes selected from protocol knowledge. */
  invariantProbeResults?: InvariantExecutionProbeResult[];
  /** All planned invariant probes, including executable probes that were not run. */
  invariantProbePlans?: InvariantProbePlan[];
  /** Materialized recipe/static probe artifacts generated during preflight. */
  materializedProbeSet?: MaterializedProbeSet | null;
  /** Lightweight asset/liability model extracted from loaded implementation files. */
  ledgerModel?: LedgerModel;
  /**
   * Pre-computed relational graph (call/storage/trust map). Used by the
   * chain-hunter citation validator to reject findings that reference graph
   * node ids not present in the actual graph (invented-graph-citation gate).
   */
  relationalGraph?: import('../types/index.js').RelationalGraph;
  /**
   * Scoped repository access policy (roadmap §1.3). When present and
   * scoped, the static gate turns evidence-only / out-of-scope citations
   * into a typed `needs-context` outcome instead of the legacy on-disk
   * fail-open, and deployment-status tagging reserves `local-only` for
   * primary-scoped files.
   */
  accessPolicy?: RepositoryAccessPolicy | null;
  /**
   * Orchestrator-loaded evidence corpus (path → content). Used only to
   * attach content-hashed provenance to evidence-cited findings; never
   * read from disk as a substitute.
   */
  evidenceContentMap?: Map<string, string>;
}

let validatorPromptPromise: Promise<string> | null = null;

async function loadValidatorPrompt(): Promise<string> {
  if (!validatorPromptPromise) {
    let baseDir = import.meta.dirname;
    if (baseDir.includes('/dist/')) {
      baseDir = baseDir.replace(/\/dist\/src\/verify\b/, '/src');
    } else {
      baseDir = resolve(baseDir, '..');
    }
    const promptPath = resolve(baseDir, 'prompts/validator.md');
    validatorPromptPromise = readFile(promptPath, 'utf-8');
  }
  return validatorPromptPromise;
}

function textForDeploymentChecks(finding: FindingV2): string {
  const exploitScenario = Array.isArray(finding.exploitScenario)
    ? finding.exploitScenario.join(' ')
    : typeof finding.exploitScenario === 'string'
      ? finding.exploitScenario
      : '';
  const prerequisites = Array.isArray(finding.prerequisites)
    ? finding.prerequisites.join(' ')
    : typeof finding.prerequisites === 'string'
      ? finding.prerequisites
      : '';
  return [
    finding.type,
    finding.description,
    finding.brokenAssumption ?? '',
    finding.codeSnippet ?? '',
    exploitScenario,
    prerequisites,
  ].join(' ').toLowerCase();
}

function isImplementationFile(path: string): boolean {
  return /\.(sol|rs|vy)$/i.test(path);
}

function isArtifactOrConfigFinding(finding: FindingV2): boolean {
  return !isImplementationFile(finding.file);
}

function isImplementationDependentClaim(finding: FindingV2): boolean {
  const text = textForDeploymentChecks(finding);
  return [
    'fee-on-transfer',
    'rebasing',
    'deflationary',
    'taxed token',
    'burn-on-transfer',
    'storage collision',
    'directly initializable',
    'uninitialized',
    'missing replay protection',
    'retry',
    'guard missing',
    'missing guard',
    'unsafe target',
    'lockbox',
    'custom gas token',
    'implementation',
    'proxy',
    'teleportasset',
    'disburseasset',
  ].some((marker) => text.includes(marker));
}

function maybeCapArtifactConfirmation(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
): ValidatorLikeResult {
  if (
    parsed.status !== 'confirmed' ||
    !isArtifactOrConfigFinding(finding) ||
    !isImplementationDependentClaim(finding)
  ) {
    return parsed;
  }

  return {
    ...parsed,
    survived: true,
    status: 'needs-context',
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Artifact-only confirmation cap',
        result: 'inconclusive',
        evidence: 'The scoped repo provides ABI/config/docs evidence but not implementation source for this code-path claim, so confirmation is capped at needs-context.',
      },
    ],
  };
}

function isMockOrPlaceholderPath(path: string): boolean {
  return /(^|\/)(test|tests|spec|specs|mocks?|fixtures?)\//i.test(path) ||
    /(^|\/)deploy\/.*mock/i.test(path) ||
    /\bmock/i.test(path);
}

function mockOrPlaceholderEvidenceText(finding: FindingV2): string {
  return [
    finding.file,
    finding.codeSnippet ?? '',
    finding.description,
    finding.brokenAssumption ?? '',
    Array.isArray(finding.exploitScenario) ? finding.exploitScenario.join(' ') : '',
    Array.isArray(finding.prerequisites) ? finding.prerequisites.join(' ') : '',
    finding.reasoning?.evidence_for.join(' ') ?? '',
    finding.reasoning?.evidence_against.join(' ') ?? '',
  ].join(' ').toLowerCase();
}

function dependsOnMockOrPlaceholderEvidence(finding: FindingV2): boolean {
  const text = mockOrPlaceholderEvidenceText(finding);
  const hasMockEvidence = /\b(mock[a-z0-9_]*|fixture|fixtures?|placeholder)\b/i.test(text) ||
    /(^|[^a-z0-9_])test\/(mocks?|fixtures?)/i.test(text) ||
    /todo:\s*deploy the actual/i.test(text);
  if (!hasMockEvidence && !isMockOrPlaceholderPath(finding.file)) return false;

  const hasLiveProductionEvidence = /\b(live|mainnet|deployed|production|release artifact|verified address|on-chain)\b/i.test(text);
  return !hasLiveProductionEvidence;
}

function capMockOrPlaceholderEvidence(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
): ValidatorLikeResult {
  if (
    parsed.status === 'disproved' ||
    parsed.status === 'validator-error' ||
    parsed.status === 'validator-parse-error' ||
    !dependsOnMockOrPlaceholderEvidence(finding)
  ) {
    return parsed;
  }

  return {
    ...parsed,
    survived: true,
    status: 'needs-context',
    proofLevel: parsed.proofLevel === 'invariant' || parsed.proofLevel === 'executable' || parsed.proofLevel === 'fork'
      ? parsed.proofLevel
      : 'static',
    reportabilityBlocker: 'Current evidence depends on mock/test/placeholder deployment code. Promotion requires an in-scope release or live deployment proving the same dependency is production-configured.',
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Mock/test/placeholder evidence cap',
        result: 'inconclusive',
        evidence: 'Mocks, fixtures, local probes, or TODO deployment placeholders can demonstrate a pattern, but they cannot establish production exploitability or bounty scope without release/deployment evidence.',
      },
    ],
  };
}

function buildDeploymentContextDisproval(
  finding: FindingV2,
  ctx: FalsificationContext,
): FalsificationResult | null {
  const text = textForDeploymentChecks(finding);
  const runtimeSignals = ctx.protocolRuntimeSignals ?? [];
  const isTransferBehaviorFinding =
    /fee-on-transfer|rebasing|deflationary|taxed token|burn-on-transfer/.test(text) ||
    /token-fee-on-transfer|token-rebasing/.test(finding.type);

  if (!isTransferBehaviorFinding) return null;

  const conditionalDeploymentPhrases = [
    'must wait for a pool to be configured',
    'if the pool accepts user-supplied tokens',
    'or any such pool',
    'if the token charges a transfer fee',
    'if configured with a fee-on-transfer token',
    'if configured with a rebasing token',
  ];

  const admitsConditionalDeployment = conditionalDeploymentPhrases.some((phrase) => text.includes(phrase));
  const hasAmountBasedRuntimeSignal = runtimeSignals.some((signal) =>
    signal.startsWith('amount_based_inflow_files='),
  );

  if (!admitsConditionalDeployment || !hasAmountBasedRuntimeSignal) {
    return null;
  }

  return {
    finding_id: finding.id,
    trace_id: '',
    survived: false,
    status: 'disproved',
    proofLevel: 'static',
    attempts: [{
      method: 'invariant_check',
      description: 'Deployment-context check',
      result: 'disproved',
      evidence: 'The claimed exploit depends on an unconfirmed token behavior or alternate deployment configuration rather than the scoped live asset path.',
    }],
  };
}

function buildValidationIssueResult(
  finding: FindingV2,
  traceId: string,
  status: 'validator-error' | 'validator-parse-error' | 'validator-inconclusive' | 'failed-validation',
  description: string,
  evidence: string,
): FalsificationResult {
  return {
    finding_id: finding.id,
    trace_id: traceId,
    survived: false,
    status,
    attempts: [{
      method: 'invariant_check',
      description,
      result: 'inconclusive',
      evidence,
    }],
    proofLevel: 'none',
    reportabilityBlocker: evidence,
  };
}

function appendExecutionProbeAttempt(
  parsed: ValidatorLikeResult,
  executionProbe: ExecutionProbeResult | undefined,
): ValidatorLikeResult {
  if (!executionProbe || executionProbe.status === 'skipped') return parsed;

  return {
    ...parsed,
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Repository environment readiness probe',
        result: 'inconclusive',
        evidence: formatExecutionProbeEvidence(executionProbe),
        execution_output: preserveForTrace([executionProbe.stdout, executionProbe.stderr].filter(Boolean).join('\n')),
      },
    ],
    environmentEvidence: [
      ...(parsed.environmentEvidence ?? []),
      formatExecutionProbeEvidence(executionProbe),
    ],
  };
}

function appendInvariantProbeAttempt(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
  invariantProbeResults: InvariantExecutionProbeResult[] | undefined,
  invariantTargets: InvariantTarget[] | undefined,
): ValidatorLikeResult {
  const relevantProbeResults = selectRelevantInvariantProbeResults(
    finding,
    invariantProbeResults,
    invariantTargets,
  );
  if (relevantProbeResults.length === 0) return parsed;
  const proofBackedFailure = relevantProbeResults.some(
    (probe) =>
      isProofBackedInvariantFailure(probe) &&
      isFindingSpecificInvariantProbe(finding, probe, invariantTargets),
  );

  return {
    ...parsed,
    proofLevel: proofBackedFailure
      ? 'invariant'
      : parsed.proofLevel,
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Finding-relevant invariant execution probes',
        result: proofBackedFailure
          ? 'confirmed'
          : 'inconclusive',
        evidence: formatInvariantProbeEvidence(relevantProbeResults),
        execution_output: preserveForTrace(
          relevantProbeResults
            .map((probe) => [probe.stdout, probe.stderr].filter(Boolean).join('\n'))
            .filter(Boolean)
            .join('\n\n'),
        ),
      },
    ],
  };
}

export function isProofBackedInvariantFailure(probe: InvariantExecutionProbeResult): boolean {
  return probe.status === 'failed' && probe.verification?.verdict === 'claim-supported';
}

function plannedProbeText(plan: InvariantProbePlan): string {
  return [
    plan.id,
    plan.reason,
    plan.targetIds.join(' '),
    plan.command.join(' '),
    plan.recipe?.title ?? '',
    plan.recipe?.invariantKeywords.join(' ') ?? '',
    plan.recipe?.breakSignals.join(' ') ?? '',
  ].join(' ').toLowerCase();
}

function tokenizeProbeRelevanceText(value: string): Set<string> {
  const stop = new Set([
    'protocol',
    'recon',
    'naming',
    'critical',
    'target',
    'targets',
    'source',
    'profile',
    'provided',
    'test',
    'tests',
    'unit',
    'integration',
    'invariant',
    'safety',
    'property',
    'properties',
    'contract',
    'contracts',
    'function',
    'source',
  ]);
  return new Set(value
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((token) => token.length >= 4 && !stop.has(token)));
}

function probeTokenOverlap(finding: FindingV2, plan: InvariantProbePlan): number {
  const findingTokens = tokenizeProbeRelevanceText(findingProbeText(finding));
  const probeTokens = tokenizeProbeRelevanceText(plannedProbeText(plan));
  let overlap = 0;
  for (const token of findingTokens) {
    if (probeTokens.has(token)) overlap++;
  }
  return overlap;
}

export function isInvariantProbeRelevantToFinding(
  finding: FindingV2,
  probe: Pick<InvariantExecutionProbeResult, 'targetIds' | 'plan'>,
  invariantTargets: InvariantTarget[] | undefined = [],
): boolean {
  // Explicit proof bindings are authoritative for attachment. The heuristic
  // relevance lane below exists only to place diagnostic probes beside
  // potentially related findings.
  if (isFindingSpecificInvariantProbe(finding, probe, invariantTargets)) return true;
  const relevantTargetIds = invariantTargetIdsForFinding(finding, invariantTargets);
  const targetMatched =
    relevantTargetIds.size > 0 &&
    (probe.targetIds.some((targetId) => relevantTargetIds.has(targetId)) ||
      probe.plan.targetIds.some((targetId) => relevantTargetIds.has(targetId)));
  const overlap = probeTokenOverlap(finding, probe.plan);
  const commandText = probe.plan.command.join(' ').toLowerCase();
  const fileLeaf = finding.file.split('/').pop()?.toLowerCase();
  const functionName = finding.function?.toLowerCase();
  const directPathOrFunctionMatch =
    Boolean(fileLeaf && commandText.includes(fileLeaf)) ||
    Boolean(functionName && functionName.length >= 4 && commandText.includes(functionName));

  return directPathOrFunctionMatch || (targetMatched && overlap >= 2) || (!targetMatched && overlap >= 4);
}

/**
 * Stricter sibling of {@link isInvariantProbeRelevantToFinding}, used ONLY by
 * the probe-failure resurrection gate (enforceProofFirstStatus). Requires a
 * DIRECT typed binding between probe and finding through an explicit finding,
 * canonical claim, or invariant-target id. File/path similarity is routing
 * context only because one source file can contain many unrelated claims.
 * Deliberately DROPS the `overlap >= 4` token-similarity path: generic
 * protocol-vocabulary overlap is enough to surface a probe NEXT TO a finding,
 * but must never be enough for that probe's failure to CONFIRM the finding.
 */
export function isFindingSpecificInvariantProbe(
  finding: FindingV2,
  probe: Pick<InvariantExecutionProbeResult, 'targetIds' | 'plan'>,
  invariantTargets: InvariantTarget[] | undefined = [],
): boolean {
  const binding = probe.plan.binding;
  if (!binding) return false;
  void invariantTargets;
  return probeBindingMatchesFinding(binding, finding);
}

function findingProbeText(finding: FindingV2): string {
  return [
    finding.type,
    finding.file,
    finding.function ?? '',
    finding.description,
    finding.brokenAssumption ?? '',
    finding.exploitScenario?.join(' ') ?? '',
    finding.invariantTargetId ?? '',
    finding.invariantTarget ?? '',
  ].join(' ').toLowerCase();
}

function inferProofObligations(finding: FindingV2, parsed: ValidatorLikeResult): string[] {
  if (parsed.status === 'confirmed' || parsed.status === 'disproved' || parsed.status === 'failed-validation') {
    return [];
  }

  const obligations = new Set<string>();
  const text = findingProbeText(finding);
  if (/\b(poc|proof|repro|reproduce|test|fuzz|invariant|fork|runtime|exploit)\b/i.test(text)) {
    obligations.add('Produce an executable PoC or invariant probe for the claimed attack path.');
  }
  if (/\b(withdraw|claim|redeem|transfer|drain|extract|loss|under[- ]?backed|insolvent|deficit|over[- ]?credit)\b/i.test(text)) {
    obligations.add('Quantify value movement and show which asset/liability becomes under-covered.');
  }
  if (/\b(known|accepted|design|tradeoff|duplicate|scope|policy|reportable)\b/i.test(text)) {
    obligations.add('Resolve reportability separately from exploit reachability by checking scope, known issues, and accepted-risk language.');
  }
  if (obligations.size === 0) {
    obligations.add('Define the smallest concrete falsification probe that can confirm or reject this path.');
  }
  return [...obligations];
}

function inferCoverageWarnings(
  finding: FindingV2,
  invariantProbePlans: InvariantProbePlan[] | undefined,
  invariantProbeResults: InvariantExecutionProbeResult[] | undefined,
  invariantTargets: InvariantTarget[] | undefined,
): string[] {
  if (!invariantProbePlans || invariantProbePlans.length === 0) return [];

  const executed = new Set((invariantProbeResults ?? []).map((result) => result.plan.id));
  const warnings: string[] = [];
  for (const plan of invariantProbePlans) {
    if (!plan.executable || executed.has(plan.id)) continue;
    if (isFindingSpecificInvariantProbe(
      finding,
      { targetIds: plan.targetIds, plan },
      invariantTargets,
    )) {
      warnings.push(`Relevant executable invariant probe was planned but not executed: ${plan.id} (${plan.command.join(' ')})`);
    }
  }
  return warnings;
}

function applyProofState(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
  ctx: FalsificationContext,
): ValidatorLikeResult {
  const proofObligations = inferProofObligations(finding, parsed);
  const coverageWarnings = inferCoverageWarnings(
    finding,
    ctx.invariantProbePlans,
    ctx.invariantProbeResults,
    ctx.invariantTargets,
  );

  if (proofObligations.length === 0 && coverageWarnings.length === 0) return parsed;

  return {
    ...parsed,
    // Proof obligations annotate the existing lifecycle outcome. They must
    // not rewrite missing context or an inconclusive validator callback into
    // a PoC-only problem; those are distinct coverage/reportability states.
    reportabilityBlocker: parsed.reportabilityBlocker ?? proofObligations[0] ?? coverageWarnings[0],
    proofObligations,
    coverageWarnings,
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: 'Proof-state obligations',
        result: 'inconclusive',
        evidence: [
          ...proofObligations.map((item) => `obligation=${item}`),
          ...coverageWarnings.map((item) => `coverage=${item}`),
        ].join('; '),
      },
    ],
  };
}

function strongestProofLevel(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
  taintTrace: TaintTraceResult | null,
  relevantProbeResults: InvariantExecutionProbeResult[],
  invariantTargets: InvariantTarget[] | undefined,
): ProofLevel {
  if (relevantProbeResults.some(
    (probe) =>
      isProofBackedInvariantFailure(probe) &&
      isFindingSpecificInvariantProbe(finding, probe, invariantTargets),
  )) {
    return 'invariant';
  }
  // The falsifier response is a judgment producer, not an artifact producer.
  // Preserve its useful static/path signal, but never let a model-provided
  // execution-class label manufacture proof ahead of the evidence ledger.
  if (parsed.proofLevel === 'path-hint' || parsed.proofLevel === 'static') {
    return parsed.proofLevel;
  }
  if (taintTrace?.attempt.result === 'path-hint') return 'path-hint';
  if (
    parsed.status === 'confirmed' ||
    parsed.status === 'triage' ||
    parsed.status === 'needs-poc' ||
    parsed.status === 'needs-context'
  ) return 'static';
  return 'none';
}

/**
 * Statuses that a finding-specific failing invariant probe is allowed to
 * promote to `confirmed`. EXCLUDES every validator REJECTION
 * ('disproved'/'failed-validation'/'validator-error'/'validator-parse-error'/
 * 'validator-inconclusive') — a probe failure must never override an explicit
 * disproval. Only findings the validator left genuinely OPEN pending proof are
 * resurrectable.
 */
export function isResurrectablePendingStatus(status: ValidatorLikeResult['status']): boolean {
  return status === 'triage' || status === 'needs-poc';
}

/**
 * Tag the falsification result with deployment status. For a verified
 * `local-only` finding, promote any
 * surviving non-confirmed status to `pre-deployment-regression` so the
 * finding has a dedicated bucket in the report instead of being conflated
 * with generic `needs-context`. Does NOT touch `confirmed` (proof
 * trumps deployment-status policy) or `disproved`/`failed-validation`
 * (we don't want to resurrect explicitly rejected findings).
 */
function applyDeploymentStatusToResult(
  parsed: ValidatorLikeResult,
  deploymentStatus: DeploymentStatus,
  deploymentEvidence: string,
  auditedSnapshotStatus: AuditedSnapshotStatus,
): ValidatorLikeResult {
  if (deploymentStatus !== 'local-only') {
    return {
      ...parsed,
      deploymentStatus,
      deploymentEvidence,
      auditedSnapshotStatus,
    };
  }

  // local-only: promote surviving non-confirmed statuses to
  // pre-deployment-regression. We keep `confirmed` (proof is proof — if the
  // bug is in `main` AND we have executable proof, it's reportable as
  // pre-deployment regression but the proof level deserves the strong
  // status). Disproved / failed-validation / validator-* stay as they were.
  const promotable =
    parsed.status === 'triage' ||
    parsed.status === 'needs-context' ||
    parsed.status === 'needs-poc';

  if (!promotable) {
    return {
      ...parsed,
      deploymentStatus,
      deploymentEvidence,
      auditedSnapshotStatus,
    };
  }

  return {
    ...parsed,
    status: 'pre-deployment-regression',
    survived: true,
    deploymentStatus,
    deploymentEvidence,
    auditedSnapshotStatus,
    reportabilityBlocker: parsed.reportabilityBlocker ??
      'Cited audited source was verified as different from deployed source. Preserve as a pre-deployment regression and re-evaluate after deployment.',
    attempts: [
      ...parsed.attempts,
      {
        method: 'invariant_check',
        description: `Deployment-status promotion: local-only -> pre-deployment-regression (was ${parsed.status})`,
        result: 'inconclusive',
        evidence: deploymentEvidence,
      },
    ],
  };
}

export function enforceProofFirstStatus(
  finding: FindingV2,
  parsed: ValidatorLikeResult,
  ctx: FalsificationContext,
  taintTrace: TaintTraceResult | null,
): ValidatorLikeResult {
  const relevantProbeResults = selectRelevantInvariantProbeResults(
    finding,
    ctx.invariantProbeResults,
    ctx.invariantTargets,
  );
  const verifiedArtifactAttached = relevantProbeResults.some(
    (probe) =>
      isProofBackedInvariantFailure(probe) &&
      isFindingSpecificInvariantProbe(finding, probe, ctx.invariantTargets),
  );
  const proofLevel = strongestProofLevel(
    finding,
    parsed,
    taintTrace,
    relevantProbeResults,
    ctx.invariantTargets,
  );

  if (parsed.status === 'confirmed' && !verifiedArtifactAttached) {
    const status = proofLevel === 'path-hint' || proofLevel === 'static' ? 'triage' : 'needs-poc';
    return {
      ...parsed,
      status,
      survived: true,
      proofLevel,
      reportabilityBlocker: parsed.reportabilityBlocker ?? 'Validator/model agreement is not proof; executable, fork, invariant, or deterministic proof is required for confirmation.',
      proofObligations: [
        ...(parsed.proofObligations ?? []),
        'Attach executable, fork, invariant, or deterministic proof before marking this finding confirmed.',
      ],
    };
  }

  // Probe-failure RESURRECTION. A failing invariant probe can promote a
  // PENDING finding (one the validator left open for proof) to confirmed.
  // This branch is strictly gated to prevent it from inverting the verdict:
  //   1. Never resurrect a finding the validator explicitly REJECTED
  //      ('disproved'/'design-decision' → status not in the pending set).
  //      "Proof is proof" must never override an explicit disproval — a
  //      generic red test elsewhere in the suite is not a refutation of the
  //      validator's reasoning.
  //   2. The proof-backed failing probe must be FINDING-SPECIFIC (direct
  //      finding/claim/target binding), not merely file- or token-overlapping. A
  //      generic `forge test --match-contract X` whose suite happens to have
  //      an unrelated failing test must not confirm this finding.
  if (
    isResurrectablePendingStatus(parsed.status) &&
    verifiedArtifactAttached
  ) {
    return {
      ...parsed,
      status: 'confirmed',
      survived: true,
      proofLevel,
      reportabilityBlocker: undefined,
    };
  }

  return {
    ...parsed,
    proofLevel,
    reportabilityBlocker: parsed.reportabilityBlocker ??
      (parsed.status === 'confirmed' ? undefined : 'No executable or deterministic proof artifact is attached.'),
  };
}

function normalizeText(value: string | undefined): string {
  return (value ?? '').toLowerCase().replace(/\s+/g, ' ').trim();
}

function invariantTargetIdsForFinding(
  finding: FindingV2,
  invariantTargets: InvariantTarget[] | undefined,
): Set<string> {
  const ids = new Set<string>();
  if (finding.invariantTargetId) ids.add(finding.invariantTargetId);

  const claimedTarget = normalizeText(finding.invariantTarget);
  if (!claimedTarget || !invariantTargets || invariantTargets.length === 0) return ids;

  const brokenAssumption = normalizeText(finding.brokenAssumption);
  for (const target of invariantTargets) {
    const property = normalizeText(target.property);
    if (!property) continue;
    if (
      claimedTarget === property ||
      claimedTarget.includes(property) ||
      property.includes(claimedTarget) ||
      (brokenAssumption.length >= 24 && property.includes(brokenAssumption.slice(0, 80)))
    ) {
      ids.add(target.id);
    }
  }
  return ids;
}

export function selectRelevantInvariantProbeResults(
  finding: FindingV2,
  invariantProbeResults: InvariantExecutionProbeResult[] | undefined,
  invariantTargets: InvariantTarget[] | undefined = [],
): InvariantExecutionProbeResult[] {
  if (!invariantProbeResults || invariantProbeResults.length === 0) return [];
  return invariantProbeResults.filter((probe) =>
    isInvariantProbeRelevantToFinding(finding, probe, invariantTargets),
  );
}

function appendTaintTraceAttempt(
  parsed: ValidatorLikeResult,
  taintTrace: TaintTraceResult | null,
): ValidatorLikeResult {
  if (!taintTrace) return parsed;
  return {
    ...parsed,
    attempts: [
      taintTrace.attempt,
      ...parsed.attempts,
    ],
  };
}

// ─── notABug helpers re-exported for backwards compatibility ────────────────
// The matcher logic moved to ./notabug-matcher.ts. These re-exports preserve
// the historical (finding, rule) signature for callers/tests that import
// from this module.

export { matchesNotABug } from './notabug-matcher.js';

/**
 * Backwards-compatible wrapper around the new notabug-matcher
 * `canAutoDisproveNotABug(severity, text, rule)` signature. Computes the
 * deployment-check text from the finding before delegating, so existing
 * callers keep their `(finding, rule)` shape.
 */
export function canAutoDisproveNotABug(finding: FindingV2, matchedRule: string): boolean {
  return canAutoDisproveNotABugCore(finding.severity, textForDeploymentChecks(finding), matchedRule);
}

/** Material/high-impact prose matches require full source-backed review. */
export function proseNotABugRequiresSourceBackedReview(
  finding: FindingV2,
  matchedRule: string,
): boolean {
  return containsAny(textForDeploymentChecks(finding), MATERIAL_IMPACT_TERMS) ||
    finding.severity === 'critical' || finding.severity === 'high' ||
    !canAutoDisproveNotABugCore(finding.severity, textForDeploymentChecks(finding), matchedRule);
}

// ─── Falsification Runner ────────────────────────────────────────────────────

/**
 * Turn budget for the validator (falsifier) LLM call. The call has tool
 * access (cwd=repoPath) so it Reads source to disprove a finding — the SDK
 * client floors tool-using calls at 10 turns regardless of what we request,
 * but a deep source-trace disproval can want more. Default 30, env-overridable
 * via ARGUS_VALIDATOR_MAX_TURNS.
 */
export function validatorMaxTurns(): number {
  const configured = Number(process.env.ARGUS_VALIDATOR_MAX_TURNS);
  if (Number.isFinite(configured) && configured > 0) {
    return Math.max(1, Math.floor(configured));
  }
  return 30;
}

/**
 * Run falsification on a single finding.
 * Returns the finding with falsification result attached.
 */
export async function falsifyFinding(
  finding: FindingV2,
  ctx: FalsificationContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<FindingV2> {
  const spanId = tracer.startSpan('falsification', `falsify_${finding.id}`, parentSpanId);

  // Detect deployment status FIRST — needed even for the static-failure
  // branch so the finding carries the tag through to the report. For
  // categorically out-of-scope paths (tests/, mocks/, build/) this still
  // ends up as `unknown`, which is correct: we never want to surface them
  // as `local-only` (they aren't legitimate pre-deployment regressions).
  // Under a scoped access policy, `local-only` is additionally reserved for
  // primary-scoped files — evidence/undeclared citations tag `unknown`.
  const deployment = detectDeploymentStatus(finding, {
    fileContentMap: ctx.fileContentMap,
    repoPath: ctx.repoPath,
    accessPolicy: ctx.accessPolicy,
  });

  // Roadmap §1.3: resolve source provenance against the scoped policy so a
  // finding stopped by the scope-provenance gate still records WHERE its
  // cited file lives (corpus role + content hash) whenever the bytes were
  // loaded. No scoped policy or unloaded bytes ⇒ no provenance, never a
  // disk read.
  const provenance = ctx.accessPolicy
    ? resolveCandidateProvenance(
        finding.file,
        ctx.accessPolicy,
        ctx.fileContentMap,
        ctx.evidenceContentMap,
      ).provenance
    : undefined;

  // Every return path below MUST carry the provenance record when the cited
  // file's bytes were loaded — reportability of any outcome (validated,
  // disproved, gated, or errored) has to be traceable back to the corpus
  // role + content hash, not just the early static-failure branch.
  const attachProvenance = (result: FindingV2): FindingV2 =>
    provenance ? { ...result, provenance } : result;

  const staticFailure = runStaticFindingChecks(
    finding,
    {
      fileContentMap: ctx.fileContentMap,
      sourceReadFailures: ctx.sourceReadFailures,
      callGraph: ctx.callGraph,
      // repoPath is retained for compatibility and deployment metadata;
      // source admission depends only on broker-materialized byte maps.
      repoPath: ctx.repoPath,
      // Scope classification determines primary/evidence reportability.
      accessPolicy: ctx.accessPolicy,
    },
    spanId,
  );
  if (staticFailure) {
    const staticFailureWithDeployment: FalsificationResult = {
      ...staticFailure,
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      auditedSnapshotStatus: deployment.auditedSnapshotStatus,
    };
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: staticFailure.survived,
      status: staticFailure.status,
      method: 'deterministic_static_gate',
      evidence: preserveForTrace(staticFailure.attempts[0]?.evidence),
      deployment_status: deployment.status,
    });
    return finalizeFalsificationOutcome({
      ...finding,
      // H3c: deploymentStatus is NOT spread onto the finding here — the
      // result object carries it into the reducer and the evidence-ledger
      // adapter writes finding.deploymentStatus from the derived state.
      deploymentEvidence: deployment.evidence,
      ...(provenance ? { provenance } : {}),
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              staticFailure.attempts[0]?.evidence ?? 'deterministic static gate failed',
            ],
            // The scope-provenance gate's typed outcome SURVIVES as
            // needs-context — only true failures are rejections.
            resolution: staticFailure.survived ? 'reported' : 'rejected_by_falsifier',
            resolution_reason: staticFailure.reportabilityBlocker
              ?? staticFailure.attempts[0]?.description
              ?? 'deterministic static gate failed',
          }
        : undefined,
    }, staticFailureWithDeployment);
  }

  // Chain-hunter / path-hunter citation validator. Rejects findings that
  // cite graph node ids the relational graph doesn't actually contain. Makes
  // the chain-hunter prompt's "must cite a graph edge" constraint mandatory
  // instead of advisory.
  const citationFailure = validateGraphCitations(finding, ctx.relationalGraph, spanId);
  if (citationFailure) {
    const failureWithDeployment: FalsificationResult = {
      ...citationFailure,
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      auditedSnapshotStatus: deployment.auditedSnapshotStatus,
    };
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: citationFailure.status,
      method: 'invented_graph_citation',
      evidence: preserveForTrace(citationFailure.attempts[0]?.evidence),
      deployment_status: deployment.status,
    });
    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              citationFailure.attempts[0]?.evidence ?? 'invented graph citation',
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: 'failed-validation: invented-graph-citation',
          }
        : undefined,
    }, failureWithDeployment));
  }

  // Source-read deterministic gate. Reads the candidate's own cited file
  // and greps for guards the candidate claims are missing. A positive match
  // is a structural refutation: the claim is false on its own cited source.
  // Runs BEFORE excluded-attack-class because a structural refutation is
  // stronger evidence than a categorical exclusion, AND because the
  // self-acknowledgment classifier kills candidates that openly admit
  // their source was not read — those should never reach later gates.
  const sourceReadFailure = runSourceReadGate(
    finding,
    { fileContentMap: ctx.fileContentMap },
    spanId,
  );
  if (sourceReadFailure) {
    const failureWithDeployment: FalsificationResult = {
      ...sourceReadFailure,
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      auditedSnapshotStatus: deployment.auditedSnapshotStatus,
    };
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: sourceReadFailure.status,
      method: 'source_read_gate',
      evidence: preserveForTrace(sourceReadFailure.attempts[0]?.evidence),
      deployment_status: deployment.status,
    });
    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              sourceReadFailure.attempts[0]?.evidence ?? 'source-read gate refuted claim against cited file',
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: sourceReadFailure.attempts[0]?.description ?? 'source-read gate',
          }
        : undefined,
    }, failureWithDeployment));
  }

  // CATEGORICAL pre-filter: program-published out-of-scope attack classes.
  // Runs BEFORE notABug fuzzy match and BEFORE LLM validator. Zero token
  // cost. Binary class match on candidate's type + description. The
  // excluded classes come from the bounty program's own published rules
  // (Immunefi customOutOfScopeInformation) — not from heuristics or
  // hardcoded thresholds.
  const excludedClasses = ctx.excludedAttackClasses ?? [];
  if (excludedClasses.length > 0) {
    const candidateText = [
      finding.type ?? '',
      finding.description ?? '',
      finding.brokenAssumption ?? '',
      Array.isArray(finding.exploitScenario)
        ? finding.exploitScenario.join(' ')
        : (typeof finding.exploitScenario === 'string' ? finding.exploitScenario : ''),
    ].join(' ');
    const excluded = matchesExcludedAttackClass(candidateText, excludedClasses);
    if (excluded) {
      tracer.endSpan(spanId, {
        finding_id: finding.id,
        survived: false,
        method: 'out_of_scope_attack_class_filter',
        excluded_class: excluded.label,
      });
      return attachProvenance(finalizeFalsificationOutcome({ ...finding }, {
        finding_id: finding.id,
        trace_id: spanId,
        survived: false,
        status: 'disproved',
        proofLevel: 'static',
        reportabilityBlocker: `Out-of-scope attack class (${excluded.label}): ${preserveForTrace(excluded.evidence)}`,
        attempts: [{
          method: 'invariant_check',
          description: `Candidate falls under program-published out-of-scope attack class: ${excluded.label}. Source: ${excluded.evidence}. Categorically excluded by Immunefi customOutOfScopeInformation regardless of mechanism or severity.`,
          result: 'disproved',
          evidence: `Class: ${excluded.label}. Trigger phrase from program out-of-scope text: ${excluded.evidence}.`,
        }],
      }));
    }
  }

  // AUDIT-KNOWN-ISSUE REDISCOVERY GATE (protocol-agnostic, deterministic).
  // If the candidate matches an entry in the protocol profile's
  // `historicalExploitClasses` — short prose strings describing prior audit
  // findings, post-mortems, and disclosed exploits — it MUST be triaged,
  // not promoted. Bugs already in the public record never become
  // "confirmed" regardless of LLM verdict. The downstream report
  // aggregator can bucket all `reportabilityBlocker`s prefixed with
  // `AUDIT-REDISCOVERY:` into a single informational doc.
  //
  // Runs BEFORE notABug-rule matching because the prose `notABug` corpus
  // is curated guidance whose handling is severity-aware (high-impact
  // claims survive as needs-context). historicalExploitClasses is the
  // public record itself — re-litigating it is informational, never a
  // "solid bug." A high-severity LLM hallucination on top of a known
  // class is exactly what this gate is built to neutralize.
  const protocolEntry = ctx.protocolMatch?.entry;
  const historicalClasses = protocolEntry?.historicalExploitClasses ?? [];
  const historicalMatch = matchesHistoricalExploitClass(finding, historicalClasses);
  if (historicalMatch) {
    const status: 'triage' | 'needs-context' =
      finding.severity === 'critical' || finding.severity === 'high' ? 'needs-context' : 'triage';
    const matchEvidence = `[AUDIT-REDISCOVERY] Matches historical exploit class on file ${protocolEntry?.id ?? 'unknown protocol profile'}: "${preserveForTrace(historicalMatch.class)}" (phraseHits=${historicalMatch.phraseHits}, overlap=${historicalMatch.overlapCount}, ratio=${historicalMatch.overlapRatio.toFixed(2)}).`;
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: true,
      status,
      method: 'audit_known_issue_rediscovery_gate',
      matched_class: preserveForTrace(historicalMatch.class),
      phrase_hits: historicalMatch.phraseHits,
      overlap_ratio: historicalMatch.overlapRatio,
      deployment_status: deployment.status,
    });
    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              matchEvidence,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: `Audit re-discovery (historical exploit class match)`,
          }
        : undefined,
    }, {
      finding_id: finding.id,
      trace_id: spanId,
      survived: true,
      status,
      proofLevel: 'static',
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      auditedSnapshotStatus: deployment.auditedSnapshotStatus,
      reportabilityBlocker:
        `AUDIT-REDISCOVERY: this finding pattern is in the protocol's public record (historicalExploitClasses on profile '${protocolEntry?.id ?? 'unknown'}'). Re-discoveries of disclosed exploits are aggregated into the informational section and never auto-promoted to a confirmed bug. Matched class: ${preserveForTrace(historicalMatch.class)}`,
      attempts: [{
        method: 'invariant_check',
        description: `Candidate matches a known historical exploit class on the protocol profile. Re-discovery is informational, not a fresh finding.`,
        result: 'inconclusive',
        evidence: matchEvidence,
      }],
    }));
  }

  // TWO-TIER notABug DEMOTION.
  //
  // TIER 1 (TYPED, structural, can HARD-EXCLUDE): typed `notABugRules` are
  // matched structurally against explicit `appliesTo` criteria (protocol /
  // file / attack-class / function / keywords). A match that is
  //   - confidence === 'high'
  //   - score >= the active threshold (0.6)
  //   - verdict === 'kill' (the rule author asserts "this re-discovers a
  //     known-OOS / already-refuted surface; demote it")
  // is TERMINALLY DEMOTED to `excluded_notabug` (survived=false). It no longer
  // counts as survived/triage/needs-context and gets an honest report bucket.
  // This is SAFE precisely because the gate is structural and tight: it only
  // fires when the finding's own file/type/keywords land inside the rule's
  // encoded surface, so a genuinely-new bug elsewhere can't be masked.
  //
  // Typed rules that match but are NOT verdict='kill' (e.g.
  // 'downgrade-to-context') fall through to TIER 2 below — they only supply a
  // cleaner killReason for the severity-aware downgrade, never a hard exclude.
  //
  // TIER 2 (PROSE, fuzzy, ANNOTATE-ONLY): the prose `notABug` corpus is matched
  // by phrase-hit + token-overlap. Because the match is fuzzy, it must NEVER
  // hard-exclude — a real bug could share vocabulary with a by-design note.
  // It ANNOTATES the finding (needs-context for high-impact, triage otherwise)
  // unless the rule cites authoritative documentation AND the match is tight
  // (the existing documented-design carve-out below).
  const typedRules = protocolEntry?.notABugRules ?? [];
  const typedMatches = typedRules.length > 0
    ? matchNotABugRules(finding, typedRules, { protocolId: protocolEntry?.id ?? 'unknown' })
    : [];
  const activeTypedMatch = pickActiveMatch(typedMatches.filter((m) => m.score >= 0.6), 'medium');

  // TIER 1: high-confidence typed `kill` rule above threshold → terminal demote.
  const killTypedMatch =
    activeTypedMatch &&
    activeTypedMatch.rule.confidence === 'high' &&
    activeTypedMatch.rule.verdict === 'kill' &&
    activeTypedMatch.score >= 0.6
      ? activeTypedMatch
      : null;
  if (killTypedMatch) {
    const ruleRef = `[typed-rule:${killTypedMatch.rule.id}] ${killTypedMatch.rule.killReason}`;
    const evidence =
      `Typed notABugRule '${killTypedMatch.rule.id}' matched structurally ` +
      `(score=${killTypedMatch.score.toFixed(2)}, fields=${killTypedMatch.matchedFields.join('+')}` +
      `${killTypedMatch.matchedKeywords.length > 0 ? `, keywords=${killTypedMatch.matchedKeywords.join('/')}` : ''}). ` +
      `verdict=kill, confidence=high. Known-OOS / already-refuted surface per protocol profile: ${killTypedMatch.rule.killReason}`;
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: 'excluded_notabug',
      method: 'typed_notabug_rule_hard_demote',
      matched_rule: preserveForTrace(killTypedMatch.rule.id),
      score: killTypedMatch.score,
      matched_fields: killTypedMatch.matchedFields,
      deployment_status: deployment.status,
    });
    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              evidence,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: `Auto-demoted: typed not_a_bug rule '${killTypedMatch.rule.id}' (verdict=kill)`,
          }
        : undefined,
    }, {
      finding_id: finding.id,
      trace_id: spanId,
      survived: false,
      status: 'excluded_notabug',
      proofLevel: 'static',
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      auditedSnapshotStatus: deployment.auditedSnapshotStatus,
      reportabilityBlocker: `EXCLUDED-NOTABUG: ${preserveForTrace(ruleRef)}`,
      attempts: [{
        method: 'invariant_check',
        description: `Auto-demoted by high-confidence typed not_a_bug rule (verdict=kill): ${preserveForTrace(ruleRef)}`,
        result: 'disproved',
        evidence,
      }],
    }));
  }

  const proseRules = protocolEntry?.notABug ?? [];
  const matchedProseRule = matchesNotABug(finding, proseRules);

  // The matched-rule text fed into the severity-aware downgrade logic
  // below. Prefer typed-rule killReason (precise) over prose (fuzzy). At this
  // point any typed match is NON-kill (kill was handled in TIER 1 above), so
  // it can only annotate/downgrade — never hard-exclude.
  const matchedRule = activeTypedMatch
    ? `[typed-rule:${activeTypedMatch.rule.id}] ${activeTypedMatch.rule.killReason}`
    : matchedProseRule;
  if (matchedRule) {
    // AUTHORITATIVE DOCUMENTED-DESIGN BYPASS: if the matched rule cites
    // public documentation (protocol docs, audit README, Immunefi exclusion,
    // architecture blog) AND the match is TIGHT (strong phrase or token
    // overlap), auto-reject even at high severity. A "high-impact" framing
    // does not get to override the protocol team's documented intent.
    if (
      citesAuthoritativeDocumentation(matchedRule) &&
      !proseNotABugRequiresSourceBackedReview(finding, matchedRule)
    ) {
      const exploitScenario = Array.isArray(finding.exploitScenario)
        ? finding.exploitScenario.join(' ')
        : typeof finding.exploitScenario === 'string'
          ? finding.exploitScenario
          : '';
      const findingText = [
        finding.type,
        finding.description,
        finding.brokenAssumption ?? '',
        exploitScenario,
      ].join(' ').toLowerCase();
      const tightPhraseHits = phraseHits(matchedRule, findingText);
      const tightOverlap = tokenOverlapScore(matchedRule, findingText);
      const tightlyMatched = tightPhraseHits >= 2 || tightOverlap.ratio >= 0.6;

      if (tightlyMatched) {
        tracer.endSpan(spanId, {
          finding_id: finding.id,
          survived: false,
          method: 'not_a_bug_documented_design_auto_reject',
          matched_rule: preserveForTrace(matchedRule),
          phrase_hits: tightPhraseHits,
          overlap_ratio: tightOverlap.ratio,
        });
        return attachProvenance(finalizeFalsificationOutcome({ ...finding }, {
          finding_id: finding.id,
          trace_id: spanId,
          survived: false,
          status: 'disproved',
          proofLevel: 'static',
          reportabilityBlocker: `Documented design (auto-rejected): ${preserveForTrace(matchedRule)}`,
          attempts: [{
            method: 'invariant_check',
            description: `Matches protocol not_a_bug rule that cites authoritative documentation (public docs / audit README / Immunefi exclusion). High-impact framing does not bypass documented design: ${preserveForTrace(matchedRule)}`,
            result: 'disproved',
            evidence: `Tight match: phraseHits=${tightPhraseHits}, overlap.ratio=${tightOverlap.ratio.toFixed(2)}. Auto-rejected per documented-design rule.`,
          }],
        }));
      }
    }

    const requiresSourceBackedReview = proseNotABugRequiresSourceBackedReview(finding, matchedRule);
    if (!requiresSourceBackedReview) {
      tracer.endSpan(spanId, {
        finding_id: finding.id,
        survived: false,
        method: 'not_a_bug_pre_filter',
        matched_rule: preserveForTrace(matchedRule),
      });
      return attachProvenance(finalizeFalsificationOutcome({
        ...finding,
        reasoning: finding.reasoning
          ? {
              ...finding.reasoning,
              evidence_against: [
                ...finding.reasoning.evidence_against,
                `Matches curated not_a_bug rule: "${preserveForTrace(matchedRule)}"`,
              ],
              resolution: 'rejected_by_falsifier',
              resolution_reason: `Matches protocol library not_a_bug rule`,
            }
          : undefined,
      }, {
        finding_id: finding.id,
        trace_id: spanId,
        survived: false,
        status: 'disproved',
        proofLevel: 'static',
        attempts: [{
          method: 'invariant_check',
          description: `Matches protocol not_a_bug rule: ${preserveForTrace(matchedRule)}`,
          result: 'disproved',
          evidence: `Protocol library not_a_bug rule match. This pattern is by design.`,
        }],
      }));
    }
    // Fuzzy prose is context, not adjudication. Material or higher-impact
    // claims continue into the full source-backed falsifier rather than
    // being parked in triage before the provider sees the relevant file.
  }

  const deploymentDisproval = buildDeploymentContextDisproval(finding, ctx);
  if (deploymentDisproval) {
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      method: 'deployment_context_pre_filter',
    });
    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              deploymentDisproval.attempts[0].evidence,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: deploymentDisproval.attempts[0].description,
          }
        : undefined,
    }, deploymentDisproval));
  }

  const taintTrace = analyzeTaintTrace(finding, ctx.callGraph);

  const callName = `falsify_${finding.id}`;
  const protocolProjection = ctx.protocolContextRouting?.mode === 'projected'
    ? projectProtocolContext(ctx.protocolContextRouting.catalog, {
        phase: 'validator',
        hunter: 'validator',
        batchFiles: [finding.file],
        batchFunctions: finding.function ? [finding.function] : [],
        candidates: [{
          id: finding.id,
          file: finding.file,
          function: finding.function,
          type: finding.type,
          invariant: finding.brokenAssumption,
          invariantTargetId: finding.invariantTargetId,
          rootCause: finding.rootCauseKey,
          impactAsset: finding.affectedAsset?.name,
          hypothesis: finding.description,
        }],
      })
    : undefined;
  if (protocolProjection) {
    ctx.protocolContextRouting?.tracker.recordProjection(callName, protocolProjection.manifest);
  }
  const prompt = buildFalsificationPrompt(finding, ctx, protocolProjection);
  const validatorPrompt = await loadValidatorPrompt();
  let lastProgressLine = '';
  const onProgress = (phase: string, progress: number, message?: string) => {
    const normalized = Number.isFinite(progress) && progress > 0
      ? ` ${Math.round(progress * 100)}%`
      : '';
    const detail = message ? ` ${message}` : '';
    const line = `[FALSIFIER ${finding.id}][codex] ${phase}${normalized}${detail}`.trim();
    if (line === lastProgressLine) return;
    lastProgressLine = line;
    console.log(line);
  };

  try {
    const promptBudget = ctx.protocolContextRouting?.budgetEstimator.decision([
      promptBudgetComponent('system_prompt', 'prose-xml', validatorPrompt),
      promptBudgetComponent('output_schema', 'json-schema', JSON.stringify(VALIDATOR_OUTPUT_SCHEMA)),
      promptBudgetComponent('cacheable_prefix', 'prose-xml', protocolProjection?.stableContent ?? ''),
      promptBudgetComponent('variable_tail', 'prose-xml', prompt),
    ]);
    if (protocolProjection && promptBudget) {
      bindProtocolContextPrompt(protocolProjection, protocolProjection.stableContent, promptBudget);
    }
    if (promptBudget && !promptBudget.admitted) {
      throw Object.assign(
        new Error(`protocol-context prompt budget exceeded: estimated ${promptBudget.estimatedTokens} tokens exceeds ${promptBudget.admissionTargetTokens}`),
        { code: 'context-budget-exceeded', promptBudgetDecision: promptBudget },
      );
    }
    const result = await agentCallAuto(
      {
        prompt,
        ...(protocolProjection?.stableContent
          ? { cacheableUserPrefix: protocolProjection.stableContent }
          : {}),
        model: resolveModelForRole('falsifier'),
        systemPrompt: validatorPrompt,
        callName,
        maxTurns: validatorMaxTurns(),
        effort: DEFAULT_EFFORT.falsifier,
        cwd: ctx.repoPath,
        outputSchema: VALIDATOR_OUTPUT_SCHEMA,
        promptComponents: {
          protocol_context_stable: protocolProjection?.stableContent ?? '',
          protocol_context_variable: protocolProjection?.variableContent ?? '',
        },
        signal: ctx.signal,
        onProgress,
      },
      tracer,
      spanId,
    );

    // A multi-turn provider may return completed prior work while the runner
    // records the logical call as a typed coverage failure (for example, a
    // later platform filter or transport interruption). Falsification must not
    // parse that partial payload into a verdict.
    const runnerRecord =
      getAttemptLedger()?.getAll().filter((r) => r.callName === `falsify_${finding.id}`).at(-1);
    calibrateFalsifierPromptBudget(ctx, runnerRecord, promptBudget);
    if (runnerRecord?.outcome.kind === 'failed') {
      throw errorFromFailure(runnerRecord.outcome.failure);
    }

    if (isPolicyRefusalStopReason(result.stopReason)) {
      // Roadmap §2.4: throw a TYPED policy-refusal failure so the catch below
      // buckets the finding as unassessed/provider-refusal via the attached
      // ProviderFailure instead of message matching. Provider identity comes
      // from the attempt ledger record the runner wrote for this call.
      const falsifierProvider =
        runnerRecord?.outcome.attempts.at(-1)?.provider;
      const falsifierModel = resolveModelForRole('falsifier');
      const refusalFailure = (falsifierProvider
        ? refusalFailureFromResult(falsifierProvider, falsifierModel, result)
        : null) ?? {
        kind: 'policy_refusal' as const,
        provider: falsifierProvider ?? 'auto',
        model: falsifierModel,
        message: '',
        retryableSameProvider: false,
        fallbackEligible: false,
        rawStopReason: result.stopReason,
        rawProviderStatus: result.providerStatus ?? null,
      };
      refusalFailure.message =
        'Falsification was not completed because the model provider refused the request under its policy.';
      throw errorFromFailure(refusalFailure);
    }

    const parsedBeforeProofGate = applyProofState(
      finding,
      appendInvariantProbeAttempt(
        finding,
        appendExecutionProbeAttempt(
          appendTaintTraceAttempt(maybeCapArtifactConfirmation(
            finding,
            capMockOrPlaceholderEvidence(
              finding,
              parseValidatorAsFalsification(result.text, finding),
            ),
          ), taintTrace),
          ctx.executionProbe,
        ),
        ctx.invariantProbeResults,
        ctx.invariantTargets,
      ),
      ctx,
    );
    const parsedAfterProofGate = enforceProofFirstStatus(finding, parsedBeforeProofGate, ctx, taintTrace);
    // Apply deployment-status tagging LAST so the final status reflects the
    // (potentially promoted) pre-deployment-regression bucket for local-only
    // findings while preserving proof-class semantics for confirmed paths.
    const parsed = applyDeploymentStatusToResult(
      parsedAfterProofGate,
      deployment.status,
      deployment.evidence,
      deployment.auditedSnapshotStatus,
    );
    const validatedSeverity = mapValidatedSeverity(parsed.validatedSeverity);
    const validatorOutputAccepted = ![
      'validator-error',
      'validator-parse-error',
      'validator-inconclusive',
    ].includes(parsed.status);
    ctx.protocolContextRouting?.tracker.recordOutcome(
      callName,
      validatorOutputAccepted ? 'ok' : 'partial-invalid',
      validatorOutputAccepted ? 1 : 0,
    );

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: parsed.survived,
      status: parsed.status,
      attempts_count: parsed.attempts.length,
      attempts: parsed.attempts.map((a) => ({
        method: a.method,
        result: a.result,
        evidence_summary: preserveForTrace(a.evidence),
      })),
      methods_used: parsed.attempts.map((a) => a.method),
      taint_trace: taintTrace?.summary,
      deployment_status: parsed.deploymentStatus,
      cost_usd: result.costUsd,
    });

    // Roadmap §5.3: record each finding-relevant invariant probe as a ledger
    // attempt BEFORE the falsifier's own outcome record, so the reducer sees
    // the probe evidence that informed the verdict (and the falsifier record
    // stays the most recent falsifier-produced entry).
    const probeRecords: ProofAttemptRecord[] = selectRelevantInvariantProbeResults(
      finding,
      ctx.invariantProbeResults,
      ctx.invariantTargets,
    ).map((probe) => invariantProbeAttemptRecord(finding, probe));

    return attachProvenance(finalizeFalsificationOutcome({
      ...finding,
      ...(validatedSeverity ? { severity: validatedSeverity } : {}),
      proofObligations: parsed.proofObligations,
      coverageWarnings: parsed.coverageWarnings,
      // Bug #6 fix: `parsed` carries the pre-computed deployment.status
      // (ground truth from fileContentMap membership) via
      // applyDeploymentStatusToResult — preferred over the validator
      // response wrapping chain. H3c: it flows into the reducer through the
      // result object; the evidence-ledger adapter writes
      // finding.deploymentStatus from the derived state.
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              ...parsed.attempts
                .filter((a) => a.result === 'disproved')
                .map((a) => a.evidence),
            ],
            resolution: parsed.survived ? 'reported' : 'rejected_by_falsifier',
            resolution_reason: parsed.survived
              ? finding.reasoning.resolution_reason
              : parsed.attempts
                  .filter((a) => a.result === 'disproved')
                  .map((a) => a.description)
                  .join('; '),
          }
        : undefined,
    }, parsed, probeRecords));
  } catch (err) {
    if (isAuditCancellation(err, ctx.signal)) {
      throwIfAuditCancelled(ctx.signal);
      throw err;
    }
    ctx.protocolContextRouting?.tracker.recordOutcome(callName, 'provider-failure', 0);
    const errorMsg = err instanceof Error ? err.message : String(err);

    // Roadmap §2.4: a provider REFUSAL (or typed provider/transport failure)
    // means the finding was never assessed — it must land in the dedicated
    // `unassessed` bucket, never as validator-error and NEVER as disproved.
    const providerFailure = extractProviderFailure(err);
    const isRefusal =
      providerFailure?.kind === 'policy_refusal' || isPolicyRefusalReason(err);
    if (isRefusal || providerFailure) {
      const unassessedReason = isRefusal ? 'provider-refusal' : 'provider-error';
      // Physical attempt count from the attempt ledger record the runner
      // wrote for this call — never a hardcoded placeholder.
      const attemptsCount =
        getAttemptLedger()?.getAll().filter((r) => r.callName === `falsify_${finding.id}`).at(-1)
          ?.outcome.attempts.length ?? 1;
      tracer.endSpan(spanId, {
        finding_id: finding.id,
        survived: false,
        status: 'unassessed',
        unassessed_reason: unassessedReason,
        failure_kind: providerFailure?.kind ?? 'policy_refusal',
        attempts_count: attemptsCount,
        error: errorMsg,
      });

      return attachProvenance(finalizeFalsificationOutcome({ ...finding }, {
        finding_id: finding.id,
        trace_id: spanId,
        survived: false,
        status: 'unassessed',
        unassessedReason,
        proofLevel: 'none',
        attempts: [{
          method: 'invariant_check',
          description: isRefusal
            ? 'Falsification not performed: provider refused the defensive-review request under its policy'
            : `Falsification not performed: provider call failed (${providerFailure?.kind ?? 'unknown'})`,
          result: 'inconclusive',
          evidence: `Error: ${errorMsg}`,
        }],
        reportabilityBlocker: `${unassessedReason}: finding was never falsified; rerun the audit or review manually before trusting any verdict on it`,
      }));
    }

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: 'validator-error',
      attempts_count: 1,
      error: errorMsg,
    });

    return attachProvenance(finalizeFalsificationOutcome(
      { ...finding },
      buildValidationIssueResult(
        finding,
        spanId,
        'validator-error',
        'Validator execution failed due to provider/runtime error',
        `Error: ${errorMsg}`,
      ),
    ));
  }
}

function calibrateFalsifierPromptBudget(
  ctx: FalsificationContext,
  record: ReturnType<NonNullable<ReturnType<typeof getAttemptLedger>>['getAll']>[number] | undefined,
  decision: PromptBudgetDecision | undefined,
): void {
  const estimator = ctx.protocolContextRouting?.budgetEstimator;
  if (!estimator || !decision || !record) return;
  const observed = record.outcome.attempts
    .flatMap((attempt) => (attempt.requests ?? []).map((request) => ({ attempt, request })))
    .find(({ request }) => request.visibility === 'direct' && (request.usage?.input_tokens ?? 0) > 0);
  if (!observed?.request.usage) return;
  const usage = observed.request.usage;
  const calibrationTokens = promptUsageCalibrationTokens(usage);
  estimator.queueCalibration(record.callName, {
    provider: observed.attempt.provider,
    model: observed.attempt.model,
    lane: 'falsifier',
    components: decision.components,
    estimatedTokens: decision.estimatedTokens,
    ...calibrationTokens,
    basisCharsPerToken: decision.effectiveCharsPerToken,
  });
}

/**
 * Run falsification on all findings — PARALLEL via Promise.allSettled.
 * Returns ALL findings with falsification results attached.
 * Caller should inspect the reducer-derived status rather than treating every
 * non-disproved item as confirmed.
 */
export async function falsifyAll(
  findings: FindingV2[],
  ctx: FalsificationContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<FindingV2[]> {
  const phaseSpanId = tracer.startSpan('phase', 'falsify', parentSpanId);
  // Default raised 3 → 6. Falsification calls are independent per finding; the
  // real ceiling is the Anthropic-tier rate limit, not this number. Override:
  // ARGUS_FALSIFIER_CONCURRENCY.
  const concurrency = envPositiveInt('ARGUS_FALSIFIER_CONCURRENCY') ?? 6;

  const settled: PromiseSettledResult<FindingV2>[] = new Array(findings.length);
  let nextIndex = 0;
  async function worker(): Promise<void> {
    while (nextIndex < findings.length) {
      throwIfAuditCancelled(ctx.signal);
      const index = nextIndex++;
      try {
        settled[index] = {
          status: 'fulfilled',
          value: await falsifyFinding(findings[index], ctx, tracer, phaseSpanId),
        };
      } catch (reason) {
        if (isAuditCancellation(reason, ctx.signal)) {
          throwIfAuditCancelled(ctx.signal);
          throw reason;
        }
        settled[index] = { status: 'rejected', reason };
      }
    }
  }

  const workers = await Promise.allSettled(
    Array.from({ length: Math.min(concurrency, findings.length) }, () => worker()),
  );
  throwIfAuditCancelled(ctx.signal);
  const rejectedWorker = workers.find((result): result is PromiseRejectedResult => result.status === 'rejected');
  if (rejectedWorker) throw rejectedWorker.reason;

  // Collect results — on rejection (shouldn't happen since falsifyFinding
  // catches internally), record a failed validation rather than letting it survive.
  const results: FindingV2[] = settled.map((s, i) => {
    if (s.status === 'fulfilled') return s.value;
    // Defensive: should never reach here, but if it does, finding is not confirmed.
    // Keep provenance attached even on the defensive error path when the
    // cited file's bytes were loaded under a scoped policy.
    const provenance = ctx.accessPolicy
      ? resolveCandidateProvenance(
          findings[i].file,
          ctx.accessPolicy,
          ctx.fileContentMap,
          ctx.evidenceContentMap,
        ).provenance
      : undefined;
    return finalizeFalsificationOutcome(
      { ...findings[i], ...(provenance ? { provenance } : {}) },
      buildValidationIssueResult(
        findings[i],
        '',
        'validator-error',
        'Falsification promise rejected unexpectedly',
        s.reason instanceof Error ? s.reason.message : String(s.reason),
      ),
    );
  });

  const survived = results.filter((f) => {
    const status = effectiveFindingStatus(f);
    return status === 'confirmed' ||
      status === 'triage' ||
      status === 'needs-context' ||
      status === 'needs-poc' ||
      status === 'pre-deployment-regression';
  });
  const preFiltered = results.filter(
    f => f.falsification?.attempts.some(a =>
      a.description.startsWith('Matches protocol not_a_bug') ||
      a.description.startsWith('Protocol not_a_bug rule is treated as context'),
    )
  ).length;

  // Roadmap §2.4: `disproved` must count ONLY findings with an actual
  // disproof outcome. The previous `findings.length - survived.length`
  // aggregate folded validator errors, unassessed (provider refusal/failure),
  // and not_a_bug exclusions into the disproved count — inflating the
  // falsification rate with non-evidence buckets.
  const disprovedCount = results.filter(
    (f) => effectiveFindingStatus(f) === 'disproved',
  ).length;
  // §2.4: validator-parse-error findings whose cause was a provider-side
  // empty/anomalous response (unassessedReason 'provider-error') were never
  // actually assessed — count them with unassessed, not validator issues.
  const isProviderCausedParseError = (f: FindingV2) =>
    effectiveFindingStatus(f) === 'validator-parse-error' &&
    f.falsification?.unassessedReason === 'provider-error';
  const unassessedCount = results.filter(
    (f) => effectiveFindingStatus(f) === 'unassessed' || isProviderCausedParseError(f),
  ).length;
  const validatorIssueCount = results.filter((f) =>
    effectiveFindingStatus(f) === 'validator-error' ||
    (effectiveFindingStatus(f) === 'validator-parse-error' && !isProviderCausedParseError(f)) ||
    effectiveFindingStatus(f) === 'validator-inconclusive' ||
    effectiveFindingStatus(f) === 'failed-validation',
  ).length;

  tracer.endSpan(phaseSpanId, {
    total_findings: findings.length,
    survived: survived.length,
    disproved: disprovedCount,
    unassessed: unassessedCount,
    validator_issues: validatorIssueCount,
    pre_filtered_not_a_bug: preFiltered,
    concurrency,
    falsification_rate: findings.length > 0
      ? ((disprovedCount) / findings.length * 100).toFixed(1) + '%'
      : '0%',
  });

  return results;
}

// ─── Prompt Building ─────────────────────────────────────────────────────────

function buildFalsificationPrompt(
  finding: FindingV2,
  ctx: FalsificationContext,
  protocolProjection?: ProtocolContextProjection,
): string {
  const parts: string[] = [];
  const prerequisites = Array.isArray(finding.prerequisites) ? finding.prerequisites : [];
  const exploitScenario = Array.isArray(finding.exploitScenario) ? finding.exploitScenario : [];

  if (protocolProjection) {
    if (protocolProjection.variableContent) parts.push(protocolProjection.variableContent);
  } else if (ctx.protocolMatch) {
    parts.push(buildValidatorContextBlock(ctx.protocolMatch));
  }

  const relevantInvariantTargets = (ctx.invariantTargets ?? []).filter((target) =>
    target.id === finding.invariantTargetId ||
    (finding.invariantTarget && target.property === finding.invariantTarget) ||
    target.property.toLowerCase().includes((finding.brokenAssumption ?? '').toLowerCase().slice(0, 80)),
  );
  if (relevantInvariantTargets.length > 0) {
    parts.push('# Invariant Target(s) to Falsify Against\n');
    parts.push('```json');
    parts.push(JSON.stringify(relevantInvariantTargets.slice(0, 3), null, 2));
    parts.push('```');
  }

  const relevantInvariantProbeResults = selectRelevantInvariantProbeResults(
    finding,
    ctx.invariantProbeResults,
    ctx.invariantTargets,
  );
  if (relevantInvariantProbeResults.length > 0) {
    parts.push('# Executed Invariant Probe Evidence\n');
    parts.push('These are bounded local commands selected from protocol knowledge. Treat failures as strong leads and passes only as limited negative evidence.');
    parts.push('```');
    parts.push(formatInvariantProbeEvidence(relevantInvariantProbeResults));
    parts.push('```');
  }

  if (ctx.materializedProbeSet?.artifacts.length) {
    parts.push('# Materialized Probe Artifacts\n');
    parts.push('These are generated probe blueprints for non-executable invariant checks. Use them as concrete setup/assertion hints, not as proof of exploitability.');
    parts.push('```json');
    parts.push(JSON.stringify({
      dir: ctx.materializedProbeSet.dir,
      manifestPath: ctx.materializedProbeSet.manifestPath,
      artifacts: ctx.materializedProbeSet.artifacts.map((artifact) => ({
        planId: artifact.planId,
        targetIds: artifact.targetIds,
        kind: artifact.kind,
        runner: artifact.runner,
        executable: artifact.executable,
        reason: artifact.reason,
        files: artifact.files,
      })),
    }, null, 2));
    parts.push('```');
  }

  if (ctx.ledgerModel) {
    parts.push('# Extracted Ledger Model\n');
    parts.push('Use this as a generic asset/liability map. Do not treat it as proof by itself; use it to test whether a finding creates uncovered liabilities or externalizes value from shared assets.');
    parts.push('```');
    parts.push(formatLedgerModel(ctx.ledgerModel));
    parts.push('```');
  }

  parts.push('# Finding to Validate\n');
  parts.push('```json');
  parts.push(JSON.stringify({
    id: finding.id,
    type: finding.type,
    severity: finding.severity,
    location: {
      file: finding.file,
      line: finding.lines[0],
      endLine: finding.lines[1],
      function: finding.function,
    },
    evidence: {
      description: finding.description,
      codeSnippet: finding.codeSnippet,
      brokenAssumption: finding.brokenAssumption,
      exploitScenario,
      prerequisites,
      exploitPath: finding.hunterExploitPath,
      supportingEvidence: finding.reasoning?.evidence_for ?? [],
      disconfirmingEvidence: finding.reasoning?.evidence_against ?? [],
    },
    recommendation: finding.recommendation,
    references: finding.references,
  }, null, 2));
  parts.push('```');

  // Convergence signal — NOT a confidence boost. Multiple hunters share the
  // same model priors and frequently converge on the SAME surface-level
  // misread (wrong source file, wrong chain semantics, an audit fix they all
  // missed). Treat agreement across hunters as a NOISE indicator, not as
  // corroboration — apply TIGHTER source-read scrutiny, not a higher disproof
  // bar. (This mirrors the convergent-hunter-noise gate at
  // candidate-promotion.ts; the two stages must not disagree.)
  const corroboration = extractCorroborationCount(finding);
  if (corroboration > 1) {
    parts.push('');
    parts.push(`**Convergence (NOISE check, not confidence):** ${corroboration} hunters/rounds independently flagged this. Hunters share priors and routinely converge on the same MISREAD — so convergence is a reason for MORE skepticism, not less. Before letting this survive, verify the cited file/line actually exhibits the claimed defect; do NOT treat the count as supporting evidence.`);
  }

  parts.push('');

  if (finding.brokenAssumption) {
    parts.push(`**Broken Assumption:** ${finding.brokenAssumption}`);
  }

  if (prerequisites.length) {
    parts.push('\n**Claimed Prerequisites:**');
    parts.push('The hunter claims this exploit requires ALL of the following conditions:');
    for (const pre of prerequisites) {
      parts.push(`- ${pre}`);
    }
    parts.push('If ANY prerequisite is impossible or already mitigated, the finding is disproved.');
  }

  if (exploitScenario.length) {
    parts.push('\n**Claimed Exploit Scenario:**');
    for (const step of exploitScenario) {
      parts.push(`- ${step}`);
    }
  }

  if (finding.codeSnippet) {
    parts.push(`\n**Vulnerable Code:**\n\`\`\`\n${finding.codeSnippet}\n\`\`\``);
  }

  // Structured exploit path — if the hunter provided one, trace it specifically
  const exploitPath = finding.hunterExploitPath;

  if (exploitPath) {
    parts.push('\n**Structured Exploit Path (trace this specifically):**');
    if (exploitPath.entryPoint) {
      parts.push(`- Entry point: \`${exploitPath.entryPoint}\``);
    }
    if (exploitPath.sinkOperation) {
      parts.push(`- Sink operation: \`${exploitPath.sinkOperation}\``);
    }
    if (exploitPath.attackerControlAtSink) {
      parts.push(`- Attacker control at sink: ${exploitPath.attackerControlAtSink}`);
    }
    if (exploitPath.economicModel) {
      const em = exploitPath.economicModel;
      parts.push(`- Economic model: capital=${em.capitalRequired ?? '?'}, extracted=${em.extractedValue ?? '?'}, cost=${em.cost ?? '?'}, net=${em.netProfit ?? '?'}`);
    }
    parts.push('');
    parts.push('IMPORTANT: Trace this exploit path end-to-end. Verify the entry point reaches the sink operation with the claimed attacker control. Check every guard, modifier, and require statement along the path.');
  }

  const taintTrace = analyzeTaintTrace(finding, ctx.callGraph);
  if (taintTrace) {
    parts.push('\n**Deterministic Taint/Value-Flow Trace:**');
    parts.push(`- ${taintTrace.attempt.evidence}`);
    parts.push('Use this as a checkable hint, not as proof. If you disagree, cite the exact code edge or guard that invalidates it.');
  }

  // Targeted source code — only the finding's file + directly related files
  parts.push('\n# Relevant Source Code\n');

  const findingFile = finding.file;
  const primaryContent = ctx.fileContentMap.get(findingFile);

  if (primaryContent) {
    parts.push(`### ${findingFile} (primary — finding is here)\n\`\`\`\n${primaryContent}\n\`\`\``);
  }

  // If the finding references other files in its exploit scenario or code snippet,
  // try to include those too (up to 2 additional files to keep prompt reasonable)
  const referencedFiles = extractReferencedFiles(finding, ctx.fileContentMap);
  let additionalCount = 0;
  for (const [path, content] of referencedFiles) {
    if (path === findingFile) continue;
    if (additionalCount >= 2) break;
    parts.push(`\n### ${path} (referenced)\n\`\`\`\n${content}\n\`\`\``);
    additionalCount++;
  }

  parts.push('\nValidate this finding against the provided code bundle and return only the validator JSON schema.');

  return parts.join('\n');
}

// ─── Helpers ────────────────────────────────────────────────────────────────

/**
 * Get corroboration count from the structured field set during dedup.
 */
function extractCorroborationCount(finding: FindingV2): number {
  return finding.corroborationCount ?? 1;
}

/**
 * Extract file paths referenced in a finding's evidence and try to match
 * them against the file content map. Returns matched (path, content) pairs.
 */
function extractReferencedFiles(
  finding: FindingV2,
  fileContentMap: Map<string, string>,
): Map<string, string> {
  const referenced = new Map<string, string>();

  // Collect all text that might reference file paths
  const searchText = [
    finding.description,
    finding.codeSnippet ?? '',
    finding.exploitScenario?.join(' ') ?? '',
    finding.recommendation ?? '',
  ].join(' ');

  // Match common source file patterns
  const filePatterns = searchText.match(
    /[\w/.-]+\.(sol|rs|vy|ts|js|move|cairo)/gi
  ) ?? [];

  for (const pattern of filePatterns) {
    // Try exact match first
    if (fileContentMap.has(pattern)) {
      referenced.set(pattern, fileContentMap.get(pattern)!);
      continue;
    }
    // Try exact filename match after the last / (finding might say "Vault.sol"
    // but map has "src/contracts/Vault.sol"). Must match the full filename segment
    // to avoid "Token.sol" matching "MockToken.sol".
    for (const [path, content] of fileContentMap) {
      const pathFilename = path.split('/').pop() ?? path;
      const patternFilename = pattern.split('/').pop() ?? pattern;
      if (pathFilename === patternFilename) {
        referenced.set(path, content);
        break;
      }
    }
  }

  return referenced;
}

// ─── Response Parsing ────────────────────────────────────────────────────────

type ValidatorLikeResult = FalsificationResult & {
  validatedSeverity?: string | null;
};

const VALIDATOR_OUTPUT_SCHEMA: Record<string, unknown> = {
  type: 'object',
  additionalProperties: false,
  required: ['verdict'],
  properties: {
    verdict: {
      type: 'string',
      enum: ['confirmed', 'triage', 'false-positive', 'design-decision', 'needs-context', 'needs-poc'],
    },
    validatedSeverity: {
      type: ['string', 'null'],
    },
    mitigationsChecked: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          check: {
            type: ['string', 'null'],
          },
          result: {
            type: ['string', 'null'],
          },
          location: {
            type: ['string', 'null'],
          },
        },
      },
    },
    notes: {
      type: ['string', 'null'],
    },
    impactAssessment: {
      type: ['string', 'null'],
    },
    checklistResults: {
      type: 'object',
      additionalProperties: false,
      properties: {},
    },
  },
};

function mapValidatedSeverity(
  severity: string | null | undefined,
): FindingV2['severity'] | null {
  if (!severity) return null;
  if (severity === 'informational') return 'info';
  if (severity === 'critical' || severity === 'high' || severity === 'medium' || severity === 'low' || severity === 'info') {
    return severity;
  }
  return null;
}

/**
 * Bug #7 fix: tolerant JSON extractor for validator responses that wrap the
 * verdict object in prose + markdown code fences (a common LLM output shape
 * — e.g., "Now I'll assemble the verdict. **Key observations...** ```json\n
 * {...}\n```"). jsonrepair on the whole response fails because the prose
 * isn't JSON. We strip code fences and isolate the LAST top-level `{...}`
 * block before parsing; that block carries the verdict in the canonical
 * validator schema. If no JSON-shaped block is found, returns null so the
 * caller can fall back to validator-parse-error.
 */
function extractCanonicalVerdictBlock(text: string): string | null {
  const trimmed = text.trim();

  // Pull JSON from a fenced ```json ... ``` block if present (take the last one).
  const fenceMatches = [...trimmed.matchAll(/```(?:json)?\s*\n([\s\S]*?)\n```/g)];
  if (fenceMatches.length > 0) {
    return fenceMatches[fenceMatches.length - 1][1].trim();
  }

  // Otherwise find the LAST balanced top-level {...} block.
  let depth = 0;
  let start = -1;
  let lastBlock: string | null = null;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '{') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0 && start >= 0) {
        lastBlock = trimmed.slice(start, i + 1);
        start = -1;
      }
    }
  }
  return lastBlock;
}

function parseValidatorAsFalsification(
  text: string,
  finding: FindingV2,
): ValidatorLikeResult {
  try {
    // Try direct parse first (legacy path: validator emits clean JSON).
    let repaired: string;
    try {
      repaired = jsonrepair(text.trim());
      // Probe that the repaired string actually starts with `{` — jsonrepair
      // sometimes wraps prose with quotes instead of finding embedded JSON.
      if (!repaired.trim().startsWith('{')) {
        throw new Error('non-object repair');
      }
    } catch {
      // Bug #7 fix: fall back to extracting the LAST JSON block. Catches the
      // "prose around a ```json code fence```" shape that produced two
      // validator-parse-error findings in audit cd75e5d2 even though the
      // embedded verdict was a clean `"verdict": "false-positive"`.
      const block = extractCanonicalVerdictBlock(text);
      if (!block) throw new Error('no JSON block in validator response');
      repaired = jsonrepair(block);
    }
    const parsed = JSON.parse(repaired) as {
      verdict?: 'confirmed' | 'triage' | 'false-positive' | 'design-decision' | 'needs-context' | 'needs-poc';
      validatedSeverity?: string | null;
      mitigationsChecked?: Array<{ check?: string; result?: string; location?: string | null }>;
      notes?: string | null;
      impactAssessment?: string | null;
      checklistResults?: Record<string, string>;
    };

    const verdict = parsed.verdict;
    const survived = verdict === 'confirmed' || verdict === 'triage' || verdict === 'needs-context' || verdict === 'needs-poc';
    const status =
      verdict === 'confirmed'
        ? 'confirmed'
        : verdict === 'triage'
          ? 'triage'
          : verdict === 'needs-context'
            ? 'needs-context'
            : verdict === 'needs-poc'
              ? 'needs-poc'
              : verdict === 'false-positive' || verdict === 'design-decision'
                ? 'disproved'
                : 'validator-inconclusive';
    const attempts: FalsificationAttempt[] = [];

    for (const mitigation of parsed.mitigationsChecked ?? []) {
      attempts.push({
        method: 'invariant_check',
        description: mitigation.check ?? 'validator mitigation check',
        result:
          verdict === 'confirmed'
            ? 'confirmed'
            : verdict === 'needs-context' || verdict === 'needs-poc' || verdict === 'triage'
              ? 'inconclusive'
              : verdict === 'false-positive' || verdict === 'design-decision'
                ? 'disproved'
                : 'inconclusive',
        evidence: [mitigation.result, mitigation.location].filter(Boolean).join(' @ '),
      });
    }

    if (attempts.length === 0) {
      attempts.push({
        method: 'invariant_check',
        description: verdict ?? 'validator verdict',
        result:
          verdict === 'confirmed'
            ? 'confirmed'
            : verdict === 'needs-context' || verdict === 'needs-poc' || verdict === 'triage'
              ? 'inconclusive'
              : verdict === 'false-positive' || verdict === 'design-decision'
                ? 'disproved'
                : 'inconclusive',
        evidence: parsed.notes ?? parsed.impactAssessment ?? preserveForTrace(JSON.stringify(parsed.checklistResults ?? {})),
      });
    }

    return {
      finding_id: finding.id,
      trace_id: '',
      survived,
      status,
      proofLevel: status === 'confirmed' || status === 'triage' || status === 'needs-poc' || status === 'needs-context' ? 'static' : 'none',
      reportabilityBlocker: status === 'confirmed'
        ? 'Validator/model agreement is not proof; executable, fork, invariant, or deterministic proof is required for confirmation.'
        : status === 'triage' || status === 'needs-poc' || status === 'needs-context'
          ? 'No executable or deterministic proof artifact is attached.'
          : undefined,
      attempts,
      validatedSeverity: parsed.validatedSeverity ?? null,
    };
  } catch {
    // Roadmap §2.4 deliberate choice: keep the legacy 'validator-parse-error'
    // status string (partition/report compatibility), but classify the
    // underlying cause — an EMPTY provider response means the finding was
    // never actually assessed (provider-side anomaly, not malformed model
    // prose), so it carries unassessedReason 'provider-error' and is counted
    // with the unassessed accounting in falsifyAll and the report's
    // Coverage & Provider Health section.
    const providerEmptyOutput = text.trim().length === 0;
    return {
      ...buildValidationIssueResult(
        finding,
        '',
        'validator-parse-error',
        providerEmptyOutput
          ? 'Validator response parse failed: provider returned empty output'
          : 'Validator response parse failed',
        preserveForTrace(text),
      ),
      validatedSeverity: null,
      proofLevel: 'none',
      ...(providerEmptyOutput ? { unassessedReason: 'provider-error' as const } : {}),
    };
  }
}
