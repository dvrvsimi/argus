/**
 * Phase 3: Execution-based falsification.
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
import type { CallGraph } from '../context/deterministic.js';
import type { Tracer } from '../trace/tracer.js';
import type { DeploymentStatus, FindingV2, FalsificationResult, FalsificationAttempt, ProofLevel } from '../types/index.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { InvariantTarget } from '../invariants/targets.js';
import { buildValidatorContextBlock } from '../context/hunter-preamble.js';
import {
  detectDeploymentStatus,
  runStaticFindingChecks,
  validateGraphCitations,
} from './static-checks.js';
import type { ExecutionProbeResult, InvariantExecutionProbeResult } from './execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import { classifyProbeFailure, formatExecutionProbeEvidence, formatInvariantProbeEvidence } from './execution.js';
import { formatLedgerModel, type LedgerModel } from './ledger.js';
import { analyzeTaintTrace, type TaintTraceResult } from './taint.js';
import { matchesExcludedAttackClass, type ExcludedAttackClass } from '../context/scope-detector.js';

// ─── Types ──────────────────────────────────────────────────────────────────

/** Protocol context relevant to falsification decisions. */
export interface FalsificationContext {
  /** File content map — keyed by file path, for targeted injection. */
  fileContentMap: Map<string, string>;
  /** Preserved for compatibility with callers; not used in validator-style mode. */
  repoPath?: string;
  /** Protocol match from knowledge base. */
  protocolMatch?: ProtocolMatch | null;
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
  /** Retrieved memory hints relevant to validation of this audit or finding class. */
  memoryContext?: string;
  /** Per-finding memory context keyed by finding id for sharper retrieval. */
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
  /** Lightweight asset/liability model extracted from loaded implementation files. */
  ledgerModel?: LedgerModel;
  /**
   * Pre-computed relational graph (call/storage/trust map). Used by the
   * chain-hunter citation validator to reject findings that reference graph
   * node ids not present in the actual graph (invented-graph-citation gate).
   */
  relationalGraph?: import('../types/index.js').RelationalGraph;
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
        execution_output: [executionProbe.stdout, executionProbe.stderr].filter(Boolean).join('\n').slice(0, 8_000),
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
  const proofBackedFailure = relevantProbeResults.some(isProofBackedInvariantFailure);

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
        execution_output: relevantProbeResults
          .map((probe) => [probe.stdout, probe.stderr].filter(Boolean).join('\n'))
          .filter(Boolean)
          .join('\n\n')
          .slice(0, 8_000),
      },
    ],
  };
}

export function isProofBackedInvariantFailure(probe: InvariantExecutionProbeResult): boolean {
  if (probe.status !== 'failed') return false;
  const failureKind = probe.failureKind ?? classifyProbeFailure(probe);
  if (failureKind === 'proof-failure') return true;
  if (failureKind !== 'unknown-failure') return false;

  return probe.plan.kind === 'profile-provided' &&
    /\b(exploit|poc|proof|invariant|fork|fuzz|property)\b/i.test(probe.plan.reason);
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
): string[] {
  if (!invariantProbePlans || invariantProbePlans.length === 0) return [];

  const executed = new Set((invariantProbeResults ?? []).map((result) => result.plan.id));
  const relevantTargetIds = new Set<string>();
  if (finding.invariantTargetId) relevantTargetIds.add(finding.invariantTargetId);
  const text = findingProbeText(finding);
  const findingTokens = new Set(text.split(/[^a-z0-9]+/).filter((token) => token.length >= 5));

  const warnings: string[] = [];
  for (const plan of invariantProbePlans) {
    if (!plan.executable || executed.has(plan.id)) continue;
    const targetMatched = plan.targetIds.some((targetId) => relevantTargetIds.has(targetId));
    const probeText = plannedProbeText(plan);
    const tokenOverlap = [...findingTokens].filter((token) => probeText.includes(token)).length;
    if (targetMatched || tokenOverlap >= 2) {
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
  );

  if (proofObligations.length === 0 && coverageWarnings.length === 0) return parsed;

  const status = parsed.status === 'needs-context' || parsed.status === 'validator-inconclusive'
    ? 'needs-poc'
    : parsed.status;

  return {
    ...parsed,
    status,
    survived: parsed.survived || status === 'needs-poc',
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
  parsed: ValidatorLikeResult,
  taintTrace: TaintTraceResult | null,
  relevantProbeResults: InvariantExecutionProbeResult[],
): ProofLevel {
  if (relevantProbeResults.some(isProofBackedInvariantFailure)) {
    return 'invariant';
  }
  if (parsed.proofLevel && parsed.proofLevel !== 'none') return parsed.proofLevel;
  if (taintTrace?.attempt.result === 'path-hint') return 'path-hint';
  if (parsed.status === 'triage' || parsed.status === 'needs-poc' || parsed.status === 'needs-context') return 'static';
  return 'none';
}

function canConfirmWithProof(proofLevel: ProofLevel | undefined): boolean {
  return proofLevel === 'executable' ||
    proofLevel === 'fork' ||
    proofLevel === 'invariant' ||
    proofLevel === 'deterministic';
}

/**
 * Tag the falsification result with deployment status. For `local-only`
 * findings (cited file exists in the local repo but NOT in the pre-loaded
 * scope set — the F1-class pre-deployment regression case), promote any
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
): ValidatorLikeResult {
  if (deploymentStatus !== 'local-only') {
    return {
      ...parsed,
      deploymentStatus,
      deploymentEvidence,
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
    };
  }

  return {
    ...parsed,
    status: 'pre-deployment-regression',
    survived: true,
    deploymentStatus,
    deploymentEvidence,
    reportabilityBlocker: parsed.reportabilityBlocker ??
      'Cited code path is on the `main` branch but not in the pre-loaded scope (treated as pre-deployment surface). Real bug pending the next contract upgrade — preserve and re-evaluate after deployment.',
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

function enforceProofFirstStatus(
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
  const proofLevel = strongestProofLevel(parsed, taintTrace, relevantProbeResults);

  if (parsed.status === 'confirmed' && !canConfirmWithProof(proofLevel)) {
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

  if (
    parsed.status !== 'confirmed' &&
    canConfirmWithProof(proofLevel) &&
    relevantProbeResults.some(isProofBackedInvariantFailure)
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

// ─── notABug Pre-Filter ─────────────────────────────────────────────────────

/**
 * Check if a finding matches a notABug rule from the protocol library.
 * Returns the matching rule text, or null if no match.
 *
 * This is a zero-cost pre-filter — skip the API call entirely for
 * findings that match curated "by design" patterns.
 */
const NOT_A_BUG_STOPWORDS = new Set([
  'about',
  'accepted',
  'affect',
  'after',
  'already',
  'also',
  'and',
  'are',
  'because',
  'before',
  'being',
  'beyond',
  'but',
  'can',
  'cannot',
  'claim',
  'claims',
  'concrete',
  'current',
  'design',
  'does',
  'each',
  'from',
  'have',
  'into',
  'issue',
  'lists',
  'must',
  'need',
  'not',
  'only',
  'path',
  'prove',
  'report',
  'reports',
  'requires',
  'risk',
  'rule',
  'same',
  'should',
  'standalone',
  'that',
  'the',
  'their',
  'them',
  'this',
  'through',
  'unless',
  'with',
  'without',
]);

function tokenizeForNotABug(text: string): string[] {
  return text
    .toLowerCase()
    .replace(/0x[a-f0-9]{8,}/g, ' address ')
    .split(/[^a-z0-9_]+/u)
    .map((token) => token.trim())
    .filter((token) => token.length >= 3 && !NOT_A_BUG_STOPWORDS.has(token));
}

function phraseHits(rule: string, findingText: string): number {
  return rule
    .toLowerCase()
    .split(/[,;.:\-—()]/u)
    .map((part) => part.trim())
    .filter((part) => part.length >= 12)
    .filter((part) => findingText.includes(part))
    .length;
}

function tokenOverlapScore(rule: string, findingText: string): {
  overlap: number;
  required: number;
  ratio: number;
} {
  const ruleTokens = [...new Set(tokenizeForNotABug(rule))];
  const findingTokens = new Set(tokenizeForNotABug(findingText));
  const overlap = ruleTokens.filter((token) => findingTokens.has(token)).length;

  // Long rules often include rationale text the hunter will not repeat. Cap the
  // denominator so the matcher keys on the behavioral fingerprint, not every
  // explanatory clause.
  const required = Math.min(12, Math.max(3, ruleTokens.length));
  return {
    overlap,
    required,
    ratio: required > 0 ? overlap / required : 0,
  };
}

const MATERIAL_IMPACT_TERMS = [
  'drain',
  'steal',
  'theft',
  'loss',
  'lost funds',
  'extract',
  'extracted',
  'externalize',
  'withdraw',
  'claim',
  'redeem',
  'under-backed',
  'under backed',
  'undercollateralized',
  'under-collateralized',
  'insolvent',
  'insolvency',
  'deficit',
  'protocol-accounting violation',
  'accounting violation',
  'double-settlement',
  'double settlement',
  'double-spend',
  'double spend',
  'undercollection',
  'undercharge',
  'over-credit',
  'over credit',
  'bypass',
  'unauthorized',
  'quorum bypass',
  'replay',
  'duplicate',
];

const DESIGN_ONLY_TERMS = [
  'intentionally',
  'accepted',
  'documented',
  'by design',
  'tradeoff',
  'not a standalone bug',
  'not rewardable',
  'not itself',
  'remain allowed',
  'blocked while',
];

/**
 * Detects rules that cite AUTHORITATIVE PUBLIC DOCUMENTATION as the
 * rejection ground (protocol docs site, official blog, audit README,
 * Immunefi exclusion). These rules represent the protocol team's
 * stated intent and SHOULD override the high-severity carve-out when
 * tightly matched — a "high-impact" framing does not get to bypass
 * documented design.
 */
function citesAuthoritativeDocumentation(rule: string): boolean {
  const r = rule.toLowerCase();
  return (
    // 1. Any inline URL (docs site, blog post, governance forum, GHSA, CVE).
    /https?:\/\//.test(rule) ||
    // 2. Reference to a docs subdomain, design doc, or architecture write-up.
    /\b(docs?\.[a-z0-9-]+\.[a-z]+|architecture (blog|doc|overview)|design (doc|note|spec)|whitepaper)/.test(r) ||
    // 3. Reference to a common audit/security/known-issues file (path-agnostic).
    //    Matches: AUDIT.md, AUDIT_README.md, audit/README.md, doc/AUDIT.md,
    //    KNOWN_ISSUES.md, known-issues.txt, SECURITY.md, THREAT_MODEL.md,
    //    etc. — and optional §N / section N / #N suffix.
    /\b(?:[a-z0-9_\-/]*\/)?(audit(?:_readme|_notes|s)?|known[_\-]issues?|security|threat[_\-]model)\.(?:md|txt|rst|adoc)\b/.test(r) ||
    /\bper\s+(?:the\s+)?(?:audit|security|threat[\s-]model|known[\s-]issues?|spec(?:ification)?|whitepaper|design\s+doc)\b/.test(r) ||
    // 4. Immunefi-language markers (program-agnostic).
    /\b(immunefi\s+(exclusion|known\s+issue|exclude|exclusion\s+list|out[-\s]of[-\s]scope)|pre[-\s]disclosed|ghsa-[a-z0-9-]+|cve-\d{4}-\d+)/.test(r) ||
    // 5. "By-design" / "intended" / "documented" markers (English, agnostic).
    /\b(intended\s+(behavior|design|consequence)|documented\s+(design|behavior|as\s+intended|integrator\s+responsibility|trade-?off)|by\s+design|known\s+(design\s+decision|issue|behavior)|design\s+decision)\b/.test(r)
  );
}

function containsAny(text: string, terms: string[]): boolean {
  return terms.some((term) => text.includes(term));
}

function hasRuleExceptionClause(rule: string): boolean {
  return /\b(unless|without|requires|reportability requires|report only if|need(?:s)?(?: to)? prove|must prove)\b/i.test(rule);
}

function describesAllowedTransitionOnly(rule: string): boolean {
  const normalized = rule.toLowerCase();
  return (
    /\b(allowed|blocked|restricted|enabled|disabled|remain allowed|remain blocked)\b/.test(normalized) &&
    !containsAny(normalized, MATERIAL_IMPACT_TERMS)
  );
}

function requiresModelReviewDespiteNotABug(rule: string, findingText: string): boolean {
  const normalizedRule = rule.toLowerCase();
  const findingClaimsMaterialImpact = containsAny(findingText, MATERIAL_IMPACT_TERMS);
  if (!findingClaimsMaterialImpact) return false;

  // Rules that only describe which transitions are intentionally allowed cannot
  // by themselves disprove a finding claiming value extraction, stale-state
  // accounting drift, under-backing, or another material impact in that transition.
  if (describesAllowedTransitionOnly(normalizedRule)) return true;

  // If the rule has an explicit exception/reportability clause and the finding
  // appears to claim that exception, preserve it for model/runtime falsification.
  if (hasRuleExceptionClause(normalizedRule) && containsAny(normalizedRule, DESIGN_ONLY_TERMS)) {
    return true;
  }

  return false;
}

export function matchesNotABug(
  finding: FindingV2,
  notABugRules: string[],
): string | null {
  if (notABugRules.length === 0) return null;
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

  for (const rule of notABugRules) {
    if (requiresModelReviewDespiteNotABug(rule, findingText)) {
      continue;
    }

    const directPhraseHits = phraseHits(rule, findingText);
    if (directPhraseHits >= 1) {
      return rule;
    }

    const overlap = tokenOverlapScore(rule, findingText);
    if (overlap.overlap >= 4 && overlap.ratio >= 0.45) {
      return rule;
    }
  }

  return null;
}

export function canAutoDisproveNotABug(finding: FindingV2, matchedRule: string): boolean {
  if (finding.severity !== 'low' && finding.severity !== 'info') return false;
  const text = normalizeText(textForDeploymentChecks(finding));
  const rule = normalizeText(matchedRule);
  return rule.length > 0 && text.includes(rule) && !containsAny(text, MATERIAL_IMPACT_TERMS);
}

// ─── Falsification Runner ────────────────────────────────────────────────────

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
  const deployment = detectDeploymentStatus(finding, {
    fileContentMap: ctx.fileContentMap,
    repoPath: ctx.repoPath,
  });

  const staticFailure = runStaticFindingChecks(
    finding,
    {
      fileContentMap: ctx.fileContentMap,
      callGraph: ctx.callGraph,
      // Pass repoPath so the gate can accept findings whose cited file
      // exists on disk but wasn't in the pre-loaded set (hunters follow
      // transitive imports via the Read tool — the pre-loaded set is a
      // subset of the audit-relevant surface, not the whole surface).
      repoPath: ctx.repoPath,
    },
    spanId,
  );
  if (staticFailure) {
    const staticFailureWithDeployment: FalsificationResult = {
      ...staticFailure,
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
    };
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: staticFailure.status,
      method: 'deterministic_static_gate',
      evidence: staticFailure.attempts[0]?.evidence.slice(0, 500),
      deployment_status: deployment.status,
    });
    return {
      ...finding,
      falsification: staticFailureWithDeployment,
      deploymentStatus: deployment.status,
      deploymentEvidence: deployment.evidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              staticFailure.attempts[0]?.evidence ?? 'deterministic static gate failed',
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: staticFailure.attempts[0]?.description ?? 'deterministic static gate failed',
          }
        : undefined,
    };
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
    };
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: citationFailure.status,
      method: 'invented_graph_citation',
      evidence: citationFailure.attempts[0]?.evidence.slice(0, 500),
      deployment_status: deployment.status,
    });
    return {
      ...finding,
      falsification: failureWithDeployment,
      deploymentStatus: deployment.status,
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
    };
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
      return {
        ...finding,
        falsification: {
          finding_id: finding.id,
          trace_id: spanId,
          survived: false,
          status: 'disproved',
          proofLevel: 'static',
          attempts: [{
            method: 'invariant_check',
            description: `Candidate falls under program-published out-of-scope attack class: ${excluded.label}. Source: ${excluded.evidence}. Categorically excluded by Immunefi customOutOfScopeInformation regardless of mechanism or severity.`,
            result: 'disproved',
            evidence: `Class: ${excluded.label}. Trigger phrase from program out-of-scope text: ${excluded.evidence}.`,
          }],
        },
        proofStatus: 'disproved',
        proofLevel: 'static',
        reportabilityBlocker: `Out-of-scope attack class (${excluded.label}): ${excluded.evidence.slice(0, 200)}`,
      };
    }
  }

  // Pre-filter: check notABug rules before burning API tokens
  const notABugRules = ctx.protocolMatch?.entry.notABug ?? [];
  const matchedRule = matchesNotABug(finding, notABugRules);
  if (matchedRule) {
    const materialImpact = containsAny(textForDeploymentChecks(finding), MATERIAL_IMPACT_TERMS);
    const highImpact = finding.severity === 'critical' || finding.severity === 'high';

    // AUTHORITATIVE DOCUMENTED-DESIGN BYPASS: if the matched rule cites
    // public documentation (protocol docs, audit README, Immunefi exclusion,
    // architecture blog) AND the match is TIGHT (strong phrase or token
    // overlap), auto-reject even at high severity. A "high-impact" framing
    // does not get to override the protocol team's documented intent.
    if (citesAuthoritativeDocumentation(matchedRule)) {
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
          matched_rule: matchedRule.slice(0, 200),
          phrase_hits: tightPhraseHits,
          overlap_ratio: tightOverlap.ratio,
        });
        return {
          ...finding,
          falsification: {
            finding_id: finding.id,
            trace_id: spanId,
            survived: false,
            status: 'disproved',
            proofLevel: 'static',
            attempts: [{
              method: 'invariant_check',
              description: `Matches protocol not_a_bug rule that cites authoritative documentation (public docs / audit README / Immunefi exclusion). High-impact framing does not bypass documented design: ${matchedRule.slice(0, 300)}`,
              result: 'disproved',
              evidence: `Tight match: phraseHits=${tightPhraseHits}, overlap.ratio=${tightOverlap.ratio.toFixed(2)}. Auto-rejected per documented-design rule.`,
            }],
          },
          proofStatus: 'disproved',
          proofLevel: 'static',
          reportabilityBlocker: `Documented design (auto-rejected): ${matchedRule.slice(0, 240)}`,
        };
      }
    }

    if (materialImpact || highImpact || !canAutoDisproveNotABug(finding, matchedRule)) {
      const result: FalsificationResult = {
        finding_id: finding.id,
        trace_id: spanId,
        survived: true,
        status: highImpact ? 'needs-context' : 'triage',
        proofLevel: 'static',
        reportabilityBlocker: `Matches protocol not_a_bug guidance but material-impact or high-severity claims require context/proof before dismissal: ${matchedRule.slice(0, 240)}`,
        attempts: [{
          method: 'invariant_check',
          description: `Protocol not_a_bug rule is treated as context, not disproval: ${matchedRule.slice(0, 300)}`,
          result: 'inconclusive',
          evidence: 'Known design guidance matched, but proof-first mode preserves this finding for manual review unless concrete negative evidence rules it out.',
        }],
      };
      tracer.endSpan(spanId, {
        finding_id: finding.id,
        survived: true,
        status: result.status,
        method: 'not_a_bug_context_downgrade',
        matched_rule: matchedRule.slice(0, 200),
      });
      return {
        ...finding,
        falsification: result,
        proofStatus: result.status,
        proofLevel: result.proofLevel,
        reportabilityBlocker: result.reportabilityBlocker,
      };
    }

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      method: 'not_a_bug_pre_filter',
      matched_rule: matchedRule.slice(0, 200),
    });
    return {
      ...finding,
      falsification: {
        finding_id: finding.id,
        trace_id: spanId,
        survived: false,
        status: 'disproved',
        proofLevel: 'static',
        attempts: [{
          method: 'invariant_check',
          description: `Matches protocol not_a_bug rule: ${matchedRule.slice(0, 300)}`,
          result: 'disproved',
          evidence: `Protocol library not_a_bug rule match. This pattern is by design.`,
        }],
      },
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              `Matches curated not_a_bug rule: "${matchedRule.slice(0, 200)}"`,
            ],
            resolution: 'rejected_by_falsifier',
            resolution_reason: `Matches protocol library not_a_bug rule`,
          }
        : undefined,
    };
  }

  const deploymentDisproval = buildDeploymentContextDisproval(finding, ctx);
  if (deploymentDisproval) {
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      method: 'deployment_context_pre_filter',
    });
    return {
      ...finding,
      falsification: deploymentDisproval,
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
    };
  }

  const taintTrace = analyzeTaintTrace(finding, ctx.callGraph);

  const prompt = buildFalsificationPrompt(finding, ctx);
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
    const result = await agentCallAuto(
      {
        prompt,
        model: resolveModelForRole('validator'),
        systemPrompt: validatorPrompt,
        callName: `falsify_${finding.id}`,
        maxTurns: 1,
        effort: DEFAULT_EFFORT.validator,
        cwd: ctx.repoPath,
        outputSchema: VALIDATOR_OUTPUT_SCHEMA,
        onProgress,
      },
      tracer,
      spanId,
    );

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
    const parsed = applyDeploymentStatusToResult(parsedAfterProofGate, deployment.status, deployment.evidence);
    const validatedSeverity = mapValidatedSeverity(parsed.validatedSeverity);

    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: parsed.survived,
      status: parsed.status,
      attempts_count: parsed.attempts.length,
      attempts: parsed.attempts.map((a) => ({
        method: a.method,
        result: a.result,
        evidence_summary: a.evidence.slice(0, 240),
      })),
      methods_used: parsed.attempts.map((a) => a.method),
      taint_trace: taintTrace?.summary,
      deployment_status: parsed.deploymentStatus,
      cost_usd: result.costUsd,
    });

    return {
      ...finding,
      ...(validatedSeverity ? { severity: validatedSeverity } : {}),
      falsification: parsed,
      proofStatus: parsed.status,
      proofLevel: parsed.proofLevel,
      reportabilityBlocker: parsed.reportabilityBlocker,
      proofObligations: parsed.proofObligations,
      coverageWarnings: parsed.coverageWarnings,
      deploymentStatus: parsed.deploymentStatus,
      deploymentEvidence: parsed.deploymentEvidence,
      reasoning: finding.reasoning
        ? {
            ...finding.reasoning,
            evidence_against: [
              ...finding.reasoning.evidence_against,
              ...parsed.attempts
                .filter((a) => a.result === 'disproved')
                .map((a) => a.evidence),
            ],
            resolution: parsed.survived
              ? finding.reasoning.resolution
              : 'rejected_by_falsifier',
            resolution_reason: parsed.survived
              ? finding.reasoning.resolution_reason
              : parsed.attempts
                  .filter((a) => a.result === 'disproved')
                  .map((a) => a.description)
                  .join('; '),
          }
        : undefined,
    };
  } catch (err) {
    const errorMsg = err instanceof Error ? err.message : String(err);
    tracer.endSpan(spanId, {
      finding_id: finding.id,
      survived: false,
      status: 'validator-error',
      attempts_count: 1,
      error: errorMsg,
    });

    return {
      ...finding,
      falsification: buildValidationIssueResult(
        finding,
        spanId,
        'validator-error',
        'Validator execution failed due to provider/runtime error',
        `Error: ${errorMsg}`,
      ),
    };
  }
}

/**
 * Run falsification on all findings — PARALLEL via Promise.allSettled.
 * Returns ALL findings with falsification results attached.
 * Caller should inspect f.falsification.status rather than treating every
 * non-disproved item as confirmed.
 */
export async function falsifyAll(
  findings: FindingV2[],
  ctx: FalsificationContext,
  tracer: Tracer,
  parentSpanId: string,
): Promise<FindingV2[]> {
  const phaseSpanId = tracer.startSpan('phase', 'falsify', parentSpanId);
  const concurrency = Math.max(
    1,
    Math.floor(Number(process.env.ARGUS_FALSIFIER_CONCURRENCY) || 3),
  );

  const settled: PromiseSettledResult<FindingV2>[] = new Array(findings.length);
  let nextIndex = 0;
  async function worker(): Promise<void> {
    while (nextIndex < findings.length) {
      const index = nextIndex++;
      try {
        settled[index] = {
          status: 'fulfilled',
          value: await falsifyFinding(findings[index], ctx, tracer, phaseSpanId),
        };
      } catch (reason) {
        settled[index] = { status: 'rejected', reason };
      }
    }
  }

  await Promise.all(
    Array.from({ length: Math.min(concurrency, findings.length) }, () => worker()),
  );

  // Collect results — on rejection (shouldn't happen since falsifyFinding
  // catches internally), record a failed validation rather than letting it survive.
  const results: FindingV2[] = settled.map((s, i) => {
    if (s.status === 'fulfilled') return s.value;
    // Defensive: should never reach here, but if it does, finding is not confirmed.
    return {
      ...findings[i],
      falsification: buildValidationIssueResult(
        findings[i],
        '',
        'validator-error',
        'Falsification promise rejected unexpectedly',
        s.reason instanceof Error ? s.reason.message : String(s.reason),
      ),
    };
  });

  const survived = results.filter((f) => {
    const status = f.falsification?.status;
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

  tracer.endSpan(phaseSpanId, {
    total_findings: findings.length,
    survived: survived.length,
    disproved: findings.length - survived.length,
    pre_filtered_not_a_bug: preFiltered,
    concurrency,
    falsification_rate: findings.length > 0
      ? ((findings.length - survived.length) / findings.length * 100).toFixed(1) + '%'
      : '0%',
  });

  return results;
}

// ─── Prompt Building ─────────────────────────────────────────────────────────

function buildFalsificationPrompt(finding: FindingV2, ctx: FalsificationContext): string {
  const parts: string[] = [];
  const prerequisites = Array.isArray(finding.prerequisites) ? finding.prerequisites : [];
  const exploitScenario = Array.isArray(finding.exploitScenario) ? finding.exploitScenario : [];

  if (ctx.protocolMatch) {
    parts.push(buildValidatorContextBlock(ctx.protocolMatch));
  }

  const findingMemoryContext = ctx.memoryContextByFindingId?.get(finding.id) ?? ctx.memoryContext;
  if (findingMemoryContext) {
    parts.push('# Argus Memory\n');
    parts.push(findingMemoryContext);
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
    },
    recommendation: finding.recommendation,
    references: finding.references,
  }, null, 2));
  parts.push('```');

  // Corroboration signal — high-corroboration findings need stronger evidence to disprove
  const corroboration = extractCorroborationCount(finding);
  if (corroboration > 1) {
    parts.push('');
    parts.push(`**Corroboration:** This finding was independently reported by ${corroboration} different hunters/rounds.`);
    parts.push(`A finding with this level of corroboration requires STRONG concrete evidence to disprove — multiple independent auditors identified this pattern.`);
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

function parseValidatorAsFalsification(
  text: string,
  finding: FindingV2,
): ValidatorLikeResult {
  try {
    const repaired = jsonrepair(text.trim());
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
        evidence: parsed.notes ?? parsed.impactAssessment ?? JSON.stringify(parsed.checklistResults ?? {}).slice(0, 2000),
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
    return {
      ...buildValidationIssueResult(
        finding,
        '',
        'validator-parse-error',
        'Validator response parse failed',
        text.slice(0, 2000),
      ),
      validatedSeverity: null,
      proofLevel: 'none',
    };
  }
}
