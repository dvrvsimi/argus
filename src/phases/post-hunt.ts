import { createHash } from 'crypto';
import { join } from 'path';

import { agentCallAuto, resolveModelForRole } from '../engine/sdk-client.js';
import { isPolicyRefusalStopReason, isPolicyRefusalText } from '../providers/refusal.js';
import { errorFromFailure, refusalFailureFromResult } from '../providers/outcomes.js';
import type { ProviderName } from '../providers/types.js';
import { getAttemptLedger } from '../providers/attempt-ledger.js';
import { runVerificationPreflight } from './verification-preflight.js';
import { buildFalsificationContext } from './falsification-prep.js';
import { falsifyAll } from '../verify/falsifier.js';
import {
  appendProofAttempt,
  effectiveFindingDeploymentStatus,
  effectiveFindingExcluded,
  effectiveFindingExclusionReason,
  effectiveFindingStatus,
  finalizeOperationalArtifactExclusion,
  pocAttemptRecord,
  reduceFindingEvidence,
  seedEvidenceFromFalsification,
} from '../verify/evidence-ledger.js';
import {
  generateAllPoCs,
  canonicalPoCFunctionSignature,
  findClaimBoundPoCObservation,
  hasStateForgingPoCAction,
  hasExplicitPoCAssertion,
  type PoCConfig,
  type PoCFinding,
  type PoCResult,
} from '../poc/poc-generator.js';
import type { Tracer } from '../trace/tracer.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type { ImmunefiProgramPolicy } from '../context/immunefi-program.js';
import { isPolicyReadAllowed } from '../context/repository-access-policy.js';
import type { CallGraph } from '../context/deterministic.js';
import type { SandboxExecutionHarness } from '../verify/execution.js';
import type {
  ChainType,
  FileContent,
  FalsificationAttempt,
  FalsificationStatus,
  FindingV2,
  Framework,
  RelationalGraph,
  SurfaceContext,
  AuditContext,
} from '../types/index.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { InvariantExecutionProbeResult } from '../verify/execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import { harnessIdentityHash } from '../poc/observation-harness.js';
import type { MaterializedProbeSet } from '../invariants/probe-materializer.js';
import { generatedProbesDir } from '../runtime/paths.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';

export interface FindingPartitions {
  confirmed: FindingV2[];
  triage: FindingV2[];
  needsPoc: FindingV2[];
  needsContext: FindingV2[];
  preDeploymentRegression: FindingV2[];
  gateRejected: FindingV2[];
  /** @deprecated Legacy bucket retained empty for wire compatibility. */
  failedValidation: FindingV2[];
  validatorError: FindingV2[];
  validatorParseError: FindingV2[];
  validatorInconclusive: FindingV2[];
  /** Roadmap §2.4: findings the falsifier never assessed (provider refusal /
   *  provider failure). NOT disproved, NOT negative evidence. */
  unassessed: FindingV2[];
  disproved: FindingV2[];
  excludedNotABug: FindingV2[];
  excludedConfirmed: FindingV2[];
  excludedTriage: FindingV2[];
  excludedNeedsPoc: FindingV2[];
  excludedNeedsContext: FindingV2[];
  excludedPreDeploymentRegression: FindingV2[];
  excludedGateRejected: FindingV2[];
  /** @deprecated Legacy bucket retained empty for wire compatibility. */
  excludedFailedValidation: FindingV2[];
  excludedValidatorError: FindingV2[];
  excludedValidatorParseError: FindingV2[];
  excludedValidatorInconclusive: FindingV2[];
  excludedUnassessed: FindingV2[];
  excludedDisproved: FindingV2[];
  excludedArtifact: FindingV2[];
  excludedBreaker: FindingV2[];
  survivedTotal: FindingV2[];
  survivedExcluded: FindingV2[];
  deploymentDeployed: FindingV2[];
  deploymentLocalOnly: FindingV2[];
  deploymentBoth: FindingV2[];
  deploymentUnknown: FindingV2[];
  submittableNow: FindingV2[];
}

export function partitionFindings(findings: FindingV2[]): FindingPartitions {
  const active = (status: FalsificationStatus) =>
    findings.filter((finding) => effectiveFindingStatus(finding) === status && !effectiveFindingExcluded(finding));
  const excluded = (status: FalsificationStatus) =>
    findings.filter((finding) => effectiveFindingStatus(finding) === status && effectiveFindingExcluded(finding));

  const confirmed = active('confirmed');
  const triage = active('triage');
  const needsPoc = active('needs-poc');
  const needsContext = active('needs-context');
  const preDeploymentRegression = active('pre-deployment-regression');
  const gateRejected = active('gate-rejected');
  const failedValidation: FindingV2[] = [];
  const validatorError = active('validator-error');
  const validatorParseError = active('validator-parse-error');
  const validatorInconclusive = active('validator-inconclusive');
  const unassessed = active('unassessed');
  const disproved = active('disproved');
  const excludedNotABug = findings.filter((finding) => effectiveFindingStatus(finding) === 'excluded_notabug');

  const excludedConfirmed = excluded('confirmed');
  const excludedTriage = excluded('triage');
  const excludedNeedsPoc = excluded('needs-poc');
  const excludedNeedsContext = excluded('needs-context');
  const excludedPreDeploymentRegression = excluded('pre-deployment-regression');
  const excludedGateRejected = excluded('gate-rejected');
  const excludedFailedValidation: FindingV2[] = [];
  const excludedValidatorError = excluded('validator-error');
  const excludedValidatorParseError = excluded('validator-parse-error');
  const excludedValidatorInconclusive = excluded('validator-inconclusive');
  const excludedUnassessed = excluded('unassessed');
  const excludedDisproved = excluded('disproved');

  const excludedAll = findings.filter(effectiveFindingExcluded);
  const excludedArtifact = excludedAll.filter((finding) => !isBreakerExclusion(finding));
  const excludedBreaker = excludedAll.filter((finding) => isBreakerExclusion(finding));
  const survivedTotal = findings.filter((finding) => {
    if (effectiveFindingExcluded(finding)) return false;
    const status = effectiveFindingStatus(finding);
    return status === 'confirmed' ||
      status === 'triage' ||
      status === 'needs-context' ||
      status === 'needs-poc' ||
      status === 'pre-deployment-regression';
  });
  const survivedExcluded = [
    ...excludedConfirmed,
    ...excludedTriage,
    ...excludedNeedsPoc,
    ...excludedNeedsContext,
    ...excludedPreDeploymentRegression,
  ];

  const deploymentDeployed = findings.filter((finding) => effectiveFindingDeploymentStatus(finding) === 'deployed');
  const deploymentLocalOnly = findings.filter((finding) => effectiveFindingDeploymentStatus(finding) === 'local-only');
  const deploymentBoth = findings.filter((finding) => effectiveFindingDeploymentStatus(finding) === 'both');
  const deploymentUnknown = findings.filter((finding) => {
    const status = effectiveFindingDeploymentStatus(finding);
    return !status || status === 'unknown';
  });

  const submittableNow = survivedTotal.filter((finding) => {
    const deploymentStatus = effectiveFindingDeploymentStatus(finding);
    if (deploymentStatus !== 'deployed' && deploymentStatus !== 'both') return false;
    // Survival and deployment do not discharge proof/context obligations.
    // Recompute against the current claim/source instead of trusting a cached
    // reportability label that may outlive the evidence it was derived from.
    // This presentation boundary cannot revalidate harness identities. Preserve
    // stale exclusions from an earlier, harness-aware evidence reduction.
    const knownStale = new Set(finding.derived?.staleAttemptIds ?? []);
    const attempts = (finding.proofAttempts ?? seedEvidenceFromFalsification(finding))
      .filter((attempt) => !knownStale.has(attempt.id));
    const state = reduceFindingEvidence(
      { ...finding, deploymentStatus },
      attempts,
    );
    return state.reportability === 'reportable' && state.status === 'confirmed' && !state.excluded;
  });

  return {
    confirmed,
    triage,
    needsPoc,
    needsContext,
    preDeploymentRegression,
    gateRejected,
    failedValidation,
    validatorError,
    validatorParseError,
    validatorInconclusive,
    unassessed,
    disproved,
    excludedNotABug,
    excludedConfirmed,
    excludedTriage,
    excludedNeedsPoc,
    excludedNeedsContext,
    excludedPreDeploymentRegression,
    excludedGateRejected,
    excludedFailedValidation,
    excludedValidatorError,
    excludedValidatorParseError,
    excludedValidatorInconclusive,
    excludedUnassessed,
    excludedDisproved,
    excludedArtifact,
    excludedBreaker,
    survivedTotal,
    survivedExcluded,
    deploymentDeployed,
    deploymentLocalOnly,
    deploymentBoth,
    deploymentUnknown,
    submittableNow,
  };
}

export interface ExecutePostHuntInput {
  auditId: string;
  repoPath: string;
  chain: ChainType;
  framework: Framework | 'unknown';
  files: FileContent[];
  allRepoFiles: string[];
  findings: FindingV2[];
  invariantTargets: InvariantTarget[];
  protocolMatch?: ProtocolMatch | null;
  surfaceContext: SurfaceContext;
  immunefiUrl?: string;
  immunefiPolicy?: ImmunefiProgramPolicy;
  callGraph?: CallGraph;
  relationalGraph?: RelationalGraph;
  tracer: Tracer;
  rootSpanId: string;
  logger: (message: string) => void;
  poc?: {
    rpcUrl: string;
    blockNumber: number;
    chainId: number;
    addresses: Record<string, string>;
    workDir?: string;
  };
  scanSiblingPatternCandidates: (findings: FindingV2[], files: FileContent[]) => FindingV2[];
  reconInvariants?: Array<{
    property: string;
    type: string;
    components: string[];
    critical: boolean;
  }>;
  protocolRuntimeSignals?: string[];
  protocolContextRouting?: NonNullable<AuditContext['protocolContextRouting']>;
  allowTargetExecution?: boolean;
  /** Audit-scoped execution context (roadmap §3.1) for probe/PoC subprocesses. */
  executionContext?: TargetExecutionContext;
  /** Full target/harness/toolchain binding for sandboxed build and test probes. */
  sandboxHarness?: SandboxExecutionHarness;
  /** Scoped repository access policy + loaded evidence corpus (roadmap §1.3). */
  accessPolicy?: RepositoryAccessPolicy | null;
  evidenceFiles?: FileContent[];
  sourceReadFailures?: ReadonlyMap<string, string>;
  signal?: AbortSignal;
}

export interface ExecutePostHuntResult {
  enrichedFindings: FindingV2[];
  partitions: FindingPartitions;
  activeConfirmed: FindingV2[];
  pocResults: PoCResult[];
  artifactExcludedIds: Set<string>;
  executionProbe: Awaited<ReturnType<typeof runVerificationPreflight>>['executionProbe'];
  invariantProbePlans: InvariantProbePlan[];
  admittedInvariantProbePlanIds: string[];
  invariantProbeResults: InvariantExecutionProbeResult[];
  invariantProbeExecutionSkippedReason?: string;
  materializedProbeSet: MaterializedProbeSet | null;
}

/** Defense-in-depth: invariant planning receives no undeclared scoped paths. */
export function verificationFilesForPolicy(
  allRepoFiles: readonly string[],
  accessPolicy?: RepositoryAccessPolicy | null,
): string[] {
  if (!accessPolicy?.scoped) return [...allRepoFiles];
  return allRepoFiles.filter((file) => isPolicyReadAllowed(accessPolicy, file));
}

export async function executePostHuntPhases(input: ExecutePostHuntInput): Promise<ExecutePostHuntResult> {
  input.logger(`\n[FALSIFY] Attempting to disprove ${input.findings.length} findings...`);
  input.logger(`\n[VERIFY PREFLIGHT] Running execution and invariant probes...`);

  const primaryPaths = new Set(input.files.map((file) => file.path));
  const verificationFiles = [
    ...input.files,
    ...(input.evidenceFiles ?? []).filter((evidence) =>
      !primaryPaths.has(evidence.path)
    ),
  ];

  const verificationPreflight = await runVerificationPreflight({
    auditId: input.auditId,
    repoPath: input.repoPath,
    chain: input.chain,
    invariantTargets: input.invariantTargets,
    protocolMatch: input.protocolMatch,
    framework: input.framework,
    files: verificationFiles,
    allRepoFiles: verificationFilesForPolicy(input.allRepoFiles, input.accessPolicy),
    allowTargetExecution: input.allowTargetExecution,
    executionContext: input.executionContext,
    sandboxHarness: input.sandboxHarness,
    accessPolicy: input.accessPolicy,
    signal: input.signal,
    logger: input.logger,
  });

  const executionProbe = verificationPreflight.executionProbe;
  const invariantProbeResults = verificationPreflight.invariantProbeRun;
  const materializedProbeSet = verificationPreflight.materializedProbeSet;

  const falsificationPrep = await buildFalsificationContext({
    repoPath: input.repoPath,
    chain: input.chain,
    files: input.files,
    findings: input.findings,
    protocolMatch: input.protocolMatch ?? undefined,
    protocolRuntimeSignals: input.protocolRuntimeSignals,
    protocolContextRouting: input.protocolContextRouting,
    reconInvariants: input.reconInvariants,
    invariantTargets: input.invariantTargets,
    callGraph: input.callGraph,
    executionProbe,
    invariantProbeResults: invariantProbeResults.results,
    // Only sealed-harness-admitted plans may create finding-level execution
    // warnings. Planner-runnable target tests are still retained in the
    // report, but they were not authorized to execute in this run.
    invariantProbePlans: invariantProbeResults.plans.filter((plan) =>
      invariantProbeResults.admittedPlanIds.includes(plan.id)
    ),
    materializedProbeSet,
    surfaceContext: input.surfaceContext,
    immunefiUrl: input.immunefiUrl,
    immunefiExclusions: input.immunefiPolicy?.exclusions,
    relationalGraph: input.relationalGraph,
    accessPolicy: input.accessPolicy,
    evidenceFiles: input.evidenceFiles,
    sourceReadFailures: input.sourceReadFailures,
    signal: input.signal,
    logger: input.logger,
  });

  const falsifiedFindings = await falsifyAll(
    input.findings,
    falsificationPrep.context,
    input.tracer,
    input.rootSpanId,
  );
  const artifactExclusionReason = 'demoted: artifact/indexing-only issue without concrete exploit-bearing implementation evidence';
  const enrichedFindings = input.scanSiblingPatternCandidates(falsifiedFindings, input.files)
    .map((finding) => isOperationalArtifactFinding(finding)
      ? finalizeOperationalArtifactExclusion(finding, artifactExclusionReason)
      : finding);
  const artifactExcludedIds = new Set<string>();
  for (const finding of enrichedFindings) {
    if (finding.derived?.reportability === 'artifact-only') {
      artifactExcludedIds.add(finding.id);
    }
  }

  let partitions = partitionFindings(enrichedFindings);
  input.logger(`[FALSIFY] ${partitions.confirmed.length} proof-confirmed, ${partitions.triage.length} triage, ${partitions.needsPoc.length} need PoC, ${partitions.needsContext.length} need context, ${partitions.preDeploymentRegression.length} pre-deployment regression, ${partitions.gateRejected.length} gate-rejected, ${partitions.validatorError.length} validator error, ${partitions.validatorParseError.length} validator parse error, ${partitions.validatorInconclusive.length} validator inconclusive, ${partitions.unassessed.length} unassessed (provider refusal/failure), ${partitions.disproved.length + partitions.excludedDisproved.length} disproved`);
  {
    const deployedButUnreviewed = (partitions.deploymentDeployed.length + partitions.deploymentBoth.length) - partitions.submittableNow.length;
    const suffix = deployedButUnreviewed > 0 ? ` [${deployedButUnreviewed} on deployed code but not submission-ready]` : '';
    input.logger(`[FALSIFY] Deployment: ${partitions.submittableNow.length} immediately submittable${suffix} (${partitions.deploymentDeployed.length} deployed, ${partitions.deploymentBoth.length} both), ${partitions.deploymentLocalOnly.length} pending deployment (local-only/F1-class), ${partitions.deploymentUnknown.length} unknown`);
  }
  if (artifactExcludedIds.size > 0) {
    input.logger(`[EXCLUDE] ${artifactExcludedIds.size} artifact/context finding(s) excluded after validation`);
  }
  let activeConfirmed = partitions.confirmed;
  let pocResults: PoCResult[] = [];

  const proofPending = [...partitions.needsPoc, ...partitions.triage];
  const pocEligibleStatuses = [...activeConfirmed, ...proofPending];
  if (input.poc && input.chain === 'evm' && pocEligibleStatuses.length > 0) {
    const pocFindings = pocEligibleStatuses
      .map(findingToPoCFinding)
      .filter((finding): finding is PoCFinding => finding !== null);
    if (pocFindings.length > 0) {
      input.logger(`\n[POC] Generating executable Foundry PoCs for ${pocFindings.length} finding(s)...`);
      const pocConfig: PoCConfig = {
        ...input.poc,
        workDir: input.poc.workDir ?? join(generatedProbesDir(input.auditId), 'poc'),
      };
      pocResults = await generateAllPoCs(
        pocFindings,
        pocConfig,
        createPoCClientAdapter() as Parameters<typeof generateAllPoCs>[2],
        input.executionContext,
      );
      input.logger(`[POC] ${pocResults.filter((result) => result.success).length}/${pocResults.length} PoC(s) passed`);
      const pocChanges = applyPoCResultsToFindings(enrichedFindings, pocResults);
      // PoCs are triage-first artifacts. This is intentionally zero today;
      // keep the diagnostic explicit if a future change violates that rule.
      if (pocChanges.promoted > 0) {
        input.logger(`[POC] WARNING: ${pocChanges.promoted} unexpected automatic PoC promotion(s)`);
      }
      // Refresh for appended attempt metadata; statuses are unchanged.
      partitions = partitionFindings(enrichedFindings);
      activeConfirmed = partitions.confirmed;
    } else {
      input.logger('[POC] Skipped: no eligible findings had structured exploit paths');
    }
  } else if (input.poc && input.chain !== 'evm') {
    input.logger(`[POC] Skipped: existing PoC generator is EVM/Foundry-only, target chain is ${input.chain}`);
  }

  return {
    enrichedFindings,
    partitions,
    activeConfirmed,
    pocResults,
    artifactExcludedIds,
    executionProbe,
    invariantProbePlans: invariantProbeResults.plans,
    admittedInvariantProbePlanIds: invariantProbeResults.admittedPlanIds,
    invariantProbeResults: invariantProbeResults.results,
    invariantProbeExecutionSkippedReason: invariantProbeResults.executionSkippedReason,
    materializedProbeSet,
  };
}

function isOperationalArtifactFinding(finding: FindingV2): boolean {
  if (/\.(sol|rs|vy)$/i.test(finding.file)) return false;
  const text = [
    finding.type,
    finding.file,
    finding.description,
    finding.brokenAssumption ?? '',
  ].join(' ').toLowerCase();
  return [
    'startblock',
    'start block',
    'implementation not proxy',
    'address inconsistency',
    'indexes implementation',
    'missed events',
  ].some((marker) => text.includes(marker));
}

function isBreakerExclusion(finding: FindingV2): boolean {
  return (effectiveFindingExclusionReason(finding) ?? '')
    .toLowerCase()
    .includes('circuit breaker');
}

export function resolvePoCEntrySignature(finding: FindingV2): string | null {
  const path = finding.hunterExploitPath;
  if (!path) return null;
  const expectedName = (path.entryPoint.match(/([A-Za-z_]\w*)\s*(?:\(|$)/)?.[1]
    ?? finding.function?.match(/([A-Za-z_]\w*)\s*(?:\(|$)/)?.[1])?.toLowerCase();
  const direct = [path.entryPoint, finding.function ?? '']
    .map(canonicalPoCFunctionSignature)
    .find((signature) => !expectedName || signature?.slice(0, signature.indexOf('(')).toLowerCase() === expectedName);
  if (direct) return direct;

  for (const declaration of finding.codeSnippet.matchAll(/\bfunction\s+([A-Za-z_]\w*)\s*\(([^)]*)\)/g)) {
    if (expectedName && declaration[1].toLowerCase() !== expectedName) continue;
    const canonical = canonicalPoCFunctionSignature(`${declaration[1]}(${declaration[2]})`);
    if (canonical) return canonical;
  }
  return null;
}

function findingToPoCFinding(finding: FindingV2): PoCFinding | null {
  const path = finding.hunterExploitPath;
  if (!path) return null;
  const entrySignature = resolvePoCEntrySignature(finding);
  if (!entrySignature) return null;

  return {
    id: finding.id,
    type: finding.type,
    severity: finding.severity,
    location: {
      file: finding.file,
      line: finding.lines[0],
      function: finding.function,
    },
    evidence: {
      description: finding.description,
      codeSnippet: finding.codeSnippet,
      exploitScenario: finding.exploitScenario ?? [],
      prerequisites: finding.prerequisites ?? [],
    },
    brokenAssumption: finding.brokenAssumption ?? '',
    exploit_path: {
      entry_point: entrySignature,
      data_flow: [{
        step: 1,
        function_signature: entrySignature,
        location: `${finding.file}:${finding.lines[0]}`,
        attacker_control: path.attackerControlAtSink,
        state_change: finding.brokenAssumption ?? finding.description,
      }],
      sink_reached: Boolean(path.sinkOperation) && path.attackerControlAtSink === 'full',
      sink_operation: path.sinkOperation,
      attacker_control_at_sink: path.attackerControlAtSink,
      path_broken_at: null,
      economic_model: path.economicModel
        ? {
            capital_required: path.economicModel.capitalRequired,
            extracted_value: path.economicModel.extractedValue,
            cost: path.economicModel.cost,
            net_profit: path.economicModel.netProfit,
          }
        : null,
    },
  };
}

export function createPoCClientAdapter() {
  return {
    messages: {
      create: async (params: {
        model: string;
        max_tokens: number;
        system: string;
        messages: Array<{ role: string; content: string }>;
      }) => {
        // The generator's baked-in model is provider-specific and may be
        // invalid when the active route is Codex/OpenAI. Resolve the hunter
        // role through the configured provider unless explicitly overridden.
        const model = resolveModelForRole('hunter');
        const result = await agentCallAuto({
          prompt: params.messages.map((message) => message.content).join('\n\n'),
          model,
          systemPrompt: params.system,
          callName: 'poc_generation',
          maxTurns: 1,
          effort: 'high',
        });
        // Roadmap §2.4 (mirrors the falsifier path in falsifier.ts): a refusal
        // is a typed coverage failure on EVERY signal channel — stopReason,
        // providerStatus, or refusal-banner text. Gating on stopReason alone
        // would let an in-band refusal reach the generator as ordinary content
        // and be parsed as generated test code. Provider identity comes from
        // the attempt-ledger record the runner wrote for this call; when no
        // record exists, use the explicit unknown marker ('auto') — never a
        // guessed concrete name (see ProviderFailure.provider in outcomes.ts).
        const ledgerProvider = getAttemptLedger()?.getAll()
          .filter((r) => r.callName === 'poc_generation').at(-1)
          ?.outcome.attempts.at(-1)?.provider;
        const refusalFailure = ledgerProvider
          ? refusalFailureFromResult(ledgerProvider, model, result)
          : (
              isPolicyRefusalStopReason(result.stopReason) ||
              isPolicyRefusalStopReason(result.providerStatus) ||
              isPolicyRefusalText(result.text) ||
              isPolicyRefusalText(result.providerStatus)
            )
            ? {
                kind: 'policy_refusal' as const,
                provider: 'auto' as ProviderName,
                model,
                message: '',
                retryableSameProvider: false,
                fallbackEligible: false,
                rawStopReason: result.stopReason,
                rawProviderStatus: result.providerStatus ?? null,
              }
            : null;
        if (refusalFailure) {
          refusalFailure.message =
            'PoC generation was not completed because the model provider refused the request under its policy.';
          throw errorFromFailure(refusalFailure);
        }
        return {
          content: [{ type: 'text', text: result.text }],
        };
      },
    },
  };
}

function isExecutablePoCProof(result: PoCResult, finding: FindingV2): boolean {
  const pocFinding = findingToPoCFinding(finding);
  if (!pocFinding || typeof result.testSource !== 'string') return false;
  if (result.triageOnly) return false;
  if (hasStateForgingPoCAction(result.testSource)) return false;
  const verifiedObservation = findClaimBoundPoCObservation(result.testSource, pocFinding);
  return result.success &&
    result.execution?.passed === true &&
    result.observationProof?.findingId === result.findingId &&
    result.observationProof.sourceHash === createHash('sha256').update(result.testSource).digest('hex') &&
    verifiedObservation?.sourceHash === result.observationProof.sourceHash &&
    // §6.3: executable proof additionally requires a populated execution
    // proof — preflight fork identity plus a traced call to the configured
    // target — bound to THIS finding and THIS harness source.
    result.executionProof?.findingId === finding.id &&
    result.executionProof.targetCalls.length > 0 &&
    result.executionProof.observations.length > 0 &&
    result.executionProof.sourceHash === result.observationProof.sourceHash &&
    result.executionProof.harnessHash === harnessIdentityHash(result.testSource);
}

export function applyPoCResultsToFindings(
  findings: FindingV2[],
  pocResults: PoCResult[],
): { promoted: number } {
  const byId = new Map(pocResults.map((result) => [result.findingId, result]));
  const promoted = 0;

  for (const finding of findings) {
    const result = byId.get(finding.id);
    if (!result || !finding.falsification) continue;
    const executableProof = isExecutablePoCProof(result, finding);

    const attempt: FalsificationAttempt = {
      method: 'poc_execution',
      description: result.triageOnly
        ? `PoC retained for triage only: ${result.triageOnly.summary}`
        : result.counterexample
        ? `Executed PoC produced a candidate §6.5 counterexample for review: ${result.counterexample.invalidatedPremise}`
        : executableProof
          ? 'Generated executable PoC passed proof-integrity checks and was retained for review'
          : result.success
            ? 'PoC runner reported a candidate success but proof-integrity checks failed'
            : 'PoC attempt was retained for review without claim-bound executable proof',
      result: 'inconclusive',
      evidence: [
        `success=${result.success}`,
        `executionPassed=${result.execution?.passed === true}`,
        `explicitAssertion=${typeof result.testSource === 'string' && hasExplicitPoCAssertion(result.testSource)}`,
        `claimBoundObservation=${Boolean(result.observationProof)}`,
        `executionProof=${Boolean(result.executionProof)}`,
        result.triageOnly ? `triageOnly=${result.triageOnly.reasons.join(',')}` : '',
        result.counterexample ? `counterexample=${result.counterexample.kind}` : '',
        result.observationProof ? `observation=${result.observationProof.observation}` : '',
        result.failureCategory ? `category=${result.failureCategory}` : '',
        result.failureReason ? `reason=${result.failureReason}` : '',
        result.execution?.output ? `execution=${result.execution.output.slice(0, 1_000)}` : '',
      ].filter(Boolean).join('; '),
      execution_output: result.execution?.output,
    };

    finding.falsification.attempts.push(attempt);

    // Roadmap §5.3: record the PoC attempt in the evidence ledger and let
    // the reducer derive every status field — this loop no longer mutates
    // proof labels directly. The ledger is seeded from the existing
    // falsification outcome when the finding carries no recorded attempts
    // (e.g. deserialized or hand-built findings).
    const seeded = finding.proofAttempts?.length
      ? finding.proofAttempts
      : seedEvidenceFromFalsification(finding);
    const record = pocAttemptRecord(finding, result, executableProof);
    const attempts = appendProofAttempt(seeded, record);
    // All PoC records are triage-first. Append the structured diagnostic but
    // do not invoke status reduction; explicit later review owns promotion or
    // refutation. Existing status/proof/derived fields remain byte-for-byte.
    finding.proofAttempts = attempts;
  }

  return { promoted };
}
