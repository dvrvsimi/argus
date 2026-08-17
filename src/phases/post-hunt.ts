import { createHash } from 'crypto';
import { join } from 'path';

import { agentCallAuto, resolveModelForRole } from '../engine/sdk-client.js';
import { isPolicyRefusalStopReason } from '../providers/refusal.js';
import { errorFromFailure, refusalFailureFromResult } from '../providers/outcomes.js';
import { getAttemptLedger } from '../providers/attempt-ledger.js';
import { CircuitBreaker } from '../breaker/rules.js';
import { runVerificationPreflight } from './verification-preflight.js';
import { buildFalsificationContext } from './falsification-prep.js';
import { falsifyAll } from '../verify/falsifier.js';
import {
  appendProofAttempt,
  pocAttemptRecord,
  reduceFindingEvidence,
  seedEvidenceFromFalsification,
} from '../verify/evidence-ledger.js';
import {
  generateAllPoCs,
  findClaimBoundPoCObservation,
  hasExplicitPoCAssertion,
  type PoCConfig,
  type PoCFinding,
  type PoCResult,
} from '../poc/poc-generator.js';
import type { Tracer } from '../trace/tracer.js';
import type { ProtocolMatch } from '../context/protocol-context.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import type { MemoryStore } from '../memory/store.js';
import type { CallGraph } from '../context/deterministic.js';
import type {
  ChainType,
  FileContent,
  FalsificationAttempt,
  FindingV2,
  Framework,
  RelationalGraph,
  SurfaceContext,
} from '../types/index.js';
import type { InvariantTarget } from '../invariants/targets.js';
import type { InvariantExecutionProbeResult } from '../verify/execution.js';
import type { InvariantProbePlan } from '../invariants/probe-planner.js';
import type { MaterializedProbeSet } from '../invariants/probe-materializer.js';
import { generatedProbesDir } from '../runtime/paths.js';
import type { TargetExecutionContext } from '../utils/execution-context.js';

export interface FindingPartitions {
  confirmed: FindingV2[];
  triage: FindingV2[];
  needsPoc: FindingV2[];
  needsContext: FindingV2[];
  preDeploymentRegression: FindingV2[];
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
  const confirmed = findings.filter((finding) => finding.falsification?.status === 'confirmed' && !finding.excluded);
  const triage = findings.filter((finding) => finding.falsification?.status === 'triage' && !finding.excluded);
  const needsPoc = findings.filter((finding) => finding.falsification?.status === 'needs-poc' && !finding.excluded);
  const needsContext = findings.filter((finding) => finding.falsification?.status === 'needs-context' && !finding.excluded);
  const preDeploymentRegression = findings.filter((finding) => finding.falsification?.status === 'pre-deployment-regression' && !finding.excluded);
  const failedValidation = findings.filter((finding) => finding.falsification?.status === 'failed-validation' && !finding.excluded);
  const validatorError = findings.filter((finding) => finding.falsification?.status === 'validator-error' && !finding.excluded);
  const validatorParseError = findings.filter((finding) => finding.falsification?.status === 'validator-parse-error' && !finding.excluded);
  const validatorInconclusive = findings.filter((finding) => finding.falsification?.status === 'validator-inconclusive' && !finding.excluded);
  const unassessed = findings.filter((finding) => finding.falsification?.status === 'unassessed' && !finding.excluded);
  const disproved = findings.filter((finding) => finding.falsification?.status === 'disproved' && !finding.excluded);
  const excludedNotABug = findings.filter((finding) => finding.falsification?.status === 'excluded_notabug');

  const excludedConfirmed = findings.filter((finding) => finding.falsification?.status === 'confirmed' && finding.excluded);
  const excludedTriage = findings.filter((finding) => finding.falsification?.status === 'triage' && finding.excluded);
  const excludedNeedsPoc = findings.filter((finding) => finding.falsification?.status === 'needs-poc' && finding.excluded);
  const excludedNeedsContext = findings.filter((finding) => finding.falsification?.status === 'needs-context' && finding.excluded);
  const excludedPreDeploymentRegression = findings.filter((finding) => finding.falsification?.status === 'pre-deployment-regression' && finding.excluded);
  const excludedFailedValidation = findings.filter((finding) => finding.falsification?.status === 'failed-validation' && finding.excluded);
  const excludedValidatorError = findings.filter((finding) => finding.falsification?.status === 'validator-error' && finding.excluded);
  const excludedValidatorParseError = findings.filter((finding) => finding.falsification?.status === 'validator-parse-error' && finding.excluded);
  const excludedValidatorInconclusive = findings.filter((finding) => finding.falsification?.status === 'validator-inconclusive' && finding.excluded);
  const excludedUnassessed = findings.filter((finding) => finding.falsification?.status === 'unassessed' && finding.excluded);
  const excludedDisproved = findings.filter((finding) => finding.falsification?.status === 'disproved' && finding.excluded);

  const excludedAll = findings.filter((finding) => finding.excluded);
  const excludedArtifact = excludedAll.filter((finding) => !isBreakerExclusion(finding));
  const excludedBreaker = excludedAll.filter((finding) => isBreakerExclusion(finding));
  const survivedTotal = findings.filter((finding) => {
    if (finding.excluded) return false;
    const status = finding.falsification?.status;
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

  const deploymentDeployed = findings.filter((finding) => finding.deploymentStatus === 'deployed');
  const deploymentLocalOnly = findings.filter((finding) => finding.deploymentStatus === 'local-only');
  const deploymentBoth = findings.filter((finding) => finding.deploymentStatus === 'both');
  const deploymentUnknown = findings.filter((finding) => !finding.deploymentStatus || finding.deploymentStatus === 'unknown');

  const survivedIds = new Set(survivedTotal.map((finding) => finding.id));
  const submittableNow = [...deploymentDeployed, ...deploymentBoth].filter((finding) =>
    survivedIds.has(finding.id) && !finding.excluded,
  );

  return {
    confirmed,
    triage,
    needsPoc,
    needsContext,
    preDeploymentRegression,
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
  memoryStore: MemoryStore;
  immunefiUrl?: string;
  callGraph?: CallGraph;
  relationalGraph?: RelationalGraph;
  tracer: Tracer;
  rootSpanId: string;
  breaker: CircuitBreaker;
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
  allowTargetExecution?: boolean;
  /** Audit-scoped execution context (roadmap §3.1) for probe/PoC subprocesses. */
  executionContext?: TargetExecutionContext;
  /** Scoped repository access policy + loaded evidence corpus (roadmap §1.3). */
  accessPolicy?: RepositoryAccessPolicy | null;
  evidenceFiles?: FileContent[];
}

export interface ExecutePostHuntResult {
  enrichedFindings: FindingV2[];
  partitions: FindingPartitions;
  activeConfirmed: FindingV2[];
  pocResults: PoCResult[];
  artifactExcludedIds: Set<string>;
  breakerExcludedIds: Set<string>;
  executionProbe: Awaited<ReturnType<typeof runVerificationPreflight>>['executionProbe'];
  invariantProbePlans: InvariantProbePlan[];
  invariantProbeResults: InvariantExecutionProbeResult[];
  materializedProbeSet: MaterializedProbeSet | null;
}

export async function executePostHuntPhases(input: ExecutePostHuntInput): Promise<ExecutePostHuntResult> {
  input.logger(`\n[FALSIFY] Attempting to disprove ${input.findings.length} findings...`);
  input.logger(`\n[VERIFY PREFLIGHT] Running execution and invariant probes...`);

  const verificationPreflight = await runVerificationPreflight({
    auditId: input.auditId,
    repoPath: input.repoPath,
    chain: input.chain,
    invariantTargets: input.invariantTargets,
    protocolMatch: input.protocolMatch,
    framework: input.framework,
    files: input.files,
    allRepoFiles: input.allRepoFiles,
    allowTargetExecution: input.allowTargetExecution,
    executionContext: input.executionContext,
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
    reconInvariants: input.reconInvariants,
    invariantTargets: input.invariantTargets,
    callGraph: input.callGraph,
    executionProbe,
    invariantProbeResults: invariantProbeResults.results,
    invariantProbePlans: invariantProbeResults.plans,
    materializedProbeSet,
    surfaceContext: input.surfaceContext,
    memoryStore: input.memoryStore,
    immunefiUrl: input.immunefiUrl,
    relationalGraph: input.relationalGraph,
    accessPolicy: input.accessPolicy,
    evidenceFiles: input.evidenceFiles,
    logger: input.logger,
  });

  const falsifiedFindings = await falsifyAll(
    input.findings,
    falsificationPrep.context,
    input.tracer,
    input.rootSpanId,
  );
  const enrichedFindings = input.scanSiblingPatternCandidates(falsifiedFindings, input.files);
  const artifactExcludedIds = new Set<string>();
  for (const finding of enrichedFindings) {
    if (isOperationalArtifactFinding(finding)) {
      finding.excluded = true;
      finding.exclusionReason = 'demoted: artifact/indexing-only issue without concrete exploit-bearing implementation evidence';
      artifactExcludedIds.add(finding.id);
    }
  }

  const breakerExcludedIds = new Set<string>();
  const confirmed = enrichedFindings.filter((finding) => finding.falsification?.status === 'confirmed');
  for (const finding of confirmed) {
    if (!input.breaker.isDemoted(finding.type) || finding.excluded) continue;
    finding.excluded = true;
    finding.exclusionReason = 'demoted by circuit breaker (high historical FP rate)';
    breakerExcludedIds.add(finding.id);
  }

  let partitions = partitionFindings(enrichedFindings);
  input.logger(`[FALSIFY] ${partitions.confirmed.length} proof-confirmed, ${partitions.triage.length} triage, ${partitions.needsPoc.length} need PoC, ${partitions.needsContext.length} need context, ${partitions.preDeploymentRegression.length} pre-deployment regression, ${partitions.failedValidation.length} failed validation, ${partitions.validatorError.length} validator error, ${partitions.validatorParseError.length} validator parse error, ${partitions.validatorInconclusive.length} validator inconclusive, ${partitions.unassessed.length} unassessed (provider refusal/failure), ${partitions.disproved.length + partitions.excludedDisproved.length} disproved`);
  {
    const deployedButUnreviewed = (partitions.deploymentDeployed.length + partitions.deploymentBoth.length) - partitions.submittableNow.length;
    const suffix = deployedButUnreviewed > 0 ? ` [${deployedButUnreviewed} on deployed code but failed validation]` : '';
    input.logger(`[FALSIFY] Deployment: ${partitions.submittableNow.length} immediately submittable${suffix} (${partitions.deploymentDeployed.length} deployed, ${partitions.deploymentBoth.length} both), ${partitions.deploymentLocalOnly.length} pending deployment (local-only/F1-class), ${partitions.deploymentUnknown.length} unknown`);
  }
  if (artifactExcludedIds.size > 0) {
    input.logger(`[EXCLUDE] ${artifactExcludedIds.size} artifact/context finding(s) excluded after validation`);
  }
  if (breakerExcludedIds.size > 0) {
    input.logger(`[BREAKER] ${breakerExcludedIds.size} finding(s) demoted by circuit breaker`);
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
      if (pocChanges.promoted > 0) {
        // PoC-backed promotions must still honor the historical breaker when
        // memory is enabled; proof changes status, not policy applicability.
        for (const finding of enrichedFindings) {
          if (finding.falsification?.status !== 'confirmed') continue;
          if (!input.breaker.isDemoted(finding.type) || finding.excluded) continue;
          finding.excluded = true;
          finding.exclusionReason = 'demoted by circuit breaker (high historical FP rate)';
          breakerExcludedIds.add(finding.id);
        }
        partitions = partitionFindings(enrichedFindings);
        activeConfirmed = partitions.confirmed;
        // M5: no demotion path exists — PoCResult carries no executed,
        // vulnerability-specific counterexample artifact, so a
        // non-reproducing PoC is inconclusive and never moves a confirmed
        // finding anywhere.
        input.logger(`[POC] ${pocChanges.promoted} finding(s) promoted by executable proof`);
      }
    } else {
      input.logger('[POC] Skipped: no confirmed findings had structured exploit paths');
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
    breakerExcludedIds,
    executionProbe,
    invariantProbePlans: invariantProbeResults.plans,
    invariantProbeResults: invariantProbeResults.results,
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
  return (finding.exclusionReason ?? '').toLowerCase().includes('circuit breaker');
}

function findingToPoCFinding(finding: FindingV2): PoCFinding | null {
  const path = finding.hunterExploitPath;
  if (!path) return null;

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
      entry_point: path.entryPoint,
      data_flow: [{
        step: 1,
        function_signature: finding.function ?? path.entryPoint,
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

function createPoCClientAdapter() {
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
        const model = process.env.ARGUS_POC_MODEL ?? resolveModelForRole('hunter');
        const result = await agentCallAuto({
          prompt: params.messages.map((message) => message.content).join('\n\n'),
          model,
          systemPrompt: params.system,
          callName: 'poc_generation',
          maxTurns: 1,
          effort: 'high',
        });
        if (isPolicyRefusalStopReason(result.stopReason)) {
          // Roadmap §2.4 (mirrors the falsifier path in falsifier.ts): throw a
          // TYPED policy-refusal failure so provider/model provenance survives
          // downstream instead of relying on message-regex detection. Provider
          // identity comes from the attempt ledger record the runner wrote for
          // this call.
          const pocProvider =
            getAttemptLedger()?.getAll().filter((r) => r.callName === 'poc_generation').at(-1)
              ?.outcome.attempts.at(-1)?.provider ?? 'anthropic';
          const refusalFailure = refusalFailureFromResult(pocProvider, model, result) ?? {
            kind: 'policy_refusal' as const,
            provider: pocProvider,
            model,
            message: '',
            retryableSameProvider: false,
            fallbackEligible: false,
            rawStopReason: result.stopReason,
            rawProviderStatus: result.providerStatus ?? null,
          };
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
  const verifiedObservation = findClaimBoundPoCObservation(result.testSource, pocFinding);
  return result.success &&
    result.execution?.passed === true &&
    result.observationProof?.findingId === result.findingId &&
    result.observationProof.sourceHash === createHash('sha256').update(result.testSource).digest('hex') &&
    verifiedObservation?.sourceHash === result.observationProof.sourceHash;
}

export function applyPoCResultsToFindings(
  findings: FindingV2[],
  pocResults: PoCResult[],
): { promoted: number } {
  const byId = new Map(pocResults.map((result) => [result.findingId, result]));
  let promoted = 0;

  for (const finding of findings) {
    const result = byId.get(finding.id);
    if (!result || !finding.falsification) continue;
    const executableProof = isExecutablePoCProof(result, finding);

    const attempt: FalsificationAttempt = {
      method: 'poc_execution',
      description: executableProof
        ? 'Generated executable PoC passed with a claim-bound state observation'
        : result.success
          ? 'PoC runner reported success but proof-integrity checks failed'
          : 'PoC attempt did not produce claim-bound executable proof',
      result: executableProof ? 'confirmed' : 'inconclusive',
      evidence: [
        `success=${result.success}`,
        `executionPassed=${result.execution?.passed === true}`,
        `explicitAssertion=${typeof result.testSource === 'string' && hasExplicitPoCAssertion(result.testSource)}`,
        `claimBoundObservation=${Boolean(result.observationProof)}`,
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
    const priorStatus = finding.falsification.status;
    const seeded = finding.proofAttempts?.length
      ? finding.proofAttempts
      : seedEvidenceFromFalsification(finding);
    const record = pocAttemptRecord(finding, result, executableProof);
    const attempts = appendProofAttempt(seeded, record);
    // M2: the current run's harness identity makes verdicts recorded against
    // a DIFFERENT real harness stale for this reduction.
    const harnessHash = 'binding' in record.result ? record.result.binding?.harnessHash : undefined;
    const derived = reduceFindingEvidence(finding, attempts, { harnessHash });

    if (
      executableProof &&
      derived.status === 'confirmed' &&
      (priorStatus === 'needs-poc' || priorStatus === 'triage')
    ) {
      promoted++;
    }

    finding.proofAttempts = attempts;
    finding.derived = derived;
    finding.falsification.status = derived.status;
    finding.falsification.survived = derived.survived;
    finding.falsification.proofLevel = derived.proofLevel;
    finding.falsification.reportabilityBlocker = derived.reportabilityBlocker;
    finding.proofStatus = derived.status;
    finding.proofLevel = derived.proofLevel;
    finding.reportabilityBlocker = derived.reportabilityBlocker;

    // Generation, eligibility, compilation, structure, and execution failures
    // are inconclusive. PoCResult currently carries no executed,
    // vulnerability-specific counterexample artifact, so it cannot demote a
    // finding that was already confirmed by an earlier proof stage.
  }

  return { promoted };
}
