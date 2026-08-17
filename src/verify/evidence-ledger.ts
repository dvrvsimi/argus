/**
 * Evidence ledger + single reducer for finding proof state (roadmap §5.1–5.4).
 *
 * Replaces direct mutation of finding/falsification status fields with an
 * append-only ledger of discriminated proof attempts:
 *
 *   producer (falsifier / PoC / invariant probe)
 *     → ProofAttemptRecord (§5.1 dispositions, §5.2 claim binding)
 *     → reduceFindingEvidence (§5.3 — the ONLY place the four separated
 *       statuses are derived)
 *     → applyDerivedState adapter (populates the legacy FindingV2 /
 *       FalsificationResult field names consumers already read)
 *
 * Invariants enforced here and nowhere else:
 *   - provider refusal / compile / timeout / setup / tool-missing /
 *     unparseable-output outcomes are ALWAYS inconclusive, never `refuted`
 *     (§5.1, roadmap §2.4);
 *   - a failed forge test is NOT a counterexample — only a real
 *     CounterexampleArtifact (§6.5 shape) can carry `refuted`;
 *   - stale artifacts (claimHash mismatch vs the current claim) cannot prove
 *     or refute a mutated claim (§5.2);
 *   - proof strength is monotonic: a new attempt can only raise the proof
 *     level, never downgrade it (§5.4);
 *   - conflicting valid positive and negative evidence yields `contested`,
 *     never silent demotion (§6.5).
 */

import { createHash } from 'crypto';

import { claimFingerprintForFinding } from '../phases/canonical-claims.js';
import type { PoCExecutionProof, PoCResult } from '../poc/poc-generator.js';
import type {
  DeploymentStatus,
  FalsificationResult,
  FalsificationStatus,
  FindingV2,
  ProofLevel,
} from '../types/index.js';
import { classifyProbeFailure, type InvariantExecutionProbeResult } from './execution.js';

// ─── §5.1 Discriminated proof attempts ──────────────────────────────────────

export type AttemptDisposition = 'proved' | 'refuted' | 'inconclusive';

export type AttemptStage =
  | 'eligibility'
  | 'generation'
  | 'structure'
  | 'compile'
  | 'fork-preflight'
  | 'execution'
  | 'observation-validation'
  | 'counterexample-validation';

/**
 * Why an attempt could not produce a verdict. Refusal, compile, timeout,
 * setup, missing-tool, and unparseable-output codes exist precisely so those
 * outcomes can never be represented as `refuted` (§5.1).
 */
export type InconclusiveCode =
  | 'provider-refusal'
  | 'provider-error'
  | 'generation-failed'
  | 'compile-error'
  | 'setup-failure'
  | 'tool-missing'
  | 'timeout'
  /** The forge test ran and its assertion failed. NOT a counterexample (§6.5). */
  | 'assertion-failed'
  /** The run passed but proof-integrity checks (claim-bound observation) failed. */
  | 'proof-integrity-failed'
  | 'unparseable-response'
  | 'unparseable-trace'
  /** Eligibility/static-gate rejection (file not loaded, no exploit path, …). */
  | 'eligibility-failed'
  /** Genuine pending buckets: proof work remains (triage / needs-poc). */
  | 'proof-pending'
  | 'needs-context'
  | 'pre-deployment'
  /** Real evidence exists but is not bound to this claim (e.g. a failing probe
   *  that is merely token-overlapping, never finding-specific). */
  | 'unbound-evidence'
  /** Reserved for reducer diagnostics / Phase 6: artifact binding went stale. */
  | 'stale-binding'
  | 'unknown';

export interface ArtifactRef {
  kind: string;
  hash?: string;
  path?: string;
  note?: string;
}

/**
 * Minimal-but-extensible positive artifact. Phase 6 (§6.3/§6.4) will enrich
 * this with the full fork identity, target calls, and structured runtime
 * observations; `executionProof` is the slot the existing PoCExecutionProof
 * plugs into.
 */
export interface PositiveProofArtifact {
  kind: 'poc-execution' | 'fork-execution' | 'invariant-violation' | 'deterministic';
  proofLevel: ProofLevel;
  summary: string;
  /** Claim-bound before/after observation (PoCObservationProof.observation). */
  observation?: string;
  assertion?: string;
  harnessHash?: string;
  executionProof?: PoCExecutionProof;
  evidenceRefs?: ArtifactRef[];
}

/**
 * Negative artifact (§6.5 shape). A failed test is NOT one of these: a
 * counterexample must invalidate a necessary claim premise or exhaustively
 * cover the stated domain. `fork` identity arrives with Phase 6.
 */
export interface CounterexampleArtifact {
  kind: 'necessary-premise-blocked' | 'bounded-domain-exhausted';
  binding: ClaimBinding;
  reachedEntryPoint: boolean;
  blocker: {
    targetAddress?: string;
    selector?: string;
    revertSelector?: string;
    sourceLocation?: string;
    guardId?: string;
  };
  invalidatedPremise: string;
  coverage: {
    mode: 'necessary-premise' | 'exhaustive';
    alternativesChecked: string[];
    residualPaths: string[];
  };
}

export type ProofAttemptResult =
  | { disposition: 'proved'; binding: ClaimBinding; artifact: PositiveProofArtifact }
  | { disposition: 'refuted'; binding: ClaimBinding; artifact: CounterexampleArtifact }
  | {
      disposition: 'inconclusive';
      stage: AttemptStage;
      code: InconclusiveCode;
      reason: string;
      diagnostics?: ArtifactRef[];
    };

// ─── §5.2 Claim binding ─────────────────────────────────────────────────────

export interface ClaimBinding {
  findingId: string;
  claimHash: string;
  sourceHash: string;
  harnessHash: string;
  invariantTargetId?: string;
  /**
   * Canonical discovery claim id (roadmap §Phase 4) when the finding was
   * promoted from a canonical claim — also bound INTO `claimHash` so the
   * evidence record joins back to canonical_claims and a binding recorded
   * against one claim cannot be replayed against another.
   */
  claimId?: string;
}

function sha256(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}

/**
 * Hash the canonical claim a finding makes: id/type, source path/range/
 * function, entry point, sink, broken invariant, actor, affected asset, and
 * exploit path. Reuses the canonical-claims fingerprint normalization
 * (roadmap §Phase 4) so the hash moves exactly when the claim moves.
 *
 * Phase-4 binding (release-blocker fix): when the finding carries a
 * canonical `claimId` (promoted from the canonical claim set), the claimId
 * is bound INTO the hash — the evidence record joins back to
 * canonical_claims, and a binding recorded against one claim cannot
 * silently validate a finding re-attached to a different claim.
 */
export function claimHashForFinding(finding: FindingV2): string {
  const fingerprint = claimFingerprintForFinding(finding);
  return sha256(JSON.stringify({
    id: finding.id,
    claimId: finding.claimId ?? null,
    type: fingerprint.normalizedType,
    family: fingerprint.family,
    file: fingerprint.file,
    function: fingerprint.function ?? null,
    span: fingerprint.span ?? null,
    invariantId: fingerprint.invariantId ?? null,
    sink: fingerprint.sinkKey ?? null,
    rootCause: fingerprint.rootCauseKey ?? null,
    actor: fingerprint.actorKey ?? null,
    asset: fingerprint.assetKey ?? null,
    entryPoint: finding.hunterExploitPath?.entryPoint ?? null,
    sinkOperation: finding.hunterExploitPath?.sinkOperation ?? null,
  }));
}

/**
 * Hash the source the claim cites. Prefers the provenance content hash
 * (roadmap §1.3) when the cited bytes were loaded; otherwise falls back to a
 * stable path+span digest so bindings are still comparable.
 */
export function sourceHashForFinding(finding: FindingV2): string {
  if (finding.provenance?.contentHash) return finding.provenance.contentHash;
  return sha256(`${finding.file}:${finding.lines[0]}:${finding.lines[1]}`);
}

export function bindingForFinding(finding: FindingV2, harnessHash?: string): ClaimBinding {
  return {
    findingId: finding.id,
    claimHash: claimHashForFinding(finding),
    sourceHash: sourceHashForFinding(finding),
    harnessHash: harnessHash ?? sha256('no-harness'),
    ...(finding.invariantTargetId ? { invariantTargetId: finding.invariantTargetId } : {}),
    ...(finding.claimId ? { claimId: finding.claimId } : {}),
  };
}

/**
 * §5.2: a stale artifact cannot prove (or refute) a mutated claim. Bindings
 * are fresh only when the claim and source hashes match the finding as it
 * currently stands.
 */
export function isBindingFresh(binding: ClaimBinding, finding: FindingV2): boolean {
  return binding.findingId === finding.id &&
    binding.claimHash === claimHashForFinding(finding) &&
    binding.sourceHash === sourceHashForFinding(finding);
}

// ─── §5.4 Monotonic proof strength ──────────────────────────────────────────

export const PROOF_RANK: Record<ProofLevel, number> = {
  none: 0,
  'path-hint': 1,
  static: 2,
  executable: 3,
  fork: 4,
  invariant: 5,
  deterministic: 6,
};

export function strongestProofLevel(...levels: Array<ProofLevel | undefined>): ProofLevel {
  let strongest: ProofLevel = 'none';
  for (const level of levels) {
    if (level && PROOF_RANK[level] > PROOF_RANK[strongest]) strongest = level;
  }
  return strongest;
}

// ─── ProofAttemptRecord: the append-only ledger ─────────────────────────────

export type AttemptProducer = 'falsifier' | 'poc' | 'invariant-probe';

/**
 * One immutable entry in a finding's evidence ledger. Records are appended,
 * never mutated or removed; the reducer re-derives state from the full list.
 *
 * `outcomeStatus`/`reportabilityBlocker` carry the producer-resolved legacy
 * lifecycle bucket so the compatibility adapter can reproduce the exact
 * FalsificationStatus consumers already read. The reducer — not the
 * producer — decides which record determines the finding's fields.
 */
export interface ProofAttemptRecord {
  id: string;
  producer: AttemptProducer;
  recordedAt: string;
  result: ProofAttemptResult;
  outcomeStatus: FalsificationStatus;
  proofLevel: ProofLevel;
  reportabilityBlocker?: string;
}

/** Append-only ledger write: returns a NEW array; the input is never mutated. */
export function appendProofAttempt(
  attempts: readonly ProofAttemptRecord[] | undefined,
  record: ProofAttemptRecord,
): ProofAttemptRecord[] {
  return [...(attempts ?? []), record];
}

let recordSequence = 0;

function nextRecordId(findingId: string, producer: AttemptProducer): string {
  recordSequence += 1;
  return `${findingId}:${producer}:${recordSequence}`;
}

// ─── Producers: map each evidence source to a record ────────────────────────

function firstAttemptEvidence(result: FalsificationResult, results: Array<'confirmed' | 'disproved'>): string | undefined {
  return result.attempts.find((attempt) => results.includes(attempt.result as 'confirmed'))?.evidence
    ?? result.attempts[0]?.evidence;
}

function positiveKindForProofLevel(proofLevel: ProofLevel | undefined): PositiveProofArtifact['kind'] {
  switch (proofLevel) {
    case 'executable': return 'poc-execution';
    case 'fork': return 'fork-execution';
    case 'invariant': return 'invariant-violation';
    default: return 'deterministic';
  }
}

function inconclusiveStageAndCode(result: FalsificationResult): { stage: AttemptStage; code: InconclusiveCode } {
  switch (result.status) {
    case 'unassessed':
      return {
        stage: 'generation',
        code: result.unassessedReason === 'provider-error' ? 'provider-error' : 'provider-refusal',
      };
    case 'validator-error':
      return { stage: 'generation', code: 'provider-error' };
    case 'validator-parse-error':
      // §2.4: parse failures caused by an empty/anomalous provider response
      // are provider errors, not unparseable model prose.
      return {
        stage: 'generation',
        code: result.unassessedReason === 'provider-error' ? 'provider-error' : 'unparseable-response',
      };
    case 'failed-validation':
      return { stage: 'eligibility', code: 'eligibility-failed' };
    case 'pre-deployment-regression':
      return { stage: 'eligibility', code: 'pre-deployment' };
    case 'needs-context':
      return { stage: 'generation', code: 'needs-context' };
    case 'validator-inconclusive':
    case 'triage':
    case 'needs-poc':
    default:
      return { stage: 'generation', code: 'proof-pending' };
  }
}

/**
 * Record a falsifier outcome (§5.1). Mapping rules:
 *   - 'confirmed'                 → proved (PositiveProofArtifact);
 *   - 'disproved'/'excluded_notabug' → refuted (necessary-premise-blocked
 *     counterexample: the falsifier/typed rule invalidated a premise the
 *     claim needs);
 *   - everything else — including 'failed-validation' eligibility rejections,
 *     every validator-* issue, and 'unassessed' (provider refusal/error,
 *     roadmap §2.4) — is inconclusive and can NEVER become `refuted`.
 */
export function falsifierAttemptRecord(finding: FindingV2, result: FalsificationResult): ProofAttemptRecord {
  const binding = bindingForFinding(finding);
  const base = {
    id: nextRecordId(finding.id, 'falsifier'),
    producer: 'falsifier' as const,
    recordedAt: new Date().toISOString(),
    outcomeStatus: result.status,
    proofLevel: result.proofLevel ?? 'none',
    ...(result.reportabilityBlocker ? { reportabilityBlocker: result.reportabilityBlocker } : {}),
  };

  if (result.status === 'confirmed') {
    const proofLevel = result.proofLevel ?? 'static';
    return {
      ...base,
      result: {
        disposition: 'proved',
        binding,
        artifact: {
          kind: positiveKindForProofLevel(result.proofLevel),
          proofLevel,
          summary: firstAttemptEvidence(result, ['confirmed']) ?? 'falsifier confirmed with attached proof',
        },
      },
    };
  }

  if (result.status === 'disproved' || result.status === 'excluded_notabug') {
    const premise = result.attempts.find((attempt) => attempt.result === 'disproved')?.description
      ?? result.attempts[0]?.description
      ?? `falsifier outcome: ${result.status}`;
    return {
      ...base,
      result: {
        disposition: 'refuted',
        binding,
        artifact: {
          kind: 'necessary-premise-blocked',
          binding,
          reachedEntryPoint: false,
          blocker: {},
          invalidatedPremise: premise,
          coverage: {
            mode: 'necessary-premise',
            alternativesChecked: result.attempts.map((attempt) => attempt.description),
            residualPaths: [],
          },
        },
      },
    };
  }

  const { stage, code } = inconclusiveStageAndCode(result);
  return {
    ...base,
    result: {
      disposition: 'inconclusive',
      stage,
      code,
      reason: firstAttemptEvidence(result, ['confirmed', 'disproved'])
        ?? result.reportabilityBlocker
        ?? `falsifier outcome: ${result.status}`,
    },
  };
}

const POC_FAILURE_STAGE_CODE: Record<string, { stage: AttemptStage; code: InconclusiveCode }> = {
  'provider-refusal': { stage: 'generation', code: 'provider-refusal' },
  reasoning: { stage: 'generation', code: 'generation-failed' },
  syntactic: { stage: 'compile', code: 'compile-error' },
  harness: { stage: 'structure', code: 'setup-failure' },
  'foundry-missing': { stage: 'compile', code: 'tool-missing' },
  timeout: { stage: 'execution', code: 'timeout' },
  // A failing forge assertion is NOT a counterexample (§6.5).
  invariant: { stage: 'execution', code: 'assertion-failed' },
};

/**
 * Record a PoC attempt. Only a run that passed with a claim-bound observation
 * (the caller's executable-proof check) is `proved`. Every failure category —
 * refusal, compile, timeout, setup, missing tool, failing assertion — is
 * inconclusive with the right stage/code; none can refute the finding.
 */
export function pocAttemptRecord(
  finding: FindingV2,
  result: PoCResult,
  executableProof: boolean,
): ProofAttemptRecord {
  const harnessHash = result.observationProof?.sourceHash
    ?? (typeof result.testSource === 'string' ? sha256(result.testSource) : undefined);
  const binding = bindingForFinding(finding, harnessHash);
  const priorLevel = finding.proofLevel ?? finding.falsification?.proofLevel ?? 'none';

  if (executableProof) {
    return {
      id: nextRecordId(finding.id, 'poc'),
      producer: 'poc',
      recordedAt: new Date().toISOString(),
      outcomeStatus: 'confirmed',
      proofLevel: 'executable',
      result: {
        disposition: 'proved',
        binding,
        artifact: {
          kind: 'poc-execution',
          proofLevel: 'executable',
          summary: 'Generated executable PoC passed with a claim-bound state observation',
          observation: result.observationProof?.observation,
          assertion: result.observationProof?.assertion,
          harnessHash: binding.harnessHash,
          ...(result.executionProof ? { executionProof: result.executionProof } : {}),
        },
      },
    };
  }

  const stageCode = result.success
    ? { stage: 'observation-validation' as const, code: 'proof-integrity-failed' as const }
    : POC_FAILURE_STAGE_CODE[result.failureCategory ?? ''] ?? { stage: 'execution' as const, code: 'unknown' as const };

  return {
    id: nextRecordId(finding.id, 'poc'),
    producer: 'poc',
    recordedAt: new Date().toISOString(),
    outcomeStatus: finding.falsification?.status ?? 'needs-poc',
    proofLevel: priorLevel,
    result: {
      disposition: 'inconclusive',
      stage: stageCode.stage,
      code: stageCode.code,
      reason: result.failureReason
        ?? (result.success
          ? 'PoC runner reported success but proof-integrity checks failed'
          : 'PoC attempt did not produce claim-bound executable proof'),
      diagnostics: result.execution?.output
        ? [{ kind: 'execution-output', note: result.execution.output.slice(0, 1_000) }]
        : undefined,
    },
  };
}

/**
 * Record an invariant-probe result as evidence (Phase 7 will add explicit
 * polarity/binding; today a probe only PROVES a finding when its failure is
 * proof-backed AND finding-specific — the same gate as the falsifier's
 * resurrection rule). A merely-relevant failing probe is `unbound-evidence`:
 * it can raise contextual proof strength but never confirms by itself.
 */
export function invariantProbeAttemptRecord(
  finding: FindingV2,
  probe: InvariantExecutionProbeResult,
  opts: { proofBacked: boolean; findingSpecific: boolean },
): ProofAttemptRecord {
  const binding = bindingForFinding(finding, sha256(`invariant-probe:${probe.plan.id}`));
  const base = {
    id: nextRecordId(finding.id, 'invariant-probe'),
    producer: 'invariant-probe' as const,
    recordedAt: new Date().toISOString(),
  };

  if (opts.proofBacked && opts.findingSpecific) {
    return {
      ...base,
      outcomeStatus: 'confirmed',
      proofLevel: 'invariant',
      result: {
        disposition: 'proved',
        binding,
        artifact: {
          kind: 'invariant-violation',
          proofLevel: 'invariant',
          summary: `Finding-specific invariant probe failed with a proof-backed failure: ${probe.name} (${probe.command.join(' ')})`,
          evidenceRefs: [{ kind: 'probe-output', note: [probe.stdout, probe.stderr].filter(Boolean).join('\n').slice(0, 1_000) }],
        },
      },
    };
  }

  const failureKind = probe.failureKind ?? classifyProbeFailure(probe);
  const stageCode: { stage: AttemptStage; code: InconclusiveCode } =
    probe.status === 'passed'
      ? { stage: 'execution', code: 'proof-pending' }
      : opts.proofBacked
        ? { stage: 'execution', code: 'unbound-evidence' }
        : failureKind === 'compile-error'
          ? { stage: 'compile', code: 'compile-error' }
          : failureKind === 'timeout'
            ? { stage: 'execution', code: 'timeout' }
            : failureKind === 'tool-missing'
              ? { stage: 'compile', code: 'tool-missing' }
              : failureKind === 'setup-error' || failureKind === 'dependency-error'
                ? { stage: 'compile', code: 'setup-failure' }
                : { stage: 'execution', code: 'unknown' };

  return {
    ...base,
    outcomeStatus: finding.falsification?.status ?? 'triage',
    // An unbound proof-backed failure still carries invariant-class strength
    // (mirrors strongestProofLevel in the falsifier); it just cannot confirm.
    proofLevel: opts.proofBacked ? 'invariant' : 'none',
    result: {
      disposition: 'inconclusive',
      stage: stageCode.stage,
      code: stageCode.code,
      reason: probe.status === 'passed'
        ? `Invariant probe passed (${probe.name}) — limited negative evidence only`
        : `Invariant probe ${probe.name} ${probe.status}: ${probe.reason ?? failureKind}`,
    },
  };
}

// ─── §5.3 The reducer ───────────────────────────────────────────────────────

export type TechnicalStatus = 'candidate' | 'confirmed' | 'disproved' | 'contested' | 'unassessed';

export type ReportabilityStatus =
  | 'reportable'
  | 'known/public'
  | 'out-of-scope'
  | 'pre-deployment'
  | 'needs-context'
  | 'provider-degraded';

export interface DerivedFindingState {
  /** Technical truth of the claim, from evidence alone. */
  technical: TechnicalStatus;
  /** Strongest proof class attached — monotonic (§5.4). */
  proofLevel: ProofLevel;
  deploymentStatus: DeploymentStatus;
  reportability: ReportabilityStatus;
  /** Legacy-compatible falsification lifecycle bucket (adapter output). */
  status: FalsificationStatus;
  survived: boolean;
  reportabilityBlocker?: string;
  positive?: ProofAttemptRecord;
  negative?: ProofAttemptRecord;
  staleAttemptIds: string[];
}

const SURVIVING_STATUSES: ReadonlySet<FalsificationStatus> = new Set([
  'confirmed',
  'triage',
  'needs-context',
  'needs-poc',
  'pre-deployment-regression',
]);

/**
 * Legacy buckets from which a fresh positive proof promotes the finding to
 * 'confirmed'. 'needs-context' deliberately does NOT promote (unresolved
 * reportability context) — this is the historical post-hunt policy, now
 * living in the reducer as the single place that decides.
 */
const PROMOTABLE_PRIORS: ReadonlySet<FalsificationStatus> = new Set([
  'confirmed',
  'needs-poc',
  'triage',
]);

function verdictRecords(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
): { fresh: ProofAttemptRecord[]; staleAttemptIds: string[] } {
  const fresh: ProofAttemptRecord[] = [];
  const staleAttemptIds: string[] = [];
  for (const attempt of attempts) {
    if (attempt.result.disposition === 'inconclusive') {
      // Inconclusive records carry no artifact; they contextualize, never prove.
      fresh.push(attempt);
      continue;
    }
    if (isBindingFresh(attempt.result.binding, finding)) {
      fresh.push(attempt);
    } else {
      staleAttemptIds.push(attempt.id);
    }
  }
  return { fresh, staleAttemptIds };
}

/** Strongest fresh positive attempt by proof rank (§5.4 ordering). */
export function strongestVerifiedPositive(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
): ProofAttemptRecord | undefined {
  const { fresh } = verdictRecords(attempts, finding);
  let best: ProofAttemptRecord | undefined;
  for (const attempt of fresh) {
    if (attempt.result.disposition !== 'proved') continue;
    if (!best || PROOF_RANK[attempt.proofLevel] > PROOF_RANK[best.proofLevel]) best = attempt;
  }
  return best;
}

/** Strongest fresh negative (counterexample) attempt by proof rank. */
export function strongestVerifiedNegative(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
): ProofAttemptRecord | undefined {
  const { fresh } = verdictRecords(attempts, finding);
  let best: ProofAttemptRecord | undefined;
  for (const attempt of fresh) {
    if (attempt.result.disposition !== 'refuted') continue;
    if (!best || PROOF_RANK[attempt.proofLevel] > PROOF_RANK[best.proofLevel]) best = attempt;
  }
  return best;
}

function lastFalsifierRecord(attempts: readonly ProofAttemptRecord[]): ProofAttemptRecord | undefined {
  for (let i = attempts.length - 1; i >= 0; i--) {
    if (attempts[i].producer === 'falsifier') return attempts[i];
  }
  return undefined;
}

function isAuditRediscovery(blocker: string | undefined): boolean {
  return Boolean(blocker && blocker.includes('AUDIT-REDISCOVERY'));
}

function isOutOfScopeBlocker(blocker: string | undefined): boolean {
  return Boolean(blocker && (blocker.includes('EXCLUDED-NOTABUG') || blocker.includes('Out-of-scope attack class')));
}

export function reduceFindingEvidence(
  finding: FindingV2,
  attempts: readonly ProofAttemptRecord[],
): DerivedFindingState {
  const { fresh, staleAttemptIds } = verdictRecords(attempts, finding);
  const positive = strongestVerifiedPositive(attempts, finding);
  const negative = strongestVerifiedNegative(attempts, finding);
  // Stale records cannot determine the pending bucket either — a falsifier
  // outcome bound to a mutated claim says nothing about the current claim.
  const lastFalsifier = lastFalsifierRecord(fresh);
  const deploymentStatus: DeploymentStatus =
    finding.deploymentStatus ?? finding.falsification?.deploymentStatus ?? 'unknown';

  // §5.4 monotonicity: the derived proof level never drops below what the
  // finding already carries, and only fresh attempts can raise it.
  const proofLevel = strongestProofLevel(
    finding.proofLevel,
    finding.falsification?.proofLevel,
    ...fresh.map((attempt) => attempt.proofLevel),
  );

  if (positive && negative) {
    // §6.5: conflicting valid positive and negative evidence → contested,
    // never silent demotion. Legacy has no contested bucket; surface it as
    // needs-context so it lands in front of a human with both artifacts.
    return {
      technical: 'contested',
      proofLevel,
      deploymentStatus,
      reportability: 'needs-context',
      status: 'needs-context',
      survived: true,
      reportabilityBlocker:
        `CONTESTED: valid positive proof (${positive.id}) and valid counterexample (${negative.id}) ` +
        'both bind to the current claim; requires manual adjudication.',
      positive,
      negative,
      staleAttemptIds,
    };
  }

  if (positive) {
    const prior = lastFalsifier?.outcomeStatus ?? finding.proofStatus ?? finding.falsification?.status;
    const status: FalsificationStatus = !prior || PROMOTABLE_PRIORS.has(prior) ? 'confirmed' : prior;
    return {
      technical: 'confirmed',
      proofLevel,
      deploymentStatus,
      reportability: deploymentStatus === 'local-only' ? 'pre-deployment' : 'reportable',
      status,
      survived: true,
      reportabilityBlocker: status === 'confirmed' ? undefined : positive.reportabilityBlocker,
      positive,
      staleAttemptIds,
    };
  }

  if (negative) {
    return {
      technical: 'disproved',
      proofLevel,
      deploymentStatus,
      reportability:
        negative.outcomeStatus === 'excluded_notabug' || isOutOfScopeBlocker(negative.reportabilityBlocker)
          ? 'out-of-scope'
          : isAuditRediscovery(negative.reportabilityBlocker)
            ? 'known/public'
            : 'needs-context',
      status: negative.outcomeStatus,
      survived: SURVIVING_STATUSES.has(negative.outcomeStatus),
      reportabilityBlocker: negative.reportabilityBlocker,
      negative,
      staleAttemptIds,
    };
  }

  // Pending: no verdict-bearing fresh evidence. The fine-grained legacy
  // bucket comes from the most recent falsifier outcome (the producer that
  // owns pending taxonomy), falling back to the latest fresh attempt.
  const pendingRecord = lastFalsifier ?? fresh.at(-1);
  const pendingStatus: FalsificationStatus =
    pendingRecord?.outcomeStatus ?? finding.falsification?.status ?? 'triage';
  const blocker =
    pendingRecord?.reportabilityBlocker ??
    finding.falsification?.reportabilityBlocker ??
    finding.reportabilityBlocker;

  return {
    technical: pendingStatus === 'unassessed' ? 'unassessed' : 'candidate',
    proofLevel,
    deploymentStatus,
    reportability:
      pendingStatus === 'unassessed'
        ? 'provider-degraded'
        : pendingStatus === 'pre-deployment-regression' || deploymentStatus === 'local-only'
          ? 'pre-deployment'
          : isAuditRediscovery(blocker)
            ? 'known/public'
            : isOutOfScopeBlocker(blocker)
              ? 'out-of-scope'
              : 'needs-context',
    status: pendingStatus,
    survived: SURVIVING_STATUSES.has(pendingStatus),
    reportabilityBlocker: blocker,
    staleAttemptIds,
  };
}

// ─── Compatibility adapter ──────────────────────────────────────────────────
// FindingV2 consumers (report, memory, breaker) keep reading the same field
// names they do today — but those fields are now populated FROM the derived
// state, here, and nowhere else.

export function applyDerivedState(
  finding: FindingV2,
  attempts: readonly ProofAttemptRecord[],
  derived: DerivedFindingState,
  falsification?: FalsificationResult,
): FindingV2 {
  return {
    ...finding,
    proofAttempts: [...attempts],
    ...(falsification
      ? {
          falsification: {
            ...falsification,
            status: derived.status,
            survived: derived.survived,
            proofLevel: derived.proofLevel,
            reportabilityBlocker: derived.reportabilityBlocker,
          },
        }
      : {}),
    proofStatus: derived.status,
    proofLevel: derived.proofLevel,
    reportabilityBlocker: derived.reportabilityBlocker,
  };
}

/**
 * Seed a ledger from a pre-existing FalsificationResult (findings that carry
 * a falsification outcome but no recorded attempts — e.g. hand-built or
 * deserialized findings). Lets the reducer reason over the same evidence
 * shape everywhere.
 */
export function seedEvidenceFromFalsification(finding: FindingV2): ProofAttemptRecord[] {
  return finding.falsification ? [falsifierAttemptRecord(finding, finding.falsification)] : [];
}

/**
 * Centralized falsifier outcome attachment: record the attempt, reduce, and
 * populate every status field from the derived state. `extraAttempts` are
 * recorded BEFORE the falsifier's own record so the falsifier outcome remains
 * the most recent falsifier-produced entry.
 */
export function finalizeFalsificationOutcome(
  finding: FindingV2,
  result: FalsificationResult,
  extraAttempts: ProofAttemptRecord[] = [],
): FindingV2 {
  const attempts = appendProofAttempt(
    [...(finding.proofAttempts ?? []), ...extraAttempts],
    falsifierAttemptRecord(finding, result),
  );
  const derived = reduceFindingEvidence(finding, attempts);
  return applyDerivedState(finding, attempts, derived, result);
}
