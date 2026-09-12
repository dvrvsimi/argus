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
 *   - validator/rule-based NEGATIVE judgments (false-positive verdicts,
 *     not_a_bug rule matches, out-of-scope classes, deployment-context
 *     heuristics) are NOT §6.5
 *     counterexamples either — they record as `adjudicated` (polarity
 *     'negative'), negative evidence strictly WEAKER than an execution
 *     counterexample. The reducer still derives the legacy
 *     disproved/excluded_notabug buckets from them for
 *     report compatibility, but marks verdictBasis 'adjudicated-judgment'
 *     (vs 'execution-artifact') so the distinction is never lost;
 *   - deterministic eligibility rejection is inconclusive, never negative
 *     evidence. Legacy failed-validation and deterministic-gate adjudication
 *     records are normalized to gate-rejected without mutating the ledger;
 *   - validator/legacy POSITIVE judgments without a real artifact record as
 *     `adjudicated` (polarity 'positive'), never `proved` — no record claims
 *     an execution artifact kind without the artifact's substantive fields,
 *     and unknown/absent proof never defaults to the strongest class;
 *   - verdict artifacts must carry SUBSTANCE, not just a fresh binding:
 *     poc-execution needs its claim-bound observation+assertion,
 *     fork-execution its executionProof, invariant-violation its
 *     observation+assertion, a counterexample its blocker identity +
 *     invalidated premise + coverage. Substance failures are rejected from
 *     verdict consideration and surfaced in `invalidArtifacts`;
 *   - stale artifacts (claimHash/sourceHash/harnessHash mismatch vs the
 *     current claim) cannot prove, refute, or adjudicate a mutated claim
 *     (§5.2);
 *   - proof strength is monotonic: a new attempt can only raise the proof
 *     level, never downgrade it (§5.4);
 *   - conflicting valid positive and negative evidence yields `contested`,
 *     never silent demotion (§6.5). A judgment-vs-judgment disagreement is
 *     NOT contested — the most recent adjudication supersedes.
 */

import { createHash } from 'crypto';

import { claimFingerprintForFinding } from '../phases/canonical-claims.js';
import type { ForkIdentity } from '../poc/fork-identity.js';
import type { PoCExecutionProof, PoCResult } from '../poc/poc-generator.js';
import type {
  DeploymentStatus,
  FalsificationResult,
  FalsificationStatus,
  FindingV2,
  ProofLevel,
} from '../types/index.js';
import {
  classifyProbeFailure,
  isProofGradeSandboxBinding,
  type InvariantExecutionProbeResult,
  type SandboxExecutionBinding,
} from './execution.js';
import { probeBindingMatchesFinding } from '../invariants/probe-binding.js';

/**
 * Read normalized finding state without keeping a second decision path alive.
 * Historical reports may not carry `derived`, so consumers fall back to the
 * compatibility fields only when reducer output is absent.
 */
export function effectiveFindingStatus(finding: FindingV2): FalsificationStatus | undefined {
  const status = finding.derived?.status ?? finding.falsification?.status ?? finding.proofStatus;
  return status === 'failed-validation' ? 'gate-rejected' : status;
}

export function effectiveFindingExcluded(finding: FindingV2): boolean {
  return finding.derived?.excluded ?? finding.excluded === true;
}

export function effectiveFindingDeploymentStatus(finding: FindingV2): DeploymentStatus | undefined {
  return finding.derived?.deploymentStatus ?? finding.deploymentStatus ?? finding.falsification?.deploymentStatus;
}

export function effectiveFindingExclusionReason(finding: FindingV2): string | undefined {
  return finding.derived?.exclusionReason ?? finding.exclusionReason;
}

// ─── §5.1 Discriminated proof attempts ──────────────────────────────────────

export type AttemptDisposition = 'proved' | 'refuted' | 'adjudicated' | 'reportability' | 'inconclusive' | 'triage-only';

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
  /** §6.2: the configured fork failed chain/block/code identity preflight. */
  | 'fork-preflight-failed'
  /** Genuine pending buckets: proof work remains (triage / needs-poc). */
  | 'proof-pending'
  | 'needs-context'
  | 'pre-deployment'
  /** Real evidence exists but is not bound to this claim (e.g. a failing probe
   *  that is merely token-overlapping, never finding-specific). */
  | 'unbound-evidence'
  /** Verdict artifact failed substance validation (C2): rejected from verdict
   *  consideration, surfaced in DerivedFindingState.invalidArtifacts. */
  | 'invalid-artifact'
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
 * Minimal-but-extensible positive artifact. `executionProof` is the §6.3
 * slot: a populated, binding-fresh PoCExecutionProof (fork identity, traced
 * configured-target calls, runtime observations, trace hash) is REQUIRED for
 * poc-execution and fork-execution kinds to count as verdicts.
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
 * Negative artifact (§6.5). A failed test is NOT one of these: a
 * counterexample must invalidate a necessary claim premise or exhaustively
 * cover the stated domain. `fork` carries the §6.2 preflight identity when
 * the counterexample was produced by fork execution.
 */
export interface CounterexampleArtifact {
  kind: 'necessary-premise-blocked' | 'bounded-domain-exhausted';
  binding: ClaimBinding;
  fork?: ForkIdentity;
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

/**
 * Validator/rule-based judgment artifact (review fix C1/H1). Producers that
 * decide by MODEL VERDICT, RULE MATCH, or ELIGIBILITY GATE — not by executing
 * anything — record this, honestly labeled, instead of fabricating a §6.5
 * CounterexampleArtifact or an execution-grade PositiveProofArtifact.
 *
 * Reducer semantics:
 *   - polarity 'negative' is negative evidence WEAKER than a real
 *     counterexample: it still derives the legacy disproved /
 *     excluded_notabug bucket (report compatibility), but
 *     the derived state marks verdictBasis 'adjudicated-judgment' and the
 *     record's proofLevel is capped at 'static';
 *   - polarity 'positive' (validator/legacy 'confirmed' without a verified
 *     artifact) never seeds a `proved` verdict or a confirmed lifecycle
 *     bucket; it remains a triage candidate until a separate proved record
 *     exists;
 *   - judgment-vs-judgment disagreement is NOT `contested` — the most recent
 *     adjudication supersedes. Only execution-grade evidence (proved /
 *     refuted) in conflict, or execution-grade evidence against an opposing
 *     adjudication, produces `contested` (§6.5).
 */
export interface AdjudicatedArtifact {
  polarity: 'positive' | 'negative';
  basis: AdjudicationBasis;
  binding: ClaimBinding;
  /** Human-readable basis for the judgment (verdict text, rule id, gate). */
  rationale: string;
  evidenceRefs?: ArtifactRef[];
}

export interface ReportabilityArtifact {
  status: 'artifact-only';
  binding: ClaimBinding;
  reason: string;
  evidenceRefs?: ArtifactRef[];
}

export type AdjudicationBasis =
  /** LLM validator verdict (confirmed / false-positive / design-decision). */
  | 'validator-judgment'
  /** notABug typed/prose rule match. */
  | 'rule-match'
  /** Program-published out-of-scope attack class filter. */
  | 'out-of-scope-class'
  /** Deployment-context heuristic disproval. */
  | 'deployment-context'
  /** Deterministic eligibility gate (static/source-read/citation/scope). */
  | 'deterministic-gate';

export type ProofAttemptResult =
  | { disposition: 'proved'; binding: ClaimBinding; artifact: PositiveProofArtifact }
  | { disposition: 'refuted'; binding: ClaimBinding; artifact: CounterexampleArtifact }
  | { disposition: 'adjudicated'; binding: ClaimBinding; artifact: AdjudicatedArtifact }
  | { disposition: 'reportability'; binding: ClaimBinding; artifact: ReportabilityArtifact }
  | {
      /** Diagnostic material retained without a claim/harness binding. */
      disposition: 'triage-only';
      reason: string;
      diagnostics?: ArtifactRef[];
      /** Structured candidate evidence retained for explicit later review. */
      candidateEvidence?: {
        outcome: 'passed' | 'counterexample' | 'inconclusive';
        observationProof?: PoCResult['observationProof'];
        executionProof?: PoCExecutionProof;
        counterexample?: PoCResult['counterexample'];
        forkIdentity?: ForkIdentity;
        triage?: PoCResult['triageOnly'];
      };
    }
  | {
      disposition: 'inconclusive';
      stage: AttemptStage;
      code: InconclusiveCode;
      reason: string;
      /**
       * Claim binding when the producer computed one. Inconclusive records
       * carry no verdict, but a record bound to a claim that has since
       * MUTATED must not drive the pending bucket either (review fix M4).
       */
      binding?: ClaimBinding;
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
 *
 * Actor/asset coverage: the attacker-control shape stands in for the actor
 * dimension. The optional structured affectedAsset identity covers the asset
 * dimension while legacy findings remain valid without it.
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
    actor: fingerprint.actorKey ?? finding.hunterExploitPath?.attackerControlAtSink ?? null,
    asset: fingerprint.assetKey ?? null,
    affectedAsset: finding.affectedAsset ?? null,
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

/** Sentinel for bindings recorded without any harness identity. */
const NO_HARNESS_HASH = sha256('no-harness');

export function bindingForFinding(finding: FindingV2, harnessHash?: string): ClaimBinding {
  return {
    findingId: finding.id,
    claimHash: claimHashForFinding(finding),
    sourceHash: sourceHashForFinding(finding),
    harnessHash: harnessHash ?? NO_HARNESS_HASH,
    ...(finding.invariantTargetId ? { invariantTargetId: finding.invariantTargetId } : {}),
    ...(finding.claimId ? { claimId: finding.claimId } : {}),
  };
}

/**
 * §5.2: a stale artifact cannot prove (or refute) a mutated claim. Bindings
 * are fresh only when the claim and source hashes match the finding as it
 * currently stands. Harness identity (review fix M2): when BOTH sides carry
 * a real harness hash (neither is the no-harness sentinel), they must also
 * match — a proof recorded against one harness cannot validate the claim
 * under a different harness.
 */
export function isBindingFresh(
  binding: ClaimBinding,
  finding: FindingV2,
  harnessHash?: string | readonly string[],
): boolean {
  if (binding.findingId !== finding.id) return false;
  if (binding.claimHash !== claimHashForFinding(finding)) return false;
  if (binding.sourceHash !== sourceHashForFinding(finding)) return false;
  const currentHarnessHashes = harnessHash === undefined
    ? []
    : (Array.isArray(harnessHash) ? harnessHash : [harnessHash]);
  const comparableHarnessHashes = currentHarnessHashes.filter((hash) => hash !== NO_HARNESS_HASH);
  const harnessComparable =
    comparableHarnessHashes.length > 0 &&
    binding.harnessHash !== NO_HARNESS_HASH;
  if (harnessComparable && !comparableHarnessHashes.includes(binding.harnessHash)) return false;
  return true;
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

export type AttemptProducer = 'falsifier' | 'poc' | 'invariant-probe' | 'policy';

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

/** Falsification lifecycle buckets that assert a verdict on the claim. */
const VERDICT_OUTCOME_STATUSES: ReadonlySet<FalsificationStatus> = new Set([
  'confirmed',
  'disproved',
  'excluded_notabug',
]);

/**
 * Strip verdict semantics from an inconclusive record's legacy bucket
 * (review fix M4): an inconclusive record must never carry a verdict status
 * it could later re-derive through the pending fallback.
 */
function nonVerdictOutcome(prior: FalsificationStatus | undefined, fallback: FalsificationStatus): FalsificationStatus {
  return prior && !VERDICT_OUTCOME_STATUSES.has(prior) ? prior : fallback;
}

/**
 * Which judgment produced a falsifier negative/positive outcome. Used only
 * for honest labeling of adjudicated records — never for verdict logic.
 */
function adjudicationBasisFor(result: FalsificationResult): AdjudicationBasis {
  if (result.status === 'excluded_notabug') return 'rule-match';
  const blocker = result.reportabilityBlocker ?? '';
  if (isOutOfScopeBlocker(blocker)) return 'out-of-scope-class';
  if (result.attempts.some((attempt) => attempt.description === 'Deployment-context check')) {
    return 'deployment-context';
  }
  if (/not_a_bug|documented design/i.test(`${blocker} ${result.attempts.map((a) => a.description).join(' ')}`)) {
    return 'rule-match';
  }
  return 'validator-judgment';
}

function inconclusiveStageAndCode(result: FalsificationResult): { stage: AttemptStage; code: InconclusiveCode } {
  switch (result.status) {
    case 'gate-rejected':
    case 'failed-validation':
      return { stage: 'eligibility', code: 'eligibility-failed' };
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
 * Record a falsifier outcome (§5.1). Mapping rules (review fixes C1/H1/H2/M6):
 *   - 'confirmed'                 → adjudicated POSITIVE (validator judgment;
 *     never a fabricated execution artifact — real proof lives on the
 *     separately-recorded PoC/probe attempts, and unknown proof never
 *     defaults to the strongest class);
 *   - 'disproved'/'excluded_notabug' → adjudicated NEGATIVE (validator
 *     judgment / rule match / out-of-scope class / deployment-context
 *     heuristic — NOT a §6.5 counterexample; proofLevel capped at 'static');
 *   - 'gate-rejected' / legacy 'failed-validation' → inconclusive eligibility
 *     failure, not a verdict on the validity of the candidate;
 *   - everything else — every validator-* issue and 'unassessed' (provider
 *     refusal/error, roadmap §2.4) — is inconclusive and can NEVER become a
 *     verdict of either polarity.
 */
export function falsifierAttemptRecord(finding: FindingV2, result: FalsificationResult): ProofAttemptRecord {
  const binding = bindingForFinding(finding);
  const base = {
    id: nextRecordId(finding.id, 'falsifier'),
    producer: 'falsifier' as const,
    recordedAt: new Date().toISOString(),
    outcomeStatus: result.status === 'failed-validation' ? 'gate-rejected' as const : result.status,
    proofLevel: result.proofLevel ?? 'none',
    ...(result.reportabilityBlocker ? { reportabilityBlocker: result.reportabilityBlocker } : {}),
  };

  if (result.status === 'confirmed') {
    return {
      ...base,
      // Capped at the recorded level — never inflated beyond what the
      // producer attached (review fix H1).
      // A validator judgment is not a proof artifact. Preserve at most
      // static strength; a separate proved record must carry stronger proof.
      proofLevel: PROOF_RANK[result.proofLevel ?? 'none'] > PROOF_RANK.static
        ? 'static'
        : (result.proofLevel ?? 'static'),
      result: {
        disposition: 'adjudicated',
        binding,
        artifact: {
          polarity: 'positive',
          basis: 'validator-judgment',
          binding,
          rationale: firstAttemptEvidence(result, ['confirmed'])
            ?? 'validator confirmed the finding without attaching an execution artifact',
        },
      },
    };
  }

  if (result.status === 'disproved' || result.status === 'excluded_notabug') {
    const rationale = result.attempts.find((attempt) => attempt.result === 'disproved')?.description
      ?? result.attempts[0]?.description
      ?? result.reportabilityBlocker
      ?? `falsifier outcome: ${result.status}`;
    return {
      ...base,
      // Adjudicated negatives carry at most static strength (review fix C1).
      proofLevel: PROOF_RANK[result.proofLevel ?? 'none'] > PROOF_RANK.static
        ? 'static'
        : (result.proofLevel ?? 'none'),
      result: {
        disposition: 'adjudicated',
        binding,
        artifact: {
          polarity: 'negative',
          basis: adjudicationBasisFor(result),
          binding,
          rationale,
          evidenceRefs: result.attempts.length > 0
            ? result.attempts.map((attempt) => ({
                kind: 'falsifier-attempt',
                note: `${attempt.method}: ${attempt.result} — ${attempt.description}`,
              }))
            : undefined,
        },
      },
    };
  }

  const { stage, code } = inconclusiveStageAndCode(result);
  return {
    ...base,
    ...(code === 'eligibility-failed' ? { proofLevel: 'none' as const } : {}),
    result: {
      disposition: 'inconclusive',
      stage,
      code,
      reason: firstAttemptEvidence(result, ['confirmed', 'disproved'])
        ?? result.reportabilityBlocker
        ?? `falsifier outcome: ${result.status}`,
      binding,
    },
  };
}

/**
 * Record a PoC attempt as triage-first evidence. Even a passing, fully
 * structured fork run or a candidate counterexample requires an explicit
 * later review action before it may affect claim status. The complete
 * structured payload is retained, but the record intentionally has no
 * ClaimBinding and is excluded from reducer verdict/staleness processing.
 */
export function pocAttemptRecord(
  finding: FindingV2,
  result: PoCResult,
  executableProof: boolean,
): ProofAttemptRecord {
  void executableProof;
  const priorLevel = finding.proofLevel ?? finding.falsification?.proofLevel ?? 'none';
  const outcome = result.counterexample
    ? 'counterexample'
    : result.success && result.execution?.passed === true
      ? 'passed'
      : 'inconclusive';
  const reason = result.triageOnly
    ? `${result.triageOnly.summary} (${result.triageOnly.reasons.join(', ')})`
    : result.counterexample
      ? `Candidate PoC counterexample requires explicit review: ${result.counterexample.invalidatedPremise}`
      : result.success
        ? 'Passing PoC candidate requires explicit review before any finding verdict changes'
        : `PoC attempt retained for review: ${result.failureReason ?? 'no verdict-grade result'}`;
  return {
    id: nextRecordId(finding.id, 'poc'),
    producer: 'poc',
    recordedAt: new Date().toISOString(),
    outcomeStatus: nonVerdictOutcome(effectiveFindingStatus(finding), 'triage'),
    proofLevel: priorLevel,
    result: {
      disposition: 'triage-only',
      reason,
      candidateEvidence: {
        outcome,
        ...(result.observationProof ? { observationProof: result.observationProof } : {}),
        ...(result.executionProof ? { executionProof: result.executionProof } : {}),
        ...(result.counterexample ? { counterexample: result.counterexample } : {}),
        ...(result.forkIdentity ? { forkIdentity: result.forkIdentity } : {}),
        ...(result.triageOnly ? { triage: result.triageOnly } : {}),
      },
      diagnostics: [
        ...(typeof result.testSource === 'string'
          ? [{ kind: 'triage-poc-source', hash: sha256(result.testSource) }]
          : []),
        ...(result.execution?.output
          ? [{ kind: 'execution-output', note: result.execution.output.slice(0, 1_000) }]
          : []),
        ...(result.failureCategory
          ? [{ kind: `poc-${result.failureCategory}`, note: result.failureReason }]
          : []),
      ],
    },
  };
}

/**
 * Record an invariant-probe result as evidence. A probe only PROVES a finding
 * when its typed verification result is proof-backed AND its declared
 * binding identifies this finding/claim/target. A merely relevant failure is
 * retained as diagnostic evidence but cannot affect proof strength or status.
 */
export function invariantProbeAttemptRecord(
  finding: FindingV2,
  probe: InvariantExecutionProbeResult,
): ProofAttemptRecord {
  const planBinding = probe.plan.binding ?? {
    targetIds: [], targetFiles: [], claimIds: [], findingIds: [], expectedTests: [], assertionIds: [], polarity: 'diagnostic-only' as const,
  };
  const findingSpecific = probeBindingMatchesFinding(planBinding, finding);
  const verificationBacked = probe.verification?.verdict === 'claim-supported';
  const sandboxBinding = isProofGradeSandboxBinding(probe.sandboxBinding)
    ? probe.sandboxBinding
    : undefined;
  const sandboxProofBacked = sandboxBinding !== undefined;
  const proofBacked = verificationBacked && sandboxProofBacked;
  // An unvalidated harness hash is not an identity. Only a fully proof-grade
  // sandbox binding may participate in the claim binding or proof artifact.
  const harnessIdentity = sandboxBinding?.harnessHashAfter;
  const binding = bindingForFinding(finding, harnessIdentity);
  const base = {
    id: nextRecordId(finding.id, 'invariant-probe'),
    producer: 'invariant-probe' as const,
    recordedAt: new Date().toISOString(),
  };

  if (proofBacked && findingSpecific) {
    const probeOutput = [probe.stdout, probe.stderr].filter(Boolean).join('\n').slice(0, 1_000);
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
          // Substance (C2): the observed failing output and the asserted
          // invariant identity — without these the artifact is not a verdict.
          observation: probeOutput || `probe ${probe.name} exited ${probe.status}`,
          assertion: probe.verification?.observedAssertions.join(', ') ?? '',
          harnessHash: harnessIdentity!,
          evidenceRefs: [
            { kind: 'probe-output', hash: sha256(probeOutput) },
            { kind: 'probe-identity', hash: sha256(JSON.stringify({
              tests: probe.verification?.observedTests ?? [],
              assertions: probe.verification?.observedAssertions ?? [],
            })) },
            ...sandboxEvidenceRefs(sandboxBinding!),
          ],
        },
      },
    };
  }

  const failureKind = probe.failureKind ?? classifyProbeFailure(probe);
  const stageCode: { stage: AttemptStage; code: InconclusiveCode } =
    probe.status === 'passed'
      ? { stage: 'execution', code: 'proof-pending' }
      : verificationBacked
        ? { stage: 'execution', code: 'unbound-evidence' }
        : failureKind === 'compile-error'
          ? { stage: 'compile', code: 'compile-error' }
          : failureKind === 'timeout'
            ? { stage: 'execution', code: 'timeout' }
            : failureKind === 'tool-missing'
              ? { stage: 'compile', code: 'tool-missing' }
              : failureKind === 'setup-error' || failureKind === 'dependency-error' || failureKind === 'no-test-work'
                ? { stage: 'compile', code: 'setup-failure' }
                : { stage: 'execution', code: 'unknown' };

  return {
    ...base,
    outcomeStatus: nonVerdictOutcome(effectiveFindingStatus(finding), 'triage'),
    // Unbound red tests are diagnostics, not invariant proof strength.
    proofLevel: 'none',
    result: {
      disposition: 'inconclusive',
      stage: stageCode.stage,
      code: stageCode.code,
      reason: probe.status === 'passed'
        ? `Invariant probe passed (${probe.name}) — limited negative evidence only`
        : verificationBacked && !sandboxProofBacked
          ? `Invariant probe ${probe.name} has claim-supporting output but its sandbox execution binding is missing or invalid`
        : `Invariant probe ${probe.name} ${probe.status}: ${probe.reason ?? failureKind}`,
      binding,
      ...(!sandboxProofBacked
        ? { diagnostics: [{
            kind: 'sandbox-binding-invalid',
            hash: sha256(JSON.stringify({ present: Boolean(probe.sandboxBinding) })),
          }] }
        : {}),
    },
  };
}

function sandboxEvidenceRefs(binding: SandboxExecutionBinding): ArtifactRef[] {
  return [
    { kind: 'sandbox-target', hash: binding.targetHashAfter },
    { kind: 'sandbox-harness', hash: binding.harnessHashAfter },
    { kind: 'sandbox-executable', hash: binding.executableSha256 },
    { kind: 'sandbox-invocation', hash: binding.invocationSha256 },
    { kind: 'sandbox-environment', hash: binding.environmentSha256 },
    { kind: 'sandbox-profile', hash: binding.profileSha256 },
    ...binding.expectedToolchain.map((entry) => ({ kind: 'sandbox-expected-toolchain', hash: entry.sha256 })),
    ...binding.toolchainManifest.map((entry) => ({ kind: 'sandbox-toolchain', hash: entry.sha256 })),
    ...binding.profileDependencyManifest.map((entry) => ({ kind: 'sandbox-profile-dependency', hash: entry.sha256 })),
    ...binding.evidence.map((entry) => ({ kind: `sandbox-${entry.media}`, hash: entry.sha256 })),
  ];
}

/** Record a reportability-only policy decision without rewriting technical truth. */
export function operationalArtifactAttemptRecord(
  finding: FindingV2,
  reason: string,
): ProofAttemptRecord {
  const binding = bindingForFinding(finding);
  return {
    id: nextRecordId(finding.id, 'policy'),
    producer: 'policy',
    recordedAt: new Date().toISOString(),
    outcomeStatus: nonVerdictOutcome(effectiveFindingStatus(finding), 'triage'),
    proofLevel: 'none',
    reportabilityBlocker: reason,
    result: {
      disposition: 'reportability',
      binding,
      artifact: {
        status: 'artifact-only',
        binding,
        reason,
      },
    },
  };
}

// ─── §5.3 The reducer ───────────────────────────────────────────────────────

export type TechnicalStatus = 'candidate' | 'confirmed' | 'disproved' | 'contested' | 'unassessed';

export type ReportabilityStatus =
  | 'reportable'
  | 'known/public'
  | 'out-of-scope'
  | 'artifact-only'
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
  /**
   * What a derived verdict status rests on: a substance-validated execution
   * artifact ('execution-artifact') or a validator/rule judgment
   * ('adjudicated-judgment'). Execution basis is also retained when technical
   * confirmation still has a non-technical reportability blocker. This is
   * how consumers distinguish an
   * execution-refuted finding from an adjudicated-negative one (C1).
   */
  verdictBasis?: 'execution-artifact' | 'adjudicated-judgment';
  positive?: ProofAttemptRecord;
  negative?: ProofAttemptRecord;
  /** The adjudicated record behind a judgment-derived verdict/candidate. */
  adjudicated?: ProofAttemptRecord;
  staleAttemptIds: string[];
  /** Verdict artifacts rejected by substance validation (C2). */
  invalidArtifacts: InvalidArtifactDiagnostic[];
  /** Reportability projection owned by this reducer, not a post-hoc mutation. */
  excluded: boolean;
  exclusionReason?: string;
}

export interface InvalidArtifactDiagnostic {
  attemptId: string;
  code: 'invalid-artifact';
  reason: string;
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

// ─── Artifact substance validation (review fix C2) ──────────────────────────
// "Verified" is more than binding freshness: a verdict artifact must carry
// the substantive fields of its kind. Anything less is rejected from verdict
// consideration and surfaced in DerivedFindingState.invalidArtifacts.

function positiveArtifactSubstanceError(artifact: PositiveProofArtifact): string | undefined {
  switch (artifact.kind) {
    case 'poc-execution': {
      // §6.3: the executable substance is the claim-bound observation +
      // assertion AND a populated execution proof (fork identity, traced
      // configured-target calls, trace hash) — one without the other is not
      // a verdict.
      if (!artifact.observation || !artifact.assertion) {
        return 'poc-execution artifact lacks the claim-bound observation/assertion';
      }
      if (!artifact.executionProof || artifact.executionProof.targetCalls.length === 0) {
        return 'poc-execution artifact lacks a populated executionProof (fork identity/traced target calls)';
      }
      if (artifact.executionProof.observations.length === 0) {
        return 'poc-execution artifact lacks runtime observations recovered from the executed harness';
      }
      if (artifact.harnessHash && artifact.harnessHash !== artifact.executionProof.harnessHash) {
        return 'poc-execution artifact harness hash does not match its execution proof';
      }
      return undefined;
    }
    case 'fork-execution':
      return artifact.executionProof && artifact.executionProof.targetCalls.length > 0
        ? undefined
        : 'fork-execution artifact has no executionProof (fork identity/trace)';
    case 'invariant-violation':
      return artifact.observation && artifact.assertion
        ? undefined
        : 'invariant-violation artifact lacks the observed failure/assertion identity';
    case 'deterministic':
      return artifact.evidenceRefs?.length || artifact.executionProof || (artifact.observation && artifact.assertion)
        ? undefined
        : 'deterministic artifact carries no supporting evidence';
  }
}

function counterexampleSubstanceError(artifact: CounterexampleArtifact): string | undefined {
  const blocker = artifact.blocker;
  const hasBlockerIdentity = Boolean(
    blocker.targetAddress || blocker.selector || blocker.revertSelector ||
    blocker.sourceLocation || blocker.guardId,
  );
  if (!hasBlockerIdentity) return 'counterexample has no blocker identity (§6.5)';
  if (!artifact.invalidatedPremise.trim()) return 'counterexample names no invalidated premise (§6.5)';
  if (!artifact.reachedEntryPoint) return 'counterexample did not reach the claimed entry point (§6.5)';
  if (artifact.coverage.alternativesChecked.length === 0) {
    return 'counterexample coverage lists no checked alternatives (§6.5)';
  }
  if (artifact.kind === 'bounded-domain-exhausted' && artifact.coverage.residualPaths.length > 0) {
    return 'bounded-domain-exhausted artifact still lists residual paths';
  }
  if (
    artifact.kind === 'necessary-premise-blocked' &&
    !artifact.blocker.guardId &&
    !artifact.blocker.sourceLocation
  ) {
    return 'necessary-premise counterexample lacks a deterministic guard/source location; a runtime revert alone does not prove premise dominance';
  }
  return undefined;
}

function adjudicatedSubstanceError(artifact: AdjudicatedArtifact): string | undefined {
  return artifact.rationale.trim() ? undefined : 'adjudicated record has no rationale';
}

interface PartitionedAttempts {
  /** All non-stale records, in arrival order (pending context + verdicts). */
  fresh: ProofAttemptRecord[];
  /** Fresh verdict-bearing records that passed substance validation. */
  verdicts: ProofAttemptRecord[];
  staleAttemptIds: string[];
  invalidArtifacts: InvalidArtifactDiagnostic[];
}

/**
 * Split the ledger into fresh/stale and verdict-eligible/rejected. Staleness
 * covers claim, source, AND harness hashes (§5.2, M2) — including
 * inconclusive records that carry a binding (M4): a record bound to a
 * mutated claim says nothing about the current claim, not even which
 * pending bucket applies.
 */
function partitionAttempts(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
  harnessHash?: string | readonly string[],
): PartitionedAttempts {
  const fresh: ProofAttemptRecord[] = [];
  const verdicts: ProofAttemptRecord[] = [];
  const staleAttemptIds: string[] = [];
  const invalidArtifacts: InvalidArtifactDiagnostic[] = [];

  for (const original of attempts) {
    // Old ledgers mislabeled eligibility failures as negative adjudications.
    // Normalize only for reduction; the original append-only record is kept.
    const legacyEligibilityRecord = (
      original.outcomeStatus === 'failed-validation' &&
      original.result.disposition !== 'proved' &&
      original.result.disposition !== 'refuted'
    ) || (
      original.result.disposition === 'adjudicated' &&
      original.result.artifact.basis === 'deterministic-gate'
    );
    const attempt: ProofAttemptRecord = legacyEligibilityRecord
      ? { ...original, outcomeStatus: 'gate-rejected', proofLevel: 'none', result: {
        disposition: 'inconclusive', stage: 'eligibility', code: 'eligibility-failed',
        reason: original.reportabilityBlocker ?? 'Legacy deterministic eligibility rejection; no validity verdict was established.',
        ...('binding' in original.result ? { binding: original.result.binding } : {}),
      } }
      : original;
    const result = attempt.result;
    if (result.disposition === 'triage-only') {
      // Deliberately unbound: diagnostics can be retained across reruns, but
      // can neither become stale verdict context nor influence a finding.
      // The record remains in the append-only ledger, outside reduction.
      continue;
    }
    if (result.disposition === 'inconclusive') {
      if (result.binding && !isBindingFresh(result.binding, finding, harnessHash)) {
        staleAttemptIds.push(attempt.id);
        continue;
      }
      // Inconclusive records carry no verdict; they contextualize, never prove.
      fresh.push(attempt);
      continue;
    }

    if (result.disposition === 'reportability') {
      if (!isBindingFresh(result.binding, finding, harnessHash)) {
        staleAttemptIds.push(attempt.id);
        continue;
      }
      fresh.push(attempt);
      continue;
    }

    if (!isBindingFresh(result.binding, finding, harnessHash)) {
      staleAttemptIds.push(attempt.id);
      continue;
    }

    const substanceError = result.disposition === 'proved'
      ? positiveArtifactSubstanceError(result.artifact)
      : result.disposition === 'refuted'
        ? counterexampleSubstanceError(result.artifact)
        : adjudicatedSubstanceError(result.artifact);
    if (substanceError) {
      // Rejected from verdict consideration; remains in `fresh` as pending
      // context only (its verdict outcomeStatus is clamped by the reducer).
      invalidArtifacts.push({ attemptId: attempt.id, code: 'invalid-artifact', reason: substanceError });
      fresh.push(attempt);
      continue;
    }

    fresh.push(attempt);
    verdicts.push(attempt);
  }

  return { fresh, verdicts, staleAttemptIds, invalidArtifacts };
}

/** Strongest fresh, substance-valid positive attempt by proof rank (§5.4). */
export function strongestVerifiedPositive(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
  harnessHash?: string | readonly string[],
): ProofAttemptRecord | undefined {
  const { verdicts } = partitionAttempts(attempts, finding, harnessHash);
  let best: ProofAttemptRecord | undefined;
  for (const attempt of verdicts) {
    if (attempt.result.disposition !== 'proved') continue;
    if (!best || PROOF_RANK[attempt.proofLevel] > PROOF_RANK[best.proofLevel]) best = attempt;
  }
  return best;
}

/** Strongest fresh, substance-valid negative (execution counterexample) attempt. */
export function strongestVerifiedNegative(
  attempts: readonly ProofAttemptRecord[],
  finding: FindingV2,
  harnessHash?: string | readonly string[],
): ProofAttemptRecord | undefined {
  const { verdicts } = partitionAttempts(attempts, finding, harnessHash);
  let best: ProofAttemptRecord | undefined;
  for (const attempt of verdicts) {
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

/** Options carrying producer-side context the reducer cannot see on the finding. */
export interface ReduceOptions {
  /** Deployment status detected by the producer (routed through the reducer;
   *  the adapter — not the producer — writes it onto the finding, H3c). */
  deploymentStatus?: DeploymentStatus;
  /** Harness identity of the current run; verdicts bound to a different real
   *  harness are stale (M2). */
  harnessHash?: string;
  /** All finding-relevant harness identities observed in the current run. */
  harnessHashes?: readonly string[];
}

/**
 * M3: the pending fallback must never resurrect a verdict status. A finding
 * whose only verdict records are stale (or whose verdict artifact failed
 * substance validation) has NO verified verdict for the current claim — it
 * falls back to a pending bucket, never to confirmed/disproved.
 */
function clampPendingStatus(status: FalsificationStatus): FalsificationStatus {
  if (status === 'failed-validation') return 'gate-rejected';
  if (status === 'confirmed') return 'needs-poc';
  if (status === 'disproved' || status === 'excluded_notabug') {
    return 'triage';
  }
  return status;
}

function reportabilityForNegative(record: ProofAttemptRecord): ReportabilityStatus {
  return record.outcomeStatus === 'excluded_notabug' || isOutOfScopeBlocker(record.reportabilityBlocker)
    ? 'out-of-scope'
    : isAuditRediscovery(record.reportabilityBlocker)
      ? 'known/public'
      : 'needs-context';
}

function reportabilityForPositive(
  status: FalsificationStatus,
  deploymentStatus: DeploymentStatus,
): ReportabilityStatus {
  if (status === 'pre-deployment-regression' || deploymentStatus === 'local-only') return 'pre-deployment';
  if (status === 'needs-context') return 'needs-context';
  if (
    status === 'unassessed' ||
    status === 'validator-error' ||
    status === 'validator-parse-error' ||
    status === 'validator-inconclusive'
  ) return 'provider-degraded';
  return status === 'confirmed' ? 'reportable' : 'needs-context';
}

export function reduceFindingEvidence(
  finding: FindingV2,
  attempts: readonly ProofAttemptRecord[],
  opts?: ReduceOptions,
): DerivedFindingState {
  const currentHarnessIdentity = opts?.harnessHashes ?? opts?.harnessHash;
  const { fresh, verdicts, staleAttemptIds, invalidArtifacts } =
    partitionAttempts(attempts, finding, currentHarnessIdentity);
  const positive = strongestVerifiedPositive(attempts, finding, currentHarnessIdentity);
  const negative = strongestVerifiedNegative(attempts, finding, currentHarnessIdentity);
  // Adjudicated records (validator/rule judgments) are weaker than
  // execution-grade evidence. Latest supersedes among same-polarity
  // judgments — the newest falsifier run owns the judgment.
  const adjudicatedPositive = verdicts.filter((attempt) =>
    attempt.result.disposition === 'adjudicated' && attempt.result.artifact.polarity === 'positive',
  ).at(-1);
  const adjudicatedNegative = verdicts.filter((attempt) =>
    attempt.result.disposition === 'adjudicated' && attempt.result.artifact.polarity === 'negative',
  ).at(-1);
  // Stale records cannot determine the pending bucket either — a falsifier
  // outcome bound to a mutated claim says nothing about the current claim.
  const lastFalsifier = lastFalsifierRecord(fresh);
  const reportabilityAttempt = fresh.filter((attempt) => attempt.result.disposition === 'reportability').at(-1);
  const finish = (state: Omit<DerivedFindingState, 'excluded' | 'exclusionReason'>): DerivedFindingState => {
    if (reportabilityAttempt?.result.disposition === 'reportability') {
      return {
        ...state,
        reportability: reportabilityAttempt.result.artifact.status,
        reportabilityBlocker: reportabilityAttempt.result.artifact.reason,
        excluded: true,
        exclusionReason: reportabilityAttempt.result.artifact.reason,
      };
    }
    return {
      ...state,
      excluded: effectiveFindingExcluded(finding),
      ...(effectiveFindingExclusionReason(finding)
        ? { exclusionReason: effectiveFindingExclusionReason(finding) }
        : {}),
    };
  };
  const deploymentStatus: DeploymentStatus =
    finding.deploymentStatus ??
    opts?.deploymentStatus ??
    finding.falsification?.deploymentStatus ??
    'unknown';

  // §5.4 monotonicity is ledger-based: fresh, verdict-bearing,
  // substance-checked attempts
  // carry prior proof forward. Legacy fields may seed at most static strength
  // when no ledger exists; they cannot manufacture an execution-grade label.
  const legacyLevel = attempts.length === 0 && effectiveFindingStatus(finding) !== 'gate-rejected'
    ? (PROOF_RANK[finding.proofLevel ?? finding.falsification?.proofLevel ?? 'none'] > PROOF_RANK.static
        ? 'static'
        : (finding.proofLevel ?? finding.falsification?.proofLevel ?? 'none'))
    : 'none';
  const proofLevel = strongestProofLevel(
    legacyLevel,
    ...verdicts.map((attempt) => attempt.proofLevel),
  );

  const conflictingNegative = negative ?? adjudicatedNegative;
  if ((positive && conflictingNegative) || (negative && adjudicatedPositive)) {
    // §6.5: conflicting valid positive and negative evidence → contested,
    // never silent demotion. Legacy has no contested bucket; surface it as
    // needs-context so it lands in front of a human with both artifacts,
    // with technical 'contested' readable on the derived state (H3).
    const provenance = positive && negative
      ? `valid positive proof (${positive.id}) and valid counterexample (${negative.id})`
      : positive
        ? `valid positive proof (${positive!.id}) and adjudicated negative judgment (${adjudicatedNegative!.id})`
        : `valid counterexample (${negative!.id}) and adjudicated positive judgment (${adjudicatedPositive!.id})`;
    return finish({
      technical: 'contested',
      proofLevel,
      deploymentStatus,
      reportability: 'needs-context',
      status: 'needs-context',
      survived: true,
      reportabilityBlocker:
        `CONTESTED: ${provenance} both bind to the current claim; requires manual adjudication.`,
      positive,
      negative,
      adjudicated: positive ? adjudicatedNegative : adjudicatedPositive,
      staleAttemptIds,
      invalidArtifacts,
    });
  }

  if (positive) {
    const prior = lastFalsifier?.outcomeStatus ?? effectiveFindingStatus(finding);
    const status: FalsificationStatus = !prior || PROMOTABLE_PRIORS.has(prior) ? 'confirmed' : prior;
    return finish({
      technical: 'confirmed',
      proofLevel,
      deploymentStatus,
      reportability: reportabilityForPositive(status, deploymentStatus),
      status,
      survived: true,
      reportabilityBlocker: status === 'confirmed'
        ? undefined
        : lastFalsifier?.reportabilityBlocker ?? positive.reportabilityBlocker,
      verdictBasis: 'execution-artifact',
      positive,
      staleAttemptIds,
      invalidArtifacts,
    });
  }

  if (negative) {
    return finish({
      technical: 'disproved',
      proofLevel,
      deploymentStatus,
      reportability: reportabilityForNegative(negative),
      status: negative.outcomeStatus,
      survived: SURVIVING_STATUSES.has(negative.outcomeStatus),
      reportabilityBlocker: negative.reportabilityBlocker,
      verdictBasis: 'execution-artifact',
      negative,
      staleAttemptIds,
      invalidArtifacts,
    });
  }

  if (adjudicatedPositive && adjudicatedNegative) {
    // Judgment-vs-judgment disagreement is NOT contested (no execution-grade
    // evidence on either side): the most recent adjudication supersedes.
    const newer = verdicts.lastIndexOf(adjudicatedPositive) > verdicts.lastIndexOf(adjudicatedNegative)
      ? adjudicatedPositive
      : adjudicatedNegative;
    return finish(newer.result.disposition === 'adjudicated' && newer.result.artifact.polarity === 'positive'
      ? adjudicatedPositiveState(newer, proofLevel, deploymentStatus, staleAttemptIds, invalidArtifacts)
      : adjudicatedNegativeState(newer, proofLevel, deploymentStatus, staleAttemptIds, invalidArtifacts));
  }

  if (adjudicatedPositive) {
    return finish(adjudicatedPositiveState(adjudicatedPositive, proofLevel, deploymentStatus, staleAttemptIds, invalidArtifacts));
  }

  if (adjudicatedNegative) {
    return finish(adjudicatedNegativeState(adjudicatedNegative, proofLevel, deploymentStatus, staleAttemptIds, invalidArtifacts));
  }

  // Pending: no verdict-bearing fresh evidence. The fine-grained legacy
  // bucket comes from the most recent falsifier outcome (the producer that
  // owns pending taxonomy), falling back to the latest fresh attempt.
  const pendingRecord = lastFalsifier ?? fresh.at(-1);
  const pendingStatus: FalsificationStatus = clampPendingStatus(
    pendingRecord?.outcomeStatus ?? effectiveFindingStatus(finding) ?? 'triage',
  );
  const blocker =
    pendingRecord?.reportabilityBlocker ??
    finding.falsification?.reportabilityBlocker ??
    finding.reportabilityBlocker;

  return finish({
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
    invalidArtifacts,
  });
}

/**
 * Judgment-backed positive assessment: validator agreement without a
 * verified artifact remains triage. This prevents a legacy/model status from
 * creating either technical confirmation or a strong proof label.
 */
function adjudicatedPositiveState(
  record: ProofAttemptRecord,
  proofLevel: ProofLevel,
  deploymentStatus: DeploymentStatus,
  staleAttemptIds: string[],
  invalidArtifacts: InvalidArtifactDiagnostic[],
): Omit<DerivedFindingState, 'excluded' | 'exclusionReason'> {
  // A validator/model judgment can prioritize a candidate but cannot create
  // technical confirmation. A separate, substance-validated proved record
  // is required for the reducer's confirmed branch above.
  const status: FalsificationStatus = record.outcomeStatus === 'confirmed'
    ? 'triage'
    : clampPendingStatus(record.outcomeStatus);
  return {
    technical: 'candidate',
    proofLevel,
    deploymentStatus,
    reportability: deploymentStatus === 'local-only' ? 'pre-deployment' : 'needs-context',
    status,
    survived: SURVIVING_STATUSES.has(status),
    reportabilityBlocker: record.reportabilityBlocker ??
      'Validator agreement is not a verified proof artifact; retain for human triage.',
    adjudicated: record,
    staleAttemptIds,
    invalidArtifacts,
  };
}

/**
 * Judgment-backed negative (C1/M6): rule matches and
 * validator negative judgments derive the legacy negative bucket (disproved /
 * excluded_notabug) but remain distinguishable from an
 * execution-refuted finding via verdictBasis 'adjudicated-judgment'.
 */
function adjudicatedNegativeState(
  record: ProofAttemptRecord,
  proofLevel: ProofLevel,
  deploymentStatus: DeploymentStatus,
  staleAttemptIds: string[],
  invalidArtifacts: InvalidArtifactDiagnostic[],
): Omit<DerivedFindingState, 'excluded' | 'exclusionReason'> {
  return {
    technical: 'disproved',
    proofLevel,
    deploymentStatus,
    reportability: reportabilityForNegative(record),
    status: record.outcomeStatus,
    survived: SURVIVING_STATUSES.has(record.outcomeStatus),
    reportabilityBlocker: record.reportabilityBlocker,
    verdictBasis: 'adjudicated-judgment',
    adjudicated: record,
    staleAttemptIds,
    invalidArtifacts,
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
  // H3c: deploymentStatus is written HERE, from the derived state — never by
  // producer-side spreads. 'unknown' is the absence of signal; we don't stamp
  // it over an unset field (the partition/report layers already bucket
  // missing and 'unknown' identically).
  const deploymentFields = derived.deploymentStatus !== 'unknown'
    ? { deploymentStatus: derived.deploymentStatus }
    : {};
  return {
    ...finding,
    ...(falsification?.auditedSnapshotStatus
      ? { auditedSnapshotStatus: falsification.auditedSnapshotStatus }
      : {}),
    ...deploymentFields,
    proofAttempts: [...attempts],
    excluded: derived.excluded,
    exclusionReason: derived.exclusionReason,
    // H3a: the full derived state rides on the finding so technical/reporta-
    // bility/contested/verdictBasis are readable everywhere the finding goes
    // (including the JSON report), not just the four legacy fields.
    derived,
    ...(falsification
      ? {
          falsification: {
            ...falsification,
            ...deploymentFields,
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
  const derived = reduceFindingEvidence(finding, attempts, {
    deploymentStatus: result.deploymentStatus,
    harnessHashes: extraAttempts.flatMap((attempt) => {
      if (attempt.producer !== 'invariant-probe') return [];
      if (attempt.result.disposition === 'triage-only') return [];
      const binding = attempt.result.binding;
      if (!binding) return [];
      return binding.harnessHash === NO_HARNESS_HASH
        ? []
        : [binding.harnessHash];
    }),
  });
  return applyDerivedState(finding, attempts, derived, result);
}

/** Centralized reportability attachment; technical status remains reducer-owned. */
export function finalizeOperationalArtifactExclusion(
  finding: FindingV2,
  reason: string,
): FindingV2 {
  const attempts = appendProofAttempt(
    finding.proofAttempts ?? seedEvidenceFromFalsification(finding),
    operationalArtifactAttemptRecord(finding, reason),
  );
  const derived = reduceFindingEvidence(finding, attempts, {
    deploymentStatus: finding.deploymentStatus,
  });
  return applyDerivedState(finding, attempts, derived, finding.falsification);
}
