import type { CandidateV2 } from '../agents/coordinator.js';
import type { CallGraph } from '../context/deterministic.js';
import type { AuditContext, FileContent, FindingV2 } from '../types/index.js';
import { detectSourceNotLoadedSelfAck, runSourceReadGate } from '../verify/source-read-gate.js';
import { validateSourcePremises } from '../verify/source-premises.js';
import {
  claimFingerprintsMatch,
  claimFingerprintForFinding,
  defaultClaimRank,
  type CanonicalDiscoveryClaim,
} from './canonical-claims.js';

const IMPLEMENTATION_EXTENSIONS = ['.sol', '.rs', '.vy'];

/**
 * Build the same claim-text shape the source-read gate uses against a
 * candidate (which has no FindingV2 yet). Mirrors the FindingV2 field set
 * the gate's selfAck classifier scans.
 */
function candidateClaimText(candidate: CandidateV2): string {
  return [
    candidate.type ?? '',
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause ?? '',
    candidate.invariant ?? '',
    candidate.invariantTarget ?? '',
    candidate.severityRationale ?? '',
    candidate.duplicateRisk ?? '',
    candidate.runtimeDependency ?? '',
    candidate.blocker ?? '',
    candidate.nextProbe ?? '',
    candidate.falsificationCondition ?? '',
  ].filter(Boolean).join(' ');
}

function isImplementationFile(path: string): boolean {
  return IMPLEMENTATION_EXTENSIONS.some((ext) => path.endsWith(ext));
}

function isTestLikePath(path: string): boolean {
  return /(^|\/)(test|tests|spec|specs|mocks?|fixtures?|examples?|scripts?)\//i.test(path) ||
    /\.(t|test|spec)\.(sol|rs|ts|js)$/i.test(path);
}

function candidateEvidenceText(candidate: CandidateV2): string {
  return [
    candidate.hypothesis,
    candidate.evidence,
    candidate.nextProbe,
    candidate.blocker,
    candidate.runtimeDependency,
    candidate.severityRationale,
    candidate.duplicateRisk,
    candidate.falsificationCondition,
  ].filter(Boolean).join(' ').toLowerCase();
}

function candidateCurrentEvidenceText(candidate: CandidateV2): string {
  return [
    candidate.hypothesis,
    candidate.evidence,
    candidate.blocker,
    candidate.runtimeDependency,
    candidate.severityRationale,
    candidate.duplicateRisk,
  ].filter(Boolean).join(' ').toLowerCase();
}

function dependsOnMockOrPlaceholderEvidence(candidate: CandidateV2): boolean {
  const text = candidateEvidenceText(candidate);
  const hasMockEvidence = /\b(mock[a-z0-9_]*|fixture|fixtures?|placeholder)\b/i.test(text) ||
    /(^|[^a-z0-9_])test\/(mocks?|fixtures?)/i.test(text) ||
    /todo:\s*deploy the actual/i.test(text);
  if (!hasMockEvidence) return false;

  const hasLiveProductionEvidence = /\b(live|mainnet|deployed|production|release artifact|verified address|on-chain)\b/i.test(candidateCurrentEvidenceText(candidate));
  if (hasLiveProductionEvidence) return false;

  return true;
}

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'candidate';
}

function extractCandidateSnippet(candidate: CandidateV2, files: FileContent[]): string {
  const file = files.find((item) => item.path === candidate.file);
  if (!file) return candidate.evidence;

  const lines = file.content.split('\n');
  const [start, end] = candidate.lines ?? [1, Math.min(lines.length, 12)];
  const from = Math.max(1, start - 2);
  const to = Math.min(lines.length, end + 2);
  return lines.slice(from - 1, to).join('\n').trim();
}

export function isPromotableCandidate(candidate: CandidateV2): boolean {
  if (!isImplementationFile(candidate.file)) return false;
  if (isTestLikePath(candidate.file)) return false;
  if (dependsOnMockOrPlaceholderEvidence(candidate)) return false;
  if (candidate.auditRediscoveryMatch) return false;
  if (!['unproven', 'needs-poc', 'needs-context'].includes(candidate.status)) return false;
  if (!['critical', 'high', 'medium'].includes(candidate.severityGuess ?? '')) return false;
  if (!candidate.lines && !candidate.function) return false;
  if ((candidate.invariantScore ?? 0) < 0.12 && !candidate.invariant && !candidate.invariantTargetId) return false;
  const evidenceBlob = [
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause,
    candidate.invariant,
    candidate.actor,
    candidate.impactAsset,
    candidate.nextProbe,
  ].filter(Boolean).join(' ');

  const hasExploitShape =
    Boolean(candidate.rootCause) &&
    Boolean(candidate.invariant) &&
    Boolean(candidate.actor || candidate.controlledVariables?.length) &&
    Boolean(candidate.impactAsset || /fund|asset|token|eth|balance|share|authority|privilege/i.test(evidenceBlob));

  const hasConcreteCodePath =
    /(line\s+\d+|\brequire\b|\.call|transfer|delegatecall|safeTransfer|balance|withdraw|redeem|mint|burn|signer|owner|authority)/i.test(evidenceBlob);

  return hasExploitShape && hasConcreteCodePath && candidate.nextProbe.trim().length >= 20;
}

function promoteCandidateToFinding(
  candidate: CandidateV2,
  context: AuditContext,
  files: FileContent[],
  /** The canonical claim being promoted — carries claimId (evidence binding)
   * and the claim-level policy reduction (runtime-blocker union). */
  claim?: CanonicalDiscoveryClaim,
): FindingV2 {
  const snippet = extractCandidateSnippet(candidate, files);
  const line = candidate.lines?.[0] ?? 1;
  const endLine = candidate.lines?.[1] ?? line;
  const severity = (candidate.severityGuess ?? 'medium') as FindingV2['severity'];
  const type = candidate.type as FindingV2['type'];
  const id = `candidate-${slugify(candidate.id).slice(0, 72)}`;
  // Runtime blockers reduce to the CLAIM level (release-blocker fix): a
  // merged-out contributor's runtimeDependency must surface on the promoted
  // finding even when the representative carries none.
  const runtimeDependencies = claim?.policy.runtimeDependencies.length
    ? claim.policy.runtimeDependencies
    : candidate.runtimeDependency
      ? [candidate.runtimeDependency]
      : [];

  const finding: FindingV2 = {
    id,
    originalFindingId: candidate.id,
    type,
    severity,
    confidence: 0,
    chain: context.profile.chain,
    file: candidate.file,
    lines: [line, endLine],
    function: candidate.function,
    codeSnippet: snippet,
    description: candidate.hypothesis,
    brokenAssumption: candidate.rootCause ?? candidate.invariant,
    exploitScenario: [
      candidate.evidence,
      candidate.nextProbe,
    ],
    prerequisites: [
      candidate.actor ? `Actor: ${candidate.actor}` : '',
      candidate.controlledVariables?.length ? `Controlled variables: ${candidate.controlledVariables.join(', ')}` : '',
      ...runtimeDependencies.map((dependency) => `Runtime dependency: ${dependency}`),
    ].filter(Boolean),
    recommendation: `Resolve the candidate root cause and add a regression test that falsifies this path: ${candidate.falsificationCondition ?? candidate.nextProbe}`,
    references: [`promoted from candidate ${candidate.id}`],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: context.auditId,
    perspective: `${candidate.hunter}_r${candidate.round}_candidate`,
    reasoning: {
      hypothesis: {
        source: 'hunter_discovery',
        trigger: candidate.evidence,
        initial_confidence: severity === 'critical' || severity === 'high' ? 'high' : 'medium',
      },
      evidence_for: [candidate.evidence, candidate.nextProbe],
      evidence_against: candidate.blocker ? [candidate.blocker] : [],
      resolution: 'reported',
      resolution_reason: candidate.promotionReason ?? 'Promoted from durable candidate ledger because it has implementation evidence, exploit shape, actor, invariant target, and a concrete falsification probe.',
    },
    hunterExploitPath: {
      entryPoint: `${candidate.file}:${line}:${candidate.function ?? 'entrypoint'}`,
      sinkOperation: candidate.rootCause ?? candidate.invariantTarget ?? candidate.type,
      attackerControlAtSink: 'partial',
    },
    invariantTargetId: candidate.invariantTargetId,
    invariantTarget: candidate.invariantTarget,
    // Roadmap §Phase 4 (release-blocker fix): the promoted finding carries
    // its canonical claim id so evidence records (claimHash binding) and the
    // report join back to canonical_claims.
    ...(claim ? { claimId: claim.claimId } : {}),
    ...(candidate.impactAsset ? {
      affectedAsset: {
        name: candidate.impactAsset,
        chain: context.profile.chain,
      },
    } : {}),
    // Roadmap §1.3: provenance resolved at the promotion gate propagates
    // onto the finding so reportability can always be traced back to the
    // scoped corpus role + content hash of the cited file.
    ...(candidate.provenance ? { provenance: candidate.provenance } : {}),
  };

  finding.rootCauseKey = `${type}::${candidate.file}::${candidate.function ?? ''}::${slugify(candidate.rootCause ?? candidate.invariantTarget ?? candidate.hypothesis).slice(0, 96)}`;
  return finding;
}

function claimPromotionPathKey(claim: CanonicalDiscoveryClaim): string {
  // Review fix (boundary purity): the invariant component comes from the
  // claim's FROZEN fingerprint — never from `candidate.invariantTargetId`,
  // which post-boundary reannotation may have re-linked. File/function/lines
  // are not mutated after the canonicalization boundary, so reading them
  // from the representative keeps this key byte-comparable with
  // findingPromotionPathKey (findings carry the pre-normalization spelling).
  const candidate = claim.candidate;
  const base = [
    claim.fingerprint.invariantId ?? candidate.type,
    candidate.file,
    candidate.function ?? '',
  ].join('::');
  if (candidate.lines) return `${base}::lines:${candidate.lines[0]}-${candidate.lines[1]}`;
  const semantic = slugify(candidate.rootCause ?? candidate.invariant ?? candidate.hypothesis).slice(0, 96);
  return `${base}::semantic:${semantic}`;
}

function findingPromotionPathKey(finding: FindingV2): string {
  const base = [
    finding.invariantTargetId ?? finding.type,
    finding.file,
    finding.function ?? '',
  ].join('::');
  return `${base}::lines:${finding.lines[0]}-${finding.lines[1]}`;
}

// Roadmap §Phase 4: the pairwise candidate/finding dedup comparators that
// used to live here (rangesOverlap, candidateMatchesExistingFinding,
// candidatesDescribeSamePath, promotionSemanticTokens/semanticContainment)
// moved to the single shared implementation in ./canonical-claims.js.
// Promotion calls claimFingerprintsMatch/claimFingerprintForFinding directly
// with the claim's FROZEN fingerprint (never a recomputation from the
// possibly-reannotated representative).
//
// Phase 4 rework: promotion no longer canonicalizes. It consumes THE
// canonical claim set built once by the orchestrator (after invariant
// enrichment, with the audit's source context) — each claim already carries
// its resolved SourceEvidenceStatus, structured contributions, and real
// contributingHunters, so there is exactly one canonicalization boundary
// and convergence metadata survives intact.

export interface CandidatePromotionResult {
  promoted: FindingV2[];
  /** Deterministic pre-promotion rejections that were historically log-only. */
  prePromotionRejections: CandidatePromotionRejection[];
  /**
   * Candidates (promotable or not) whose cited file resolves to the
   * EVIDENCE corpus under a scoped policy. Visible, never promotable —
   * evidence can strengthen or disprove a primary claim but cannot
   * originate one.
   */
  evidenceOnlyCandidates: CandidateV2[];
  /**
   * Candidates (promotable or not) whose cited file is outside the declared
   * scope (undeclared/excluded). Visible as scope risk, never promotable.
   */
  outOfScopeCandidates: CandidateV2[];
  /**
   * Candidates (promotable OR NOT — source status applies to EVERY
   * canonical claim before promotion eligibility) whose cited source is
   * 'missing' (never loaded, or declared-but-unloaded under a scoped
   * policy) or 'unsafe' (citation path fails containment normalization).
   * Forced to `needs-context` and kept VISIBLE — roadmap §Phase 4:
   * missing/unsafe claims become needs-context rather than disappearing.
   */
  needsContextCandidates: CandidateV2[];
  /**
   * Canonical claims the comparator deliberately kept DISTINCT (e.g.
   * conflicting root cause/asset on overlapping ranges) that share one
   * exact invariant path key with a higher-scored claim. Only the
   * higher-scored claim promotes, but the loser stays VISIBLE here with a
   * reason — never silently discarded.
   */
  withheldPathCollisionCandidates: CandidateV2[];
}

export interface CandidatePromotionRejection {
  candidate: CandidateV2;
  code:
    | 'source-self-acknowledged-unread'
    | 'source-guard-refutation'
    | 'source-premise-missing'
    | 'source-premise-contradicted'
    | 'source-premise-unresolved';
  reason: string;
}

export function promoteHighEvidenceCandidates(
  claims: CanonicalDiscoveryClaim[],
  existingFindings: FindingV2[],
  context: AuditContext,
  files: FileContent[],
): CandidatePromotionResult {
  const existingKeys = new Set(existingFindings.map(findingPromotionPathKey));
  const bestByInvariantPath = new Map<string, CanonicalDiscoveryClaim>();
  // Promotion-lane representative rank — identical shape to the pre-Phase-4
  // candidateScore (severity × 10 + lifecycle + invariantScore).
  const candidateScore = defaultClaimRank;

  // PRE-PROMOTION SOURCE-READ SELF-ACK GATE (deterministic, zero LLM cost).
  // If the candidate text admits the source wasn't loaded/read, drop it
  // before it enters the bestByInvariantPath map. The falsifier source-read
  // gate would catch this later, but only after expensive promotion +
  // deployment-status checks. Catching it here also keeps the candidate
  // ledger honest — self-admitted dead leads no longer inflate the count.
  const droppedBySelfAck: Array<{ candidate: CandidateV2; quote: string }> = [];
  const prePromotionRejections: CandidatePromotionRejection[] = [];
  const fileContentMap = new Map<string, string>(files.map((f) => [f.path, f.content]));
  // Roadmap §Phase 4 (rework): claims arrive ALREADY canonical with their
  // SourceEvidenceStatus resolved through the PR-1 policy/provenance layer
  // at the single orchestrator boundary. The status drives the gate below:
  //   resolved-primary / loaded → promotable lane;
  //   resolved-evidence         → evidenceOnlyCandidates (context-only);
  //   out-of-scope              → outOfScopeCandidates (visible scope risk);
  //   missing / unsafe          → needsContextCandidates (needs-context,
  //                               NEVER silently dropped).
  // ALL source-status lanes apply to EVERY canonical claim BEFORE promotion
  // eligibility — a non-promotable (e.g. low-severity) candidate citing an
  // evidence-corpus / out-of-scope / missing / unsafe source still lands in
  // its visible bucket instead of being silently dropped from every lane.
  const evidenceOnlyCandidates: CandidateV2[] = [];
  const outOfScopeCandidates: CandidateV2[] = [];
  const needsContextCandidates: CandidateV2[] = [];
  const withheldPathCollisionCandidates: CandidateV2[] = [];
  for (const claim of claims) {
    const candidate = claim.candidate;
    const evidence = claim.sourceEvidence;
    if (evidence.provenance) candidate.provenance = evidence.provenance;
    if (evidence.status === 'missing' || evidence.status === 'unsafe') {
      candidate.status = 'needs-context';
      candidate.promotionReason = evidence.reason ??
        'Cited source could not be resolved — needs context, not promoted.';
      needsContextCandidates.push(candidate);
      continue;
    }
    if (evidence.status === 'resolved-evidence') {
      candidate.promotionReason = evidence.reason ??
        'Cited file is supporting-evidence under the declared scope — evidence cannot originate a reportable primary finding.';
      evidenceOnlyCandidates.push(candidate);
      continue;
    }
    if (evidence.status === 'out-of-scope') {
      candidate.promotionReason = evidence.reason ??
        'Cited file is outside the declared audit scope (undeclared/excluded) — visible as scope risk, not promoted.';
      outOfScopeCandidates.push(candidate);
      continue;
    }
    // Scoped production audits require machine-checkable source premises.
    // Legacy whole-repo/unit fixtures without provenance remain compatible,
    // but a resolved scoped candidate cannot promote on prose alone.
    if (candidate.provenance) {
      if (!candidate.sourcePremises?.length) {
        candidate.status = 'needs-context';
        candidate.promotionReason = 'Scoped candidate has no machine-checkable source premise.';
        needsContextCandidates.push(candidate);
        prePromotionRejections.push({
          candidate,
          code: 'source-premise-missing',
          reason: candidate.promotionReason,
        });
        continue;
      }
      const premiseValidation = validateSourcePremises(
        candidate.sourcePremises,
        fileContentMap,
        context.deterministic?.callGraph as CallGraph | undefined,
        new Map([[candidate.provenance.path, candidate.provenance.contentHash]]),
      );
      candidate.sourcePremiseValidation = premiseValidation;
      if (premiseValidation.verdict === 'contradicted') {
        candidate.status = 'falsified';
        candidate.promotionReason = premiseValidation.results
          .filter((result) => result.verdict === 'contradicted')
          .map((result) => result.reason)
          .join('; ');
        prePromotionRejections.push({
          candidate,
          code: 'source-premise-contradicted',
          reason: candidate.promotionReason,
        });
        continue;
      }
      if (premiseValidation.verdict === 'unresolved' || premiseValidation.verdict === 'stale') {
        candidate.status = 'needs-context';
        candidate.promotionReason = premiseValidation.results
          .filter((result) => result.verdict === 'unresolved' || result.verdict === 'stale')
          .map((result) => result.reason)
          .join('; ');
        needsContextCandidates.push(candidate);
        prePromotionRejections.push({
          candidate,
          code: 'source-premise-unresolved',
          reason: candidate.promotionReason,
        });
        continue;
      }
    }
    // KNOWN-RISK GATES consult the CLAIM-LEVEL reduction (release-blocker
    // fix), not just the representative: a merged-out contributor's
    // Published rediscoveries remain blocked. A prose/typed not-a-bug match
    // is context only for material candidates: it must survive the source
    // premise gate above and proceed to the source-backed falsifier.
    if (candidate.auditRediscoveryMatch) {
      candidate.promotionReason =
        `Not promoted: audit-rediscovery match (${candidate.auditRediscoveryMatch.matchedClass}) — known-risk candidates cannot auto-promote.`;
      continue;
    }
    if (claim.policy.knownRiskKinds.includes('audit-rediscovery')) {
      candidate.promotionReason =
        `Withheld: claim-level known risk — contributor(s) ${claim.policy.knownRiskContributorIds.join(', ')} ` +
        `matched audit-rediscovery (a published-root-cause contributor blocks claim auto-promotion).`;
      continue;
    }
    if (!isPromotableCandidate(candidate)) continue;
    const selfAckQuote = detectSourceNotLoadedSelfAck(candidateClaimText(candidate));
    if (selfAckQuote) {
      droppedBySelfAck.push({ candidate, quote: selfAckQuote });
      candidate.promotionReason = `Rejected before promotion: source text was self-acknowledged as unread (${selfAckQuote}).`;
      prePromotionRejections.push({
        candidate,
        code: 'source-self-acknowledged-unread',
        reason: candidate.promotionReason,
      });
      continue;
    }
    const exactKey = claimPromotionPathKey(claim);
    // The canonical comparator decides candidate-vs-existing-finding
    // identity (release-blocker fix): an exact existing-finding key hit
    // alone no longer silently drops the claim. Comparator-DISTINCT claims
    // that collide on the exact key go to the VISIBLE withheld bucket.
    // The comparator runs on the claim's FROZEN fingerprint (review fix):
    // recomputing it from the representative would pick up post-boundary
    // reannotation and could desync this decision from the claim's identity.
    const matchingFinding = existingFindings.find((finding) =>
      claimFingerprintsMatch(claim.fingerprint, claimFingerprintForFinding(finding)));
    if (matchingFinding) {
      candidate.promotionReason =
        `Not promoted: canonical comparator matches existing finding '${matchingFinding.id}' ` +
        `(duplicate of an already-reported claim).`;
      continue;
    }
    if (existingKeys.has(exactKey)) {
      candidate.promotionReason =
        `Withheld: collides-with-existing-finding — exact invariant path key '${exactKey}' is already reported ` +
        `by an existing finding, but the canonical comparator keeps this claim distinct (root-cause/sink conflict) — visible, not promoted.`;
      withheldPathCollisionCandidates.push(candidate);
      continue;
    }
    // Claims are already canonical, so no semantic re-merge happens here.
    // Distinct claims can still share an exact invariant path key (e.g.
    // overlapping ranges with conflicting root causes): keep the
    // higher-scored claim for promotion, but the loser stays VISIBLE on
    // withheldPathCollisionCandidates with a reason — not discarded.
    const current = bestByInvariantPath.get(exactKey);
    if (!current || candidateScore(candidate) > candidateScore(current.candidate)) {
      if (current) {
        current.candidate.promotionReason =
          `Withheld: shares invariant path key '${exactKey}' with higher-scored canonical claim ${claim.claimId} ` +
          `(kept distinct by the claim comparator — visible, not promoted).`;
        withheldPathCollisionCandidates.push(current.candidate);
      }
      bestByInvariantPath.set(exactKey, claim);
    } else {
      candidate.promotionReason =
        `Withheld: shares invariant path key '${exactKey}' with higher-scored canonical claim ${current.claimId} ` +
        `(kept distinct by the claim comparator — visible, not promoted).`;
      withheldPathCollisionCandidates.push(candidate);
    }
  }

  if (droppedBySelfAck.length > 0) {
    console.error(
      `[PROMOTE] Dropped ${droppedBySelfAck.length} candidate(s) pre-promotion ` +
      `via source-read self-ack gate (claim text admitted source not loaded). ` +
      `First match: "${droppedBySelfAck[0].quote.slice(0, 160)}"`
    );
  }

  if (needsContextCandidates.length > 0) {
    console.error(
      `[PROMOTE] ${needsContextCandidates.length} candidate(s) have missing/unsafe cited ` +
      `sources — forced to needs-context, kept visible, NOT promoted. ` +
      `First: ${needsContextCandidates[0].file}`
    );
  }

  if (evidenceOnlyCandidates.length > 0) {
    console.error(
      `[PROMOTE] ${evidenceOnlyCandidates.length} candidate(s) cite supporting-evidence files ` +
      `under the declared scope — visible but NOT promotable (evidence cannot originate a ` +
      `reportable primary finding). First: ${evidenceOnlyCandidates[0].file}`
    );
  }

  if (outOfScopeCandidates.length > 0) {
    console.error(
      `[PROMOTE] ${outOfScopeCandidates.length} candidate(s) cite files outside the declared ` +
      `audit scope (undeclared/excluded) — visible as scope risk, NOT promotable. ` +
      `First: ${outOfScopeCandidates[0].file}`
    );
  }

  // CONVERGENT-HUNTER SIGNAL INVERSION (per project memory: multi-hunter
  // convergence is NOISE, not confidence). When 2+ distinct hunters land
  // on the same (invariantTargetId, file, function) key without one of
  // them reading the cited file, the convergence usually reflects a
  // shared surface-pattern mis-read. Until the source-read gate confirms
  // at least one of the converging hunters loaded the file, demote the
  // promoted finding's hypothesis-confidence and emit a warning so the
  // falsifier can apply tighter scrutiny.
  const convergencePromotionReasons = new Map<string, string>();
  for (const [key, claim] of bestByInvariantPath) {
    // Contributing hunters come from the canonical claim merge (rule 5) —
    // replaces the old per-loop huntersByKey accumulation.
    const hunters = new Set(claim.contributingHunters);
    if (hunters.size >= 2) {
      const winner = claim.candidate;
      convergencePromotionReasons.set(
        key,
        `Convergent hunters (${[...hunters].join(', ')}) on ${winner.file}:${winner.function ?? '?'} — treat as noise indicator, not confidence. ` +
        `Falsifier should apply source-read gate before accepting.`
      );
      console.error(
        `[PROMOTE] Convergent-hunter inversion: ${hunters.size} hunters (${[...hunters].join(', ')}) ` +
        `landed on key '${key}'. Promoting once, but downstream gates should treat this as a noise indicator.`
      );
    }
  }

  // FILE-BOUND SOURCE-READ GATE (pre-promotion). The selfAck gate above
  // catches candidates that openly admit "source not loaded". This second
  // pass catches candidates whose CITED FILE in fact contains the guard
  // the candidate claims is missing (e.g. `_disableInitializers()` is
  // present, candidate claims it's missing — 4-for-4 Polygon false
  // positive). Without this gate the noise candidates flow into
  // falsification and burn LLM cycles for the same deterministic
  // refutation the regex would produce in microseconds.
  //
  // Built on the same runSourceReadGate the falsifier uses — single
  // source of truth for "claim shape X requires file presence Y".
  // Protocol-agnostic by construction: classifiers live in
  // source-read-gate.ts and key off claim regexes + file patterns, never
  // on protocol identifiers.
  const droppedByFileBoundGate: Array<{ candidate: CandidateV2; blocker: string }> = [];
  const promoted: FindingV2[] = [];

  for (const claim of bestByInvariantPath.values()) {
    const candidate = claim.candidate;
    const key = claimPromotionPathKey(claim);
    const convergenceNote = convergencePromotionReasons.get(key);
    const reason = `Promoted from ${candidate.lifecycleStage ?? 'candidate'} because it maps to invariant target ${candidate.invariantTargetId ?? 'n/a'} with score ${candidate.invariantScore ?? 0}.` +
      (convergenceNote ? ` [CONVERGENT-HUNTER-NOISE] ${convergenceNote}` : '');
    const finding = promoteCandidateToFinding({
      ...candidate,
      promotionReason: reason,
    }, context, files, claim);

    // runSourceReadGate runs selfAck (cheap, already passed once but
    // harmless to re-check on the full FindingV2 shape) then iterates
    // file-bound classifiers. Returns non-null on refutation. Wrapped in
    // try/catch so a bug in any single classifier can't take down the
    // whole promotion phase — the candidate still flows through, falsifier
    // will catch it.
    let sourceReadFailure;
    try {
      sourceReadFailure = runSourceReadGate(finding, { fileContentMap }, '');
    } catch (err) {
      sourceReadFailure = null;
      console.error(
        `[PROMOTE] runSourceReadGate threw on candidate ${candidate.id} (${candidate.file}); ` +
        `letting it flow to falsifier: ${err instanceof Error ? err.message : String(err)}`
      );
    }
    if (sourceReadFailure) {
      candidate.promotionReason = sourceReadFailure.reportabilityBlocker ?? 'source-read deterministic refutation';
      droppedByFileBoundGate.push({
        candidate,
        blocker: candidate.promotionReason,
      });
      prePromotionRejections.push({
        candidate,
        code: 'source-guard-refutation',
        reason: candidate.promotionReason,
      });
      continue;
    }
    promoted.push(finding);
  }

  if (droppedByFileBoundGate.length > 0) {
    console.error(
      `[PROMOTE] Dropped ${droppedByFileBoundGate.length} candidate(s) pre-promotion ` +
      `via source-read file-bound classifiers (cited file contained the guard the ` +
      `candidate claimed missing). First refutation: "${droppedByFileBoundGate[0].blocker.slice(0, 200)}"`
    );
  }

  if (withheldPathCollisionCandidates.length > 0) {
    console.error(
      `[PROMOTE] ${withheldPathCollisionCandidates.length} distinct canonical claim(s) share an ` +
      `invariant path key with a higher-scored claim — visible on withheldPathCollisionCandidates, ` +
      `NOT promoted. First: ${withheldPathCollisionCandidates[0].file}`
    );
  }

  return {
    promoted,
    prePromotionRejections,
    evidenceOnlyCandidates,
    outOfScopeCandidates,
    needsContextCandidates,
    withheldPathCollisionCandidates,
  };
}
