import type { CandidateV2 } from '../agents/coordinator.js';
import type { CallGraph } from '../context/deterministic.js';
import type { AuditContext, FileContent, FindingV2 } from '../types/index.js';
import { validateSourcePremises } from '../verify/source-premises.js';
import {
  claimFingerprintsMatch,
  claimFingerprintForFinding,
  type CanonicalDiscoveryClaim,
} from './canonical-claims.js';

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

/**
 * Mechanical intake eligibility only. Candidate semantic quality is NOT a
 * pre-falsifier decision: lifecycle status, severity guess, exploit-shape
 * completeness, mock dependence, and known-risk matches are all evidence for
 * the falsifier, not permission for the hunter lane to suppress assessment.
 *
 * Normal coordinator intake guarantees these required strings. Keeping the
 * predicate explicit protects programmatic callers without rebuilding a
 * second semantic validator here.
 */
export function isCandidateAssessmentEligible(candidate: CandidateV2): boolean {
  return candidate.file.trim().length > 0 &&
    candidate.hypothesis.trim().length > 0 &&
    candidate.evidence.trim().length > 0 &&
    candidate.nextProbe.trim().length > 0;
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
  // Bind the assessment id to canonical claim identity. Candidate ids are
  // model-authored and slug/truncation alone can collide across long ids;
  // claimId supplies a stable hash suffix for provider call names and ledger
  // bindings without changing the human-facing originalFindingId.
  const claimSuffix = claim?.claimId.replace(/^claim-/, '').slice(0, 16);
  const id = `candidate-${slugify(candidate.id).slice(0, 56)}${claimSuffix ? `-${claimSuffix}` : ''}`;
  // Runtime blockers reduce to the CLAIM level (release-blocker fix): a
  // merged-out contributor's runtimeDependency must surface on the promoted
  // finding even when the representative carries none.
  const runtimeDependencies = claim?.policy.runtimeDependencies.length
    ? claim.policy.runtimeDependencies
    : candidate.runtimeDependency
      ? [candidate.runtimeDependency]
      : [];
  const premiseNotes = candidate.sourcePremiseValidation?.results.map((result) =>
    `Source premise ${result.verdict}: ${result.reason}`,
  ) ?? [];
  const knownRiskNotes = [...new Set([
    ...(candidate.auditRediscoveryMatch
      ? [`Candidate intake matched historical class: ${candidate.auditRediscoveryMatch.matchedClass}`]
      : []),
    ...(claim?.policy.knownRiskKinds.includes('audit-rediscovery')
      ? [`Canonical claim includes audit-rediscovery contributor(s): ${claim.policy.knownRiskContributorIds.join(', ')}`]
      : []),
    ...(candidate.notABugRuleMatch
      ? [`Candidate intake matched typed not-a-bug rule ${candidate.notABugRuleMatch.ruleId}: ${candidate.notABugRuleMatch.killReason}`]
      : []),
    ...(claim?.policy.knownRiskKinds.includes('not-a-bug-rule')
      ? [`Canonical claim includes typed not-a-bug contributor(s): ${claim.policy.knownRiskContributorIds.join(', ')}`]
      : []),
    ...(claim?.contributions.flatMap((contribution) => [
      ...(contribution.auditRediscoveryMatch
        ? [`Contributor ${contribution.candidateId} matched historical class: ${contribution.auditRediscoveryMatch.matchedClass}`]
        : []),
      ...(contribution.notABugRuleMatch
        ? [`Contributor ${contribution.candidateId} matched typed not-a-bug rule ${contribution.notABugRuleMatch.ruleId}: ${contribution.notABugRuleMatch.killReason}`]
        : []),
    ]) ?? []),
  ])];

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
    references: [
      `falsifier assessment generated from candidate ${candidate.id}`,
      ...premiseNotes,
      ...knownRiskNotes,
    ],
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
      evidence_against: [
        ...(candidate.blocker ? [candidate.blocker] : []),
        ...premiseNotes.filter((note) => !note.startsWith('Source premise verified:')),
        ...knownRiskNotes,
      ],
      resolution: 'under_assessment',
      resolution_reason: candidate.promotionReason ?? 'Queued from the canonical candidate ledger for independent falsifier assessment.',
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

function appendUnique(target: string[] | undefined, values: string[]): string[] {
  return [...new Set([...(target ?? []), ...values].filter(Boolean))];
}

/** Merge a duplicate candidate into the direct finding that will be falsified. */
function mergeCandidateIntoExistingFinding(
  finding: FindingV2,
  candidate: CandidateV2,
  claim: CanonicalDiscoveryClaim,
): void {
  finding.references = appendUnique(finding.references, [
    `canonical candidate contribution ${candidate.id} (${claim.claimId})`,
    ...(candidate.auditRediscoveryMatch
      ? [`Candidate intake matched historical class: ${candidate.auditRediscoveryMatch.matchedClass}`]
      : []),
    ...(candidate.notABugRuleMatch
      ? [`Candidate intake matched typed not-a-bug rule ${candidate.notABugRuleMatch.ruleId}: ${candidate.notABugRuleMatch.killReason}`]
      : []),
  ]);
  finding.mergedFindingIds = appendUnique(finding.mergedFindingIds, [
    candidate.id,
    ...claim.mergedCandidateIds,
  ]);
  finding.sourcePerspectives = appendUnique(finding.sourcePerspectives, [
    `${candidate.hunter}_r${candidate.round}_candidate`,
  ]);
  finding.exploitScenario = appendUnique(finding.exploitScenario, [
    candidate.evidence,
    candidate.nextProbe,
  ]);
  finding.prerequisites = appendUnique(finding.prerequisites, [
    ...(candidate.blocker ? [`Candidate blocker: ${candidate.blocker}`] : []),
    ...(candidate.runtimeDependency ? [`Runtime dependency: ${candidate.runtimeDependency}`] : []),
  ]);
  if (finding.reasoning) {
    finding.reasoning.evidence_for = appendUnique(finding.reasoning.evidence_for, [
      candidate.evidence,
      candidate.nextProbe,
    ]);
    finding.reasoning.evidence_against = appendUnique(finding.reasoning.evidence_against, [
      ...(candidate.blocker ? [candidate.blocker] : []),
      ...(candidate.sourcePremiseValidation?.results
        .filter((result) => result.verdict !== 'verified')
        .map((result) => `Source premise ${result.verdict}: ${result.reason}`) ?? []),
    ]);
  }
}

// Roadmap §Phase 4: the pairwise candidate/finding dedup comparators that
// used to live here (rangesOverlap, candidateMatchesExistingFinding,
// candidatesDescribeSamePath, promotionSemanticTokens/semanticContainment)
// moved to the single shared implementation in ./canonical-claims.js.
// Falsifier preparation calls claimFingerprintsMatch/claimFingerprintForFinding directly
// with the claim's FROZEN fingerprint (never a recomputation from the
// possibly-reannotated representative).
//
// Phase 4 rework: falsifier preparation does not canonicalize. It consumes THE
// canonical claim set built once by the orchestrator (after invariant
// enrichment, with the audit's source context) — each claim already carries
// its resolved SourceEvidenceStatus, structured contributions, and real
// contributingHunters, so there is exactly one canonicalization boundary
// and convergence metadata survives intact.

export interface CandidateFalsificationPreparationResult {
  /** Canonical candidates converted into findings for falsifier assessment. */
  assessmentFindings: FindingV2[];
  /** Candidates merged into an equivalent direct finding already queued for falsification. */
  mergedIntoExistingCandidates: CandidateV2[];
  /** Mechanical non-delivery outcomes retained for report compatibility. */
  preFalsificationRejections: CandidateFalsificationPreparationRejection[];
  /**
   * Candidates whose cited file resolves to the EVIDENCE corpus under a
   * scoped policy. Visible, but cannot originate a falsifier finding —
   * evidence can strengthen or disprove a primary claim but cannot
   * originate one.
   */
  evidenceOnlyCandidates: CandidateV2[];
  /**
   * Candidates whose cited file is outside the declared scope
   * (undeclared/excluded). Visible as scope risk, never assessed as in-scope.
   */
  outOfScopeCandidates: CandidateV2[];
  /**
   * Candidates whose cited source is
   * 'missing' (never loaded, or declared-but-unloaded under a scoped
   * policy) or 'unsafe' (citation path fails containment normalization).
   * Forced to `needs-context` and kept VISIBLE — roadmap §Phase 4:
   * missing/unsafe claims become needs-context rather than disappearing.
   */
  needsContextCandidates: CandidateV2[];
}

export interface CandidateFalsificationPreparationRejection {
  candidate: CandidateV2;
  code: 'invalid-normalized-candidate';
  reason: string;
}

export function prepareCandidatesForFalsification(
  claims: CanonicalDiscoveryClaim[],
  existingFindings: FindingV2[],
  context: AuditContext,
  files: FileContent[],
): CandidateFalsificationPreparationResult {
  const assessmentFindings: FindingV2[] = [];
  const mergedIntoExistingCandidates: CandidateV2[] = [];
  const preFalsificationRejections: CandidateFalsificationPreparationRejection[] = [];
  const fileContentMap = new Map<string, string>(files.map((f) => [f.path, f.content]));
  const evidenceOnlyCandidates: CandidateV2[] = [];
  const outOfScopeCandidates: CandidateV2[] = [];
  const needsContextCandidates: CandidateV2[] = [];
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
    // Source-premise validation is evidence supplied to falsification, not a
    // pre-falsifier verdict. A hunter's missing, stale, or contradicted
    // premise must not prevent independent assessment of the underlying
    // canonical claim.
    if (candidate.provenance && candidate.sourcePremises?.length) {
      const premiseValidation = validateSourcePremises(
        candidate.sourcePremises,
        fileContentMap,
        context.deterministic?.callGraph as CallGraph | undefined,
        new Map([[candidate.provenance.path, candidate.provenance.contentHash]]),
      );
      candidate.sourcePremiseValidation = premiseValidation;
      candidate.promotionReason =
        `Queued for falsification with source-premise verdict '${premiseValidation.verdict}'.`;
    } else if (candidate.provenance) {
      candidate.promotionReason =
        'Queued for falsification without machine-checkable source premises; falsifier must resolve the claim from sealed source.';
    }

    if (!isCandidateAssessmentEligible(candidate)) {
      candidate.status = 'needs-context';
      candidate.promotionReason = 'Candidate is missing a required normalized intake field.';
      needsContextCandidates.push(candidate);
      preFalsificationRejections.push({
        candidate,
        code: 'invalid-normalized-candidate',
        reason: candidate.promotionReason,
      });
      continue;
    }

    // A true canonical duplicate shares the direct finding's falsifier call.
    // Merge its evidence into that finding instead of spending a second call.
    const matchingFinding = existingFindings.find((finding) =>
      claimFingerprintsMatch(claim.fingerprint, claimFingerprintForFinding(finding)));
    if (matchingFinding) {
      candidate.promotionReason =
        `Merged into equivalent finding '${matchingFinding.id}' already queued for falsification.`;
      mergeCandidateIntoExistingFinding(matchingFinding, candidate, claim);
      mergedIntoExistingCandidates.push(candidate);
      continue;
    }

    const hunters = new Set(claim.contributingHunters);
    const convergenceNote = hunters.size >= 2
      ? ` [CONVERGENT-HUNTER-NOISE] Convergent hunters (${[...hunters].join(', ')}) on ` +
        `${candidate.file}:${candidate.function ?? '?'}; apply tighter source-read scrutiny.`
      : '';
    const reason = `${candidate.promotionReason ?? `Queued from ${candidate.lifecycleStage ?? 'candidate'} for falsifier assessment.`}${convergenceNote}`;
    assessmentFindings.push(promoteCandidateToFinding({ ...candidate, promotionReason: reason }, context, files, claim));
  }

  if (needsContextCandidates.length > 0) {
    console.error(
      `[CANDIDATE-ROUTING] ${needsContextCandidates.length} candidate(s) have missing/unsafe cited ` +
      `sources — forced to needs-context, kept visible, NOT delivered to falsification. ` +
      `First: ${needsContextCandidates[0].file}`
    );
  }

  if (evidenceOnlyCandidates.length > 0) {
    console.error(
      `[CANDIDATE-ROUTING] ${evidenceOnlyCandidates.length} candidate(s) cite supporting-evidence files ` +
      `under the declared scope — visible but NOT assessable as an originating ` +
      `reportable primary finding. First: ${evidenceOnlyCandidates[0].file}`
    );
  }

  if (outOfScopeCandidates.length > 0) {
    console.error(
      `[CANDIDATE-ROUTING] ${outOfScopeCandidates.length} candidate(s) cite files outside the declared ` +
      `audit scope (undeclared/excluded) — visible as scope risk, NOT assessed. ` +
      `First: ${outOfScopeCandidates[0].file}`
    );
  }

  const accountedClaims = assessmentFindings.length +
    mergedIntoExistingCandidates.length +
    evidenceOnlyCandidates.length +
    outOfScopeCandidates.length +
    needsContextCandidates.length;
  if (accountedClaims !== claims.length) {
    throw new Error(
      `Candidate falsification routing invariant failed: ${accountedClaims}/${claims.length} canonical claims received a terminal routing disposition`,
    );
  }

  return {
    assessmentFindings,
    mergedIntoExistingCandidates,
    preFalsificationRejections,
    evidenceOnlyCandidates,
    outOfScopeCandidates,
    needsContextCandidates,
  };
}
