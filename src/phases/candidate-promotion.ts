import type { CandidateV2 } from '../agents/coordinator.js';
import type { CallGraph } from '../context/deterministic.js';
import type { AuditContext, FileContent, FindingV2 } from '../types/index.js';
import { validateSourcePremises } from '../verify/source-premises.js';
import { sourceSnippetMatchKind, locateSnippetSpan } from '../verify/source-snippet.js';
import {
  claimFingerprintsMatch,
  claimFingerprintForFinding,
  normalizeClaimPath,
  type CanonicalDiscoveryClaim,
} from './canonical-claims.js';

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '') || 'candidate';
}

interface CandidateSnippetBinding {
  snippet: string;
  lines: [number, number];
}

function extractCandidateSnippet(
  candidate: CandidateV2,
  content: string,
  preferredLines: [number, number] | undefined = candidate.lines,
): CandidateSnippetBinding {
  const sourceLines = content.split('\n');
  const lineCount = Math.max(1, sourceLines.length);
  const requested = preferredLines ?? [1, Math.min(lineCount, 12)];
  let from = Math.min(lineCount, Math.max(1, Math.floor(requested[0])));
  let to = Math.min(lineCount, Math.max(from, Math.floor(requested[1])));
  let snippet = sourceLines.slice(from - 1, to).join('\n').trim();

  // A locator may point at a blank or punctuation-only line. Expand only as
  // far as needed to satisfy the evidence gate, and bind the finding to the
  // actual expanded range. Never return a slice whose recorded range names
  // different sealed bytes.
  while (snippet.length < 8 && (from > 1 || to < lineCount)) {
    if (from > 1) from--;
    if (to < lineCount) to++;
    snippet = sourceLines.slice(from - 1, to).join('\n').trim();
  }

  return { snippet, lines: [from, to] };
}

function candidateBrokenAssumption(candidate: CandidateV2): string {
  for (const value of [candidate.rootCause, candidate.invariant, candidate.hypothesis]) {
    const normalized = value?.trim();
    if (normalized && normalized.length >= 10) return normalized;
  }
  return `Candidate premise: ${candidate.hypothesis.trim()}`;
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
  /** Sealed content of the cited file, resolved at intake (never hunter text). */
  content: string,
  /** The canonical claim being promoted — carries claimId (evidence binding)
   * and the claim-level policy reduction (runtime-blocker union). */
  claim: CanonicalDiscoveryClaim,
  preferredLines?: [number, number],
): FindingV2 {
  const binding = extractCandidateSnippet(candidate, content, preferredLines);
  const [line, endLine] = binding.lines;
  const severity = (candidate.severityGuess ?? 'medium') as FindingV2['severity'];
  const type = candidate.type as FindingV2['type'];
  // Bind the assessment id to canonical claim identity. Candidate ids are
  // model-authored and slug/truncation alone can collide across long ids;
  // claimId supplies a stable hash suffix for provider call names and ledger
  // bindings without changing the human-facing originalFindingId.
  const claimSuffix = claim.claimId.replace(/^claim-/, '').slice(0, 16);
  const id = `candidate-${slugify(candidate.id).slice(0, 56)}${claimSuffix ? `-${claimSuffix}` : ''}`;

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
    codeSnippet: binding.snippet,
    description: candidate.hypothesis,
    brokenAssumption: candidateBrokenAssumption(candidate),
    exploitScenario: [],
    prerequisites: [],
    recommendation: `Resolve the candidate root cause and add a regression test that falsifies this path: ${candidate.falsificationCondition ?? candidate.nextProbe}`,
    references: [
      `falsifier assessment generated from candidate ${candidate.id}`,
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
      evidence_for: [],
      evidence_against: [],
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
    claimId: claim.claimId,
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
  applyCanonicalClaimAssessment(finding, candidate, claim);
  return finding;
}

function appendUnique(target: string[] | undefined, values: string[]): string[] {
  return [...new Set([...(target ?? []), ...values].filter(Boolean))];
}

/** Re-evaluate raw contributor premises at delivery, never reuse cached verdicts. */
function validateClaimSourcePremises(
  claim: CanonicalDiscoveryClaim,
  primaryContents: ReadonlyMap<string, string>,
  evidenceContents: ReadonlyMap<string, string>,
  callGraph: CallGraph | undefined,
): void {
  for (const contribution of claim.contributions) {
    const contents = new Map<string, string>();
    const expectedHashes = new Map<string, string>();
    for (const identity of contribution.sourcePremiseEvidence ?? []) {
      const status = identity.sourceEvidence.status;
      if (!identity.contentHash || !['loaded', 'resolved-primary', 'resolved-evidence'].includes(status)) continue;
      const corpus = status === 'resolved-evidence' ? evidenceContents : primaryContents;
      const content = corpus.get(identity.file) ?? corpus.get(normalizeClaimPath(identity.file));
      if (content !== undefined) contents.set(identity.file, content);
      expectedHashes.set(identity.file, identity.contentHash);
    }
    contribution.sourcePremiseValidation = contribution.sourcePremises?.length
      ? validateSourcePremises(contribution.sourcePremises, contents, callGraph, expectedHashes)
      : undefined;
    if (contribution.candidateId === claim.candidate.id) {
      claim.candidate.sourcePremiseValidation = contribution.sourcePremiseValidation;
    }
  }
}

/** One projection for both delivery routes; contributor statements remain hypotheses. */
function projectClaimAssessment(claim: CanonicalDiscoveryClaim) {
  const evidenceFor: string[] = [];
  const evidenceAgainst: string[] = [];
  const prerequisites: string[] = [];
  const references: string[] = [];
  for (const contribution of claim.contributions) {
    evidenceFor.push(contribution.evidence, contribution.nextProbe);
    prerequisites.push(
      ...(contribution.actor ? [`Actor: ${contribution.actor}`] : []),
      ...(contribution.controlledVariables?.length
        ? [`Controlled variables: ${contribution.controlledVariables.join(', ')}`] : []),
      ...(contribution.runtimeDependency ? [`Runtime dependency: ${contribution.runtimeDependency}`] : []),
      ...(contribution.blocker ? [`Candidate blocker: ${contribution.blocker}`] : []),
    );
    const premiseValidation = contribution.sourcePremiseValidation;
    const premiseNotes = premiseValidation?.results.map((result) =>
      `Source premise ${result.verdict}: ${result.reason}`) ?? [];
    const policyNotes = [
      ...(contribution.auditRediscoveryMatch
        ? [`Contributor ${contribution.candidateId} matched historical class: ${contribution.auditRediscoveryMatch.matchedClass}`] : []),
      ...(contribution.notABugRuleMatch
        ? [`Contributor ${contribution.candidateId} matched typed not-a-bug rule ${contribution.notABugRuleMatch.ruleId}: ${contribution.notABugRuleMatch.killReason}`] : []),
    ];
    evidenceAgainst.push(
      ...(contribution.blocker ? [contribution.blocker] : []),
      ...premiseNotes.filter((note) => !note.startsWith('Source premise verified:')),
      ...policyNotes,
    );
    references.push(
      `canonical candidate contribution ${contribution.candidateId} (${claim.claimId})`,
      // Keep attribution and source status together rather than presenting a
      // losing contributor's statement as executable or primary evidence.
      `Canonical contributor assessment context: ${JSON.stringify({
        ...contribution,
        sourcePremiseValidation: premiseValidation,
      })}`,
      ...premiseNotes, ...policyNotes,
    );
  }
  prerequisites.push(...claim.policy.runtimeDependencies.map((dependency) => `Runtime dependency: ${dependency}`));
  return {
    evidenceFor: appendUnique([], evidenceFor),
    evidenceAgainst: appendUnique([], evidenceAgainst),
    prerequisites: appendUnique([], prerequisites),
    references: appendUnique([], references),
    mergedFindingIds: appendUnique([], claim.contributions.map((item) => item.candidateId)),
    sourcePerspectives: appendUnique([], claim.contributions.map((item) => `${item.hunter}_r${item.round}_candidate`)),
  };
}

/** Apply the same canonical evidence to a new assessment or a direct duplicate. */
function applyCanonicalClaimAssessment(
  finding: FindingV2,
  candidate: CandidateV2,
  claim: CanonicalDiscoveryClaim,
): void {
  const projection = projectClaimAssessment(claim);
  finding.claimId = claim.claimId;
  finding.references = appendUnique(finding.references, projection.references);
  finding.mergedFindingIds = appendUnique(finding.mergedFindingIds, projection.mergedFindingIds);
  finding.sourcePerspectives = appendUnique(finding.sourcePerspectives, projection.sourcePerspectives);
  finding.exploitScenario = appendUnique(finding.exploitScenario, projection.evidenceFor);
  finding.prerequisites = appendUnique(finding.prerequisites, projection.prerequisites);
  finding.reasoning ??= {
    hypothesis: { source: 'hunter_discovery', trigger: candidate.evidence, initial_confidence: 'medium' },
    evidence_for: [], evidence_against: [], resolution: 'under_assessment',
    resolution_reason: 'Queued for independent falsifier assessment with canonical candidate contributions.',
  };
  finding.reasoning.evidence_for = appendUnique(finding.reasoning.evidence_for, projection.evidenceFor);
  finding.reasoning.evidence_against = appendUnique(finding.reasoning.evidence_against, projection.evidenceAgainst);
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
  evidenceFiles: readonly FileContent[] = context.evidenceFiles ?? [],
): CandidateFalsificationPreparationResult {
  const assessmentFindings: FindingV2[] = [];
  const mergedIntoExistingCandidates: CandidateV2[] = [];
  const preFalsificationRejections: CandidateFalsificationPreparationRejection[] = [];
  const fileContentMap = new Map<string, string>(files.map((f) => [f.path, f.content]));
  const evidenceContentMap = new Map<string, string>(evidenceFiles.map((f) => [f.path, f.content]));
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
    // Intake snippet binding (evidence integrity): the claim resolved to a
    // loaded/primary source, so sealed bytes MUST be bound here. A citation
    // whose bytes are unavailable at this point is an integrity failure — it
    // must never reach the falsifier with hunter-authored text standing in as
    // a code snippet.
    const content = fileContentMap.get(candidate.file) ?? fileContentMap.get(normalizeClaimPath(candidate.file));
    if (content === undefined) {
      candidate.status = 'needs-context';
      candidate.promotionReason =
        'Cited source resolved as available but sealed content is not bound at intake — integrity failure, not promoted.';
      needsContextCandidates.push(candidate);
      continue;
    }
    // When the hunter's evidence IS a verbatim (or ordered-abbreviated) quote
    // of the sealed source but the cited line range is wrong, relocate the
    // range at intake instead of letting the falsifier gate discover it after
    // an assessment slot is spent. Prose evidence simply does not match and
    // leaves the cited range untouched.
    let assessmentLines = candidate.lines;
    const quoted = candidate.evidence.trim();
    if (quoted.length >= 8 && sourceSnippetMatchKind(content, quoted) !== 'mismatch') {
      const span = locateSnippetSpan(content, quoted);
      if (span && (!candidate.lines || candidate.lines[0] !== span[0] || candidate.lines[1] !== span[1])) {
        assessmentLines = span;
        candidate.promotionReason = [
          candidate.promotionReason,
          'Cited line range corrected to the sealed span of the quoted evidence.',
        ].filter(Boolean).join(' ');
      }
    }

    // Source-premise validation is evidence supplied to falsification, not a
    // pre-falsifier verdict. A hunter's missing, stale, or contradicted
    // premise must not prevent independent assessment of the underlying
    // canonical claim.
    validateClaimSourcePremises(claim, fileContentMap, evidenceContentMap, context.deterministic?.callGraph as CallGraph | undefined);
    if (candidate.sourcePremiseValidation) {
      candidate.promotionReason =
        `Queued for falsification with source-premise verdict '${candidate.sourcePremiseValidation.verdict}'.`;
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
      (!finding.claimId || finding.claimId === claim.claimId) &&
      claimFingerprintsMatch(claim.fingerprint, claimFingerprintForFinding(finding)));
    if (matchingFinding) {
      candidate.promotionReason =
        `Merged into equivalent finding '${matchingFinding.id}' already queued for falsification.`;
      applyCanonicalClaimAssessment(matchingFinding, candidate, claim);
      mergedIntoExistingCandidates.push(candidate);
      continue;
    }

    const hunters = new Set(claim.contributingHunters);
    const convergenceNote = hunters.size >= 2
      ? ` [CONVERGENT-HUNTER-NOISE] Convergent hunters (${[...hunters].join(', ')}) on ` +
        `${candidate.file}:${candidate.function ?? '?'}; apply tighter source-read scrutiny.`
      : '';
    const reason = `${candidate.promotionReason ?? `Queued from ${candidate.lifecycleStage ?? 'candidate'} for falsifier assessment.`}${convergenceNote}`;
    assessmentFindings.push(promoteCandidateToFinding(
      { ...candidate, promotionReason: reason },
      context,
      content,
      claim,
      assessmentLines,
    ));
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
