import type { CandidateV2 } from '../agents/coordinator.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { resolveCandidateProvenance } from '../context/source-provenance.js';
import type { AuditContext, FileContent, FindingV2 } from '../types/index.js';
import { detectSourceNotLoadedSelfAck, runSourceReadGate } from '../verify/source-read-gate.js';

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
  if (candidate.auditRediscoveryMatch || candidate.notABugRuleMatch) return false;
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
): FindingV2 {
  const snippet = extractCandidateSnippet(candidate, files);
  const line = candidate.lines?.[0] ?? 1;
  const endLine = candidate.lines?.[1] ?? line;
  const severity = (candidate.severityGuess ?? 'medium') as FindingV2['severity'];
  const type = candidate.type as FindingV2['type'];
  const id = `candidate-${slugify(candidate.id).slice(0, 72)}`;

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
      candidate.runtimeDependency ? `Runtime dependency: ${candidate.runtimeDependency}` : '',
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
    // Roadmap §1.3: provenance resolved at the promotion gate propagates
    // onto the finding so reportability can always be traced back to the
    // scoped corpus role + content hash of the cited file.
    ...(candidate.provenance ? { provenance: candidate.provenance } : {}),
  };

  finding.rootCauseKey = `${type}::${candidate.file}::${candidate.function ?? ''}::${slugify(candidate.rootCause ?? candidate.invariantTarget ?? candidate.hypothesis).slice(0, 96)}`;
  return finding;
}

function candidatePromotionPathKey(candidate: CandidateV2): string {
  const base = [
    candidate.invariantTargetId ?? candidate.type,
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

function promotionBaseKey(value: {
  type: string;
  file: string;
  function?: string;
}): string {
  return [
    value.type,
    value.file,
    value.function ?? '',
  ].join('::');
}

function rangesOverlap(left: [number, number], right: [number, number]): boolean {
  return left[0] <= right[1] && right[0] <= left[1];
}

const PROMOTION_SEMANTIC_STOPWORDS = new Set([
  'this', 'that', 'with', 'from', 'into', 'when', 'where', 'which', 'while',
  'attacker', 'candidate', 'finding', 'issue', 'vulnerability', 'contract',
  'function', 'allows', 'allow', 'could', 'would', 'should', 'because',
]);

function promotionSemanticTokens(parts: Array<string | undefined>): Set<string> {
  const tokens = parts
    .filter((part): part is string => Boolean(part))
    .join(' ')
    .toLowerCase()
    .split(/[^a-z0-9_]+/g)
    .filter((token) => token.length >= 4 && !PROMOTION_SEMANTIC_STOPWORDS.has(token));
  return new Set(tokens);
}

function semanticContainment(left: Set<string>, right: Set<string>): number {
  if (left.size === 0 || right.size === 0) return 0;
  let shared = 0;
  for (const token of left) {
    if (right.has(token)) shared++;
  }
  return shared / Math.min(left.size, right.size);
}

function candidateMatchesExistingFinding(candidate: CandidateV2, finding: FindingV2): boolean {
  if (promotionBaseKey(candidate) !== promotionBaseKey(finding)) return false;

  if (candidate.lines) return rangesOverlap(candidate.lines, finding.lines);

  const candidateTokens = promotionSemanticTokens([
    candidate.rootCause,
    candidate.invariant,
    candidate.invariantTarget,
    candidate.hypothesis,
    candidate.evidence,
  ]);
  const findingTokens = promotionSemanticTokens([
    finding.rootCauseKey,
    finding.brokenAssumption,
    finding.description,
    finding.codeSnippet,
    finding.invariantTarget,
  ]);

  // Exact ranges are unavailable or differ slightly across hunters. Within
  // the same invariant/type + file + function, strong semantic containment
  // is sufficient to identify the same claim while allowing distinct sinks
  // with materially different mechanisms to remain separate.
  return semanticContainment(candidateTokens, findingTokens) >= 0.6;
}

function candidatesDescribeSamePath(left: CandidateV2, right: CandidateV2): boolean {
  if (promotionBaseKey(left) !== promotionBaseKey(right)) return false;
  if (left.lines && right.lines) return rangesOverlap(left.lines, right.lines);
  return semanticContainment(
    promotionSemanticTokens([left.rootCause, left.invariant, left.invariantTarget, left.hypothesis, left.evidence]),
    promotionSemanticTokens([right.rootCause, right.invariant, right.invariantTarget, right.hypothesis, right.evidence]),
  ) >= 0.6;
}

export interface CandidatePromotionScopeContext {
  /**
   * Repository access policy for this audit. The primary-only promotion
   * gate (roadmap §1.3) applies only when `policy.scoped` is true;
   * whole-repo audits keep the legacy loaded-set behavior.
   */
  policy?: RepositoryAccessPolicy | null;
  /** Orchestrator-loaded evidence corpus (path → content), used to hash evidence-cited provenance. */
  evidenceContents?: ReadonlyMap<string, string>;
}

export interface CandidatePromotionResult {
  promoted: FindingV2[];
  /**
   * Promotable candidates whose cited file resolves to the EVIDENCE corpus
   * under a scoped policy. Visible, never promotable — evidence can
   * strengthen or disprove a primary claim but cannot originate one.
   */
  evidenceOnlyCandidates: CandidateV2[];
  /**
   * Promotable candidates whose cited file is outside the declared scope
   * (undeclared/excluded), or primary-declared but never loaded. Visible
   * as scope risk, never promotable.
   */
  outOfScopeCandidates: CandidateV2[];
}

export function promoteHighEvidenceCandidates(
  candidates: CandidateV2[],
  existingFindings: FindingV2[],
  context: AuditContext,
  files: FileContent[],
  scopeContext?: CandidatePromotionScopeContext,
): CandidatePromotionResult {
  const existingKeys = new Set(existingFindings.map(findingPromotionPathKey));
  const bestByInvariantPath = new Map<string, CandidateV2>();
  const huntersByKey = new Map<string, Set<string>>();
  const severityRank: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
  const lifecycleRank: Record<string, number> = {
    reportable: 7,
    confirmed: 6,
    reproduced: 5,
    'harness-ready': 4,
    'needs-harness': 3,
    'needs-context': 2,
    candidate: 1,
    falsified: 0,
  };

  const candidateScore = (candidate: CandidateV2): number =>
    (severityRank[candidate.severityGuess ?? ''] ?? 0) * 10 +
    (lifecycleRank[candidate.lifecycleStage ?? 'candidate'] ?? 0) +
    (candidate.invariantScore ?? 0);

  // PRE-PROMOTION SOURCE-READ SELF-ACK GATE (deterministic, zero LLM cost).
  // If the candidate text admits the source wasn't loaded/read, drop it
  // before it enters the bestByInvariantPath map. The falsifier source-read
  // gate would catch this later, but only after expensive promotion +
  // deployment-status checks. Catching it here also keeps the candidate
  // ledger honest — self-admitted dead leads no longer inflate the count.
  const droppedBySelfAck: Array<{ candidate: CandidateV2; quote: string }> = [];
  const fileContentMap = new Map<string, string>(files.map((f) => [f.path, f.content]));
  const droppedByMissingFile: CandidateV2[] = [];
  // PRIMARY-ONLY PROMOTION GATE (roadmap §1.3, release-blocking invariant:
  // "excluded/evidence-only files can never become reportable primary
  // findings"). Active only under a scoped policy; whole-repo audits keep
  // the legacy behavior below (drop when the cited file wasn't loaded).
  const scopedPolicy = scopeContext?.policy?.scoped ? scopeContext.policy : null;
  const evidenceContents = scopeContext?.evidenceContents ?? new Map<string, string>();
  const evidenceOnlyCandidates: CandidateV2[] = [];
  const outOfScopeCandidates: CandidateV2[] = [];
  for (const candidate of candidates) {
    if (!isPromotableCandidate(candidate)) continue;
    if (scopedPolicy) {
      const resolution = resolveCandidateProvenance(
        candidate.file,
        scopedPolicy,
        fileContentMap,
        evidenceContents,
      );
      if (resolution.provenance) candidate.provenance = resolution.provenance;
      if (resolution.corpusRole === 'evidence') {
        candidate.promotionReason =
          'Cited file is supporting-evidence under the declared scope — evidence cannot originate a reportable primary finding.';
        evidenceOnlyCandidates.push(candidate);
        continue;
      }
      if (resolution.corpusRole !== 'primary' || !resolution.provenance) {
        candidate.promotionReason = resolution.corpusRole === 'primary'
          ? 'Cited file is primary under the declared scope but its bytes were never loaded — provenance unavailable, not promoted.'
          : 'Cited file is outside the declared audit scope (undeclared/excluded) — visible as scope risk, not promoted.';
        outOfScopeCandidates.push(candidate);
        continue;
      }
    } else if (!fileContentMap.has(candidate.file)) {
      droppedByMissingFile.push(candidate);
      continue;
    }
    const selfAckQuote = detectSourceNotLoadedSelfAck(candidateClaimText(candidate));
    if (selfAckQuote) {
      droppedBySelfAck.push({ candidate, quote: selfAckQuote });
      continue;
    }
    const exactKey = candidatePromotionPathKey(candidate);
    if (
      existingKeys.has(exactKey) ||
      existingFindings.some((finding) => candidateMatchesExistingFinding(candidate, finding))
    ) continue;
    const semanticMatch = [...bestByInvariantPath.entries()]
      .find(([, existing]) => candidatesDescribeSamePath(candidate, existing));
    const key = semanticMatch?.[0] ?? exactKey;
    const hunters = huntersByKey.get(key) ?? new Set<string>();
    hunters.add(candidate.hunter);
    huntersByKey.set(key, hunters);
    const current = bestByInvariantPath.get(key);
    if (!current || candidateScore(candidate) > candidateScore(current)) {
      bestByInvariantPath.set(key, candidate);
    }
  }

  if (droppedBySelfAck.length > 0) {
    console.error(
      `[PROMOTE] Dropped ${droppedBySelfAck.length} candidate(s) pre-promotion ` +
      `via source-read self-ack gate (claim text admitted source not loaded). ` +
      `First match: "${droppedBySelfAck[0].quote.slice(0, 160)}"`
    );
  }

  if (droppedByMissingFile.length > 0) {
    console.error(
      `[PROMOTE] Dropped ${droppedByMissingFile.length} candidate(s) pre-promotion ` +
      `because the cited file was not loaded/present in scope. First missing file: ` +
      `${droppedByMissingFile[0].file}`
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
      `audit scope (or primary files never loaded) — visible as scope risk, NOT promotable. ` +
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
  for (const [key, hunters] of huntersByKey) {
    if (hunters.size >= 2 && bestByInvariantPath.has(key)) {
      const winner = bestByInvariantPath.get(key)!;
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

  for (const candidate of bestByInvariantPath.values()) {
    const key = candidatePromotionPathKey(candidate);
    const convergenceNote = convergencePromotionReasons.get(key);
    const reason = `Promoted from ${candidate.lifecycleStage ?? 'candidate'} because it maps to invariant target ${candidate.invariantTargetId ?? 'n/a'} with score ${candidate.invariantScore ?? 0}.` +
      (convergenceNote ? ` [CONVERGENT-HUNTER-NOISE] ${convergenceNote}` : '');
    const finding = promoteCandidateToFinding({
      ...candidate,
      promotionReason: reason,
    }, context, files);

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
      droppedByFileBoundGate.push({
        candidate,
        blocker: sourceReadFailure.reportabilityBlocker ?? 'source-read deterministic refutation',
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

  return { promoted, evidenceOnlyCandidates, outOfScopeCandidates };
}
