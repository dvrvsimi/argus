import type { CandidateV2 } from '../agents/coordinator.js';
import type { FindingV2 } from '../types/index.js';
import {
  canonicalizeDiscoveryClaims,
  type CanonicalDiscoveryClaim,
} from './canonical-claims.js';

// The family classifier moved to ./canonical-claims.js (single source of
// truth, roadmap §Phase 4); re-exported here for existing consumers.
export { discoveryFamilyFromText } from './canonical-claims.js';
import { discoveryFamilyFromText } from './canonical-claims.js';

export interface DiscoveryRecallEntry {
  id: string;
  kind: 'candidate' | 'finding';
  family: string;
  file: string;
  function?: string;
  status?: string;
  severity?: string;
  lifecycleStage?: string;
  invariantTargetId?: string;
  reason: string;
}

/**
 * Roadmap §Phase 4 (rework): explicit emitted-artifact vs canonical-claim
 * family maps over COMPARABLE populations (review finding 17):
 *   - candidateArtifactFamilies  — raw emitted CANDIDATE artifacts in the
 *     concrete-path recall lane (pre-collapse);
 *   - findingArtifactFamilies    — emitted FINDING artifacts;
 *   - canonicalCandidateFamilies — canonical candidate claims (post-collapse).
 * The legacy mixed `artifactFamilies` (concrete candidates + findings) is
 * kept as a backward-compatible alias, as is `uniqueClaimFamilies`.
 */
export interface DiscoveryRecallSummaryV2 {
  candidateArtifactFamilies: Record<string, number>;
  findingArtifactFamilies: Record<string, number>;
  canonicalCandidateFamilies: Record<string, number>;
  /**
   * Raw emitted candidate artifacts minus canonical claims (review finding
   * 16). Computed against options.rawCandidates when supplied; falls back to
   * the `candidates` argument otherwise.
   */
  duplicatesCollapsed: number;
  unresolvedSourceCandidates: number;
  /**
   * Report-row counts, NOT recall populations (review finding 18):
   * totalEntries = recall-lane rows before the display cap;
   * displayedEntries = rows actually rendered (cap 50).
   */
  totalEntries: number;
  displayedEntries: number;
  /**
   * @deprecated Legacy mixed map (concrete candidates + findings) — use the
   * split maps. Note: since the Phase-4 rework the candidate side counts RAW
   * emitted artifacts (pre-collapse) whenever options.rawCandidates is
   * supplied, so this alias is NOT comparable with pre-rework reports.
   */
  artifactFamilies: Record<string, number>;
  /** @deprecated Alias of canonicalCandidateFamilies. */
  uniqueClaimFamilies: Record<string, number>;
}

export interface DiscoveryRecallSummary {
  concreteCandidates: number;
  harnessReadyCandidates: number;
  nonReportableConcreteCandidates: number;
  recoveredFindingCount: number;
  families: Record<string, number>;
  entries: DiscoveryRecallEntry[];
  /** Emitted-artifact vs canonical-claim split (roadmap §Phase 4). */
  v2: DiscoveryRecallSummaryV2;
}

function textOf(candidate: CandidateV2): string {
  return [
    candidate.type,
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause,
    candidate.invariant,
    candidate.nextProbe,
    candidate.blocker,
    candidate.severityRationale,
  ].filter(Boolean).join(' ').toLowerCase();
}

function hasConcretePath(candidate: CandidateV2): boolean {
  const text = textOf(candidate);
  return Boolean(candidate.file) &&
    Boolean(candidate.function || candidate.lines) &&
    candidate.nextProbe.trim().length >= 20 &&
    /(test|poc|fuzz|invariant|forge|foundry|hardhat|simulate|assert|reproduce|expectrevert)/i.test(candidate.nextProbe) &&
    /(line\s+\d+|require|transfer|withdraw|redeem|mint|burn|muldiv|division|denominator|preview|maxwithdraw|maxredeem|signer|owner|authority|call)/i.test(text);
}

function isNonReportableConcrete(candidate: CandidateV2): boolean {
  return hasConcretePath(candidate) &&
    (candidate.status === 'likely-low' ||
      candidate.status === 'likely-qa' ||
      candidate.status === 'scope-risk' ||
      candidate.severityGuess === 'low' ||
      candidate.severityGuess === 'info');
}

export interface DiscoveryRecallOptions {
  /**
   * Roadmap §Phase 4 (rework): the RAW emitted candidate artifacts (before
   * canonical collapse). When supplied, candidateArtifactFamilies and
   * duplicatesCollapsed are computed against this population — the metrics
   * then measure the true emitted→canonical collapse instead of counting
   * against an already-deduplicated input.
   */
  rawCandidates?: CandidateV2[];
}

export function summarizeDiscoveryRecall(
  candidates: CandidateV2[],
  findings: FindingV2[] = [],
  /**
   * Roadmap §Phase 4: the canonical claim set computed upstream (with the
   * audit's source context). When omitted, candidates are canonicalized
   * here without a source context — duplicatesCollapsed/claim families stay
   * accurate, but unresolvedSourceCandidates is 0 because no policy/content
   * resolution ran.
   */
  canonicalClaims?: CanonicalDiscoveryClaim[],
  options?: DiscoveryRecallOptions,
): DiscoveryRecallSummary {
  const entries: DiscoveryRecallEntry[] = [];
  let concreteCandidates = 0;
  let harnessReadyCandidates = 0;
  let nonReportableConcreteCandidates = 0;

  // Raw emitted candidate artifacts drive the artifact-level family map;
  // without an explicit raw set, fall back to the candidates argument.
  const artifactCandidates = options?.rawCandidates ?? candidates;
  const candidateArtifactFamilies: Record<string, number> = {};
  for (const candidate of artifactCandidates) {
    if (!hasConcretePath(candidate)) continue;
    const family = discoveryFamilyFromText(textOf(candidate));
    candidateArtifactFamilies[family] = (candidateArtifactFamilies[family] ?? 0) + 1;
  }

  // The concrete-path lane itself (counts + entries) keeps reading the
  // pipeline's current candidate set — the canonical representatives when
  // the orchestrator supplies them — so duplicate emissions don't inflate
  // the lane.
  for (const candidate of candidates) {
    if (!hasConcretePath(candidate)) continue;
    concreteCandidates++;
    if (candidate.lifecycleStage === 'harness-ready' || candidate.lifecycleStage === 'reproduced') harnessReadyCandidates++;
    if (isNonReportableConcrete(candidate)) nonReportableConcreteCandidates++;
    if (isNonReportableConcrete(candidate)) {
      entries.push({
        id: candidate.id,
        kind: 'candidate',
        family: discoveryFamilyFromText(textOf(candidate)),
        file: candidate.file,
        function: candidate.function,
        status: candidate.status,
        severity: candidate.severityGuess,
        lifecycleStage: candidate.lifecycleStage,
        invariantTargetId: candidate.invariantTargetId,
        reason: 'Concrete discovery retained outside reportable-finding lane because severity/status is non-reportable.',
      });
    }
  }

  const findingArtifactFamilies: Record<string, number> = {};
  for (const finding of findings) {
    const family = discoveryFamilyFromText([
      finding.type,
      finding.description,
      finding.brokenAssumption,
      finding.exploitScenario?.join(' '),
      finding.recommendation,
    ].filter(Boolean).join(' '));
    findingArtifactFamilies[family] = (findingArtifactFamilies[family] ?? 0) + 1;
    if (family === 'other') continue;
    entries.push({
      id: finding.id,
      kind: 'finding',
      family,
      file: finding.file,
      function: finding.function,
      status: finding.falsification?.status,
      severity: finding.severity,
      lifecycleStage: finding.validated ? 'confirmed' : undefined,
      invariantTargetId: finding.invariantTargetId,
      reason: 'Raw finding preserved in discovery lane for family-level recall accounting.',
    });
  }

  // Legacy mixed map (concrete candidates + findings) — backward-compatible
  // alias; the split maps above are the comparable populations.
  const families: Record<string, number> = {};
  for (const [family, count] of Object.entries(candidateArtifactFamilies)) {
    families[family] = (families[family] ?? 0) + count;
  }
  for (const [family, count] of Object.entries(findingArtifactFamilies)) {
    families[family] = (families[family] ?? 0) + count;
  }

  const displayed = entries.slice(0, 50);

  // Roadmap §Phase 4: canonical-claim split. canonicalCandidateFamilies
  // counts each canonical claim once under its fingerprint family.
  const claims = canonicalClaims ?? canonicalizeDiscoveryClaims(candidates);
  const canonicalCandidateFamilies: Record<string, number> = {};
  let unresolvedSourceCandidates = 0;
  for (const claim of claims) {
    const family = claim.fingerprint.family;
    canonicalCandidateFamilies[family] = (canonicalCandidateFamilies[family] ?? 0) + 1;
    for (const record of claim.sourceEvidence.records) {
      if (record.status === 'missing' || record.status === 'unsafe') unresolvedSourceCandidates++;
    }
  }

  return {
    concreteCandidates,
    harnessReadyCandidates,
    nonReportableConcreteCandidates,
    recoveredFindingCount: entries.filter((entry) => entry.kind === 'finding').length,
    families,
    entries: displayed,
    v2: {
      candidateArtifactFamilies,
      findingArtifactFamilies,
      canonicalCandidateFamilies,
      duplicatesCollapsed: artifactCandidates.length - claims.length,
      unresolvedSourceCandidates,
      totalEntries: entries.length,
      displayedEntries: displayed.length,
      artifactFamilies: families,
      uniqueClaimFamilies: canonicalCandidateFamilies,
    },
  };
}
