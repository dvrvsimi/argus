import type { CandidateV2 } from '../agents/coordinator.js';
import type { FindingV2 } from '../types/index.js';
import {
  canonicalizeDiscoveryClaims,
  claimFingerprintForCandidate,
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
 * Roadmap §Phase 4: split emitted-artifact vs canonical-claim metrics.
 * `artifactFamilies` counts every emitted artifact (current behavior);
 * `uniqueClaimFamilies` counts canonical claims after duplicate collapse.
 */
export interface DiscoveryRecallSummaryV2 {
  artifactFamilies: Record<string, number>;
  uniqueClaimFamilies: Record<string, number>;
  duplicatesCollapsed: number;
  unresolvedSourceCandidates: number;
  totalEntries: number;
  displayedEntries: number;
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

export function summarizeDiscoveryRecall(
  candidates: CandidateV2[],
  findings: FindingV2[] = [],
  /**
   * Roadmap §Phase 4: the canonical claim set computed upstream (with the
   * audit's source context). When omitted, candidates are canonicalized
   * here without a source context — duplicatesCollapsed/uniqueClaimFamilies
   * stay accurate, but unresolvedSourceCandidates is 0 because no
   * policy/content resolution ran.
   */
  canonicalClaims?: CanonicalDiscoveryClaim[],
): DiscoveryRecallSummary {
  const entries: DiscoveryRecallEntry[] = [];
  const families: Record<string, number> = {};
  let concreteCandidates = 0;
  let harnessReadyCandidates = 0;
  let nonReportableConcreteCandidates = 0;

  for (const candidate of candidates) {
    if (!hasConcretePath(candidate)) continue;
    concreteCandidates++;
    if (candidate.lifecycleStage === 'harness-ready' || candidate.lifecycleStage === 'reproduced') harnessReadyCandidates++;
    if (isNonReportableConcrete(candidate)) nonReportableConcreteCandidates++;
    const family = discoveryFamilyFromText(textOf(candidate));
    families[family] = (families[family] ?? 0) + 1;
    if (isNonReportableConcrete(candidate)) {
      entries.push({
        id: candidate.id,
        kind: 'candidate',
        family,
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

  for (const finding of findings) {
    const family = discoveryFamilyFromText([
      finding.type,
      finding.description,
      finding.brokenAssumption,
      finding.exploitScenario?.join(' '),
      finding.recommendation,
    ].filter(Boolean).join(' '));
    families[family] = (families[family] ?? 0) + 1;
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

  const displayed = entries.slice(0, 50);

  // Roadmap §Phase 4: canonical-claim split. artifactFamilies = the
  // artifact-level family counts above; uniqueClaimFamilies counts each
  // canonical claim once under its fingerprint family.
  const claims = canonicalClaims ?? canonicalizeDiscoveryClaims(candidates);
  const uniqueClaimFamilies: Record<string, number> = {};
  let unresolvedSourceCandidates = 0;
  for (const claim of claims) {
    const family = claimFingerprintForCandidate(claim.candidate).family;
    uniqueClaimFamilies[family] = (uniqueClaimFamilies[family] ?? 0) + 1;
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
      artifactFamilies: families,
      uniqueClaimFamilies,
      duplicatesCollapsed: candidates.length - claims.length,
      unresolvedSourceCandidates,
      totalEntries: entries.length,
      displayedEntries: displayed.length,
    },
  };
}
