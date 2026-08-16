import type { CandidateV2 } from '../agents/coordinator.js';
import type { FindingV2 } from '../types/index.js';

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

export interface DiscoveryRecallSummary {
  concreteCandidates: number;
  harnessReadyCandidates: number;
  nonReportableConcreteCandidates: number;
  recoveredFindingCount: number;
  families: Record<string, number>;
  entries: DiscoveryRecallEntry[];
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

export function discoveryFamilyFromText(text: string): string {
  if (
    /(zero|0|empty).{0,40}(denominator|divisor)|denominator.{0,40}(zero|0)|divide[- ]?by[- ]?zero|division by zero|panic\(0x12\)/i.test(text) &&
    /(previewwithdraw|previewredeem|maxwithdraw|maxredeem|preview|muldiv|view)/i.test(text)
  ) {
    return 'view-zero-denominator';
  }
  if (/external call|reentr|callback/i.test(text) && /before|stale|effect/i.test(text)) return 'external-call-ordering';
  if (/signature|permit|eip-?712|nonce|domain/i.test(text)) return 'signed-action-binding';
  if (/oracle|price|stale|twap/i.test(text)) return 'oracle-boundary';
  if (/round|precision|scale|decimal|muldiv|truncate|cast|uint\d+|int\d+/i.test(text)) return 'precision-boundary';
  return 'other';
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

  return {
    concreteCandidates,
    harnessReadyCandidates,
    nonReportableConcreteCandidates,
    recoveredFindingCount: entries.filter((entry) => entry.kind === 'finding').length,
    families,
    entries: entries.slice(0, 50),
  };
}
