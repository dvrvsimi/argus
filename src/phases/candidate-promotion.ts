import type { CandidateV2 } from '../agents/coordinator.js';
import type { AuditContext, FileContent, FindingV2 } from '../types/index.js';

const IMPLEMENTATION_EXTENSIONS = ['.sol', '.rs', '.vy'];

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
  };

  finding.rootCauseKey = `${type}::${candidate.file}::${candidate.function ?? ''}::${slugify(candidate.rootCause ?? candidate.invariantTarget ?? candidate.hypothesis).slice(0, 96)}`;
  return finding;
}

export function promoteHighEvidenceCandidates(
  candidates: CandidateV2[],
  existingFindings: FindingV2[],
  context: AuditContext,
  files: FileContent[],
): FindingV2[] {
  const existingKeys = new Set(existingFindings.map((finding) => [
    finding.invariantTargetId ?? finding.type,
    finding.file,
    finding.function ?? '',
  ].join('::')));
  const bestByInvariantPath = new Map<string, CandidateV2>();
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

  for (const candidate of candidates) {
    if (!isPromotableCandidate(candidate)) continue;
    const key = [candidate.invariantTargetId ?? candidate.type, candidate.file, candidate.function ?? ''].join('::');
    if (existingKeys.has(key)) continue;
    const current = bestByInvariantPath.get(key);
    if (!current || candidateScore(candidate) > candidateScore(current)) {
      bestByInvariantPath.set(key, candidate);
    }
  }

  return [...bestByInvariantPath.values()].map((candidate) =>
    promoteCandidateToFinding({
      ...candidate,
      promotionReason: `Promoted from ${candidate.lifecycleStage ?? 'candidate'} because it maps to invariant target ${candidate.invariantTargetId ?? 'n/a'} with score ${candidate.invariantScore ?? 0}.`,
    }, context, files),
  );
}
