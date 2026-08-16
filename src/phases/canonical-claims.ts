/**
 * Canonical discovery claims (roadmap §Phase 4).
 *
 * ONE fingerprint + comparison implementation for discovery claims, used
 * before recall accounting, lead generation, invariant targeting, and
 * promotion. Replaces the ad-hoc pairwise dedups that previously lived in
 * candidate-promotion.ts (rangesOverlap / candidateMatchesExistingFinding /
 * candidatesDescribeSamePath) and the keyed dedup in coordinator.ts
 * (candidateDiscoveryIdentityKey) — those call sites now delegate here.
 *
 * Comparison rules (roadmap §Phase 4, verbatim intent):
 *   1. Normalize type, path, function, range, actor, asset, root cause, sink.
 *   2. Non-overlapping concrete ranges remain distinct.
 *   3. Overlapping ranges collapse only when sink/root cause/asset are
 *      compatible (a missing key is compatible with anything; two present
 *      keys must be equal).
 *   4. Missing-range semantic collapse requires the same file/function/
 *      type/family, a minimum meaningful shared-token floor, a sufficient
 *      weighted similarity score, and no conflicting sink/actor/asset.
 *   5. Preserve every contributing ID, hunter, and evidence record
 *      (mergedCandidateIds, contributingHunters, sourceEvidence.records).
 *
 * This module imports CandidateV2/FindingV2 as TYPES ONLY so coordinator.ts
 * can call back into it at runtime without an import cycle.
 */

import { isAbsolute } from 'path';

import type { CandidateV2 } from '../agents/coordinator.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { resolveCandidateProvenance } from '../context/source-provenance.js';
import type { FindingV2, SourceProvenance } from '../types/index.js';

// ─── Types (roadmap §Phase 4) ────────────────────────────────────────────────

export interface ClaimFingerprint {
  family: string;
  normalizedType: string;
  file: string;
  function?: string;
  span?: { start: number; end: number };
  invariantId?: string;
  sinkKey?: string;
  rootCauseKey?: string;
  actorKey?: string;
  assetKey?: string;
  semanticTokens: Set<string>;
}

/**
 * Resolution of a candidate's cited source file against the repository
 * access policy + the orchestrator-loaded corpora (roadmap §Phase 4):
 *   - 'loaded'             — whole-repo audit, cited file's bytes were loaded
 *                            (also the default when no source context was
 *                            supplied at all, e.g. intra-coordinator dedup —
 *                            unresolved-source accounting only consumes
 *                            claims built with a policy/content context);
 *   - 'resolved-primary'   — scoped audit, primary corpus, bytes hashed;
 *   - 'resolved-evidence'  — scoped audit, evidence corpus (context-only);
 *   - 'out-of-scope'       — cited file undeclared/excluded under a scoped
 *                            policy;
 *   - 'missing'            — file required by the audit but its bytes were
 *                            never loaded (whole-repo missing file, or
 *                            primary-declared-but-unloaded under scope);
 *   - 'unsafe'             — citation path fails containment normalization
 *                            (absolute path / traversal segment).
 */
export type SourceEvidenceStatus =
  | 'loaded'
  | 'resolved-primary'
  | 'resolved-evidence'
  | 'out-of-scope'
  | 'missing'
  | 'unsafe';

export interface CandidateSourceEvidenceRecord {
  candidateId: string;
  status: SourceEvidenceStatus;
  provenance?: SourceProvenance;
  reason?: string;
}

export interface CandidateSourceEvidence {
  /** Status of the claim's representative candidate. */
  status: SourceEvidenceStatus;
  provenance?: SourceProvenance;
  reason?: string;
  /** One record per contributing candidate — merge never drops evidence. */
  records: CandidateSourceEvidenceRecord[];
}

export interface CanonicalDiscoveryClaim {
  candidate: CandidateV2;
  mergedCandidateIds: string[];
  contributingHunters: string[];
  sourceEvidence: CandidateSourceEvidence;
}

/** Source context for evidence-status resolution (PR-1 policy/provenance layer). */
export interface ClaimSourceContext {
  policy?: RepositoryAccessPolicy | null;
  /** Orchestrator-loaded primary corpus (path → content). */
  primaryContents?: ReadonlyMap<string, string>;
  /** Orchestrator-loaded evidence corpus (path → content). */
  evidenceContents?: ReadonlyMap<string, string>;
}

// ─── Normalization helpers (rule 1) ──────────────────────────────────────────

function slugify(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '');
}

function normalizeClaimPath(file: string): string {
  return (file ?? '').replace(/\\/g, '/').replace(/^\.\//, '');
}

function normalizeKey(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const slug = slugify(value).slice(0, 96);
  return slug || undefined;
}

const SEMANTIC_STOPWORDS = new Set([
  'this', 'that', 'with', 'from', 'into', 'when', 'where', 'which', 'while',
  'attacker', 'candidate', 'finding', 'issue', 'vulnerability', 'contract',
  'function', 'allows', 'allow', 'could', 'would', 'should', 'because',
]);

/** Meaningful semantic tokens: length ≥ 4, stopword-filtered. */
export function claimSemanticTokens(parts: Array<string | undefined>): Set<string> {
  const tokens = parts
    .filter((part): part is string => Boolean(part))
    .join(' ')
    .toLowerCase()
    .split(/[^a-z0-9_]+/g)
    .filter((token) => token.length >= 4 && !SEMANTIC_STOPWORDS.has(token));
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

function sharedTokenCount(left: Set<string>, right: Set<string>): number {
  let shared = 0;
  for (const token of left) {
    if (right.has(token)) shared++;
  }
  return shared;
}

// ─── Discovery family classifier ─────────────────────────────────────────────
// Single source of truth for the family label. Previously duplicated
// (near-identical regexes) in discovery-recall.ts and coordinator.ts; both
// now delegate here.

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

function candidateFamilyText(candidate: CandidateV2): string {
  return [
    candidate.type,
    candidate.hypothesis,
    candidate.evidence,
    candidate.rootCause,
    candidate.invariant,
    candidate.nextProbe,
    candidate.blocker,
    candidate.severityRationale,
  ].filter(Boolean).join(' ');
}

// ─── Fingerprint construction ────────────────────────────────────────────────

export function claimFingerprintForCandidate(candidate: CandidateV2): ClaimFingerprint {
  return {
    family: discoveryFamilyFromText(candidateFamilyText(candidate)),
    normalizedType: (candidate.type ?? '').toLowerCase().trim(),
    file: normalizeClaimPath(candidate.file),
    function: candidate.function?.trim() || undefined,
    span: candidate.lines ? { start: candidate.lines[0], end: candidate.lines[1] } : undefined,
    invariantId: candidate.invariantTargetId,
    // The candidate's sink is the operation its invariant target describes;
    // findings record the same value on `invariantTarget`, keeping the key
    // symmetric across the candidate/finding boundary.
    sinkKey: normalizeKey(candidate.invariantTarget),
    rootCauseKey: normalizeKey(candidate.rootCause ?? candidate.invariant),
    actorKey: normalizeKey(candidate.actor),
    assetKey: normalizeKey(candidate.impactAsset),
    semanticTokens: claimSemanticTokens([
      candidate.rootCause,
      candidate.invariant,
      candidate.invariantTarget,
      candidate.hypothesis,
      candidate.evidence,
    ]),
  };
}

export function claimFingerprintForFinding(finding: FindingV2): ClaimFingerprint {
  return {
    family: discoveryFamilyFromText([
      finding.type,
      finding.description,
      finding.brokenAssumption,
      finding.exploitScenario?.join(' '),
      finding.recommendation,
    ].filter(Boolean).join(' ')),
    normalizedType: (finding.type ?? '').toLowerCase().trim(),
    file: normalizeClaimPath(finding.file),
    function: finding.function?.trim() || undefined,
    span: finding.lines ? { start: finding.lines[0], end: finding.lines[1] } : undefined,
    invariantId: finding.invariantTargetId,
    sinkKey: normalizeKey(finding.invariantTarget ?? finding.hunterExploitPath?.sinkOperation),
    rootCauseKey: normalizeKey(finding.brokenAssumption),
    // Findings carry no structured actor/asset fields; undefined keys are
    // compatible with anything, so candidate-side actors never veto here.
    actorKey: undefined,
    assetKey: undefined,
    semanticTokens: claimSemanticTokens([
      finding.rootCauseKey,
      finding.brokenAssumption,
      finding.description,
      finding.codeSnippet,
      finding.invariantTarget,
    ]),
  };
}

// ─── The comparator (rules 2–4) ──────────────────────────────────────────────

/** Minimum meaningful shared tokens before a missing-range semantic collapse
 * is even considered (rule 4 floor). */
export const SEMANTIC_SHARED_TOKEN_FLOOR = 2;
/** Weighted-similarity (containment) threshold for semantic collapse (rule 4). */
export const SEMANTIC_SIMILARITY_THRESHOLD = 0.6;

function keysCompatible(left: string | undefined, right: string | undefined): boolean {
  return !left || !right || left === right;
}

function spansOverlap(
  left: { start: number; end: number },
  right: { start: number; end: number },
): boolean {
  return left.start <= right.end && right.start <= left.end;
}

/**
 * True when two fingerprints describe the same discovery claim.
 * Rules 2–4 from roadmap §Phase 4; rule 1 happened at construction.
 */
export function claimFingerprintsMatch(left: ClaimFingerprint, right: ClaimFingerprint): boolean {
  // Shared base identity for every collapse mode: same normalized type,
  // same file, same function (missing function normalizes to undefined and
  // must match exactly, mirroring the old promotionBaseKey behavior).
  if (left.normalizedType !== right.normalizedType) return false;
  if (left.file !== right.file) return false;
  if ((left.function ?? '') !== (right.function ?? '')) return false;

  if (left.span && right.span) {
    // Rule 2: non-overlapping concrete ranges remain distinct.
    if (!spansOverlap(left.span, right.span)) return false;
    // Rule 3: overlapping ranges collapse only when sink/root cause/asset
    // are compatible.
    return keysCompatible(left.sinkKey, right.sinkKey) &&
      keysCompatible(left.rootCauseKey, right.rootCauseKey) &&
      keysCompatible(left.assetKey, right.assetKey);
  }

  // Rule 4: at least one side lacks a concrete range — semantic collapse.
  if (left.family !== right.family) return false;
  // Conflicting sink/actor/asset vetoes the collapse (both present, unequal).
  if (!keysCompatible(left.sinkKey, right.sinkKey)) return false;
  if (!keysCompatible(left.actorKey, right.actorKey)) return false;
  if (!keysCompatible(left.assetKey, right.assetKey)) return false;
  if (sharedTokenCount(left.semanticTokens, right.semanticTokens) < SEMANTIC_SHARED_TOKEN_FLOOR) return false;
  return semanticContainment(left.semanticTokens, right.semanticTokens) >= SEMANTIC_SIMILARITY_THRESHOLD;
}

/** Convenience wrapper: does this candidate claim the same path as an
 * existing finding? Replaces candidate-promotion's pairwise comparator. */
export function candidateMatchesFindingClaim(candidate: CandidateV2, finding: FindingV2): boolean {
  return claimFingerprintsMatch(claimFingerprintForCandidate(candidate), claimFingerprintForFinding(finding));
}

// ─── Source evidence status resolution (pre-promotion) ──────────────────────

function isUnsafeCitationPath(file: string): boolean {
  if (!file || file.includes('\0') || isAbsolute(file)) return true;
  return file.split(/[\\/]/).includes('..');
}

/**
 * Resolve one candidate's source-evidence status against the PR-1
 * policy/provenance layer. Never reads from disk — only the
 * orchestrator-loaded content maps count.
 */
export function resolveCandidateSourceEvidence(
  candidate: CandidateV2,
  sourceContext?: ClaimSourceContext,
): CandidateSourceEvidenceRecord {
  const file = candidate.file;
  if (isUnsafeCitationPath(file)) {
    return {
      candidateId: candidate.id,
      status: 'unsafe',
      reason: 'Cited file path fails repo-containment normalization (absolute path or traversal segment) — treated as unsafe, needs context.',
    };
  }

  const policy = sourceContext?.policy ?? null;
  const primaryContents = sourceContext?.primaryContents;
  const evidenceContents = sourceContext?.evidenceContents ?? new Map<string, string>();

  if (policy?.scoped) {
    const resolution = resolveCandidateProvenance(file, policy, primaryContents ?? new Map(), evidenceContents);
    if (resolution.corpusRole === 'primary') {
      return resolution.provenance
        ? { candidateId: candidate.id, status: 'resolved-primary', provenance: resolution.provenance }
        : {
            candidateId: candidate.id,
            status: 'missing',
            reason: 'Cited file is primary under the declared scope but its bytes were never loaded — provenance unavailable, needs context.',
          };
    }
    if (resolution.corpusRole === 'evidence') {
      return {
        candidateId: candidate.id,
        status: 'resolved-evidence',
        provenance: resolution.provenance,
        reason: 'Cited file is supporting-evidence under the declared scope — evidence cannot originate a reportable primary finding.',
      };
    }
    return {
      candidateId: candidate.id,
      status: 'out-of-scope',
      reason: 'Cited file is outside the declared audit scope (undeclared/excluded) — visible as scope risk, not promotable.',
    };
  }

  // Whole-repo audit (or no policy): legacy loaded-set behavior.
  if (primaryContents) {
    const rel = normalizeClaimPath(file);
    const loaded = primaryContents.has(file) || primaryContents.has(rel);
    return loaded
      ? { candidateId: candidate.id, status: 'loaded' }
      : {
          candidateId: candidate.id,
          status: 'missing',
          reason: 'Cited file was not loaded/present in the analyzed corpus — needs context.',
        };
  }

  // No source context at all (e.g. intra-coordinator dedup): assume loaded.
  // Unresolved-source accounting only consumes claims built with a real
  // policy/content context.
  return { candidateId: candidate.id, status: 'loaded' };
}

// ─── Canonicalization (rule 5: preserve everything) ─────────────────────────

export interface CanonicalizeOptions {
  /**
   * Representative selection when candidates collapse: higher rank wins.
   * Defaults to severity/lifecycle/invariant scoring (the promotion-relevant
   * order); the coordinator passes its own evidence-based rank to preserve
   * its historical winner choice.
   */
  rank?: (candidate: CandidateV2) => number;
}

const SEVERITY_RANK: Record<string, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const LIFECYCLE_RANK: Record<string, number> = {
  reportable: 7,
  confirmed: 6,
  reproduced: 5,
  'harness-ready': 4,
  'needs-harness': 3,
  'needs-context': 2,
  candidate: 1,
  falsified: 0,
};

export function defaultClaimRank(candidate: CandidateV2): number {
  return (SEVERITY_RANK[candidate.severityGuess ?? ''] ?? 0) * 10 +
    (LIFECYCLE_RANK[candidate.lifecycleStage ?? 'candidate'] ?? 0) +
    (candidate.invariantScore ?? 0);
}

/**
 * Collapse raw candidates into canonical discovery claims using the shared
 * comparator. Every collapsed candidate contributes its ID, hunter, and
 * source-evidence record to the surviving claim — nothing is silently
 * dropped (rule 5).
 */
export function canonicalizeDiscoveryClaims(
  candidates: CandidateV2[],
  sourceContext?: ClaimSourceContext,
  options?: CanonicalizeOptions,
): CanonicalDiscoveryClaim[] {
  const rank = options?.rank ?? defaultClaimRank;
  const claims: CanonicalDiscoveryClaim[] = [];
  const fingerprints: ClaimFingerprint[] = [];

  for (const candidate of candidates) {
    const fingerprint = claimFingerprintForCandidate(candidate);
    const evidence = resolveCandidateSourceEvidence(candidate, sourceContext);
    const matchIndex = fingerprints.findIndex((existing) => claimFingerprintsMatch(existing, fingerprint));

    if (matchIndex === -1) {
      fingerprints.push(fingerprint);
      claims.push({
        candidate,
        mergedCandidateIds: [candidate.id],
        contributingHunters: [...new Set([candidate.hunter])],
        sourceEvidence: {
          status: evidence.status,
          provenance: evidence.provenance,
          reason: evidence.reason,
          records: [evidence],
        },
      });
      continue;
    }

    const claim = claims[matchIndex];
    claim.mergedCandidateIds.push(candidate.id);
    if (!claim.contributingHunters.includes(candidate.hunter)) {
      claim.contributingHunters.push(candidate.hunter);
    }
    claim.sourceEvidence.records.push(evidence);
    if (rank(candidate) > rank(claim.candidate)) {
      claim.candidate = candidate;
      fingerprints[matchIndex] = fingerprint;
      claim.sourceEvidence.status = evidence.status;
      claim.sourceEvidence.provenance = evidence.provenance;
      claim.sourceEvidence.reason = evidence.reason;
    }
  }

  return claims;
}
