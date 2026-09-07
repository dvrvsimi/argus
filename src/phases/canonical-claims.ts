/**
 * Canonical discovery claims (roadmap §Phase 4).
 *
 * ONE fingerprint + comparison implementation for discovery claims, with ONE
 * canonicalization boundary in the pipeline: the orchestrator canonicalizes
 * raw coordinator candidates ONCE, after invariant enrichment (so
 * sink/invariantTarget fields are stable) and with the audit's source
 * context. Every downstream consumer — lead generation, invariant targeting,
 * falsifier preparation, recall accounting, reporting — reads that same claim set.
 * Replaces the ad-hoc pairwise dedups that previously lived in
 * candidate-promotion.ts (rangesOverlap / candidateMatchesExistingFinding /
 * candidatesDescribeSamePath) and the keyed dedup in coordinator.ts
 * (candidateDiscoveryIdentityKey) — those call sites now delegate here.
 *
 * Comparison rules (roadmap §Phase 4, verbatim intent):
 *   1. Normalize type, path, function, range, actor, asset, root cause, sink.
 *   2. Non-overlapping concrete ranges remain distinct.
 *   3. Overlapping ranges collapse only when sink/root cause/asset are
 *      compatible; a conflicting invariantId vetoes in every mode.
 *   4. Missing-range semantic collapse requires the same file/function/
 *      type/family, a minimum meaningful shared-token floor, a sufficient
 *      weighted similarity score, and no conflicting sink/actor/asset.
 *   5. Preserve every contributing ID, hunter, and evidence record
 *      (mergedCandidateIds, contributingHunters, contributions,
 *      sourceEvidence.records).
 *
 * Key compatibility is four-valued, not boolean: exact agreement (equal
 * normalized keys), semantic agreement (unequal keys sharing meaningful
 * tokens — fixes under-collapse from exact-equality slugs), unknown (a key
 * missing on either side), explicit conflict (unequal keys with no shared
 * meaningful token — vetoes the collapse). Unknown is NEVER a wildcard that
 * substitutes for identity: every collapse still requires the strong
 * identity signals (concrete span overlap for rule 3, token floor +
 * similarity for rule 4), and merges with no exact key agreement are marked
 * lower-confidence in the claim's merge rationale.
 *
 * Clustering is deterministic and non-transitivity-safe: candidates are
 * processed in a canonical order (rank desc, then normalized fingerprint
 * identity, then candidate id) and a candidate joins a cluster only when it
 * is compatible with EVERY current member's fingerprint — so a claim can
 * never bridge mutually-incompatible members (the A(1-10)/B(8-20)/C(18-30)
 * case can produce {A,B}+{C} or {B,C}+{A} depending on rank, but never a
 * claim containing A and C together). Claim identity is therefore
 * arrival-order independent; `claimId` is a stable hash of the
 * representative's canonical fingerprint identity fields (never of the
 * representative candidate id).
 *
 * Design note (complete-link clustering): cluster membership is
 * deterministic for a fixed input set, but it IS classification-dependent —
 * the rank ordering that decides which cluster an ambiguous "bridge"
 * candidate joins first is influenced by severity/lifecycle scoring. An
 * ambiguous bridge candidate joins the FIRST fully-compatible cluster in
 * processing order; with equal ranks the normalized-fingerprint-identity
 * tie-break decides. This is deliberate: complete-link + deterministic sort
 * guarantees a stable, reproducible claim set, not a rank-independent one.
 *
 * IDENTITY-FREEZE INVARIANT (release-blocker fix): claim identity is fixed
 * at the single canonicalization boundary. Nothing after the boundary —
 * lead generation, lead-derived invariant targets, representative
 * re-annotation, promotion, falsification — may alter fingerprint inputs
 * (type/file/function/span/invariantId/sink/rootCause/actor/asset/semantic
 * tokens) or claimIds. Post-boundary enrichment outputs attach to claims
 * via claimId and annotate the representative candidate only.
 *
 * This module imports CandidateV2/FindingV2 as TYPES ONLY so coordinator.ts
 * can call back into it at runtime without an import cycle.
 */

import { createHash } from 'crypto';
import { isAbsolute, posix, win32 } from 'path';

import type { CandidateV2 } from '../agents/coordinator.js';
import type { RepositoryAccessPolicy } from '../context/repository-access-policy.js';
import { hashFileContent, resolveCandidateProvenance } from '../context/source-provenance.js';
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
 *                            supplied at all — unresolved-source accounting
 *                            only consumes claims built with a
 *                            policy/content context);
 *   - 'resolved-primary'   — scoped audit, primary corpus, bytes hashed;
 *   - 'resolved-evidence'  — scoped audit, evidence corpus (context-only),
 *                            bytes hashed;
 *   - 'out-of-scope'       — cited file undeclared/excluded under a scoped
 *                            policy, or explicitly excluded under an
 *                            unscoped (whole-repo) policy;
 *   - 'missing'            — file required by the audit but its bytes were
 *                            never loaded (whole-repo missing file, or
 *                            primary/evidence-declared-but-unloaded under
 *                            scope — declared bytes that never arrived are
 *                            NOT 'resolved');
 *   - 'unsafe'             — citation path fails containment normalization
 *                            (absolute path — POSIX or Win32/UNC — or a
 *                            traversal segment).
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

/**
 * Structured per-contribution record (rule 5): nothing meaningful is lost
 * when candidates collapse into a claim — every contributor keeps its
 * hunter/round/batch, hypothesis/evidence/probe text, and its own resolved
 * source-evidence status.
 *
 * Contributor-level policy state (release-blocker fix): each contributor's
 * own status/severity/lifecycle and deterministic gate tags are preserved so
 * the claim-level policy reduction and falsifier input can preserve a LOSING
 * contribution's authoritative notABugRuleMatch / auditRediscoveryMatch /
 * runtime blocker even when the representative candidate carries none.
 */
export interface ClaimContribution {
  candidateId: string;
  hunter: string;
  round: number;
  batch: number;
  evidence: string;
  hypothesis: string;
  nextProbe: string;
  blocker?: string;
  rootCause?: string;
  actor?: string;
  asset?: string;
  status: CandidateV2['status'];
  severityGuess?: CandidateV2['severityGuess'];
  lifecycleStage?: string;
  runtimeDependency?: string;
  falsificationCondition?: string;
  controlledVariables?: string[];
  sourcePremises?: CandidateV2['sourcePremises'];
  /** Identity of each premise's own cited source, not just the representative file. */
  sourcePremiseEvidence?: Array<{
    file: string;
    sourceEvidence: CandidateSourceEvidenceRecord;
    contentHash?: string;
  }>;
  sourcePremiseValidation?: CandidateV2['sourcePremiseValidation'];
  probeType?: CandidateV2['probeType'];
  auditRediscoveryMatch?: CandidateV2['auditRediscoveryMatch'];
  notABugRuleMatch?: CandidateV2['notABugRuleMatch'];
  sourceEvidence: CandidateSourceEvidenceRecord;
}

/**
 * Claim-level reduction of contributor policy state (release-blocker fix).
 * Falsifier preparation and the rediscovery/not-a-bug gates consult THIS
 * reduction, not just the representative — historical/public rediscovery and
 * authoritative notABug matches must remain reportability evidence when
 * ANY contributor matches.
 */
export interface ClaimPolicyReduction {
  /** Any contribution carried an audit-rediscovery or authoritative not-a-bug rule match. */
  anyAuthoritativeKnownRisk: boolean;
  /** Contributor candidate ids behind `anyAuthoritativeKnownRisk`. */
  knownRiskContributorIds: string[];
  /** Which known-risk kinds fired ('audit-rediscovery' / 'not-a-bug-rule'). */
  knownRiskKinds: Array<'audit-rediscovery' | 'not-a-bug-rule'>;
  /** Union of contribution runtimeDependencies (deduped, order-stable). */
  runtimeDependencies: string[];
  /** Distinct contributor statuses; >1 means contributors disagree. */
  distinctStatuses: string[];
  /** True when contributors disagree on status. */
  conflictingStatus: boolean;
  /** True when contributors disagree on severity guess. */
  conflictingSeverity: boolean;
}

/**
 * Why a candidate merged into this claim: 'concrete' (overlapping spans,
 * rule 3) vs 'semantic' (missing-range token collapse, rule 4), plus the
 * weakest identity-key agreement the merge relied on — merges with no exact
 * key agreement are the lower-confidence ones an operator should audit
 * first.
 *
 * Auditable merge detail (review fix, medium 9): each record carries the
 * cluster members it was proven compatible with, the span-overlap fact, the
 * weakest-link shared-token count and similarity score, and per-key
 * compatibility (exact/semantic/unknown/conflict per invariant/sink/
 * rootCause/actor/asset), so every collapse decision is independently
 * auditable from the serialized report alone.
 */
export interface ClaimMergeRecord {
  candidateId: string;
  mode: 'concrete' | 'semantic';
  keyAgreement: 'exact' | 'semantic' | 'unknown';
  /** Cluster members (candidate ids) this merge matched against. */
  matchedMemberIds: string[];
  /** True when the merge rested on concrete span overlap. */
  spanOverlap: boolean;
  /** Weakest-link meaningful shared-token count across matched members. */
  sharedTokenCount: number;
  /** Weakest-link weighted containment similarity across matched members. */
  similarity: number;
  /** Per-identity-key compatibility, weakest across matched members. */
  keyCompatibility: Record<'invariant' | 'sink' | 'rootCause' | 'actor' | 'asset', ClaimKeyCompatibility>;
}

export interface CanonicalDiscoveryClaim {
  /**
   * Stable identifier: sha256 over the representative's canonical
   * fingerprint identity fields (family/type/file/function/span/
   * invariantId/sink/rootCause/actor/asset + sorted semantic tokens) —
   * NEVER over the representative candidate id, so the id survives
   * candidate-id churn and arrival-order changes for the same input set.
   *
   * STABILITY BOUNDARY (review fix, medium 7): the hash input covers ONLY
   * identity fields — no rank-derived inputs (severityGuess, lifecycleStage,
   * invariantScore, confidence) and no representative candidate id. The
   * claimId is therefore stable for a fixed identity-field set even when
   * representative selection changes on rank, or when post-boundary
   * annotation (lead-derived re-enrichment) mutates the representative's
   * non-identity fields.
   */
  claimId: string;
  /** Canonical fingerprint of the claim (the representative's). */
  fingerprint: ClaimFingerprint;
  candidate: CandidateV2;
  mergedCandidateIds: string[];
  contributingHunters: string[];
  contributions: ClaimContribution[];
  /** Claim-level reduction of contributor policy state — gates consult this. */
  policy: ClaimPolicyReduction;
  /** One record per merged (non-representative) candidate. */
  mergeRationale: ClaimMergeRecord[];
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

/**
 * Path normalization policy (review fix): backslashes → slashes, then
 * posix.normalize collapses repeated separators, internal '.' segments, and
 * any number of leading './' prefixes, so equivalent spellings of the same
 * repo-relative file share one identity key. Traversal segments are NOT
 * collapsed away here on purpose — '..'-bearing citations are classified
 * 'unsafe' upstream of identity comparison, so normalizing them into a
 * different-looking key is harmless.
 */
export function normalizeClaimPath(file: string): string {
  const slashes = (file ?? '').replace(/\\/g, '/');
  if (!slashes) return '';
  const normalized = posix.normalize(slashes);
  return normalized === '.' ? '' : normalized;
}

/**
 * Function normalization policy (review fix): trim, then normalize the
 * Rust/Solidity '::' path separator to the '.' prefix form so
 * 'Vault::settle' and 'Vault.settle' identify the same function.
 * Parameter signatures are deliberately PRESERVED — 'settle(uint256)' and
 * 'settle()' are legitimately distinct overloads and must not collapse.
 */
export function normalizeClaimFunction(fn: string | undefined): string | undefined {
  const trimmed = (fn ?? '').trim();
  if (!trimmed) return undefined;
  return trimmed.replace(/::/g, '.');
}

/**
 * Range normalization (review fix): spans are validated BEFORE
 * fingerprinting — non-finite or non-positive bounds drop the span (treated
 * as a missing range, never fingerprinted as garbage), fractional bounds are
 * rounded to integers, and reversed spans are normalized to ordered bounds.
 */
export function normalizeLineRange(lines: [number, number] | undefined): { start: number; end: number } | undefined {
  if (!lines) return undefined;
  const [rawStart, rawEnd] = lines;
  if (!Number.isFinite(rawStart) || !Number.isFinite(rawEnd)) return undefined;
  const start = Math.round(rawStart);
  const end = Math.round(rawEnd);
  if (start < 1 || end < 1) return undefined;
  return start <= end ? { start, end } : { start: end, end: start };
}

/**
 * Identity-key normalization (review fix): keys used for IDENTITY comparison
 * keep the FULL normalized value — the old 96-char slug truncation silently
 * collapsed keys that only differed past the cut. Display truncation, where
 * wanted, is the serializer's concern, never the comparator's.
 */
function normalizeKey(value: string | undefined): string | undefined {
  if (!value) return undefined;
  const slug = slugify(value);
  return slug || undefined;
}

const SEMANTIC_STOPWORDS = new Set([
  'this', 'that', 'with', 'from', 'into', 'when', 'where', 'which', 'while',
  'attacker', 'candidate', 'finding', 'issue', 'vulnerability', 'contract',
  'function', 'allows', 'allow', 'could', 'would', 'should', 'because',
  // Modal/framing verbs — present in nearly every invariant/root-cause
  // phrasing, so they must not count as semantic agreement between keys.
  'must', 'only', 'shall', 'never', 'always', 'cannot',
]);

/**
 * High-frequency accounting verbs/nouns. Two candidates sharing ONLY these
 * tokens ('balance', 'transfer', 'withdraw', …) have not established a
 * semantic relationship — they are excluded from the 'other'-family token
 * floor and from key-agreement token overlap so short generic candidates
 * cannot absorb into detailed ones (review finding 11).
 */
const GENERIC_SEMANTIC_TOKENS = new Set([
  'balance', 'balances', 'transfer', 'transfers', 'withdraw', 'withdraws',
  'withdrawal', 'deposit', 'deposits', 'mint', 'minted', 'burn', 'burned',
  'token', 'tokens', 'amount', 'amounts', 'user', 'users', 'caller',
  'sender', 'account', 'accounts', 'funds', 'asset', 'assets', 'share',
  'shares', 'value', 'values',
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
    candidate.invariantTarget,
    candidate.nextProbe,
    candidate.blocker,
    candidate.severityRationale,
  ].filter(Boolean).join(' ');
}

/**
 * Single classifier entry point for candidate artifacts (review fix, family
 * metric comparability): discovery-recall's raw-artifact AND canonical-claim
 * family maps both classify through this function so the two populations are
 * comparable — same classifier, same input field set.
 */
export function discoveryFamilyForCandidate(candidate: CandidateV2): string {
  return discoveryFamilyFromText(candidateFamilyText(candidate));
}

// ─── Fingerprint construction ────────────────────────────────────────────────

export function claimFingerprintForCandidate(candidate: CandidateV2): ClaimFingerprint {
  return {
    family: discoveryFamilyForCandidate(candidate),
    normalizedType: (candidate.type ?? '').toLowerCase().trim(),
    file: normalizeClaimPath(candidate.file),
    function: normalizeClaimFunction(candidate.function),
    span: normalizeLineRange(candidate.lines),
    invariantId: candidate.invariantTargetId,
    // The candidate's sink is the operation its invariant target describes;
    // findings record the same value on `invariantTarget`, keeping the key
    // symmetric across the candidate/finding boundary. Populated by
    // invariant enrichment — which is exactly why the single pipeline
    // canonicalization boundary sits AFTER enrichment.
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
    function: normalizeClaimFunction(finding.function),
    span: normalizeLineRange(finding.lines),
    invariantId: finding.invariantTargetId,
    sinkKey: normalizeKey(finding.invariantTarget ?? finding.hunterExploitPath?.sinkOperation),
    rootCauseKey: normalizeKey(finding.brokenAssumption),
    // Findings still carry no structured actor field. Affected assets are
    // optional for compatibility, but when present participate in identity.
    actorKey: undefined,
    assetKey: normalizeKey(finding.affectedAsset?.identifier ?? finding.affectedAsset?.address ?? finding.affectedAsset?.name),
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
/**
 * Raised bar for the broad 'other' family (review finding 11): generic
 * tokens are EXCLUDED from both the shared-token floor and the similarity
 * score, so 'balance'/'transfer'/'withdraw'-class overlap alone never
 * collapses two candidates.
 */
export const OTHER_FAMILY_SHARED_TOKEN_FLOOR = 2;
export const OTHER_FAMILY_SIMILARITY_THRESHOLD = 0.6;

/**
 * Four-valued key compatibility (review finding 10):
 *   - 'exact'    — both present, equal normalized keys;
 *   - 'semantic' — both present, unequal, but sharing a meaningful
 *                  (non-stopword, non-generic) token — semantically the same
 *                  root cause/asset in different wording;
 *   - 'unknown'  — a key missing on either side (NOT a wildcard — see the
 *                  module header; merges resting on unknown keys are marked
 *                  lower-confidence);
 *   - 'conflict' — both present, unequal, no shared meaningful token —
 *                  vetoes the collapse.
 */
export type ClaimKeyCompatibility = 'exact' | 'semantic' | 'unknown' | 'conflict';

function keyTokens(key: string): Set<string> {
  return new Set(
    key.split('-').filter((token) =>
      token.length >= 4 && !SEMANTIC_STOPWORDS.has(token) && !GENERIC_SEMANTIC_TOKENS.has(token)),
  );
}

/** Minimum shared meaningful tokens for two unequal keys to count as
 * semantically equal (a single shared token — 'settlement', 'vault' — is
 * too weak to bridge genuinely different root causes/sinks). */
export const KEY_SEMANTIC_TOKEN_FLOOR = 2;
/**
 * Containment bar for STRONG semantic key agreement (review fix, concrete
 * merge tightening): two unequal keys sharing ≥ floor tokens must also cover
 * at least half of the smaller key's meaningful token set to count as an
 * agreeing structured dimension on their own. Below the bar the agreement is
 * 'weak semantic' — tolerated in concrete merges only when ≥2 other
 * structured dimensions agree.
 */
export const KEY_SEMANTIC_CONTAINMENT_THRESHOLD = 0.5;

/**
 * Full assessment of one identity-key pair. `strong` marks agreement that
 * can stand alone as a structured-dimension match: exact equality, or
 * semantic equality clearing BOTH the shared-token floor and the
 * containment bar.
 */
export interface ClaimKeyAssessment {
  compatibility: ClaimKeyCompatibility;
  /** Meaningful (non-stopword, non-generic) tokens shared by both keys. */
  sharedTokens: number;
  /** shared / min(token counts) — 0 when either key is missing. */
  containment: number;
  strong: boolean;
}

export function assessClaimKey(left: string | undefined, right: string | undefined): ClaimKeyAssessment {
  if (!left || !right) return { compatibility: 'unknown', sharedTokens: 0, containment: 0, strong: false };
  const leftTokens = keyTokens(left);
  const rightTokens = keyTokens(right);
  let shared = 0;
  for (const token of leftTokens) {
    if (rightTokens.has(token)) shared++;
  }
  const containment = leftTokens.size === 0 || rightTokens.size === 0
    ? 0
    : shared / Math.min(leftTokens.size, rightTokens.size);
  if (left === right) {
    return { compatibility: 'exact', sharedTokens: shared, containment: 1, strong: true };
  }
  const compatibility: ClaimKeyCompatibility =
    shared >= KEY_SEMANTIC_TOKEN_FLOOR ? 'semantic' : 'conflict';
  return {
    compatibility,
    sharedTokens: shared,
    containment,
    strong: compatibility === 'semantic' && containment >= KEY_SEMANTIC_CONTAINMENT_THRESHOLD,
  };
}

export function claimKeyCompatibility(
  left: string | undefined,
  right: string | undefined,
): ClaimKeyCompatibility {
  return assessClaimKey(left, right).compatibility;
}

type KeyAgreement = 'exact' | 'semantic' | 'unknown';

/** Conservative summary of the compared keys: the weakest known agreement,
 * or 'unknown' when NO key carried a signal either way. */
function summarizeAgreement(values: ClaimKeyCompatibility[]): KeyAgreement {
  const known = values.filter((value) => value !== 'unknown');
  if (known.length === 0) return 'unknown';
  return known.includes('semantic') ? 'semantic' : 'exact';
}

function spansOverlap(
  left: { start: number; end: number },
  right: { start: number; end: number },
): boolean {
  return left.start <= right.end && right.start <= left.end;
}

/** Per-identity-key assessments for one compared pair (auditable merge rationale). */
export interface ClaimPairKeyAssessments {
  invariant: ClaimKeyAssessment;
  sink: ClaimKeyAssessment;
  rootCause: ClaimKeyAssessment;
  actor: ClaimKeyAssessment;
  asset: ClaimKeyAssessment;
}

export interface ClaimCompatibilityAssessment {
  /** 'concrete' = rule 3 (both spans present); 'semantic' = rule 4. */
  mode: 'concrete' | 'semantic';
  keyAgreement: KeyAgreement;
  /** Per-key compatibility detail behind `keyAgreement`. */
  keys: ClaimPairKeyAssessments;
  /** Whether concrete spans overlapped (always true for concrete merges). */
  spanOverlap: boolean;
  /** Meaningful shared semantic tokens between the two fingerprints. */
  sharedTokens: number;
  /** Weighted containment similarity between the semantic token sets. */
  similarity: number;
}

/**
 * Minimum number of structured identity dimensions (invariant/sink/
 * rootCause/actor/asset) that must agree (exact or strong-semantic) before a
 * WEAK-semantic key is tolerated in a concrete-range merge (review fix,
 * medium 10): two-token key overlap alone is too permissive.
 */
export const STRUCTURED_DIMENSION_AGREEMENT_FLOOR = 2;

/**
 * Assess whether two fingerprints describe the same discovery claim, and if
 * so how strong the identity agreement was. Rules 2–4 from roadmap §Phase 4;
 * rule 1 happened at construction. Returns null when incompatible.
 */
function assessFingerprintPair(
  left: ClaimFingerprint,
  right: ClaimFingerprint,
): ClaimCompatibilityAssessment | null {
  // Shared base identity for every collapse mode: same normalized type,
  // same file, same function (missing function normalizes to undefined and
  // must match exactly, mirroring the old promotionBaseKey behavior).
  if (left.normalizedType !== right.normalizedType) return null;
  if (left.file !== right.file) return null;
  if ((left.function ?? '') !== (right.function ?? '')) return null;

  // A conflicting invariantId vetoes in BOTH modes (review finding 4): two
  // candidates mapped to different invariant targets are different claims
  // even when their spans overlap. Invariant target IDs are opaque
  // identifiers, not prose — token-overlap "semantic" agreement does not
  // apply, so different ids are an explicit conflict.
  const invariant: ClaimKeyAssessment = left.invariantId && right.invariantId
    ? (left.invariantId === right.invariantId
      ? { compatibility: 'exact', sharedTokens: 0, containment: 1, strong: true }
      : { compatibility: 'conflict', sharedTokens: 0, containment: 0, strong: false })
    : { compatibility: 'unknown', sharedTokens: 0, containment: 0, strong: false };
  if (invariant.compatibility === 'conflict') return null;

  const keys: ClaimPairKeyAssessments = {
    invariant,
    sink: assessClaimKey(left.sinkKey, right.sinkKey),
    rootCause: assessClaimKey(left.rootCauseKey, right.rootCauseKey),
    actor: assessClaimKey(left.actorKey, right.actorKey),
    asset: assessClaimKey(left.assetKey, right.assetKey),
  };
  const sharedTokens = sharedTokenCount(left.semanticTokens, right.semanticTokens);
  const similarity = semanticContainment(left.semanticTokens, right.semanticTokens);

  if (left.span && right.span) {
    // Rule 2: non-overlapping concrete ranges remain distinct.
    if (!spansOverlap(left.span, right.span)) return null;
    // Rule 3: overlapping ranges collapse only when sink/root cause/asset
    // are compatible (conflict vetoes; unequal-but-semantically-equal keys
    // still collapse, marked 'semantic').
    if (keys.sink.compatibility === 'conflict' ||
        keys.rootCause.compatibility === 'conflict' ||
        keys.asset.compatibility === 'conflict') return null;
    // Concrete-merge tightening (review fix, medium 10): a WEAK-semantic key
    // (shared-token floor cleared but containment bar missed) cannot carry a
    // merge on its own — it is tolerated only when at least
    // STRUCTURED_DIMENSION_AGREEMENT_FLOOR structured dimensions agree
    // (exact or strong-semantic).
    const weakSemantic = [keys.sink, keys.rootCause, keys.asset]
      .some((key) => key.compatibility === 'semantic' && !key.strong);
    if (weakSemantic) {
      const agreedDimensions = [keys.invariant, keys.sink, keys.rootCause, keys.actor, keys.asset]
        .filter((key) => key.compatibility === 'exact' || key.strong).length;
      if (agreedDimensions < STRUCTURED_DIMENSION_AGREEMENT_FLOOR) return null;
    }
    return {
      mode: 'concrete',
      keyAgreement: summarizeAgreement([
        keys.invariant.compatibility, keys.sink.compatibility,
        keys.rootCause.compatibility, keys.asset.compatibility,
      ]),
      keys,
      spanOverlap: true,
      sharedTokens,
      similarity,
    };
  }

  // Rule 4: at least one side lacks a concrete range — semantic collapse.
  if (left.family !== right.family) return null;
  // Conflicting sink/actor/asset vetoes the collapse.
  if (keys.sink.compatibility === 'conflict' ||
      keys.actor.compatibility === 'conflict' ||
      keys.asset.compatibility === 'conflict') return null;
  if (left.family === 'other') {
    // Raised bar for the broad 'other' family: BOTH the floor and the
    // similarity score are computed on non-generic tokens only, so generic
    // vocabulary neither counts toward agreement nor pads containment.
    const leftNonGeneric = new Set([...left.semanticTokens].filter((token) => !GENERIC_SEMANTIC_TOKENS.has(token)));
    const rightNonGeneric = new Set([...right.semanticTokens].filter((token) => !GENERIC_SEMANTIC_TOKENS.has(token)));
    if (sharedTokenCount(leftNonGeneric, rightNonGeneric) < OTHER_FAMILY_SHARED_TOKEN_FLOOR) return null;
    if (semanticContainment(leftNonGeneric, rightNonGeneric) < OTHER_FAMILY_SIMILARITY_THRESHOLD) return null;
  } else {
    if (sharedTokens < SEMANTIC_SHARED_TOKEN_FLOOR) return null;
    if (similarity < SEMANTIC_SIMILARITY_THRESHOLD) return null;
  }
  return {
    mode: 'semantic',
    keyAgreement: summarizeAgreement([
      keys.invariant.compatibility, keys.sink.compatibility,
      keys.actor.compatibility, keys.asset.compatibility,
    ]),
    keys,
    spanOverlap: false,
    sharedTokens,
    similarity,
  };
}

/**
 * True when two fingerprints describe the same discovery claim.
 * Boolean wrapper over assessFingerprintPair for pairwise call sites.
 */
export function claimFingerprintsMatch(left: ClaimFingerprint, right: ClaimFingerprint): boolean {
  return assessFingerprintPair(left, right) !== null;
}

/** Convenience wrapper: does this candidate claim the same path as an
 * existing finding? Replaces candidate-promotion's pairwise comparator. */
export function candidateMatchesFindingClaim(candidate: CandidateV2, finding: FindingV2): boolean {
  return claimFingerprintsMatch(claimFingerprintForCandidate(candidate), claimFingerprintForFinding(finding));
}

// ─── Source evidence status resolution (pre-promotion) ──────────────────────

function isUnsafeCitationPath(file: string): boolean {
  if (!file || file.includes('\0')) return true;
  // Check BOTH platform absolute-path semantics (review finding 9): a
  // Windows drive-letter or UNC citation on a POSIX host must not classify
  // as a safe relative path.
  if (isAbsolute(file) || win32.isAbsolute(file)) return true;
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
      // Declared-but-unloaded evidence is NOT resolved (review finding 7):
      // without the loaded bytes there is no content hash, so the citation
      // takes the missing lane like any other unloaded source.
      return resolution.provenance
        ? {
            candidateId: candidate.id,
            status: 'resolved-evidence',
            provenance: resolution.provenance,
            reason: 'Cited file is supporting-evidence under the declared scope — evidence cannot originate a reportable primary finding.',
          }
        : {
            candidateId: candidate.id,
            status: 'missing',
            reason: 'Cited file is declared as supporting evidence under the scope but its bytes were never loaded — needs context.',
          };
    }
    return {
      candidateId: candidate.id,
      status: 'out-of-scope',
      reason: 'Cited file is outside the declared audit scope (undeclared/excluded) — visible as scope risk, not promotable.',
    };
  }

  // Whole-repo audit (or no policy): legacy loaded-set behavior — with one
  // correction (review fix, medium 14): an UNSCOPED policy can still carry
  // explicit exclusions, and an excluded citation is 'out-of-scope' (denied
  // by policy), not 'missing' (bytes never arrived).
  if (policy && !policy.scoped && policy.excluded.size > 0) {
    const rel = normalizeClaimPath(file);
    if (policy.excluded.has(file) || policy.excluded.has(rel)) {
      return {
        candidateId: candidate.id,
        status: 'out-of-scope',
        reason: 'Cited file is excluded by the repository access policy (whole-repo audit with explicit exclusions) — visible as scope risk, not promotable.',
      };
    }
  }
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

  // No source context at all (e.g. unit-level canonicalization): assume
  // loaded. Unresolved-source accounting only consumes claims built with a
  // real policy/content context.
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
 * Canonical identity string for a fingerprint: the fields that define claim
 * identity (never the candidate id). Drives the deterministic tie-breaker
 * and the stable claimId hash.
 */
function fingerprintIdentity(fingerprint: ClaimFingerprint): string {
  return [
    fingerprint.family,
    fingerprint.normalizedType,
    fingerprint.file,
    fingerprint.function ?? '',
    fingerprint.span ? `${fingerprint.span.start}-${fingerprint.span.end}` : 'no-span',
    fingerprint.invariantId ?? '',
    fingerprint.sinkKey ?? '',
    fingerprint.rootCauseKey ?? '',
    fingerprint.actorKey ?? '',
    fingerprint.assetKey ?? '',
    [...fingerprint.semanticTokens].sort().join(' '),
  ].join('::');
}

/** Stable claim identifier (review finding 13). */
export function claimIdForFingerprint(fingerprint: ClaimFingerprint): string {
  return `claim-${createHash('sha256').update(fingerprintIdentity(fingerprint)).digest('hex').slice(0, 16)}`;
}

interface PreparedCandidate {
  candidate: CandidateV2;
  fingerprint: ClaimFingerprint;
  evidence: CandidateSourceEvidenceRecord;
  identity: string;
}

interface ClaimCluster {
  members: PreparedCandidate[];
  merges: ClaimMergeRecord[];
}

/** Bucketing key (scalability note): pairwise comparison only happens within
 * an immutable base-identity bucket — the comparator requires equal
 * type/file/function anyway, so cross-bucket pairs can never merge. */
function claimBucketKey(fingerprint: ClaimFingerprint): string {
  return `${fingerprint.normalizedType}::${fingerprint.file}::${fingerprint.function ?? ''}`;
}

const KEY_AGREEMENT_ORDER: Record<KeyAgreement, number> = { exact: 2, semantic: 1, unknown: 0 };
const KEY_COMPATIBILITY_ORDER: Record<ClaimKeyCompatibility, number> = { conflict: 0, unknown: 1, semantic: 2, exact: 3 };
const MERGE_KEYS = ['invariant', 'sink', 'rootCause', 'actor', 'asset'] as const;

/** Cluster-wide aggregation of one candidate's pairwise assessments — the
 * auditable merge record (weakest link across all matched members). */
interface ClusterMergeAssessment {
  mode: 'concrete' | 'semantic';
  keyAgreement: KeyAgreement;
  matchedMemberIds: string[];
  spanOverlap: boolean;
  sharedTokenCount: number;
  similarity: number;
  keyCompatibility: Record<(typeof MERGE_KEYS)[number], ClaimKeyCompatibility>;
}

/**
 * A candidate may join a cluster only when it is compatible with EVERY
 * current member's fingerprint (review finding 3) — representative-based
 * greedy merging could bridge mutually-incompatible ranges
 * (A(1-10)/B(8-20)/C(18-30)); member-wise compatibility cannot.
 */
function assessAgainstCluster(
  fingerprint: ClaimFingerprint,
  cluster: ClaimCluster,
): ClusterMergeAssessment | null {
  let mode: 'concrete' | 'semantic' = 'concrete';
  let keyAgreement: KeyAgreement = 'exact';
  let spanOverlap = true;
  let sharedTokenCount = Number.POSITIVE_INFINITY;
  let similarity = Number.POSITIVE_INFINITY;
  const matchedMemberIds: string[] = [];
  const keyCompatibility = {
    invariant: 'exact', sink: 'exact', rootCause: 'exact', actor: 'exact', asset: 'exact',
  } as Record<(typeof MERGE_KEYS)[number], ClaimKeyCompatibility>;
  for (const member of cluster.members) {
    const assessment = assessFingerprintPair(member.fingerprint, fingerprint);
    if (!assessment) return null;
    matchedMemberIds.push(member.candidate.id);
    if (assessment.mode === 'semantic') {
      mode = 'semantic';
      spanOverlap = false;
    }
    if (KEY_AGREEMENT_ORDER[assessment.keyAgreement] < KEY_AGREEMENT_ORDER[keyAgreement]) {
      keyAgreement = assessment.keyAgreement;
    }
    // Weakest-link stats: the merge is only as strong as its weakest member
    // pairing (complete-link semantics, mirrored in the audit record).
    sharedTokenCount = Math.min(sharedTokenCount, assessment.sharedTokens);
    similarity = Math.min(similarity, assessment.similarity);
    for (const key of MERGE_KEYS) {
      const compatibility = assessment.keys[key].compatibility;
      if (KEY_COMPATIBILITY_ORDER[compatibility] < KEY_COMPATIBILITY_ORDER[keyCompatibility[key]]) {
        keyCompatibility[key] = compatibility;
      }
    }
  }
  return {
    mode,
    keyAgreement,
    matchedMemberIds,
    spanOverlap,
    sharedTokenCount,
    similarity: Number(similarity.toFixed(3)),
    keyCompatibility,
  };
}

const MERGE_ANNOTATION_MARKER = 'same canonical discovery claim';

/**
 * Reduce contributor-level policy state to the claim (release-blocker fix).
 * A claim inherits known-risk tags and runtime blockers from EVERY
 * contributor, not just the representative: a merged-out duplicate's
 * authoritative notABugRuleMatch or auditRediscoveryMatch must still reach
 * the falsifier and reportability reducer.
 */
function reduceClaimPolicy(members: PreparedCandidate[]): ClaimPolicyReduction {
  const knownRiskContributorIds: string[] = [];
  const knownRiskKinds = new Set<'audit-rediscovery' | 'not-a-bug-rule'>();
  const runtimeDependencies: string[] = [];
  const seenRuntime = new Set<string>();
  const statuses = new Set<string>();
  const severities = new Set<string>();
  for (const member of members) {
    const candidate = member.candidate;
    if (candidate.auditRediscoveryMatch || candidate.notABugRuleMatch) {
      knownRiskContributorIds.push(candidate.id);
      if (candidate.auditRediscoveryMatch) knownRiskKinds.add('audit-rediscovery');
      if (candidate.notABugRuleMatch) knownRiskKinds.add('not-a-bug-rule');
    }
    if (candidate.runtimeDependency && !seenRuntime.has(candidate.runtimeDependency)) {
      seenRuntime.add(candidate.runtimeDependency);
      runtimeDependencies.push(candidate.runtimeDependency);
    }
    statuses.add(candidate.status);
    if (candidate.severityGuess) severities.add(candidate.severityGuess);
  }
  const distinctStatuses = [...statuses].sort();
  return {
    anyAuthoritativeKnownRisk: knownRiskContributorIds.length > 0,
    knownRiskContributorIds,
    knownRiskKinds: [...knownRiskKinds].sort(),
    runtimeDependencies,
    distinctStatuses,
    conflictingStatus: distinctStatuses.length > 1,
    conflictingSeverity: severities.size > 1,
  };
}

/**
 * Collapse raw candidates into canonical discovery claims using the shared
 * comparator. Every collapsed candidate contributes its ID, hunter, full
 * contribution record, and source-evidence record to the surviving claim —
 * nothing is silently dropped (rule 5).
 *
 * Deterministic by construction (review finding 12): candidates are
 * processed in rank order with a normalized-fingerprint-identity +
 * candidate-id tie-breaker, so the claim set, representatives, and claimIds
 * are arrival-order independent for a fixed input set.
 */
export function canonicalizeDiscoveryClaims(
  candidates: CandidateV2[],
  sourceContext?: ClaimSourceContext,
  options?: CanonicalizeOptions,
): CanonicalDiscoveryClaim[] {
  const rank = options?.rank ?? defaultClaimRank;
  const prepared: PreparedCandidate[] = candidates.map((candidate) => {
    const fingerprint = claimFingerprintForCandidate(candidate);
    return {
      candidate,
      fingerprint,
      evidence: resolveCandidateSourceEvidence(candidate, sourceContext),
      identity: fingerprintIdentity(fingerprint),
    };
  });
  prepared.sort((left, right) =>
    (rank(right.candidate) - rank(left.candidate)) ||
    left.identity.localeCompare(right.identity) ||
    left.candidate.id.localeCompare(right.candidate.id));

  const buckets = new Map<string, ClaimCluster[]>();
  for (const item of prepared) {
    const bucketKey = claimBucketKey(item.fingerprint);
    let clusters = buckets.get(bucketKey);
    if (!clusters) {
      clusters = [];
      buckets.set(bucketKey, clusters);
    }
    let target: ClaimCluster | undefined;
    let assessment: ClusterMergeAssessment | undefined;
    for (const cluster of clusters) {
      const result = assessAgainstCluster(item.fingerprint, cluster);
      if (result) {
        target = cluster;
        assessment = result;
        break;
      }
    }
    if (!target || !assessment) {
      clusters.push({ members: [item], merges: [] });
      continue;
    }
    target.members.push(item);
    target.merges.push({
      candidateId: item.candidate.id,
      mode: assessment.mode,
      keyAgreement: assessment.keyAgreement,
      matchedMemberIds: assessment.matchedMemberIds,
      spanOverlap: assessment.spanOverlap,
      sharedTokenCount: assessment.sharedTokenCount,
      similarity: assessment.similarity,
      keyCompatibility: assessment.keyCompatibility,
    });
  }

  const claims: CanonicalDiscoveryClaim[] = [];
  for (const clusters of buckets.values()) {
    for (const cluster of clusters) {
      // The representative is the first member: highest rank, ties broken by
      // normalized fingerprint identity then candidate id — deterministic.
      const representative = cluster.members[0];
      const mergedCandidateIds = cluster.members.map((member) => member.candidate.id);
      const contributingHunters = [...new Set(cluster.members.map((member) => member.candidate.hunter))];
      if (cluster.members.length > 1) {
        // Merge visibility annotation (moved here from coordinator's
        // deduplicateCandidates): lead-queue novelty scoring and the report
        // ledger read duplicateRisk, so the representative must carry the
        // merge signal no matter which stage canonicalized.
        const losers = mergedCandidateIds.filter((id) => id !== representative.candidate.id);
        const annotation = `Deduped related candidate(s) ${losers.join(', ')} (hunters: ${contributingHunters.join(', ')}); same canonical discovery claim (family: ${representative.fingerprint.family}).`;
        if (!representative.candidate.duplicateRisk?.includes(MERGE_ANNOTATION_MARKER)) {
          representative.candidate.duplicateRisk = [representative.candidate.duplicateRisk, annotation]
            .filter(Boolean)
            .join(' ');
        }
      }
      claims.push({
        claimId: claimIdForFingerprint(representative.fingerprint),
        fingerprint: representative.fingerprint,
        candidate: representative.candidate,
        mergedCandidateIds,
        contributingHunters,
        contributions: cluster.members.map((member) => ({
          candidateId: member.candidate.id,
          hunter: member.candidate.hunter,
          round: member.candidate.round,
          batch: member.candidate.batch,
          evidence: member.candidate.evidence,
          hypothesis: member.candidate.hypothesis,
          nextProbe: member.candidate.nextProbe,
          blocker: member.candidate.blocker,
          rootCause: member.candidate.rootCause,
          actor: member.candidate.actor,
          asset: member.candidate.impactAsset,
          status: member.candidate.status,
          severityGuess: member.candidate.severityGuess,
          lifecycleStage: member.candidate.lifecycleStage,
          runtimeDependency: member.candidate.runtimeDependency,
          falsificationCondition: member.candidate.falsificationCondition,
          controlledVariables: member.candidate.controlledVariables,
          sourcePremises: member.candidate.sourcePremises?.map((premise) => ({ ...premise })),
          sourcePremiseEvidence: member.candidate.sourcePremises?.map((premise) => {
            const sourceEvidence = resolveCandidateSourceEvidence({ ...member.candidate, file: premise.file }, sourceContext);
            const contents = sourceEvidence.status === 'resolved-evidence'
              ? sourceContext?.evidenceContents : sourceContext?.primaryContents;
            const content = contents?.get(premise.file) ?? contents?.get(normalizeClaimPath(premise.file));
            const contentHash = sourceEvidence.provenance?.contentHash ??
              (sourceEvidence.status === 'loaded' && content !== undefined ? hashFileContent(content) : undefined);
            return { file: premise.file, sourceEvidence, contentHash };
          }),
          sourcePremiseValidation: member.candidate.sourcePremiseValidation,
          probeType: member.candidate.probeType,
          auditRediscoveryMatch: member.candidate.auditRediscoveryMatch,
          notABugRuleMatch: member.candidate.notABugRuleMatch,
          sourceEvidence: member.evidence,
        })),
        policy: reduceClaimPolicy(cluster.members),
        mergeRationale: cluster.merges,
        sourceEvidence: {
          status: representative.evidence.status,
          provenance: representative.evidence.provenance,
          reason: representative.evidence.reason,
          records: cluster.members.map((member) => member.evidence),
        },
      });
    }
  }

  return claims;
}

// ─── Serialization (reporting) ───────────────────────────────────────────────

/** Cap on serialized contributions per claim — a pathologically merged
 * claim would otherwise bloat the JSON report. In-memory claims keep the
 * full list; only serialization truncates (with a count). */
export const SERIALIZED_CONTRIBUTIONS_CAP = 25;

/**
 * JSON-serializable view of the canonical claim set (review finding 15):
 * claimId, fingerprint identity fields, representative, structured
 * contributions with per-contribution source status, the claim-level policy
 * reduction, and the merge rationale (concrete-vs-semantic + key agreement +
 * per-key/span/token detail) so operators can audit every collapse decision.
 * Contributions are capped at
 * {@link SERIALIZED_CONTRIBUTIONS_CAP} with `contributionsTruncated`
 * recording how many were omitted.
 */
export function serializeCanonicalClaims(claims: CanonicalDiscoveryClaim[]): Array<Record<string, unknown>> {
  return claims.map((claim) => ({
    claimId: claim.claimId,
    fingerprint: {
      family: claim.fingerprint.family,
      normalizedType: claim.fingerprint.normalizedType,
      file: claim.fingerprint.file,
      function: claim.fingerprint.function,
      span: claim.fingerprint.span,
      invariantId: claim.fingerprint.invariantId,
      sinkKey: claim.fingerprint.sinkKey,
      rootCauseKey: claim.fingerprint.rootCauseKey,
      actorKey: claim.fingerprint.actorKey,
      assetKey: claim.fingerprint.assetKey,
      semanticTokens: [...claim.fingerprint.semanticTokens].sort(),
    },
    representativeCandidateId: claim.candidate.id,
    mergedCandidateIds: claim.mergedCandidateIds,
    contributingHunters: claim.contributingHunters,
    mergeRationale: claim.mergeRationale,
    // Claim-level policy reduction — gates consult this, so the report must
    // show it (a losing contribution's known-risk match is visible here).
    policy: claim.policy,
    sourceEvidence: {
      status: claim.sourceEvidence.status,
      reason: claim.sourceEvidence.reason,
      provenance: claim.sourceEvidence.provenance,
    },
    contributionsTruncated: Math.max(0, claim.contributions.length - SERIALIZED_CONTRIBUTIONS_CAP),
    contributions: claim.contributions.slice(0, SERIALIZED_CONTRIBUTIONS_CAP).map((contribution) => ({
      candidateId: contribution.candidateId,
      hunter: contribution.hunter,
      round: contribution.round,
      batch: contribution.batch,
      evidence: contribution.evidence,
      hypothesis: contribution.hypothesis,
      nextProbe: contribution.nextProbe,
      blocker: contribution.blocker,
      rootCause: contribution.rootCause,
      actor: contribution.actor,
      asset: contribution.asset,
      status: contribution.status,
      severityGuess: contribution.severityGuess,
      lifecycleStage: contribution.lifecycleStage,
      runtimeDependency: contribution.runtimeDependency,
      falsificationCondition: contribution.falsificationCondition,
      controlledVariables: contribution.controlledVariables,
      sourcePremises: contribution.sourcePremises,
      sourcePremiseEvidence: contribution.sourcePremiseEvidence,
      sourcePremiseValidation: contribution.sourcePremiseValidation,
      probeType: contribution.probeType,
      auditRediscoveryMatch: contribution.auditRediscoveryMatch,
      notABugRuleMatch: contribution.notABugRuleMatch,
      sourceStatus: contribution.sourceEvidence.status,
      sourceReason: contribution.sourceEvidence.reason,
      provenance: contribution.sourceEvidence.provenance,
    })),
  }));
}
