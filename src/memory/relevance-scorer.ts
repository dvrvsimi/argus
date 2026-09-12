/**
 * Memory finding relevance scorer.
 *
 * Replaces the legacy ad-hoc cumulative scoring in memory/store.ts's
 * scoreFinding() at hunt-injection time. Designed against the 2026-06-02
 * design review:
 *
 *   - Protocol-id and protocol-type are weighted EQUALLY (0.25 each) —
 *     user-requested. Strongest single signal pair.
 *   - Surface-family overlap, attack-class match, and description keyword
 *     overlap fill the middle band.
 *   - Severity-weighted verdict quality replaces the old cumulative
 *     verdict bonus. Severity is the quality axis we care about.
 *   - NO BOUNTY signal anywhere. The reviewer is concerned with severity,
 *     not paid-out dollar amount.
 *   - NO RECENCY DECAY. Audited code is point-in-time evidence; a
 *     finding from 2 years ago is just as valid as one from yesterday
 *     IF the verdict status and severity didn't change since. The
 *     audited code at the time-of-finding is what the memory captures.
 *   - NO HARD EXCLUDE. Disproved / false-positive findings flow through as
 *     NEGATIVE-SIGNAL EVIDENCE. Eligibility rejections remain unresolved.
 *     The existing
 *     formatHuntMemoryContext shows the status in the prompt so the
 *     hunter can read "this pattern was disproved last time, don't
 *     re-discover".
 *
 * Total weights sum to 1.00, so scores are bounded in [0, 1].
 */

import type { MemoryFindingRecord } from './store.js';
import { envNonNegativeInt } from '../utils/env.js';

export const RELEVANCE_WEIGHTS = {
  protocolId: 0.25,
  protocolType: 0.25,
  surfaceJaccard: 0.15,
  attackClass: 0.10,
  keywordOverlap: 0.10,
  severityQuality: 0.15,
} as const;

const TOTAL_WEIGHT =
  RELEVANCE_WEIGHTS.protocolId +
  RELEVANCE_WEIGHTS.protocolType +
  RELEVANCE_WEIGHTS.surfaceJaccard +
  RELEVANCE_WEIGHTS.attackClass +
  RELEVANCE_WEIGHTS.keywordOverlap +
  RELEVANCE_WEIGHTS.severityQuality;

// Defensive: if a future weight change miscounts and the sum drifts, the
// scoring assertion at the bottom would clamp + warn.
if (Math.abs(TOTAL_WEIGHT - 1.0) > 1e-9) {
  console.error(
    `[RELEVANCE_SCORER] Weights sum to ${TOTAL_WEIGHT.toFixed(4)} but must equal 1.0. Edit RELEVANCE_WEIGHTS.`,
  );
}

const SEVERITY_TIER: Record<string, number> = {
  critical: 1.0,
  high: 0.8,
  medium: 0.6,
  low: 0.4,
  info: 0.2,
  informational: 0.2,
};

/**
 * Verdict modifier — multiplied by severity to produce the quality factor.
 * Confirmed findings retain full severity weight; disproved findings retain
 * HALF (they are valuable negative-signal evidence, not zero). The user
 * directive "include as negative signal evidence" sets the disproved
 * floor at 0.5 instead of zero.
 */
const VERDICT_MODIFIER: Record<string, number> = {
  // Positive-signal verdicts.
  true_positive: 1.0,
  accepted: 1.0,
  submitted: 0.9,
  confirmed: 1.0,
  partial: 0.7,
  triage: 0.7,
  'needs-context': 0.7,
  'gate-rejected': 0.7,
  // Legacy wire value normalized semantically to gate-rejected.
  'failed-validation': 0.7,
  'needs-poc': 0.6,
  // Negative-signal verdicts (kept as negative evidence).
  false_positive: 0.5,
  disproved: 0.5,
  rejected: 0.5,
  // Validator-issue verdicts (ambiguous — kept low but non-zero).
  'validator-error': 0.4,
  'validator-parse-error': 0.4,
  'validator-inconclusive': 0.4,
  // Provider refusal/failure (roadmap §2.4) — never assessed, same low weight.
  'unassessed': 0.4,
  // Default.
  unknown: 0.5,
};

export interface MemoryScorerContext {
  protocolId: string | undefined;
  protocolType: string | undefined;
  surfaceFamilies: string[];
  /** Attack-class hints from the current run's invariant targets. */
  invariantTargetTypes?: string[];
  /** Free-text the hunter cares about — invariant descriptions, profile
   *  notes, recon hypothesis statements. Tokenized for keyword overlap. */
  invariantTargetDescriptions?: string[];
}

export interface ScoredMemory {
  record: MemoryFindingRecord;
  score: number;
  factors: {
    protocolIdMatch: number;
    protocolTypeMatch: number;
    surfaceJaccard: number;
    attackClassMatch: number;
    keywordOverlap: number;
    severityQuality: number;
  };
}

const STOPWORDS = new Set([
  'the', 'a', 'an', 'and', 'or', 'but', 'is', 'are', 'was', 'were', 'be', 'been',
  'being', 'have', 'has', 'had', 'do', 'does', 'did', 'can', 'could', 'should',
  'would', 'may', 'might', 'must', 'shall', 'will', 'this', 'that', 'these',
  'those', 'it', 'its', 'for', 'from', 'to', 'in', 'on', 'of', 'by', 'as', 'at',
  'into', 'onto', 'with', 'without', 'about', 'against', 'between', 'through',
  'after', 'before', 'over', 'under', 'because', 'until', 'while', 'so', 'than',
  'too', 'very', 'just', 'also', 'such', 'only',
]);

function tokenize(text: string): Set<string> {
  return new Set(
    text
      .toLowerCase()
      .split(/[^a-z0-9_]+/u)
      .filter((t) => t.length >= 3 && !STOPWORDS.has(t)),
  );
}

function scoreSurfaceJaccard(memorySurfaces: string[], runSurfaces: string[]): number {
  if (memorySurfaces.length === 0 && runSurfaces.length === 0) return 0;
  const a = new Set(memorySurfaces.map((s) => s.toLowerCase()));
  const b = new Set(runSurfaces.map((s) => s.toLowerCase()));
  if (a.size === 0 || b.size === 0) return 0;
  let intersect = 0;
  for (const x of a) if (b.has(x)) intersect++;
  const union = a.size + b.size - intersect;
  return union > 0 ? intersect / union : 0;
}

function scoreAttackClass(memoryType: string, runTypes: string[]): number {
  if (runTypes.length === 0) return 0;
  const m = (memoryType ?? '').toLowerCase().trim();
  if (m.length === 0) return 0;
  for (const r of runTypes) {
    const rt = (r ?? '').toLowerCase().trim();
    if (rt.length === 0) continue;
    if (m === rt || m.includes(rt) || rt.includes(m)) return 1;
  }
  return 0;
}

function scoreKeywordOverlap(memoryDescription: string, runTokens: Set<string>): number {
  if (runTokens.size === 0) return 0;
  const memoryTokens = tokenize(memoryDescription);
  if (memoryTokens.size === 0) return 0;
  let overlap = 0;
  for (const t of memoryTokens) if (runTokens.has(t)) overlap++;
  // Normalize by the smaller set's size, capped at 25 to avoid one
  // verbose description dominating. A finding sharing 5 keywords with the
  // current run's 25 invariant tokens has 5/25 = 0.2 contribution; one
  // sharing 20 of 25 has 0.8. Linear normalization is intentional —
  // tf-idf-style log-decay would over-penalize specific protocols.
  const denom = Math.min(memoryTokens.size, runTokens.size, 25);
  return Math.min(1, overlap / denom);
}

function scoreSeverityQuality(memory: MemoryFindingRecord): number {
  const sev = (memory.severity ?? 'medium').toLowerCase();
  const sevTier = SEVERITY_TIER[sev] ?? 0.5;
  const verdict = (
    memory.verdict_status ?? memory.falsification_status ?? 'unknown'
  ).toLowerCase();
  const verdictMod = VERDICT_MODIFIER[verdict] ?? 0.5;
  return sevTier * verdictMod;
}

/**
 * Score a single memory record's relevance to the current audit run.
 * Returns a deterministic score in [0, 1] with per-factor breakdown.
 */
export function scoreMemoryRelevance(
  memory: MemoryFindingRecord,
  ctx: MemoryScorerContext,
  preTokenizedRunTokens?: Set<string>,
): ScoredMemory {
  const runTokens =
    preTokenizedRunTokens ??
    buildRunTokenSet(ctx.invariantTargetDescriptions ?? [], ctx.surfaceFamilies ?? []);

  const factors = {
    protocolIdMatch:
      ctx.protocolId && memory.protocol_id === ctx.protocolId ? 1 : 0,
    protocolTypeMatch:
      ctx.protocolType && memory.protocol_type === ctx.protocolType ? 1 : 0,
    surfaceJaccard: scoreSurfaceJaccard(
      memory.surface_families ?? [],
      ctx.surfaceFamilies ?? [],
    ),
    attackClassMatch: scoreAttackClass(memory.type ?? '', ctx.invariantTargetTypes ?? []),
    keywordOverlap: scoreKeywordOverlap(memory.description ?? '', runTokens),
    severityQuality: scoreSeverityQuality(memory),
  };

  const score =
    RELEVANCE_WEIGHTS.protocolId * factors.protocolIdMatch +
    RELEVANCE_WEIGHTS.protocolType * factors.protocolTypeMatch +
    RELEVANCE_WEIGHTS.surfaceJaccard * factors.surfaceJaccard +
    RELEVANCE_WEIGHTS.attackClass * factors.attackClassMatch +
    RELEVANCE_WEIGHTS.keywordOverlap * factors.keywordOverlap +
    RELEVANCE_WEIGHTS.severityQuality * factors.severityQuality;

  return { record: memory, score: Math.min(1, Math.max(0, score)), factors };
}

/**
 * Build the run-side token bag once, reuse across all memory records.
 */
export function buildRunTokenSet(
  invariantDescriptions: string[],
  surfaceFamilies: string[],
): Set<string> {
  const tokens = new Set<string>();
  for (const d of invariantDescriptions) {
    for (const t of tokenize(d)) tokens.add(t);
  }
  for (const s of surfaceFamilies) {
    const norm = s.toLowerCase().trim();
    if (norm.length >= 3) tokens.add(norm);
  }
  return tokens;
}

/**
 * Return the top-K most relevant memories for the given context. Default
 * K is 70 (env-overridable via ARGUS_MEMORY_TOP_K). No hard exclusion —
 * disproved/false-positive findings remain in the candidate set as
 * NEGATIVE-SIGNAL evidence and are ranked alongside positive findings;
 * the consumer (formatHuntMemoryContext) reads the verdict_status field
 * to differentiate them in the hunter prompt.
 */
export function topKByRelevance(
  memories: MemoryFindingRecord[],
  ctx: MemoryScorerContext,
  k?: number,
): ScoredMemory[] {
  if (memories.length === 0) return [];
  const limit =
    typeof k === 'number'
      ? Math.max(0, k)
      : envNonNegativeInt('ARGUS_MEMORY_TOP_K') ?? 70;

  const runTokens = buildRunTokenSet(
    ctx.invariantTargetDescriptions ?? [],
    ctx.surfaceFamilies ?? [],
  );
  const scored = memories.map((m) => scoreMemoryRelevance(m, ctx, runTokens));
  scored.sort((a, b) => b.score - a.score);
  return scored.slice(0, limit);
}
