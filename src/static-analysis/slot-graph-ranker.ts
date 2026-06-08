/**
 * Heuristic ranker for slot-graph reach-pairs.
 *
 * Tier 2 ships these contributions:
 *   +5  reentrant pair (W→R path crosses an external-call boundary)
 *   +3  viaCallback (W→R path crosses a user-supplied callback target)
 *   +3  read function name matches /transfer|withdraw|seize|claim|auth|allowance/i
 *   +2  write function is external-or-public (attacker-reachable)
 *   +1  slot type / name suggests balances or admin authority
 *   -3  write function is privileged-only (admin-gated modifier)
 *
 * The scoring is intentionally additive and pure-functional so any rule
 * can be added/removed without behavioral coupling. Tier 1 will add rules
 * that depend on `extractedGates` (e.g. "+4 when ALL gates between W and
 * R depend on attacker-mutable slots") — those rules will be skipped here
 * when `pair.extractedGates` is absent.
 */

import {
  type CompositeAttackProfile,
  type ProfileRankingWeights,
  type RankedHypothesis,
  type ReachPair,
  type ScoreContribution,
} from './slot-graph-types.js';

/** Default per-protocol score deltas used when the profile section is
 * absent OR when a specific weight isn't overridden. Tuning here
 * applies to every protocol that doesn't override; profile-side
 * `ranking` keys take precedence per-protocol. */
const DEFAULT_PROFILE_WEIGHTS: Required<{
  bonuses: Required<NonNullable<ProfileRankingWeights['bonuses']>>;
  penalties: Required<NonNullable<ProfileRankingWeights['penalties']>>;
}> = {
  bonuses: {
    valueBearingSlot: 3,
    dispatcherFunction: 2,
    snapshotBoundFunction: 3,
    transientLockSlot: 2,
    highLeverageInvariantSlot: 2,
  },
  penalties: {
    falsePositiveSlot: -5,
  },
};

function resolveBonus(
  profile: CompositeAttackProfile | undefined,
  key: keyof typeof DEFAULT_PROFILE_WEIGHTS['bonuses'],
): number {
  return profile?.ranking?.bonuses?.[key]
    ?? DEFAULT_PROFILE_WEIGHTS.bonuses[key];
}

function resolvePenalty(
  profile: CompositeAttackProfile | undefined,
  key: keyof typeof DEFAULT_PROFILE_WEIGHTS['penalties'],
): number {
  return profile?.ranking?.penalties?.[key]
    ?? DEFAULT_PROFILE_WEIGHTS.penalties[key];
}

/** True when `qualifiedName` (e.g. `Midnight::multicall`) appears in
 * the profile's qualified-function list. Match is exact — profiles
 * carry the canonical IDs the extractor emits. */
function inFnList(
  list: readonly string[] | undefined,
  contract: string,
  fn: string,
): boolean {
  if (!list || list.length === 0) return false;
  const qn = `${contract}::${fn}`;
  // Fast path: O(N) over the list. Profile lists are small (≤50 entries
  // typically) so we don't intern into a Set here.
  return list.indexOf(qn) !== -1;
}

/** Pattern matches function names that consume the read slot to make a
 * value-flow decision. Each match earns +3. */
const VALUE_FLOW_FUNCTION_RE =
  /(transfer|withdraw|seize|claim|auth|allowance|approve|mint|redeem|borrow|liquidate|settle)/i;

/** Pattern matches slot names/types that encode balances or admin authority. */
const VALUE_SLOT_NAME_RE =
  /(balance|debt|credit|deposit|withdrawable|owner|admin|role|operator|authoriz)/i;

export interface RankerOptions {
  /** Maximum hypotheses to return after sorting. Default 50. */
  maxHypotheses?: number;
  /** Minimum score (inclusive). Anything below is dropped before the cap.
   * Default 1 — purely negative-scored pairs are not worth an LLM call. */
  minScore?: number;
  /** Per-protocol composite-attack knowledge. When absent the ranker
   * applies only generic rules; when present each profile-driven rule
   * fires per the declared slot / function lists with profile-supplied
   * weights (falling back to DEFAULT_PROFILE_WEIGHTS per key). */
  profile?: CompositeAttackProfile;
}

const DEFAULT_OPTS: Required<Pick<RankerOptions, 'maxHypotheses' | 'minScore'>> = {
  // Reduced from 50 → 15 after run9 demonstrated the slot-graph hunter
  // exhausted output budget on a single hypothesis when many were
  // injected. The hunter prompt's per-candidate verdict format is tight,
  // but cumulative output scales linearly with the count. The ranker
  // already top-sorts; 15 captures the high-leverage signal.
  maxHypotheses: 15,
  minScore: 1,
};

/** Public entry point. Ranks pairs by heuristic score and returns the top-N. */
export function rankPairs(
  pairs: ReachPair[],
  options: RankerOptions = {},
): RankedHypothesis[] {
  const opts = { ...DEFAULT_OPTS, ...options };
  const ranked: RankedHypothesis[] = [];
  for (const pair of pairs) {
    const { score, contributions } = scorePair(pair, options.profile);
    if (score < opts.minScore) continue;
    ranked.push({
      hypothesisId: hypothesisId(pair),
      pair,
      score,
      scoreBreakdown: contributions,
      summary: summarizePair(pair, score),
    });
  }
  // Sort by score descending; for ties, prefer reentrant pairs first so
  // the LLM dispatcher sees the highest-confidence composites first.
  ranked.sort((a, b) => {
    if (b.score !== a.score) return b.score - a.score;
    if (a.pair.reentrant !== b.pair.reentrant) return a.pair.reentrant ? -1 : 1;
    return a.hypothesisId.localeCompare(b.hypothesisId);
  });
  return ranked.slice(0, opts.maxHypotheses);
}

/** Exposed for tests. Computes the raw score and breakdown for a single pair. */
export function scorePair(
  pair: ReachPair,
  profile?: CompositeAttackProfile,
): {
  score: number;
  contributions: ScoreContribution[];
} {
  const contributions: ScoreContribution[] = [];

  if (pair.reentrant) {
    contributions.push({
      rule: 'reentrant-path',
      delta: 5,
      reason: 'W→R path crosses an external-call boundary',
    });
  }
  if (pair.viaCallback) {
    contributions.push({
      rule: 'callback-target',
      delta: 3,
      reason: 'W→R path crosses an attacker-supplied callback method',
    });
  }
  if (VALUE_FLOW_FUNCTION_RE.test(pair.read.function)) {
    contributions.push({
      rule: 'value-flow-read',
      delta: 3,
      reason: `read function ${pair.read.function} consumes the slot for value or authorization`,
    });
  }
  if (pair.write.functionVisibility === 'external' || pair.write.functionVisibility === 'public') {
    contributions.push({
      rule: 'attacker-reachable-write',
      delta: 2,
      reason: `write site is ${pair.write.functionVisibility} (caller can drive it)`,
    });
  }
  // Slot-name heuristic uses both the slotId and the read function — a
  // value-bearing slot (balance, role) read by a value-flow function is
  // worth probing.
  if (VALUE_SLOT_NAME_RE.test(pair.slotId)) {
    contributions.push({
      rule: 'value-bearing-slot',
      delta: 1,
      reason: `slotId ${pair.slotId} suggests balance or authority`,
    });
  }
  // Privileged write: drop the pair below typical promotion floor.
  // STRUCTURAL detection via slither's `is_protected()` heuristic — the
  // Python extractor sets `isPrivileged` when the containing function
  // reverts on any msg.sender comparison (modifier OR inline check).
  // Protocol-agnostic; replaces the Midnight-specific name list.
  if (pair.write.isPrivileged) {
    contributions.push({
      rule: 'privileged-write',
      delta: -3,
      reason: 'write function guarded by a msg.sender / role check (admin path)',
    });
  }

  // Attacker-controlled dispatch: the write or read function dispatches
  // an external/low-level call whose destination flows from a function
  // parameter or unprotected state slot. This is the protocol-agnostic
  // replacement for the Midnight-specific CALLBACK_INTERFACE_METHODS
  // name list. +3 because the dispatch surface is exactly the high-
  // leverage class composite attacks live in.
  if (
    pair.write.hasAttackerControlledDispatch ||
    pair.read.hasAttackerControlledDispatch
  ) {
    contributions.push({
      rule: 'attacker-controlled-dispatch',
      delta: 3,
      reason: 'write or read function dispatches an external call to a parameter- or unprotected-state-derived address',
    });
  }

  // +2: value-flow taint. The written value data-depends on caller-supplied
  // input (slither `is_dependent`). A tainted write to a value-bearing or
  // reachable slot is the canonical "attacker input reaches a storage write"
  // composite — the one the value-flow extractor exists to surface. Absent on
  // legacy artifacts (treated as false), so this never penalizes old caches.
  if (pair.write.tainted) {
    contributions.push({
      rule: 'tainted-write',
      delta: 2,
      reason: `write value flows from caller input${
        pair.write.taintSources?.length ? ` (${pair.write.taintSources.join(', ')})` : ''
      }`,
    });
  }

  // +2: transient slots crossed by reentry are the rarest and highest-
  // leverage class (locks, reentry guards, atomicity primitives). Only
  // fires when the pair is reentrant — a transient slot read/written
  // without reentry is just function-local bookkeeping.
  //
  // The detection now uses the `slotIsTransient` flag the Python
  // extractor stamps on every pair at generation time. The previous
  // `slotId.startsWith('transient::')` check missed Solidity-keyword
  // transient slots (AggLayer's `transient uint64`), which produce a
  // regular `Contract::var` slotId with `isTransient: true` on the
  // SlotDescriptor.
  if (pair.reentrant && pair.slotIsTransient) {
    contributions.push({
      rule: 'transient-reentry-slot',
      delta: 2,
      reason: 'transient slot crossed by an external-call boundary (lock/guard semantics)',
    });
  }

  // +1: assembly site adds inspection value because slither's symbolic
  // model is fuzzier inside assembly. A write inside `assembly { ... }`
  // that's read outside is worth a closer look.
  if (pair.write.viaAssembly && !pair.read.viaAssembly) {
    contributions.push({
      rule: 'assembly-write-non-assembly-read',
      delta: 1,
      reason: 'write happens inside assembly, read in normal Solidity (translation surface)',
    });
  }

  // +1: delegatecall surface. A site reached through a delegatecall
  // chain raises storage-layout-match concerns that the LLM should
  // probe.
  if (pair.write.viaDelegatecall || pair.read.viaDelegatecall) {
    contributions.push({
      rule: 'delegatecall-surface',
      delta: 1,
      reason: 'write or read site is reached through a delegatecall (layout/auth concern)',
    });
  }

  // -2: writes inside a constructor only fire at deployment and cannot
  // be re-triggered. They still get logged so reviewers can see them,
  // but are pushed below the promotion floor.
  if (
    pair.write.function === '<constructor>' ||
    pair.write.function === 'slitherConstructorConstantVariables'
  ) {
    contributions.push({
      rule: 'constructor-write',
      delta: -2,
      reason: 'write happens in the constructor (one-shot, not re-triggerable)',
    });
  }

  // ── Profile-driven rules (only fire when a profile is provided) ───
  // Each rule joins the mechanical artifact against per-protocol
  // declarative knowledge. Weights resolve through the profile's
  // ranking.bonuses/penalties (defaulting to DEFAULT_PROFILE_WEIGHTS).
  if (profile) {
    if (profile.valueBearingSlots?.includes(pair.slotId)) {
      contributions.push({
        rule: 'profile-value-bearing-slot',
        delta: resolveBonus(profile, 'valueBearingSlot'),
        reason: `slot ${pair.slotId} declared value-bearing in protocol profile`,
      });
    }
    if (profile.falsePositiveSlots?.includes(pair.slotId)) {
      contributions.push({
        rule: 'profile-false-positive-slot',
        delta: resolvePenalty(profile, 'falsePositiveSlot'),
        reason: `slot ${pair.slotId} marked false-positive in protocol profile`,
      });
    }
    if (
      inFnList(profile.dispatcherFunctions, pair.write.contract, pair.write.function) ||
      inFnList(profile.dispatcherFunctions, pair.read.contract, pair.read.function)
    ) {
      contributions.push({
        rule: 'profile-dispatcher-function',
        delta: resolveBonus(profile, 'dispatcherFunction'),
        reason: 'write or read function declared as multicall/router dispatcher in profile',
      });
    }
    if (
      inFnList(profile.snapshotBoundFunctions, pair.write.contract, pair.write.function) ||
      inFnList(profile.snapshotBoundFunctions, pair.read.contract, pair.read.function)
    ) {
      contributions.push({
        rule: 'profile-snapshot-bound-function',
        delta: resolveBonus(profile, 'snapshotBoundFunction'),
        reason: 'write or read function validates a caller-supplied snapshot (per profile)',
      });
    }
    if (profile.transientLockSlots?.includes(pair.slotId)) {
      contributions.push({
        rule: 'profile-transient-lock-slot',
        delta: resolveBonus(profile, 'transientLockSlot'),
        reason: `slot ${pair.slotId} declared transient reentry lock in protocol profile`,
      });
    }
    if (
      profile.highLeverageInvariants?.some((inv) => inv.slot === pair.slotId)
    ) {
      contributions.push({
        rule: 'profile-high-leverage-invariant-slot',
        delta: resolveBonus(profile, 'highLeverageInvariantSlot'),
        reason: `slot ${pair.slotId} carries a high-leverage protocol invariant (hunter will surface the claim)`,
      });
    }
  }

  // Tier 1 reservation: when `extractedGates` is present, additional
  // rules will fire here. Tier 2 leaves the slot empty.

  const score = contributions.reduce((sum, c) => sum + c.delta, 0);
  return { score, contributions };
}

export function hypothesisId(pair: ReachPair): string {
  return [
    pair.slotId,
    `${pair.write.file}:${pair.write.line}`,
    '->',
    `${pair.read.file}:${pair.read.line}`,
  ].join('::');
}

export function summarizePair(pair: ReachPair, score: number): string {
  const flags: string[] = [];
  if (pair.reentrant) flags.push('reentrant');
  if (pair.viaCallback) flags.push('callback');
  // Surface value-flow taint in the hunter-facing text so the LLM reasons
  // about it, not just the ranker. "tainted-write:src" = the stored value
  // flows from caller-supplied input.
  if (pair.write.tainted) {
    flags.push(
      `tainted-write${pair.write.taintSources?.length ? `:${pair.write.taintSources.join('/')}` : ''}`,
    );
  }
  const flagPart = flags.length ? ` [${flags.join(', ')}]` : '';
  return [
    `Slot ${pair.slotId} written at ${pair.write.contract}.${pair.write.function}`,
    `(${pair.write.file}:${pair.write.line})`,
    `→ read at ${pair.read.contract}.${pair.read.function}`,
    `(${pair.read.file}:${pair.read.line})${flagPart} — score ${score}`,
  ].join(' ');
}
