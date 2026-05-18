import type { InvariantProbeType } from './targets.js';

export type ProbeRecipeKind =
  | 'generated-unit-test'
  | 'generated-invariant-test'
  | 'generated-fuzz-test'
  | 'generated-fork-test'
  | 'static-only';

export interface GenericProbeRecipe {
  id: string;
  title: string;
  kind: ProbeRecipeKind;
  expectedProbeType: InvariantProbeType;
  invariantKeywords: string[];
  breakSignals: string[];
  runnerHints: string[];
  setup: string[];
  assertions: string[];
}

export const GENERIC_PROBE_RECIPES: GenericProbeRecipe[] = [
  {
    id: 'asset-conservation',
    title: 'Asset conservation across value-moving flows',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['balance', 'asset', 'liability', 'reserve', 'solvency', 'conservation', 'withdraw', 'deposit'],
    breakSignals: ['accounting-drift', 'solvency-boundary'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Snapshot externally observable asset balances before and after each value-moving entrypoint.',
      'Track internal liabilities, shares, reserves, or debt variables exposed by storage reads or views.',
    ],
    assertions: [
      'External asset balance must cover internal liabilities after every successful transition.',
      'A failed transition must not change liabilities, ownership, or claimable balances.',
    ],
  },
  {
    id: 'reward-accumulator',
    title: 'Reward accumulator monotonicity and claim conservation',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['reward', 'accumulator', 'share', 'claim', 'stake', 'unstake', 'emission', 'yield'],
    breakSignals: ['accounting-drift', 'precision-boundary'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Exercise stake/mint, transfer, burn/unstake, sync/accrue, and claim paths with at least two actors.',
      'Record global accumulator, user index, accrued amount, and token/share supply around each transition.',
    ],
    assertions: [
      'The global accumulator never decreases.',
      'A user cannot claim rewards for shares or stake after those units were transferred or burned.',
      'Total paid plus remaining claimable rewards does not exceed accrued rewards after rounding bounds.',
    ],
  },
  {
    id: 'oracle-freshness',
    title: 'Oracle freshness, replay, and boundary validation',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['oracle', 'price', 'root', 'proof', 'timestamp', 'stale', 'quorum', 'vote', 'round'],
    breakSignals: ['oracle-boundary', 'replay-or-duplicate-execution'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Submit current, stale, future, duplicate, and malformed oracle inputs through the public update path.',
      'Vary signer/authority identity where the oracle path uses voting or delegated authority.',
    ],
    assertions: [
      'Stale or replayed oracle data cannot update state used for solvency, pricing, or rewards.',
      'Duplicate votes or proofs cannot count more than once for the same round or message.',
    ],
  },
  {
    id: 'authority-boundary',
    title: 'Permission boundary cannot mutate privileged state',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['owner', 'admin', 'authority', 'role', 'signer', 'upgrade', 'governance', 'permission'],
    breakSignals: ['authority-boundary'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Call every privileged mutation from an untrusted actor, a near-miss role, and the intended authority.',
      'For proxy or module systems, execute through the deployed routing surface rather than isolated implementation instances.',
    ],
    assertions: [
      'Untrusted callers cannot mutate privileged state.',
      'The intended authority path still succeeds and emits or records the expected state change.',
    ],
  },
  {
    id: 'migration-preservation',
    title: 'Migration preserves balances, ownership, and debt',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['migration', 'migrate', 'upgrade', 'version', 'legacy', 'debt', 'ownership', 'balance'],
    breakSignals: ['accounting-drift', 'authority-boundary'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Create pre-migration state with balances, debt, ownership, pending rewards, and at least one partially settled actor.',
      'Run migration, then exercise the same withdrawal/claim/admin paths available before migration.',
    ],
    assertions: [
      'Balances, debt, ownership, and pending claims are preserved or transformed exactly once.',
      'Old and new storage representations cannot both be live in a way that double-counts claims.',
    ],
  },
  {
    id: 'external-call-ordering',
    title: 'External call ordering and reentrancy resistance',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['external', 'call', 'transfer', 'withdraw', 'claim', 'hook', 'callback', 'reentrant'],
    breakSignals: ['external-control-before-effects'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Use an attacker receiver or callback account that attempts to re-enter adjacent value-moving entrypoints.',
      'Exercise both successful and intentionally failing receiver behavior.',
    ],
    assertions: [
      'All accounting effects needed for safety happen before attacker-controlled external execution or are protected by a reentrancy boundary.',
      'Failed external calls do not leave partial internal accounting changes.',
    ],
  },
  {
    id: 'precision-boundary',
    title: 'Precision, rounding, and packing boundaries',
    kind: 'generated-fuzz-test',
    expectedProbeType: 'fuzz',
    invariantKeywords: ['rounding', 'precision', 'decimal', 'pack', 'cast', 'uint64', 'bps', 'scale', 'dust'],
    breakSignals: ['precision-boundary'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Generate values around zero, one unit, max configured bounds, divisor boundaries, and repeated small operations.',
      'Compare packed/truncated values with full-precision reference arithmetic.',
    ],
    assertions: [
      'Rounding cannot be amplified into extractable value over repeated operations.',
      'Configured valid inputs cannot overflow, underflow, or silently truncate into unsafe state.',
    ],
  },
];

function tokenize(value: string): Set<string> {
  return new Set(value
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((token) => token.length >= 3));
}

export function selectGenericProbeRecipe(text: string, breakSignals: string[] = []): GenericProbeRecipe {
  const tokens = tokenize(text);
  const signalSet = new Set(breakSignals.map((signal) => signal.toLowerCase()));

  let best = GENERIC_PROBE_RECIPES[0];
  let bestScore = -1;
  for (const recipe of GENERIC_PROBE_RECIPES) {
    let score = 0;
    for (const keyword of recipe.invariantKeywords) {
      if (tokens.has(keyword.toLowerCase())) score += 2;
    }
    for (const signal of recipe.breakSignals) {
      if (signalSet.has(signal.toLowerCase())) score += 3;
    }
    if (score > bestScore) {
      best = recipe;
      bestScore = score;
    }
  }

  return best;
}
