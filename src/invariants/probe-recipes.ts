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
  /**
   * The concrete relation the invariant asserts — the trace2inv / Daikon
   * "shape". Rendered to hunters so the hunt is "find a reachable in-scope
   * sequence that makes THIS false," not a vague pattern scan.
   */
  predicateShape: string;
  /**
   * The guard whose ABSENCE on an attacker-reachable path is the bug.
   * trace2inv is mitigation-framed (mine a threshold from traces, insert a
   * `require`); Argus has no traces, so it INVERTS the template into an
   * absence-detector: is this guard missing on a reachable value-flow path?
   */
  expectedGuard: string[];
  /** crytic/properties standard-conformance ids this recipe subsumes (used
   * when the contract implements the corresponding ERC). */
  standardProperties?: string[];
  /** Protocol `type`s for which this recipe is categorically out of scope —
   * e.g. oracle-freshness on a `naming` protocol that has no price feed. The
   * selector skips an excluded recipe entirely for that protocol type. */
  excludeProtocolTypes?: string[];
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
    predicateShape: 'Σ(externally-held asset balances) ≥ Σ(internal liabilities / shares / debt) after every value-moving transition; token-in/out bounded relative to contract balance.',
    expectedGuard: [
      'solvency/balance check after the transfer (effects reconciled with the external balance delta)',
      'per-tx in/out amount or ratio bound on deposit/withdraw',
    ],
    standardProperties: ['ERC20-BASE-002', 'ERC20-BASE-003', 'ERC4626-029', 'ERC4626-031'],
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
    predicateShape: 'global reward accumulator is monotonic non-decreasing AND Σ(paid + still-claimable) ≤ accrued (within rounding) AND accrual is settled at the user index before shares/stake move.',
    expectedGuard: [
      'accrual settled (user index updated) BEFORE any share/stake transfer, mint, or burn',
      'claim debits the accrued bucket so the same units cannot be claimed twice',
    ],
  },
  {
    id: 'oracle-freshness',
    title: 'Oracle freshness, deviation, replay, and boundary validation',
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
    predicateShape: 'oracle.timestamp ≥ now − maxStale AND |newPrice − oldPrice| / oldPrice ≤ δ AND each round/proof/vote counts at most once (no replay).',
    expectedGuard: [
      'staleness check on the oracle timestamp before the value is consumed',
      'price deviation / absolute range bound',
      'round-id / nonce / used-proof replay guard',
    ],
    // A pure naming/registry protocol has no price feed — oracle hypotheses
    // are categorical noise there (the high-FP class from trace2inv, 22% FP).
    excludeProtocolTypes: ['naming'],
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
    predicateShape: 'every write to a privileged slot S is dominated by a guard equivalent to `msg.sender == authority(S)` (owner / role / manager); no attacker-reachable path mutates S.',
    expectedGuard: [
      'onlyOwner / role modifier OR an inline msg.sender == authority check that dominates the mutation on every path',
    ],
    standardProperties: ['ERC4626-035', 'ERC4626-036'],
  },
  {
    id: 'temporal-timelock',
    title: 'Time-lock: minimum-delay and same-block / replay enforcement',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['timelock', 'delay', 'cooldown', 'block', 'timestamp', 'queue', 'execute', 'window', 'nonce', 'epoch'],
    breakSignals: ['authority-boundary', 'replay-or-duplicate-execution'],
    runnerHints: ['hardhat', 'foundry', 'cargo', 'anchor'],
    setup: [
      'Queue an action, then attempt to execute it in the same block, before the delay elapses, and twice.',
      'Drive paired enter/exit (or deposit/withdraw) operations by the same sender within one block.',
    ],
    assertions: [
      'A queued action cannot execute before block/timestamp reaches queuedAt + minDelay.',
      'A sender cannot complete a paired enter+exit (or deposit+withdraw) in the same block, and an executed action cannot be replayed.',
    ],
    predicateShape: 'execute(a) requires block.number (or block.timestamp) ≥ queuedAt(a) + minDelay; the entry block of a paired op ≠ its exit block for the same sender; each action executes at most once.',
    expectedGuard: [
      'minimum-delay check: now ≥ lastUpdate/queuedAt + delay before the privileged/settling action',
      'same-sender-same-block guard on paired enter/exit (or deposit/withdraw)',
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
    predicateShape: 'for every actor: post-migration claimable/owned value equals pre-migration value transformed exactly once; legacy and new storage for the same position are never both live.',
    expectedGuard: [
      'one-shot migration guard (a migrated flag / nonce that disables the legacy path per position)',
      'legacy read/write path disabled or reconciled after migration',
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
    predicateShape: 'on every path, safety-relevant state effects are committed BEFORE an attacker-controlled external call (checks-effects-interactions), OR the path holds a reentrancy lock for its whole duration.',
    expectedGuard: [
      'reentrancy guard (nonReentrant modifier / transient lock) spanning the external call',
      'effects-before-interactions ordering (state written before the external call)',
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
    predicateShape: 'every conversion rounds in the protocol/vault\'s favor (never the user\'s); repeated rounding cannot accumulate into extractable value; configured inputs never overflow/underflow or silently truncate.',
    expectedGuard: [
      'round-direction enforced in protocol favor on deposit/mint/withdraw/redeem (and preview ↔ actual consistency)',
      'bounds/overflow check before packing or downcast',
    ],
    standardProperties: ['ERC4626-013', 'ERC4626-014', 'ERC4626-019', 'ERC4626-020', 'ERC4626-021', 'ERC4626-022', 'ERC4626-033'],
  },
  {
    id: 'bounded-view-arithmetic',
    title: 'Bounded view/preview arithmetic does not panic at zero-capacity boundaries',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['preview', 'previewwithdraw', 'previewredeem', 'maxwithdraw', 'maxredeem', 'view', 'denominator', 'divisor', 'muldiv', 'panic'],
    breakSignals: ['view-zero-denominator', 'precision-boundary'],
    runnerHints: ['foundry', 'hardhat'],
    setup: [
      'Drive public view/preview/max entrypoints around zero-capacity and depleted-reserve states.',
      'Mock or configure the dependent vault/provider so the denominator returned to Math.mulDiv/division is zero while the caller supplies a positive requested amount.',
      'Exercise both reserve-sufficient and reserve-insufficient branches so the failing branch cannot hide behind a normal liquidity path.',
    ],
    assertions: [
      'Public view and preview functions must not panic with division-by-zero for reachable boundary states.',
      'The function must return a bounded value or revert with an intentional domain-specific error before denominator-sensitive arithmetic.',
      'Actual state-changing withdraw/redeem behavior must remain consistent with the preview/max result around the same boundary.',
    ],
    predicateShape: 'for every externally reachable view/preview/max path: denominator-sensitive arithmetic is dominated by denominator > 0 OR the path exits with an intentional domain error; no Panic(0x12) leaks from public preview/max methods.',
    expectedGuard: [
      'explicit denominator > 0 guard before Math.mulDiv or division',
      'early return / domain revert when dependent maxWithdraw/maxRedeem/preview denominator is zero',
      'preview/max consistency check around reserve-depleted and zero-capacity states',
    ],
    standardProperties: ['ERC4626-011', 'ERC4626-012', 'ERC4626-021', 'ERC4626-022', 'ERC4626-029'],
  },
  // ── Recent-hack recipes (2026). Catalog of record: knowledge/exploit-classes.ts.
  //    Each carries ONLY its unique break signal and is appended last, so it wins selection
  //    only when that signal fires (ties resolve to the earlier/existing recipes). ──
  {
    id: 'approval-call-validation',
    title: 'Unvalidated external call target / callback origin over standing approvals',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['approval', 'transferfrom', 'router', 'callback', 'target', 'delegatecall', 'forward'],
    breakSignals: ['arbitrary-call-target'],
    runnerHints: ['hardhat', 'foundry'],
    setup: [
      'Grant the contract a standing ERC-20 approval from a victim account.',
      'From an attacker account, drive every entrypoint that performs a low-level call or settlement callback, supplying an attacker-chosen target/selector/payer.',
    ],
    assertions: [
      'No external call target/selector can be attacker-chosen so the contract calls transferFrom against a third party.',
      'A settlement callback rejects a payer/delegate that is not the lock initiator / canonical pool.',
    ],
    predicateShape: 'every low-level call target is a validated router/pool (not an arbitrary/token address) AND any settlement callback verifies msg.sender==pool / payer==lock-initiator; no attacker-chosen target reaches transferFrom over standing approvals.',
    expectedGuard: [
      'allowlist/equality check on the call target and selector before the low-level call',
      'origin check in the callback (msg.sender==canonical pool / payer==lock initiator)',
    ],
  },
  {
    id: 'amm-reserve-consistency',
    title: 'AMM stored reserves stay consistent with real balances',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['reserve', 'sync', 'skim', 'pair', 'burn', 'swap'],
    breakSignals: ['reserve-desync'],
    runnerHints: ['hardhat', 'foundry'],
    setup: [
      'Exercise the token transfer/burn hooks and any sync/skim against the AMM pair with at least two actors.',
      'Attempt to move or burn the pair’s own token balance, then swap.',
    ],
    assertions: [
      'Stored reserves equal the pair’s real token balances at swap time.',
      'No unauthorized burn / transfer can desync stored reserves from real balances mid-trade.',
    ],
    predicateShape: 'pool stored reserves == real token balances at every swap; no transfer/burn hook or unauthorized burnFrom mutates the pair supply between the reserve read and the swap.',
    expectedGuard: [
      'reserves reconciled to real balances at swap (or sync/skim enforced before pricing)',
      'burnFrom and pair-supply mutation access-controlled',
    ],
  },
  {
    id: 'bridge-message-conservation',
    title: 'Bridge release/mint equals verified source deposit (value/origin/proof)',
    kind: 'generated-invariant-test',
    expectedProbeType: 'invariant',
    invariantKeywords: ['bridge', 'message', 'proof', 'mint', 'release', 'gateway', 'crosschain'],
    breakSignals: ['unvalidated-cross-chain-message'],
    runnerHints: ['hardhat', 'foundry'],
    setup: [
      'Submit authentic-but-crafted messages: source value != destination payout, replayed/unbound proofs, and fast/express paths.',
      'Exercise every execute path (normal and express) against the same handler.',
    ],
    assertions: [
      'A destination release/mint cannot exceed the verified source deposit/burn.',
      'Every express/fast path enforces the same origin and proof-consumption checks as the normal path; a proof cannot be replayed.',
    ],
    predicateShape: 'destination release/mint == verified source deposit/burn AND every execute path enforces gateway-origin + proof-bound-and-consumed; no authentic message violates value conservation.',
    expectedGuard: [
      'value-conservation (in==out) check on the message',
      'gateway-origin + proof-to-request binding + consumed-proof tracking on every (incl. express) path',
    ],
  },
  {
    id: 'initializer-atomicity',
    title: 'Proxy/facet initializer is one-shot, atomic, and non-frontrunnable',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['initializer', 'initialize', 'diamond', 'facet', 'upgrade', 'implementation'],
    breakSignals: ['uninitialized-proxy'],
    runnerHints: ['hardhat', 'foundry'],
    setup: [
      'Deploy the proxy/diamond and, before the intended init, attempt to call initialize() from an attacker.',
      'After adding a facet via diamondCut, attempt to call the facet’s initializer.',
    ],
    assertions: [
      'initialize() cannot be called by an attacker (frontrun at deploy) or on an un-initialized cut facet.',
      'Implementations disable initializers; _initialized != 0 after every upgrade/cut.',
    ],
    predicateShape: 'every initializer is callable at most once, atomically with deployment/cut, and never by an attacker; _initialized != 0 post-upgrade and implementations call _disableInitializers.',
    expectedGuard: [
      '_disableInitializers in the implementation constructor + initializer modifier',
      'facet initialized in the same tx as the diamondCut',
    ],
  },
  {
    id: 'signed-action-binding',
    title: 'Signed/proven actions are bound to amount, domain, and verifying key',
    kind: 'generated-unit-test',
    expectedProbeType: 'unit',
    invariantKeywords: ['signature', 'signer', 'eip712', 'nonce', 'domain', 'proof'],
    breakSignals: ['signature-only-authorization'],
    runnerHints: ['hardhat', 'foundry'],
    setup: [
      'Replay a valid signature with altered uncovered params and across chainIds/contracts.',
      'Drive the mint/withdraw path with a valid signature but no on-chain amount/ratio cap; for zk paths, supply forged proofs.',
    ],
    assertions: [
      'A signed action is bounded by an on-chain amount/ratio/oracle cap independent of the signature.',
      'The EIP-712 domain includes chainId + verifyingContract + nonce and the struct covers every executed param; forged proofs are rejected.',
    ],
    predicateShape: 'a signed/proven value action is bound to amount/ratio caps + nonce + chainId + verifyingContract + full param coverage; the verifying key is well-formed (delta2 != gamma2).',
    expectedGuard: [
      'on-chain amount/ratio/oracle cap independent of the signature',
      'complete EIP-712 domain + nonce + full param coverage; valid zk verifying key',
    ],
  },
];

function tokenize(value: string): Set<string> {
  return new Set(value
    .toLowerCase()
    .split(/[^a-z0-9_]+/u)
    .filter((token) => token.length >= 3));
}

/**
 * Pick the best-matching recipe for a target. Scores by keyword (×2) and
 * break-signal (×3) overlap. When `protocolType` is supplied, recipes that
 * declare it in `excludeProtocolTypes` are skipped entirely (categorical
 * out-of-scope, e.g. oracle on a naming protocol). Falls back to the first
 * non-excluded recipe when nothing scores.
 */
export function selectGenericProbeRecipe(
  text: string,
  breakSignals: string[] = [],
  protocolType?: string,
): GenericProbeRecipe {
  const tokens = tokenize(text);
  const signalSet = new Set(breakSignals.map((signal) => signal.toLowerCase()));
  const ptype = protocolType?.toLowerCase();
  const isExcluded = (recipe: GenericProbeRecipe): boolean =>
    Boolean(ptype && recipe.excludeProtocolTypes?.some((t) => t.toLowerCase() === ptype));

  let best: GenericProbeRecipe | undefined;
  let bestScore = -1;
  for (const recipe of GENERIC_PROBE_RECIPES) {
    if (isExcluded(recipe)) continue;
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

  // Guaranteed non-undefined: at most one recipe excludes any given type.
  return best ?? GENERIC_PROBE_RECIPES.find((r) => !isExcluded(r)) ?? GENERIC_PROBE_RECIPES[0];
}
