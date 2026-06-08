export interface AuditBankCase {
  case_id: string;
  title: string;
  summary: string;
  hunters: string[];
  chain?: string;
  protocol_type?: string;
  surface_family?: string;
  finding_type?: string;
  root_cause_family: string;
  root_cause: string;
  exploit_shape?: string;
  false_positive_shape?: string;
  validation_hint: string;
  skeptical_checks: string[];
  sources: string[];
  weight: number;
}

export interface AuditBankQuery {
  chain?: string;
  protocolType?: string;
  surfaceFamilies?: string[];
  findingType?: string;
  limit?: number;
}

export interface AuditBankLimits {
  exploit?: number;
  filters?: number;
}

export interface AuditBankRetrievalContext {
  hunterStats?: unknown[];
  contextStats?: unknown[];
}

export interface AuditBankRetrieval {
  exploitPatterns: AuditBankCase[];
  falsePositiveFilters: AuditBankCase[];
}

export const BUILTIN_CASES: AuditBankCase[] = [
  {
    case_id: 'builtin-accounting-delta',
    title: 'Balance-delta accounting is required for non-standard token flows',
    summary: 'Amount-based accounting can be wrong when token movement differs from requested amount.',
    hunters: ['token-behavior', 'accounting-invariants'],
    chain: 'evm',
    protocol_type: 'defi',
    surface_family: 'asset-accounting',
    finding_type: 'token-behavior',
    root_cause_family: 'amount-vs-observed-balance accounting',
    root_cause: 'Internal credit is updated from requested amount instead of observed received amount.',
    exploit_shape: 'Attacker routes fee-on-transfer or rebasing assets through amount-based accounting.',
    validation_hint: 'Confirm with before/after token balance deltas and live token behavior before reporting.',
    skeptical_checks: [
      'Does the scoped deployment actually use a fee-on-transfer, rebasing, or otherwise non-standard token?',
      'Does the implementation measure before/after balances anywhere in the path?',
    ],
    sources: ['builtin'],
    weight: 0.55,
  },
  {
    case_id: 'builtin-first-depositor-share-inflation',
    title: 'Initial share issuance and donation paths can make later deposits mint too little or zero',
    summary: 'Empty-market, first-mint, and donation transitions often break fairness and can let an attacker capture later deposits.',
    hunters: ['accounting-invariants', 'precision-boundaries', 'adversarial'],
    chain: 'evm',
    protocol_type: 'vault',
    surface_family: 'asset-accounting',
    finding_type: 'precision-boundaries',
    root_cause_family: 'unsafe bootstrap exchange-rate logic',
    root_cause: 'Share price or debt ratio is derived from manipulable state during an empty or near-empty phase.',
    exploit_shape: 'Attacker seeds the market, donates assets or liabilities, then lets a victim interact at a broken ratio.',
    false_positive_shape: 'Zero-share math is harmless when the implementation hard-caps bootstrap state or enforces minimum liquidity before mint.',
    validation_hint: 'Prove with a concrete first-depositor or donation sequence and compare victim in/out amounts against the intended ratio.',
    skeptical_checks: [
      'Is there a virtual offset, minimum liquidity burn, or explicit bootstrap branch?',
      'Can the attacker realize value rather than only grief later users?',
    ],
    sources: ['builtin'],
    weight: 0.72,
  },
  {
    case_id: 'builtin-oracle-domain-mismatch',
    title: 'Oracle unit, domain, or freshness mismatches can corrupt collateral and redemption decisions',
    summary: 'Correct-looking oracle reads can still be wrong if decimals, sign, stale windows, or asset domains do not match downstream assumptions.',
    hunters: ['oracle-manipulation', 'precision-boundaries', 'adversarial'],
    chain: 'evm',
    protocol_type: 'defi',
    surface_family: 'oracle',
    finding_type: 'precision-boundaries',
    root_cause_family: 'oracle value interpreted in the wrong domain',
    root_cause: 'Downstream logic assumes a different scale, sign, freshness, or asset basis than the oracle guarantees.',
    exploit_shape: 'Attacker triggers liquidation, mint, redeem, or settlement using a stale or mis-scaled oracle value.',
    false_positive_shape: 'Read-side normalization and stale checks can fully close the issue even if the oracle wrapper looks unusual.',
    validation_hint: 'Trace the exact numeric path from oracle read to value-changing sink and show the resulting incorrect collateral or payout computation.',
    skeptical_checks: [
      'Are decimals normalized exactly once at the wrapper or consumer?',
      'Does the sink reject stale, zero, negative, or sentinel values before use?',
    ],
    sources: ['builtin'],
    weight: 0.7,
  },
  {
    case_id: 'builtin-async-debit-before-finality',
    title: 'Async bridge or queue flows fail when liabilities are debited before delivery finality',
    summary: 'Cross-domain protocols frequently burn, debit, or mark funds unavailable before the remote leg is irrevocably deliverable.',
    hunters: ['accounting-invariants', 'cross', 'adversarial'],
    chain: 'evm',
    protocol_type: 'bridge',
    surface_family: 'bridge',
    finding_type: 'accounting-invariants',
    root_cause_family: 'debit-before-finality',
    root_cause: 'Local accounting assumes remote delivery or settlement success before that success is guaranteed.',
    exploit_shape: 'Attacker forces a revert, expiry, stuck message, or mismatched remote execution after local debit or burn already happened.',
    false_positive_shape: 'The issue is weak if a permissionless retry or cancel path restores the same funds class without operator trust.',
    validation_hint: 'Prove that the local state transition commits before final delivery and that failure leaves users or the protocol with a persistent loss or freeze.',
    skeptical_checks: [
      'Is there a permissionless replay, cancel, or retry path that restores principal, not just an admin rescue?',
      'Does the allegedly debited balance represent free funds, held funds, or already-reserved liabilities?',
    ],
    sources: ['builtin'],
    weight: 0.78,
  },
  {
    case_id: 'builtin-role-cache-staleness',
    title: 'Delegated or cached authorization state can outlive the authority it represents',
    summary: 'Role equivalence, delegation, or wrapper auth often becomes exploitable when revocation, expiry, or ownership changes do not invalidate cached rights.',
    hunters: ['access-control', 'account-validation', 'cross'],
    chain: 'evm',
    protocol_type: 'registry',
    surface_family: 'access-control',
    finding_type: 'access-control',
    root_cause_family: 'stale delegated authority',
    root_cause: 'The system reuses or trusts an authority result after the underlying owner, delegate, or expiry condition has changed.',
    exploit_shape: 'Attacker preserves a once-valid role and uses it after revocation to mutate names, funds, or configuration.',
    false_positive_shape: 'The claim fails if every privileged sink rederives authority from current canonical state in the same call.',
    validation_hint: 'Show the exact revoke-or-transfer step, then the stale privileged action that still succeeds afterward.',
    skeptical_checks: [
      'Does the sink recompute the role from current storage or an external canonical registry?',
      'Is the stale authority only observable in tests/mocks or also on the live call path?',
    ],
    sources: ['builtin'],
    weight: 0.68,
  },
  {
    case_id: 'builtin-proxy-initialization-misbinding',
    title: 'Proxy or factory initialization can bind trust to the wrong implementation, admin, or helper',
    summary: 'Upgrade and deployment systems fail when the initialized dependency is mutable, placeholder, or sourced from an attacker-controlled path.',
    hunters: ['proxy-upgrade', 'access-control', 'cross'],
    chain: 'evm',
    protocol_type: 'defi',
    surface_family: 'proxy',
    finding_type: 'proxy-upgrade',
    root_cause_family: 'initialization trust misbinding',
    root_cause: 'A deployment or initialization step binds runtime trust to the wrong contract, helper, or admin.',
    exploit_shape: 'Attacker or miswiring causes the proxy or wrapper to trust a malicious factory, implementation, or role manager.',
    false_positive_shape: 'Repo-local placeholders do not matter if deployment artifacts prove the live system wires a different dependency.',
    validation_hint: 'Tie the claim to the eligible deployed or release-bound wiring; mock or placeholder evidence alone is not enough.',
    skeptical_checks: [
      'Do eligible deployment artifacts, configs, or release docs prove this dependency is actually wired in scope?',
      'Is the risk just trusted-admin misbehavior, or can an unprivileged actor influence the binding?',
    ],
    sources: ['builtin'],
    weight: 0.74,
  },
  {
    case_id: 'builtin-liquidation-liveness-insolvency',
    title: 'Liquidation and fee accrual paths can create bad debt when liveness and accounting assumptions diverge',
    summary: 'Staking, CDP, and liquidation systems often assume third-party keepers or liquidators keep pace with debt and fee growth.',
    hunters: ['dos', 'accounting-invariants', 'adversarial'],
    chain: 'evm',
    protocol_type: 'staking',
    surface_family: 'liquidation',
    finding_type: 'accounting-invariants',
    root_cause_family: 'liveness-dependent solvency',
    root_cause: 'Debt, fees, or obligations can outrun liquidation or settlement, pushing losses onto shared reserves or other users.',
    exploit_shape: 'Attacker keeps a position underfunded while rewards, fees, or liabilities continue to accrue before liquidation catches up.',
    false_positive_shape: 'The issue weakens sharply if bounded liquidation windows or hard caps prevent material debt growth.',
    validation_hint: 'Quantify the debt growth window, show who absorbs the deficit, and prove the path is reachable without privileged collusion.',
    skeptical_checks: [
      'Is the supposed loss capped by per-position accounting or immediate liquidation triggers?',
      'Can an external liquidator eliminate the deficit fast enough under normal protocol assumptions?',
    ],
    sources: ['builtin'],
    weight: 0.66,
  },
  {
    case_id: 'builtin-authority-sink',
    title: 'Privileged sinks need direct authority proof',
    summary: 'Authority-bearing mutations need signer, owner, role, or PDA seed proof at the sink.',
    hunters: ['access-control', 'account-validation'],
    chain: 'solana',
    protocol_type: 'program',
    surface_family: 'access-control',
    finding_type: 'access-control',
    root_cause_family: 'missing authority proof at privileged sink',
    root_cause: 'Writable authority-bearing account is accepted without signer/owner/seed validation.',
    exploit_shape: 'Attacker supplies a lookalike account or unauthorized signer path to mutate protected state.',
    validation_hint: 'Trace account constraints, owner checks, PDA seeds, and signer requirements to the mutation sink.',
    skeptical_checks: [
      'Is the authority account a signer or derived PDA with verified seeds?',
      'Is the account owner or role checked before the privileged state write?',
    ],
    sources: ['builtin'],
    weight: 0.55,
  },
  // ── Recent-hack classes (2026, last ~6 months). Mined from docs/wip.txt +
  //    docs/postmortems/; catalog of record is src/knowledge/exploit-classes.ts. ──
  {
    case_id: 'recent-approval-drain-unvalidated-call',
    title: 'A contract holding user approvals + an unvalidated call/callback drains via transferFrom',
    summary: 'Routers/gateways/modules that hold standing ERC-20 approvals can be made to call transferFrom(victim) when the call target/selector or callback origin is attacker-influenced and unvalidated.',
    hunters: ['access-control', 'reentrancy', 'adversarial'],
    chain: 'evm',
    // protocol_type + surface_family omitted on purpose: this is a cross-cutting class (any
    // contract holding approvals), so it must stay in the candidate pool for every evm hunt.
    // (matchesCase only filters surface/protocolType when the entry sets them.) See
    // exploit-classes.ts; surface_family must use the inferFileSurfaceFamilies vocab when set.
    finding_type: 'access-control',
    root_cause_family: 'unvalidated external call/callback over standing approvals',
    root_cause: 'A low-level call or settlement callback uses an attacker-influenced target/selector/payer without validating it, executing transferFrom against approvals the contract holds.',
    exploit_shape: 'Attacker passes a token as the call target with transferFrom(victim,attacker) calldata, or spoofs payer/delegate in a callback, draining everyone who approved the contract.',
    false_positive_shape: 'The call target is allowlisted / equals a trusted pool, or the callback verifies msg.sender==pool / payer==lock-initiator. NOT a bug when victims approved an ATTACKER contract routed through the protocol (Ekubo) — that is wallet hygiene.',
    validation_hint: 'Show the CONTRACT (not the attacker) holds the approval AND the call target/origin is attacker-controlled and unchecked; trace to the transferFrom sink.',
    skeptical_checks: [
      'Does the vulnerable contract itself hold the victims’ approvals, or did victims approve an attacker-deployed contract (then it is not a protocol bug)?',
      'Is the call target / selector / callback origin constrained by an allowlist or equality check on every path?',
    ],
    sources: ['builtin', 'recent-hacks-2026:SwapNet,Aperture,ZetaChain,SquidRouterModule'],
    weight: 0.8,
  },
  {
    case_id: 'recent-reserve-desync-burn-before-sync',
    title: 'AMM reserve desync via custom transfer hook or unauthorized burn then sync',
    summary: 'A token transfer/burn hook moves or burns tokens out of the AMM pair balance (or an unauthorized burnFrom does) and sync()s, storing reserves that diverge from real balances.',
    hunters: ['token-behavior', 'accounting-invariants', 'adversarial'],
    chain: 'evm',
    surface_family: 'pool',
    finding_type: 'token-behavior',
    root_cause_family: 'stored AMM reserves diverge from real balances',
    root_cause: 'The pool prices off stored reserves that are not reconciled to the real token balance after an external transfer/burn of the pair’s tokens.',
    exploit_shape: 'Attacker flash-loans, burns/moves the pair’s token to skew the reserve ratio, then swaps the gap out before any reconciliation.',
    false_positive_shape: 'The pool reconciles reserves to real balances at swap time (e.g. measures balanceOf at swap), or the token has no pair-touching transfer hook and burnFrom is access-controlled.',
    validation_hint: 'Show the transfer/burn path that desyncs the pair reserve and the swap that monetizes it within one transaction.',
    skeptical_checks: [
      'Does the swap path read live balances, or trust stored reserves that a transfer hook can desync?',
      'Is burnFrom / pair-supply mutation reachable by an unprivileged caller?',
    ],
    sources: ['builtin', 'recent-hacks-2026:TMM,JUDAO,LAXO,SOF,WDGG'],
    weight: 0.66,
  },
  {
    case_id: 'recent-bridge-message-conservation',
    title: 'Bridge authenticates the message but not value/origin/proof conservation',
    summary: 'Cross-chain handlers verify signatures/Merkle/MMR proofs but skip value conservation (in==out), gateway-origin on fast paths, proof-to-request binding, or the collateral lock behind a mint.',
    hunters: ['accounting-invariants', 'access-control', 'adversarial'],
    chain: 'evm',
    surface_family: 'bridge',
    finding_type: 'accounting-invariants',
    root_cause_family: 'authenticated-but-unvalidated cross-chain message',
    root_cause: 'A validly-signed/proven message releases or mints funds without checking that the destination amount equals the verified source deposit/burn, or a fast path skips the origin/proof checks the normal path enforces.',
    exploit_shape: 'Attacker submits a structurally-valid message declaring ~0 source value but large destination payout, or replays an unbound proof, or calls an express path that skips gateway-origin validation.',
    false_positive_shape: 'Destination release/mint is checked == verified source deposit/burn, every fast/express path re-runs origin/proof checks, proofs are bound to a unique request and consumed, and challengePeriod>0.',
    validation_hint: 'Show a message that passes authenticity checks yet violates value conservation or skips origin/proof binding on a reachable path.',
    skeptical_checks: [
      'Is there a value-conservation (in==out) check, or only signature/proof authenticity?',
      'Do express/fast paths enforce the same origin and proof-consumption checks as the normal execute path?',
    ],
    sources: ['builtin', 'recent-hacks-2026:Verus,CrossCurve,Hyperbridge,SagaEVM'],
    weight: 0.78,
  },
  {
    case_id: 'recent-proxy-initializer-takeover',
    title: 'Uninitialized or frontrunnable proxy/facet initializer enables ownership takeover',
    summary: 'A proxy/impl/diamond-facet initializer is unprotected or frontrunnable, or a newly cut facet’s initializer is never called, leaving _initialized at zero and initialize() callable by anyone.',
    hunters: ['proxy-upgrade', 'access-control', 'adversarial'],
    chain: 'evm',
    surface_family: 'proxy',
    finding_type: 'proxy-upgrade',
    root_cause_family: 'uninitialized / frontrunnable initializer',
    root_cause: 'An initializer can be called by an attacker (frontrun at deploy, or a cut facet whose init was skipped), letting them seize ownership and then upgrade/diamondCut to malicious logic.',
    exploit_shape: 'Attacker calls initialize() to become owner, then upgradeToAndCall / diamondCut a malicious implementation/facet and drains.',
    false_positive_shape: 'Implementations call _disableInitializers() in the constructor, the initializer carries the initializer modifier, and facets are initialized atomically with the diamondCut.',
    validation_hint: 'Show initialize()/the facet init is reachable post-deploy (no initializer modifier / _initialized==0) and leads to an owner-only upgrade sink.',
    skeptical_checks: [
      'Does the implementation _disableInitializers in its constructor and does initialize carry the initializer modifier?',
      'For a newly added facet, was its initializer called in the same tx as the cut (is _initialized != 0)?',
    ],
    sources: ['builtin', 'recent-hacks-2026:USPD,Aurellion'],
    weight: 0.74,
  },
  {
    case_id: 'recent-signature-or-proof-unbound',
    title: 'Signature-only authorization, EIP-712 replay, or zk verifying-key misconfig',
    summary: 'A value-moving action trusts that a valid signature/proof exists without binding amount/ratio/cap, a complete EIP-712 domain, or a well-formed zk verifying key.',
    hunters: ['access-control', 'adversarial'],
    chain: 'evm',
    // cross-cutting (signed actions span surfaces) — keep in the pool; no surface/protocol filter.
    finding_type: 'access-control',
    root_cause_family: 'unbound signed/proven action',
    root_cause: 'mint/withdraw is gated only by signature recovery with no cap/oracle (Resolv), the EIP-712 domain omits chainId/verifyingContract or the struct misses params allowing replay with altered args (Giddy), or a Groth16 vk has delta2==gamma2 enabling forged proofs (Foom/Veil).',
    exploit_shape: 'With a single valid signature/proof (or a stolen signer key) the attacker mints far beyond any deposit, or replays a legit signed tx with substituted params, or forges proofs for arbitrary inputs.',
    false_positive_shape: 'The signed action is bound to amount/ratio caps + nonce + chainId + verifyingContract + full param coverage; the zk vk is well-formed (delta2 != gamma2) and verified.',
    validation_hint: 'Show the signed/proven action lacks a cap/nonce/domain-binding (or vk is malformed) and the resulting over-mint or replay.',
    skeptical_checks: [
      'Is there an on-chain amount/ratio/oracle cap independent of the signature?',
      'Does the EIP-712 domain include chainId + verifyingContract and a nonce, and does the struct cover every execution param?',
    ],
    sources: ['builtin', 'recent-hacks-2026:Resolv,GiddyDeFi,FoomCash,VeilCash'],
    weight: 0.7,
  },
  {
    case_id: 'recent-nav-liability-omission',
    title: 'Share/NAV pricing drops a liability term or trusts unbounded external reserves',
    summary: 'AUM/NAV aggregates assets but omits a liability (GMX-fork usdgAmounts), reads unvalidated external pool reserves, or lets a zero/stale oracle price through instead of reverting.',
    hunters: ['accounting-invariants', 'oracle-manipulation', 'adversarial'],
    chain: 'evm',
    surface_family: 'vault',
    finding_type: 'accounting-invariants',
    root_cause_family: 'mispriced share via incomplete NAV / unbounded oracle',
    root_cause: 'Share price = NAV is computed without netting all liabilities, or from manipulable external reserves, or an oracle returns 0 (e.g. wrong fee tier → address(0) pool) instead of reverting.',
    exploit_shape: 'Attacker flash-loans to distort reserves or exploits the dropped-liability/zero-price to mint or redeem shares at a wrong ratio.',
    false_positive_shape: 'NAV = assets − all liabilities, external reserve/price inputs are bounded/TWAP’d, and a zero/stale price reverts.',
    validation_hint: 'Trace the exact NAV/sharePrice formula and show the omitted liability term or the unbounded/zero-returning oracle input feeding a mint/redeem.',
    skeptical_checks: [
      'Does the NAV subtract every liability (e.g. minted stable, debt), or only sum assets?',
      'Are external reserve/oracle inputs bounded, and does a zero/stale read revert rather than price to 0?',
    ],
    sources: ['builtin', 'recent-hacks-2026:TMX,Makina,Singularity'],
    weight: 0.72,
  },
  {
    case_id: 'recent-token-callback-reentrancy',
    title: 'Reentrancy guard on the entry function but not on the token receiver callback',
    summary: 'mint/redeem carries nonReentrant but the receiver callback (onERC721Received / ERC-3525 hook) does not, so the attacker re-enters before effects are written.',
    hunters: ['reentrancy', 'adversarial'],
    chain: 'evm',
    // cross-cutting (reentrancy spans surfaces) — keep in the pool; no surface/protocol filter.
    finding_type: 'reentrancy',
    root_cause_family: 'reentrancy via unguarded receiver callback',
    root_cause: 'A safe-transfer fires a receiver callback before state effects are committed, and the callback path is not covered by the reentrancy guard that protects the entry function.',
    exploit_shape: 'Attacker’s onERC721Received/onERC1155Received re-enters the mint/redeem path and double-mints before the first call updates state.',
    false_positive_shape: 'Effects are written before the external transfer (CEI), or the reentrancy guard spans the callback path.',
    validation_hint: 'Show the external safe-transfer precedes the state effect and the callback can re-enter an unguarded value-moving path.',
    skeptical_checks: [
      'Is state updated before the safe-transfer (CEI), or after the callback can fire?',
      'Does the nonReentrant guard actually cover the callback, or only the entry function?',
    ],
    sources: ['builtin', 'recent-hacks-2026:Solv'],
    weight: 0.68,
  },
];

function matchesCase(entry: AuditBankCase, query: AuditBankQuery): boolean {
  if (query.chain && entry.chain && entry.chain !== query.chain) return false;
  if (query.protocolType && entry.protocol_type && entry.protocol_type !== query.protocolType) return false;
  if (query.findingType && entry.finding_type && entry.finding_type !== query.findingType) return false;
  if (query.surfaceFamilies?.length && entry.surface_family) {
    return query.surfaceFamilies.includes(entry.surface_family);
  }
  return true;
}

export function retrieveAuditBankCases(
  query: AuditBankQuery = {},
  limits: AuditBankLimits = {},
  _context: AuditBankRetrievalContext = {},
): AuditBankRetrieval {
  const exploitLimit = limits.exploit ?? query.limit ?? 4;
  const filterLimit = limits.filters ?? query.limit ?? 4;
  const matching = BUILTIN_CASES
    .filter((entry) => matchesCase(entry, query))
    .sort((a, b) => b.weight - a.weight);
  return {
    exploitPatterns: matching
      .filter((entry) => entry.exploit_shape)
      .slice(0, exploitLimit),
    falsePositiveFilters: matching
      .filter((entry) => entry.false_positive_shape || entry.skeptical_checks.length > 0)
      .slice(0, filterLimit),
  };
}
