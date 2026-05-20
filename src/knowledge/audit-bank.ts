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

const BUILTIN_CASES: AuditBankCase[] = [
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
