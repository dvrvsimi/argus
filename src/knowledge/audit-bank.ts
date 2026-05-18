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
