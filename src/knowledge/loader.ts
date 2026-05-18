export interface VulnerabilityTypeStat {
  type: string;
  count: number;
  totalLossUSD: number;
  examples: Array<{
    project: string;
    date: string;
    lossUSD?: number;
  }>;
}

export interface ExploitSummary {
  id: string;
  project: string;
  date: string;
  vulnerabilityType: string;
  lossAmount: string;
  lossUSD?: number;
  chain?: string;
  tags: string[];
}

export interface DetailedExploit {
  project: string;
  chain: string;
  lossUSD: number;
  rootCause: {
    summary: string;
    brokenAssumption: string;
  };
  detectionPatterns: Array<{ pattern: string }>;
  mitigations: string[];
}

const EXPLOITS: ExploitSummary[] = [
  {
    id: 'builtin-oracle-manipulation',
    project: 'Historical oracle-manipulation class',
    date: 'n/a',
    vulnerabilityType: 'oracle manipulation',
    lossAmount: 'varies',
    chain: 'evm',
    tags: ['oracle', 'price', 'flash-loan'],
  },
  {
    id: 'builtin-access-control',
    project: 'Historical access-control class',
    date: 'n/a',
    vulnerabilityType: 'access control',
    lossAmount: 'varies',
    chain: 'multi-chain',
    tags: ['auth', 'admin', 'signer'],
  },
  {
    id: 'builtin-accounting-invariant',
    project: 'Historical accounting-invariant class',
    date: 'n/a',
    vulnerabilityType: 'accounting invariant',
    lossAmount: 'varies',
    chain: 'evm',
    tags: ['accounting', 'shares', 'rounding'],
  },
];

export const hunterDetailedExploits: Record<string, string[]> = {
  oracle: ['builtin-oracle-manipulation'],
  access: ['builtin-access-control'],
  accounting: ['builtin-accounting-invariant'],
};

export async function loadVulnTypeStats(): Promise<VulnerabilityTypeStat[]> {
  const byType = new Map<string, VulnerabilityTypeStat>();
  for (const exploit of EXPLOITS) {
    const entry = byType.get(exploit.vulnerabilityType) ?? {
      type: exploit.vulnerabilityType,
      count: 0,
      totalLossUSD: 0,
      examples: [],
    };
    entry.count += 1;
    entry.totalLossUSD += exploit.lossUSD ?? 0;
    entry.examples.push({
      project: exploit.project,
      date: exploit.date,
      lossUSD: exploit.lossUSD,
    });
    byType.set(exploit.vulnerabilityType, entry);
  }
  return [...byType.values()];
}

export async function getExploitsByType(query: string): Promise<ExploitSummary[]> {
  const normalized = query.toLowerCase();
  return EXPLOITS.filter((exploit) =>
    exploit.vulnerabilityType.toLowerCase().includes(normalized) ||
    exploit.tags.some((tag) => tag.includes(normalized)) ||
    normalized.includes(exploit.vulnerabilityType.toLowerCase()),
  );
}

export async function loadDetailedExploit(name: string): Promise<DetailedExploit | null> {
  const exploit = EXPLOITS.find((entry) => entry.id === name);
  if (!exploit) return null;
  return {
    project: exploit.project,
    chain: exploit.chain ?? 'unknown',
    lossUSD: exploit.lossUSD ?? 0,
    rootCause: {
      summary: `${exploit.vulnerabilityType} exploit class`,
      brokenAssumption: 'Protocol invariant can be violated by an attacker-controlled state transition.',
    },
    detectionPatterns: exploit.tags.map((tag) => ({ pattern: tag })),
    mitigations: ['Require executable validation against current code and deployment assumptions.'],
  };
}
