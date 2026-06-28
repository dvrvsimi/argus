import { describe, expect, it } from 'vitest';

import type { FindingV2 } from '../../src/types/index.js';
import { buildFalsificationContext } from '../../src/phases/falsification-prep.js';
import type { MemoryStore } from '../../src/memory/store.js';
import type { MemoryQuery, MemoryRetrieval } from '../../src/memory/store.js';

const emptyRetrieval: MemoryRetrieval = {
  lessons: [],
  findings: [],
  hunterStats: [],
  auditBankCases: {
    exploitPatterns: [],
    falsePositiveFilters: [],
  },
};

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-1',
    type: 'accounting',
    severity: 'high',
    confidence: 0.8,
    chain: 'evm',
    file: 'contracts/Vault.sol',
    lines: [1, 4],
    function: 'withdraw',
    codeSnippet: 'function withdraw(uint amount) external { token.transfer(msg.sender, amount); }',
    description: 'withdraw can transfer reserved assets',
    brokenAssumption: 'token balance must cover liabilities',
    exploitScenario: ['reserve assets', 'withdraw reserved assets'],
    recommendation: 'separate reserved and free balance',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit',
    ...overrides,
  };
}

describe('falsification preparation phase', () => {
  it('builds file maps and retrieves generic plus per-finding validation memory', async () => {
    const queries: MemoryQuery[] = [];
    const memoryStore = {
      retrieveForFalsification: async (query: MemoryQuery): Promise<MemoryRetrieval> => {
        queries.push(query);
        return emptyRetrieval;
      },
    } as Pick<MemoryStore, 'retrieveForFalsification'> as MemoryStore;

    const result = await buildFalsificationContext({
      repoPath: '/tmp/protocol',
      chain: 'evm',
      files: [{
        path: 'contracts/Vault.sol',
        content: 'contract Vault { function withdraw(uint amount) external {} }',
        chars: 61,
      }],
      findings: [finding()],
      invariantTargets: [],
      materializedProbeSet: {
        dir: '/tmp/generated-probes',
        manifestPath: '/tmp/generated-probes/manifest.json',
        artifacts: [{
          planId: 'probe-1',
          targetIds: ['inv-1'],
          kind: 'skeleton',
          runner: 'vitest',
          files: ['/tmp/generated-probes/probe-1.test.ts'],
          executable: false,
          reason: 'requires target-specific setup',
        }],
      },
      surfaceContext: {
        surfaceFamilies: ['accounting'],
        evidenceClassesPresent: ['implementation'],
        scopeSufficiency: 'implementation-bearing',
        notes: [],
      },
      memoryStore,
    });

    expect(result.context.fileContentMap.get('contracts/Vault.sol')).toContain('withdraw');
    expect(result.context.memoryContextByFindingId).toBeInstanceOf(Map);
    expect(result.context.materializedProbeSet?.manifestPath).toBe('/tmp/generated-probes/manifest.json');
    expect(queries).toHaveLength(2);
    expect(queries[0].surfaceFamilies).toEqual(['accounting']);
    expect(queries[1]).toMatchObject({
      findingType: 'accounting',
      filePath: 'contracts/Vault.sol',
      functionName: 'withdraw',
    });
  });
});
