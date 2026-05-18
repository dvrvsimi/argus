import { describe, expect, it } from 'vitest';

import { loadExploitCatalog, loadProtocols, matchProtocol } from '../../src/context/protocol-context.js';
import type { DeterministicContext } from '../../src/context/deterministic.js';

describe('protocol context library', () => {
  it('ships a minimal tracked fallback library for clean checkouts', async () => {
    const protocols = await loadProtocols();
    const catalog = await loadExploitCatalog();

    expect(protocols.some((entry) => entry.id === 'unknown')).toBe(true);
    expect(protocols.some((entry) => entry.id === 'vault-generic')).toBe(true);
    expect(protocols.some((entry) => entry.id === 'ssv-network')).toBe(true);
    expect(catalog.vault?.length).toBeGreaterThan(0);
  });

  it('falls back to generic vault context when deterministic hints identify a vault', async () => {
    const ctx: DeterministicContext = {
      protocolHints: ['vault'],
      dependencies: [],
      topLevelDirs: ['contracts'],
      structs: [],
      functions: ['deposit', 'withdraw'],
      testKeywords: [],
      buildFlags: { overflowChecks: true },
      readmeSnippet: 'Simple vault fixture',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);

    expect(match.entry.id).toBe('vault-generic');
    expect(match.genericEntry?.id).toBe('vault-generic');
    expect(match.relevantExploits.some((entry) => entry.name.includes('reentrancy'))).toBe(true);
  });

  it('matches the curated SSV profile from deterministic repo signals', async () => {
    const ctx: DeterministicContext = {
      protocolHints: ['staking'],
      dependencies: ['ssv-network', 'hardhat', '@openzeppelin/contracts'],
      topLevelDirs: ['contracts', 'deployments', 'test', 'abis'],
      structs: ['SSVNetwork', 'SSVStorageEB', 'ClusterLib', 'OperatorLib'],
      functions: [
        'commitRoot',
        'updateClusterBalance',
        'migrateClusterToETH',
        'operatorEthVUnits',
        'daoTotalEthVUnits',
      ],
      testKeywords: ['effective-balance', 'oracle-commits', 'migration', 'vunits'],
      buildFlags: { overflowChecks: null },
      readmeSnippet: 'SSV Network staking contracts',
      callGraph: { edges: [], stateAccesses: [], functions: [], guards: [] },
      detectedSemantics: [],
    };

    const match = await matchProtocol(ctx);

    expect(match.entry.id).toBe('ssv-network');
    expect(match.confidence).toBeGreaterThan(0.5);
    expect(match.entry.criticalFlows?.some((flow) => flow.name.includes('EB root'))).toBe(true);
    expect(match.entry.notABug.some((rule) => rule.includes('Permissionless 1 wei deposits'))).toBe(true);
  });
});
