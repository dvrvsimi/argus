import { describe, expect, it } from 'vitest';

import { mergeSlotGraphs } from '../../src/static-analysis/cross-tree-slot-graph.js';
import type { SlotGraphArtifact, SiteDescriptor } from '../../src/static-analysis/slot-graph-types.js';

function site(p: Partial<SiteDescriptor> & Pick<SiteDescriptor, 'slotId' | 'contract' | 'function'>): SiteDescriptor {
  return {
    file: `${p.contract}.sol`,
    line: 1,
    endLine: 1,
    functionVisibility: 'external',
    ...p,
  };
}

function artifact(name: string, writes: SiteDescriptor[], reads: SiteDescriptor[]): SlotGraphArtifact {
  return {
    schemaVersion: '2.0',
    generatedAt: 'test',
    repoPath: `/${name}`,
    scopeGlobs: ['src/**/*.sol'],
    slitherVersion: 'test',
    slots: [],
    writes,
    reads,
    pairs: [],
    diagnostics: [],
  };
}

describe('cross-tree slot-graph merger', () => {
  it('finds a same-slot W→R seam across two separately-compiled trees (mechanical, no wiring)', () => {
    // Tree A: BaseModule writes `BaseModule::result` in reportResult.
    const treeA = artifact('moduleTree', [site({ slotId: 'BaseModule::result', contract: 'BaseModule', function: 'reportResult', tainted: true })], []);
    // Tree B: AutoRedeemer reads `BaseModule::result` in redeem (different contract, different tree).
    const treeB = artifact('redeemTree', [], [site({ slotId: 'BaseModule::result', contract: 'AutoRedeemer', function: 'redeem' })]);

    const { chains, stats } = mergeSlotGraphs([treeA, treeB], {
      profile: { valueBearingSlots: ['BaseModule::result'] },
    });

    expect(stats.crossContractSlots).toBe(1);
    const seam = chains.find((c) => c.templateId === 'discovered:same-slot-cross-contract');
    expect(seam).toBeDefined();
    expect(seam!.seedWrite.contract).toBe('BaseModule');
    expect(seam!.crossSites[0].contract).toBe('AutoRedeemer');
    // value-bearing + tainted write should out-score a bare seam.
    expect(seam!.score).toBeGreaterThan(8);
  });

  it('does NOT emit a cross-contract chain for an intra-contract W→R (that is the per-tree graph job)', () => {
    const tree = artifact('one', [site({ slotId: 'X::s', contract: 'X', function: 'set' })], [site({ slotId: 'X::s', contract: 'X', function: 'get' })]);
    const { chains } = mergeSlotGraphs([tree], {});
    expect(chains.filter((c) => c.templateId === 'discovered:same-slot-cross-contract')).toHaveLength(0);
  });

  it('does NOT label different contracts in one artifact as a cross-tree seam', () => {
    const tree = artifact(
      'one',
      [site({ slotId: 'Shared::s', contract: 'Writer', function: 'set' })],
      [site({ slotId: 'Shared::s', contract: 'Reader', function: 'get' })],
    );
    const { chains, stats } = mergeSlotGraphs([tree], {});
    expect(chains).toEqual([]);
    expect(stats.crossContractSlots).toBe(0);
  });

  it('binds a compositeChains template (dispatcher × lever × cross-contract slot) to real sites', () => {
    // Migration mixin (tree A) seeds at the public migrate dispatcher.
    const treeA = artifact('migration', [site({ slotId: 'Mig::pending', contract: 'BaseMigrationMixin', function: 'migratePositions', functionVisibility: 'public' })], []);
    // NegRiskModule (tree A too, but different contract) reads the cross-contract resultsSum.
    const treeB = artifact('negrisk', [], [site({ slotId: 'NegRiskModule::resultsSum', contract: 'NegRiskModule', function: 'horizontalMerge' })]);

    const { chains, stats } = mergeSlotGraphs([treeA, treeB], {
      profile: {
        valueBearingSlots: ['NegRiskModule::resultsSum'],
        compositeChains: [
          {
            id: 'chain-C-migration-race',
            description: 'migrate then use position in horizontalMerge before settle',
            dispatchers: ['BaseMigrationMixin::migratePositions'],
            levers: ['NegRiskModule::horizontalMerge'],
            crossContractSlots: ['NegRiskModule::resultsSum'],
            breaksInvariant: 'pUSD == Vault backing',
          },
        ],
      },
    });

    const bound = chains.find((c) => c.templateId === 'chain-C-migration-race');
    expect(bound).toBeDefined();
    expect(bound!.seedWrite.function).toBe('migratePositions');
    expect(bound!.crossSites.some((s) => s.slotId === 'NegRiskModule::resultsSum')).toBe(true);
    expect(bound!.summary).toContain('breaks pUSD == Vault backing');
    expect(stats.chains).toBeGreaterThanOrEqual(1);
  });

  it('respects falsePositiveSlots (down-filters noise slots)', () => {
    const treeA = artifact('a', [site({ slotId: 'C::DENOMINATOR', contract: 'C', function: 'init' })], []);
    const treeB = artifact('b', [], [site({ slotId: 'C::DENOMINATOR', contract: 'D', function: 'read' })]);
    const { chains } = mergeSlotGraphs([treeA, treeB], { profile: { falsePositiveSlots: ['C::DENOMINATOR'] } });
    expect(chains.filter((c) => c.templateId === 'discovered:same-slot-cross-contract')).toHaveLength(0);
  });
});
