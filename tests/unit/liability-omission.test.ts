import { describe, expect, it } from 'vitest';

import { findLiabilityOmissions } from '../../src/static-analysis/liability-omission.js';
import type { RelationalGraph, RelationalNode } from '../../src/types/index.js';

function fn(id: string, over: Partial<RelationalNode> = {}): RelationalNode {
  return { id, file: id.split('::')[0], contract: id.split('::')[1] ?? null, name: id.split('::').pop()!, kind: 'function', visibility: 'external', ...over };
}
function graph(nodes: RelationalNode[]): RelationalGraph {
  return { nodes: new Map(nodes.map((n) => [n.id, n])), edges: [], extractor: 'fallback' };
}

describe('findLiabilityOmissions — NAV omits a co-written liability (TMX/Makina shape)', () => {
  it('flags a valuation that reads the asset slot but omits the sibling liability', () => {
    const nodes = [
      // mint co-writes asset (poolAmounts) + liability (usdgAmounts)
      fn('V::Vault::buyUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
      // redeem also writes the liability → 2 writers → claim-like
      fn('V::Vault::sellUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
      // valuation reads the asset but NOT the liability
      fn('V::Vault::getAum', { mutability: 'view', arithmeticOps: 3, reads: ['poolAmounts', 'guaranteedUsd'] }),
    ];
    const leads = findLiabilityOmissions(graph(nodes));
    expect(leads.length).toBe(1);
    expect(leads[0].assetSlot).toBe('poolAmounts');
    expect(leads[0].liabilitySlot).toBe('usdgAmounts');
    expect(leads[0].liabilityWriters).toBe(2);
  });

  it('does NOT flag when the valuation DOES read the liability (it is netted)', () => {
    const nodes = [
      fn('V::Vault::buyUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
      fn('V::Vault::sellUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
      fn('V::Vault::getAum', { mutability: 'view', arithmeticOps: 3, reads: ['poolAmounts', 'usdgAmounts'] }),
    ];
    expect(findLiabilityOmissions(graph(nodes))).toEqual([]);
  });

  it('does NOT flag a single-writer sibling (fee dust, not a claim-like liability)', () => {
    const nodes = [
      fn('V::Vault::buyUSDG', { writes: ['poolAmounts', 'feeReserve'] }), // feeReserve written by only this fn
      fn('V::Vault::getAum', { mutability: 'view', arithmeticOps: 3, reads: ['poolAmounts', 'guaranteedUsd'] }),
    ];
    expect(findLiabilityOmissions(graph(nodes))).toEqual([]);
  });

  it('does NOT flag when there is no valuation function (no view aggregator)', () => {
    const nodes = [
      fn('V::Vault::buyUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
      fn('V::Vault::sellUSDG', { writes: ['poolAmounts', 'usdgAmounts'] }),
    ];
    expect(findLiabilityOmissions(graph(nodes))).toEqual([]);
  });
});
