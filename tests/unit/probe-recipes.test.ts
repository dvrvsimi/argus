import { describe, expect, it } from 'vitest';

import {
  GENERIC_PROBE_RECIPES,
  selectGenericProbeRecipe,
} from '../../src/invariants/probe-recipes.js';

describe('probe recipes — trace2inv/crytic enrichment', () => {
  it('every recipe carries a concrete predicate shape and an expected guard', () => {
    for (const r of GENERIC_PROBE_RECIPES) {
      expect(r.predicateShape.length, `${r.id} predicateShape`).toBeGreaterThan(10);
      expect(r.expectedGuard.length, `${r.id} expectedGuard`).toBeGreaterThan(0);
    }
  });

  it('adds the trace2inv time-lock category (was missing)', () => {
    const tl = GENERIC_PROBE_RECIPES.find((r) => r.id === 'temporal-timelock');
    expect(tl, 'temporal-timelock recipe').toBeDefined();
    expect(tl!.invariantKeywords).toEqual(expect.arrayContaining(['delay', 'block']));
    expect(tl!.predicateShape.toLowerCase()).toContain('delay');
  });

  it('maps crytic ERC-4626 rounding-direction properties onto the precision recipe', () => {
    const p = GENERIC_PROBE_RECIPES.find((r) => r.id === 'precision-boundary');
    expect(p!.standardProperties).toEqual(expect.arrayContaining(['ERC4626-019']));
  });

  it('maps crytic ERC-20 conservation properties onto asset-conservation', () => {
    const a = GENERIC_PROBE_RECIPES.find((r) => r.id === 'asset-conservation');
    expect(a!.standardProperties).toEqual(expect.arrayContaining(['ERC20-BASE-003']));
  });
});

describe('selectGenericProbeRecipe — protocol-class gating', () => {
  const oracleText = 'price oracle stale round proof timestamp';

  it('selects oracle-freshness on a price-bearing protocol', () => {
    expect(selectGenericProbeRecipe(oracleText, [], 'lending').id).toBe('oracle-freshness');
  });

  it('NEVER selects oracle-freshness on a naming protocol (no price feed)', () => {
    expect(selectGenericProbeRecipe(oracleText, [], 'naming').id).not.toBe('oracle-freshness');
  });

  it('does not gate when no protocol type is provided (backward-compatible)', () => {
    expect(selectGenericProbeRecipe(oracleText, []).id).toBe('oracle-freshness');
  });
});
