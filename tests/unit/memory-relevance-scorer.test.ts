import { describe, expect, it } from 'vitest';

import {
  RELEVANCE_WEIGHTS,
  scoreMemoryRelevance,
  topKByRelevance,
} from '../../src/memory/relevance-scorer.js';
import type { MemoryFindingRecord } from '../../src/memory/store.js';

function fixture(overrides: Partial<MemoryFindingRecord> = {}): MemoryFindingRecord {
  return {
    record_id: 'rec-x',
    audit_id: 'a-1',
    finding_id: 'f-1',
    timestamp: '2026-01-01T00:00:00Z',
    target: '/repo/x',
    protocol_id: 'morpho-midnight',
    protocol_type: 'lending',
    chain: 'evm',
    type: 'at-maturity-take',
    severity: 'high',
    description: 'at-maturity boundary take creates seller debt for LIF extraction',
    file: 'src/Midnight.sol',
    surface_families: ['lending', 'liquidation', 'market'],
    evidence_classes: ['implementation'],
    excluded: false,
    ...overrides,
  };
}

describe('Memory relevance scorer — design-locked weights', () => {
  it('weights sum to exactly 1.0', () => {
    const sum =
      RELEVANCE_WEIGHTS.protocolId +
      RELEVANCE_WEIGHTS.protocolType +
      RELEVANCE_WEIGHTS.surfaceJaccard +
      RELEVANCE_WEIGHTS.attackClass +
      RELEVANCE_WEIGHTS.keywordOverlap +
      RELEVANCE_WEIGHTS.severityQuality;
    expect(sum).toBeCloseTo(1.0, 9);
  });

  it('protocol-id and protocol-type are equally weighted (0.25 each)', () => {
    expect(RELEVANCE_WEIGHTS.protocolId).toBe(0.25);
    expect(RELEVANCE_WEIGHTS.protocolType).toBe(0.25);
  });

  it('same protocol-id alone produces 0.25 + severity-quality contribution', () => {
    const memory = fixture({
      protocol_id: 'morpho-midnight',
      protocol_type: 'OTHER',
      surface_families: [],
      type: '',
      description: '',
      severity: 'medium',
    });
    const result = scoreMemoryRelevance(memory, {
      protocolId: 'morpho-midnight',
      protocolType: 'bridge',
      surfaceFamilies: [],
    });
    // 0.25 (id) + 0.15 * 0.6 (severity medium=0.6, default verdict=0.5 → 0.3, * 0.15 weight = 0.045)
    expect(result.factors.protocolIdMatch).toBe(1);
    expect(result.factors.protocolTypeMatch).toBe(0);
    expect(result.score).toBeCloseTo(0.25 + 0.15 * 0.6 * 0.5, 6);
  });

  it('disproved finding still scores positive (NEGATIVE-signal evidence, not excluded)', () => {
    const memory = fixture({
      verdict_status: 'false_positive',
      severity: 'high',
    });
    const result = scoreMemoryRelevance(memory, {
      protocolId: 'morpho-midnight',
      protocolType: 'lending',
      surfaceFamilies: ['lending', 'liquidation'],
    });
    // High protocol-id + protocol-type match means this scores > 0.5.
    // The severity-quality contribution stays positive (high * 0.5 verdict_mod).
    expect(result.score).toBeGreaterThan(0.5);
  });

  it('does NOT use bounty_amount as a factor', () => {
    const withBounty = fixture({ bounty_amount: 100_000 });
    const withoutBounty = fixture({ bounty_amount: undefined });
    const ctx = {
      protocolId: 'morpho-midnight',
      protocolType: 'lending',
      surfaceFamilies: ['lending'],
    };
    const a = scoreMemoryRelevance(withBounty, ctx);
    const b = scoreMemoryRelevance(withoutBounty, ctx);
    expect(a.score).toEqual(b.score);
  });

  it('does NOT decay with age (point-in-time evidence)', () => {
    const oldMemory = fixture({ timestamp: '2020-01-01T00:00:00Z' });
    const newMemory = fixture({ timestamp: '2026-06-02T00:00:00Z' });
    const ctx = {
      protocolId: 'morpho-midnight',
      protocolType: 'lending',
      surfaceFamilies: ['lending'],
    };
    const a = scoreMemoryRelevance(oldMemory, ctx);
    const b = scoreMemoryRelevance(newMemory, ctx);
    expect(a.score).toEqual(b.score);
  });

  it('confirmed high-severity protocol-match scores higher than disproved low-severity protocol-match', () => {
    const confirmedHigh = fixture({
      verdict_status: 'accepted',
      severity: 'high',
    });
    const disprovedLow = fixture({
      verdict_status: 'false_positive',
      severity: 'low',
    });
    const ctx = {
      protocolId: 'morpho-midnight',
      protocolType: 'lending',
      surfaceFamilies: ['lending'],
    };
    const confirmedScore = scoreMemoryRelevance(confirmedHigh, ctx).score;
    const disprovedScore = scoreMemoryRelevance(disprovedLow, ctx).score;
    expect(confirmedScore).toBeGreaterThan(disprovedScore);
  });

  it('topKByRelevance honors K and respects per-record scoring', () => {
    const memories = [
      fixture({ protocol_id: 'morpho-midnight', protocol_type: 'lending', severity: 'critical' }),
      fixture({ protocol_id: 'polygon-zkevm', protocol_type: 'bridge', severity: 'medium' }),
      fixture({ protocol_id: 'ethena', protocol_type: 'lending', severity: 'high' }),
      fixture({ protocol_id: 'morpho-midnight', protocol_type: 'lending', severity: 'low' }),
    ];
    const top2 = topKByRelevance(
      memories,
      {
        protocolId: 'morpho-midnight',
        protocolType: 'lending',
        surfaceFamilies: ['lending'],
      },
      2,
    );
    expect(top2.length).toBe(2);
    // Top two should be the two Midnight ones (id match wins) sorted by severity.
    expect(top2[0].record.protocol_id).toBe('morpho-midnight');
    expect(top2[1].record.protocol_id).toBe('morpho-midnight');
    expect(top2[0].record.severity).toBe('critical');
    expect(top2[1].record.severity).toBe('low');
  });

  it('cross-protocol type-match boosts ethena lending over polygon-zkevm bridge', () => {
    const ethena = fixture({ protocol_id: 'ethena', protocol_type: 'lending' });
    const polygon = fixture({ protocol_id: 'polygon-zkevm', protocol_type: 'bridge' });
    const ctx = {
      protocolId: 'morpho-midnight',
      protocolType: 'lending',
      surfaceFamilies: ['lending'],
    };
    const ethenaScore = scoreMemoryRelevance(ethena, ctx).score;
    const polygonScore = scoreMemoryRelevance(polygon, ctx).score;
    expect(ethenaScore).toBeGreaterThan(polygonScore);
  });
});
