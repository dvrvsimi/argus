import { describe, expect, it } from 'vitest';
import { readFileSync } from 'fs';

import { rankPairs } from '../../src/static-analysis/slot-graph-ranker.js';
import type { ReachPair, SiteDescriptor } from '../../src/static-analysis/slot-graph-types.js';
import { formatGuardAsymmetry, formatLiabilityOmission } from '../../src/agents/coordinator.js';
import type { AuditContext, GuardAsymmetryLead, LiabilityOmissionLead } from '../../src/types/index.js';

/**
 * The two "phantom connection" fixes — relational-seeds keyed on repoPath, and
 * the slot-graph ranker fed the protocol compositeAttackProfile — were
 * previously "guarded" by a source-text regex that proved a string was present,
 * not that data flowed. This file replaces that with:
 *   1. a BEHAVIORAL test that the profile actually changes the ranker's output
 *      (the relational-seeds target-key BEHAVIOR is proven in relational-seeds.test.ts),
 *   2. slim, honestly-labeled call-site guards that the orchestrator passes the
 *      right variable into each — the only part that can't be unit-tested without
 *      booting audit().
 */

// ─── 1. Behavioral: the compositeAttackProfile reaches AND changes the ranker ──

function site(fn: string, vis: SiteDescriptor['functionVisibility'], slotId: string): SiteDescriptor {
  return { slotId, file: 'src/Vault.sol', line: 1, endLine: 1, contract: 'Vault', function: fn, functionVisibility: vis };
}

function reachPair(slotId: string): ReachPair {
  return {
    slotId,
    write: site('deposit', 'external', slotId),
    read: site('withdraw', 'external', slotId),
    reentrant: false,
    viaCallback: false,
  };
}

describe('slot-graph ranker consumes the protocol compositeAttackProfile', () => {
  const pair = reachPair('Vault::balances');
  // minScore well below 0 so the pair is always present regardless of weights.
  const base = rankPairs([pair], { minScore: -100 })[0];

  it('valueBearingSlots in the profile RAISES the pair score (profile genuinely reaches the ranker)', () => {
    const boosted = rankPairs([pair], {
      minScore: -100,
      profile: { valueBearingSlots: ['Vault::balances'] },
    })[0];
    expect(boosted.score).toBeGreaterThan(base.score);
    expect(boosted.score - base.score).toBe(3); // DEFAULT_PROFILE_WEIGHTS.bonuses.valueBearingSlot
  });

  it('falsePositiveSlots in the profile LOWERS the pair score', () => {
    const penalized = rankPairs([pair], {
      minScore: -100,
      profile: { falsePositiveSlots: ['Vault::balances'] },
    })[0];
    expect(penalized.score).toBeLessThan(base.score);
    expect(base.score - penalized.score).toBe(5); // DEFAULT_PROFILE_WEIGHTS.penalties.falsePositiveSlot
  });
});

// ─── 2. Slim call-site guards (behavior proven above + in relational-seeds.test.ts) ──

const ORCH = readFileSync(new URL('../../src/orchestrator-v2.ts', import.meta.url), 'utf8');

function blockAfter(marker: string, window = 400): string {
  const idx = ORCH.indexOf(marker);
  if (idx === -1) return '';
  return ORCH.slice(idx, idx + window);
}

describe('orchestrator call-site guards', () => {
  it('passes repoPath (not effectiveRepoPath) into buildRelationalSeeds', () => {
    const block = blockAfter('buildRelationalSeeds(memoryStore, graph, {');
    expect(block).not.toBe('');
    // Must match the persisted report target (target: repoPath) so memory recall
    // works on acquired-code/Immunefi audits. effectiveRepoPath = `<repo>/corpus`
    // would silently no-op. (Behavioral proof: relational-seeds.test.ts.)
    expect(block).toMatch(/target:\s*repoPath\b/);
    expect(block).not.toMatch(/target:\s*effectiveRepoPath\b/);
  });

  it('passes the protocol compositeAttackProfile into rankPairs', () => {
    const block = blockAfter('rankPairs(outcome.result.artifact.pairs');
    expect(block).not.toBe('');
    expect(block).toMatch(/profile:\s*protocolMatch\??\.?entry\??\.?compositeAttackProfile/);
  });

  it('computes guard-asymmetry leads from the relational graph and stores them on the context', () => {
    const src = readFileSync('src/orchestrator-v2.ts', 'utf8');
    expect(src).toMatch(/findGuardAsymmetries\(relationalGraph\)/);
    expect(src).toMatch(/\n\s*guardAsymmetryLeads,/); // present in the AuditContext literal
  });

  it('coordinator injects the guard-asymmetry block into the cacheable hunter prefix', () => {
    const src = readFileSync('src/agents/coordinator.ts', 'utf8');
    expect(src).toMatch(/formatGuardAsymmetry\(context\),/);
  });
});

describe('guard-asymmetry hunter-payload block', () => {
  const lead: GuardAsymmetryLead = {
    sinkKind: 'slot', sinkId: 'W.sol::Wallet::owner', sinkName: 'owner',
    weak: { id: 'W.sol::Wallet::initialize', name: 'initialize', file: 'W.sol', visibility: 'external', guards: [] },
    strong: { id: 'W.sol::Wallet::setOwner', name: 'setOwner', guards: ['mod:onlyowner'] },
    missingGuards: ['mod:onlyowner'], score: 0.85, rationale: 'r',
  };
  it('renders a <guard_asymmetry> block (with the weak path + missing guard) when leads exist', () => {
    const block = formatGuardAsymmetry({ guardAsymmetryLeads: [lead] } as AuditContext);
    expect(block).toContain('<guard_asymmetry');
    expect(block).toContain('initialize');
    expect(block).toContain('mod:onlyowner');
  });
  it('emits nothing when there are no leads (no wasted tokens)', () => {
    expect(formatGuardAsymmetry({ guardAsymmetryLeads: [] } as AuditContext)).toBe('');
    expect(formatGuardAsymmetry({} as AuditContext)).toBe('');
  });
});

describe('liability-omission hunter-payload block + wiring', () => {
  const lead: LiabilityOmissionLead = {
    valuationFn: { id: 'V::Vault::getAum', name: 'getAum', file: 'V.sol' },
    assetSlot: 'poolAmounts', liabilitySlot: 'usdgAmounts',
    mintFn: { id: 'V::Vault::buyUSDG', name: 'buyUSDG' }, liabilityWriters: 2, score: 0.7, rationale: 'r',
  };
  it('renders a <liability_omission> block (asset + omitted liability) when leads exist', () => {
    const block = formatLiabilityOmission({ liabilityOmissionLeads: [lead] } as AuditContext);
    expect(block).toContain('<liability_omission');
    expect(block).toContain('poolAmounts');
    expect(block).toContain('usdgAmounts');
  });
  it('emits nothing when there are no leads', () => {
    expect(formatLiabilityOmission({ liabilityOmissionLeads: [] } as AuditContext)).toBe('');
    expect(formatLiabilityOmission({} as AuditContext)).toBe('');
  });
  it('orchestrator computes leads and the coordinator injects the block', () => {
    expect(readFileSync('src/orchestrator-v2.ts', 'utf8')).toMatch(/findLiabilityOmissions\(relationalGraph\)/);
    expect(readFileSync('src/orchestrator-v2.ts', 'utf8')).toMatch(/\n\s*liabilityOmissionLeads,/);
    expect(readFileSync('src/agents/coordinator.ts', 'utf8')).toMatch(/formatLiabilityOmission\(context\),/);
  });
});
