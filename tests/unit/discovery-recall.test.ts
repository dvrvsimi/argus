import { describe, expect, it } from 'vitest';

import { deduplicateCandidates, type CandidateV2 } from '../../src/agents/coordinator.js';
import { summarizeDiscoveryRecall } from '../../src/phases/discovery-recall.js';
import type { FindingV2 } from '../../src/types/index.js';

function candidate(overrides: Partial<CandidateV2> = {}): CandidateV2 {
  return {
    id: 'PB-CAND-002',
    type: 'precision-boundaries',
    status: 'likely-qa',
    severityGuess: 'low',
    file: 'src/VaultBridgeToken.sol',
    function: '_simulateWithdraw',
    lines: [621, 621],
    hypothesis: '_simulateWithdraw can divide by zero when maxWithdraw_ is zero in the public preview/max view path.',
    evidence: 'Math.mulDiv uses maxWithdraw_ as denominator after the reserve-insufficient branch.',
    nextProbe: 'Write a Foundry unit test with downstream maxWithdraw returning zero and assert public preview/max paths do not Panic(0x12).',
    rootCause: 'denominator-sensitive view arithmetic is not dominated by a maxWithdraw_ > 0 guard',
    invariant: 'Public preview/max views must return bounded values or domain errors instead of division-by-zero panics.',
    lifecycleStage: 'harness-ready',
    hunter: 'precision-boundaries',
    round: 1,
    batch: 0,
    ...overrides,
  };
}

describe('discovery recall summary', () => {
  it('counts concrete non-reportable zero-denominator discoveries as recall, not confirmed findings', () => {
    const summary = summarizeDiscoveryRecall([candidate()], []);

    expect(summary.concreteCandidates).toBe(1);
    expect(summary.harnessReadyCandidates).toBe(1);
    expect(summary.nonReportableConcreteCandidates).toBe(1);
    expect(summary.families['view-zero-denominator']).toBe(1);
    expect(summary.entries[0]).toMatchObject({
      id: 'PB-CAND-002',
      family: 'view-zero-denominator',
      kind: 'candidate',
    });
  });

  it('does not collapse separate sinks in the same discovery family and function', () => {
    const first = candidate({ id: 'PB-CAND-001', lines: [621, 621] });
    const second = candidate({
      id: 'PB-CAND-002',
      lines: [648, 648],
      hypothesis: 'A second mulDiv denominator can be zero in previewRedeem.',
    });

    expect(deduplicateCandidates([first, second])).toHaveLength(2);
  });

  it('coalesces parallel reports for the same source span', () => {
    const first = candidate({ id: 'PB-CAND-001', hunter: 'precision-boundaries' });
    const second = candidate({
      id: 'PB-CAND-002',
      hunter: 'economic-invariants',
      hypothesis: 'The preview path has an unguarded zero denominator.',
    });

    expect(deduplicateCandidates([first, second])).toHaveLength(1);
  });

  it('includes finding families in family-level recall totals', () => {
    const finding = {
      id: 'F-PREVIEW-DIV0',
      type: 'precision-boundaries',
      description: 'previewWithdraw divides by a zero capacity denominator.',
      file: 'src/Vault.sol',
      lines: [40, 44],
      severity: 'low',
    } as unknown as FindingV2;

    const summary = summarizeDiscoveryRecall([candidate()], [finding]);
    expect(summary.families['view-zero-denominator']).toBe(2);
    expect(summary.recoveredFindingCount).toBe(1);
  });
});
