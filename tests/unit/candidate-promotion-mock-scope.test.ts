import { describe, expect, it } from 'vitest';

import { isPromotableCandidate } from '../../src/phases/candidate-promotion.js';
import type { CandidateV2 } from '../../src/agents/coordinator.js';

function candidate(overrides: Partial<CandidateV2> = {}): CandidateV2 {
  return {
    id: 'cand-hca-factory-trust-boundary',
    type: 'authority-boundary',
    status: 'needs-context',
    file: 'src/hca/HCAEquivalence.sol',
    lines: [37, 41],
    function: '_msgSenderWithHcaEquivalence',
    hypothesis: 'HCA factory trust boundary can spoof privileged owners.',
    evidence: 'MockHCAFactoryBasic in test/mocks lets any caller setAccountOwner.',
    nextProbe: 'Inspect the concrete deployed HCA factory and prove whether users can influence mappings.',
    rootCause: 'Authorization delegates caller identity to external factory.',
    invariant: 'HCA sender safety must not permit attacker-controlled proxy owner mapping.',
    actor: 'attacker-controlled HCA mapping writer',
    impactAsset: 'registry and resolver authority',
    severityGuess: 'high',
    round: 1,
    batch: 0,
    hunter: 'access-control',
    ...overrides,
  };
}

describe('candidate promotion mock scope checks', () => {
  it('does not promote candidates whose proof depends on mocks/placeholders only', () => {
    expect(isPromotableCandidate(candidate())).toBe(false);
  });

  it('allows promotion when mock terms are paired with concrete live deployment evidence', () => {
    expect(isPromotableCandidate(candidate({
      evidence: 'Mainnet verified deployment uses the same unrestricted factory behavior; mock only reproduces it locally.',
      runtimeDependency: 'live mainnet deployed HCA factory at verified address',
    }))).toBe(true);
  });
});
