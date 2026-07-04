import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { isPromotableCandidate, promoteHighEvidenceCandidates } from '../../src/phases/candidate-promotion.js';
import type { AuditContext, FileContent, FindingV2 } from '../../src/types/index.js';

function candidate(overrides: Partial<CandidateV2> = {}): CandidateV2 {
  return {
    id: 'CAND-1',
    type: 'accounting',
    status: 'needs-context',
    severityGuess: 'high',
    file: 'contracts/Vault.sol',
    function: 'withdraw',
    lines: [10, 18],
    hypothesis: 'Withdraw uses total balance as free balance and can transfer reserved assets.',
    evidence: 'line 12 require(totalBalance >= amount); line 14 token.transfer(msg.sender, amount)',
    nextProbe: 'Create reserved balance, call withdraw, and assert liabilities exceed token balance.',
    rootCause: 'total balance is treated as withdrawable free balance',
    invariant: 'token balance must cover user liabilities',
    invariantTargetId: 'target-asset-conservation',
    invariantTarget: 'Vault token balance must cover user liabilities.',
    invariantScore: 0.8,
    actor: 'attacker depositor',
    impactAsset: 'token principal',
    hunter: 'accounting',
    round: 1,
    batch: 0,
    ...overrides,
  };
}

const files: FileContent[] = [{
  path: 'contracts/Vault.sol',
  content: [
    'contract Vault {',
    '  function filler1() external {}',
    '  function filler2() external {}',
    '  function filler3() external {}',
    '  function filler4() external {}',
    '  function filler5() external {}',
    '  function filler6() external {}',
    '  function filler7() external {}',
    '  function filler8() external {}',
    '  function withdraw(uint256 amount) external {',
    '    require(totalBalance >= amount);',
    '    token.transfer(msg.sender, amount);',
    '  }',
    '}',
  ].join('\n'),
  chars: 300,
}];

const context = {
  auditId: 'audit-1',
  profile: { chain: 'evm' },
} as AuditContext;

describe('candidate promotion phase', () => {
  it('promotes high-evidence implementation candidates into falsifiable findings', () => {
    const promoted = promoteHighEvidenceCandidates([candidate()], [], context, files);

    expect(promoted).toHaveLength(1);
    expect(promoted[0].id).toBe('candidate-cand-1');
    expect(promoted[0].trace_id).toBe('');
    expect(promoted[0].audit_id).toBe('audit-1');
    expect(promoted[0].codeSnippet).toContain('withdraw');
    expect(promoted[0].invariantTargetId).toBe('target-asset-conservation');
    expect(promoted[0].hunterExploitPath?.entryPoint).toContain('contracts/Vault.sol:10');
  });

  it('does not promote low-evidence or duplicate-path candidates', () => {
    expect(isPromotableCandidate(candidate({ rootCause: undefined }))).toBe(false);
    expect(isPromotableCandidate(candidate({ file: 'test/Vault.t.sol' }))).toBe(false);

    const existing: FindingV2[] = [{
      ...promoteHighEvidenceCandidates([candidate()], [], context, files)[0],
      id: 'existing',
    }];

    expect(promoteHighEvidenceCandidates([candidate()], existing, context, files)).toHaveLength(0);
  });

  it('blocks known-risk annotations before promotion', () => {
    const promoted = promoteHighEvidenceCandidates([
      candidate({
        auditRediscoveryMatch: {
          matchedClass: 'historical accounting drift class',
          phraseHits: 2,
          overlapCount: 5,
          overlapRatio: 0.6,
        },
      }),
    ], [], context, files);

    expect(promoted).toHaveLength(0);
  });
});
