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

  it('preserves distinct vulnerable spans in the same invariant and function', () => {
    const first = candidate({ id: 'CAND-FIRST', lines: [10, 10] });
    const second = candidate({
      id: 'CAND-SECOND',
      lines: [12, 12],
      hypothesis: 'Withdraw transfers reserved assets at a second independently reachable sink.',
      evidence: 'line 12 token.transfer(msg.sender, amount) moves reserved principal without liability reduction',
      rootCause: 'the transfer sink is reachable without reserving liabilities',
    });

    const promoted = promoteHighEvidenceCandidates([first, second], [], context, files);
    expect(promoted.map((finding) => finding.originalFindingId).sort()).toEqual([
      'CAND-FIRST',
      'CAND-SECOND',
    ]);
  });

  it('suppresses an existing semantic duplicate when candidate line evidence is absent', () => {
    const existing = promoteHighEvidenceCandidates([candidate()], [], context, files)[0];
    const duplicate = candidate({
      id: 'CAND-NO-LINES',
      lines: undefined,
      hypothesis: 'Withdraw treats the total token balance as free balance and can transfer reserved user assets.',
      evidence: 'The withdraw path checks totalBalance and transfers token principal despite outstanding liabilities.',
    });

    expect(promoteHighEvidenceCandidates([duplicate], [existing], context, files)).toHaveLength(0);
  });

  it('suppresses overlapping source ranges for an existing promotion path', () => {
    const existing = promoteHighEvidenceCandidates([candidate()], [], context, files)[0];
    const duplicate = candidate({ id: 'CAND-OVERLAP', lines: [12, 20] });

    expect(promoteHighEvidenceCandidates([duplicate], [existing], context, files)).toHaveLength(0);
  });

  it('deduplicates semantic candidate paths before promotion when one lacks lines', () => {
    const withoutLines = candidate({ id: 'CAND-NO-LINES', lines: undefined });
    const promoted = promoteHighEvidenceCandidates([candidate(), withoutLines], [], context, files);
    expect(promoted).toHaveLength(1);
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
