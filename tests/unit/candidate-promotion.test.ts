import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import { hashFileContent } from '../../src/context/source-provenance.js';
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
    const promoted = promoteHighEvidenceCandidates([candidate()], [], context, files).promoted;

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
      ...promoteHighEvidenceCandidates([candidate()], [], context, files).promoted[0],
      id: 'existing',
    }];

    expect(promoteHighEvidenceCandidates([candidate()], existing, context, files).promoted).toHaveLength(0);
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

    const promoted = promoteHighEvidenceCandidates([first, second], [], context, files).promoted;
    expect(promoted.map((finding) => finding.originalFindingId).sort()).toEqual([
      'CAND-FIRST',
      'CAND-SECOND',
    ]);
  });

  it('suppresses an existing semantic duplicate when candidate line evidence is absent', () => {
    const existing = promoteHighEvidenceCandidates([candidate()], [], context, files).promoted[0];
    const duplicate = candidate({
      id: 'CAND-NO-LINES',
      lines: undefined,
      hypothesis: 'Withdraw treats the total token balance as free balance and can transfer reserved user assets.',
      evidence: 'The withdraw path checks totalBalance and transfers token principal despite outstanding liabilities.',
    });

    expect(promoteHighEvidenceCandidates([duplicate], [existing], context, files).promoted).toHaveLength(0);
  });

  it('suppresses overlapping source ranges for an existing promotion path', () => {
    const existing = promoteHighEvidenceCandidates([candidate()], [], context, files).promoted[0];
    const duplicate = candidate({ id: 'CAND-OVERLAP', lines: [12, 20] });

    expect(promoteHighEvidenceCandidates([duplicate], [existing], context, files).promoted).toHaveLength(0);
  });

  it('deduplicates semantic candidate paths before promotion when one lacks lines', () => {
    const withoutLines = candidate({ id: 'CAND-NO-LINES', lines: undefined });
    const promoted = promoteHighEvidenceCandidates([candidate(), withoutLines], [], context, files).promoted;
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
    ], [], context, files).promoted;

    expect(promoted).toHaveLength(0);
  });
});

// ─── Scoped provenance gate (roadmap §1.3, Phase 1) ─────────────────────────
//
// Under a scoped repository access policy, promotion requires
// corpusRole === 'primary'. Evidence-cited candidates stay visible as
// `evidenceOnlyCandidates`, undeclared/excluded citations as
// `outOfScopeCandidates` — nothing is silently dropped. Whole-repo audits
// keep the legacy loaded-set behavior.

const EVIDENCE_CONTENT = 'library Helper { function totalSupply() external {} }\n';

function scopedPolicy(overrides: { primary?: string[]; evidence?: string[] } = {}) {
  return buildRepositoryAccessPolicy('/repo', {
    primaryFiles: overrides.primary ?? ['contracts/Vault.sol'],
    evidenceFiles: overrides.evidence ?? ['docs/Helper.sol'],
    excludedFiles: [],
    declaration: {
      source: 'test-scope',
      kind: 'caller-globs',
      platform: 'unknown',
      includes: [],
      excludes: [],
      authoritative: true,
    },
    diagnostics: [],
  }, new Set());
}

const evidenceContents = new Map([['docs/Helper.sol', EVIDENCE_CONTENT]]);

describe('candidate promotion source-provenance gate (scoped policy)', () => {
  it('promotes primary-cited candidates with content-hashed provenance attached', () => {
    const cand = candidate();
    const result = promoteHighEvidenceCandidates([cand], [], context, files, {
      policy: scopedPolicy(),
      evidenceContents,
    });

    expect(result.promoted).toHaveLength(1);
    expect(result.evidenceOnlyCandidates).toHaveLength(0);
    expect(result.outOfScopeCandidates).toHaveLength(0);

    // Provenance propagates candidate → finding, and the hash matches the
    // exact loaded bytes.
    const expected = {
      path: 'contracts/Vault.sol',
      corpusRole: 'primary',
      contentHash: hashFileContent(files[0].content),
      scopeSource: 'test-scope',
    };
    expect(result.promoted[0].provenance).toEqual(expected);
    expect(cand.provenance).toEqual(expected);
  });

  it('does not promote evidence-cited candidates — visible as evidenceOnlyCandidates', () => {
    const cand = candidate({ id: 'CAND-EVIDENCE', file: 'docs/Helper.sol' });
    const result = promoteHighEvidenceCandidates([cand], [], context, files, {
      policy: scopedPolicy(),
      evidenceContents,
    });

    expect(result.promoted).toHaveLength(0);
    expect(result.evidenceOnlyCandidates).toEqual([cand]);
    expect(result.outOfScopeCandidates).toHaveLength(0);
    // Evidence provenance is still recorded (hash of the loaded evidence bytes).
    expect(cand.provenance).toEqual({
      path: 'docs/Helper.sol',
      corpusRole: 'evidence',
      contentHash: hashFileContent(EVIDENCE_CONTENT),
      scopeSource: 'test-scope',
    });
    expect(cand.promotionReason).toContain('supporting-evidence');
  });

  it('does not promote undeclared-cited candidates — visible as outOfScopeCandidates', () => {
    const cand = candidate({ id: 'CAND-UNDECLARED', file: 'other/Phantom.sol' });
    const result = promoteHighEvidenceCandidates([cand], [], context, files, {
      policy: scopedPolicy(),
      evidenceContents,
    });

    expect(result.promoted).toHaveLength(0);
    expect(result.evidenceOnlyCandidates).toHaveLength(0);
    expect(result.outOfScopeCandidates).toEqual([cand]);
    // Bytes were never loaded → provenance omitted (no opportunistic disk read).
    expect(cand.provenance).toBeUndefined();
    expect(cand.promotionReason).toContain('outside the declared audit scope');
  });

  it('routes primary-declared but never-loaded files to needs-context (visible, no fabricated hash)', () => {
    // Roadmap §Phase 4 deliberate change: primary-declared-but-unloaded used
    // to land in outOfScopeCandidates; it is now SourceEvidenceStatus
    // 'missing' → needs-context lane (needsContextCandidates), never
    // silently dropped.
    const cand = candidate({ id: 'CAND-UNLOADED', file: 'contracts/Unloaded.sol' });
    const result = promoteHighEvidenceCandidates([cand], [], context, files, {
      policy: scopedPolicy({ primary: ['contracts/Vault.sol', 'contracts/Unloaded.sol'] }),
      evidenceContents,
    });

    expect(result.promoted).toHaveLength(0);
    expect(result.outOfScopeCandidates).toHaveLength(0);
    expect(result.needsContextCandidates).toEqual([cand]);
    expect(cand.status).toBe('needs-context');
    expect(cand.provenance).toBeUndefined();
    expect(cand.promotionReason).toContain('never loaded');
  });

  it('keeps whole-repo (unscoped) promotion of loaded files unchanged, routes missing files to needs-context', () => {
    const wholeRepoPolicy = buildRepositoryAccessPolicy('/repo', null, new Set());
    const loaded = candidate({ id: 'CAND-LOADED' });
    const missing = candidate({ id: 'CAND-MISSING', file: 'contracts/Other.sol' });

    const result = promoteHighEvidenceCandidates([loaded, missing], [], context, files, {
      policy: wholeRepoPolicy,
      evidenceContents,
    });

    // Loaded file promotes without provenance. Roadmap §Phase 4 deliberate
    // change: the missing file takes the needs-context lane instead of the
    // old silent droppedByMissingFile drop.
    expect(result.promoted).toHaveLength(1);
    expect(result.promoted[0].provenance).toBeUndefined();
    expect(loaded.provenance).toBeUndefined();
    expect(result.evidenceOnlyCandidates).toHaveLength(0);
    expect(result.outOfScopeCandidates).toHaveLength(0);
    expect(result.needsContextCandidates).toEqual([missing]);
    expect(missing.status).toBe('needs-context');
  });

  it('keeps no-context callers (legacy signature) unchanged', () => {
    const result = promoteHighEvidenceCandidates([candidate()], [], context, files);
    expect(result.promoted).toHaveLength(1);
    expect(result.promoted[0].provenance).toBeUndefined();
  });
});
