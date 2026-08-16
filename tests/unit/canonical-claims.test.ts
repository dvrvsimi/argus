import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import {
  canonicalizeDiscoveryClaims,
  claimFingerprintForCandidate,
  claimFingerprintsMatch,
  resolveCandidateSourceEvidence,
} from '../../src/phases/canonical-claims.js';
import { summarizeDiscoveryRecall } from '../../src/phases/discovery-recall.js';

function candidate(overrides: Partial<CandidateV2> = {}): CandidateV2 {
  return {
    id: 'CAND-A',
    type: 'oracle-boundary',
    status: 'unproven',
    severityGuess: 'high',
    file: 'contracts/Vault.sol',
    function: 'settle',
    lines: [10, 20],
    hypothesis: 'settle consumes a stale oracle price and pays out wrong amounts.',
    evidence: 'settle reads priceFeed.latestAnswer without freshness check before payout transfer.',
    nextProbe: 'Write a fork test that settles after a stale oracle update and asserts payout difference.',
    rootCause: 'stale oracle price consumed by settlement',
    invariant: 'Settlement must use fresh finalized oracle data.',
    invariantTarget: 'Settlement must only consume fresh oracle data.',
    actor: 'any caller',
    impactAsset: 'payout tokens',
    hunter: 'oracle-hunter',
    round: 1,
    batch: 0,
    ...overrides,
  };
}

const VAULT_CONTENT = 'contract Vault { function settle() external {} }\n';

function scopedPolicy(overrides: { primary?: string[]; evidence?: string[] } = {}) {
  return buildRepositoryAccessPolicy('/repo', {
    primaryFiles: overrides.primary ?? ['contracts/Vault.sol'],
    evidenceFiles: overrides.evidence ?? ['docs/Helper.md'],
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

describe('canonical discovery claims — comparison rules', () => {
  it('rule 2: non-overlapping concrete ranges stay distinct', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20] });
    const second = candidate({ id: 'CAND-2', lines: [30, 40] });

    expect(claimFingerprintsMatch(
      claimFingerprintForCandidate(first),
      claimFingerprintForCandidate(second),
    )).toBe(false);
    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 3: overlapping ranges collapse when sink/root-cause/asset are compatible', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20], hunter: 'oracle-hunter' });
    const second = candidate({
      id: 'CAND-2',
      lines: [15, 25],
      hunter: 'economic-invariants',
      hypothesis: 'The settlement path pays out on a stale price feed value.',
    });

    const claims = canonicalizeDiscoveryClaims([first, second]);
    expect(claims).toHaveLength(1);
    // Rule 5: every contributing ID, hunter, and evidence record preserved.
    expect(claims[0].mergedCandidateIds.sort()).toEqual(['CAND-1', 'CAND-2']);
    expect(claims[0].contributingHunters.sort()).toEqual(['economic-invariants', 'oracle-hunter']);
    expect(claims[0].sourceEvidence.records.map((record) => record.candidateId).sort())
      .toEqual(['CAND-1', 'CAND-2']);
  });

  it('rule 3: overlapping ranges stay distinct when root cause conflicts', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20] });
    const second = candidate({
      id: 'CAND-2',
      lines: [12, 18],
      rootCause: 'missing access control on settle entrypoint',
      invariantTarget: 'Only authorized keepers may call settle.',
      impactAsset: 'protocol authority',
    });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 4: missing-range claims collapse semantically above the token floor with no conflicts', () => {
    const first = candidate({
      id: 'CAND-1',
      lines: undefined,
      hypothesis: 'Settlement pays out using a stale oracle price without freshness checks.',
      evidence: 'priceFeed read inside settle is not validated for freshness before payout.',
    });
    const second = candidate({ id: 'CAND-2', lines: undefined, hunter: 'second-hunter' });

    const claims = canonicalizeDiscoveryClaims([first, second]);
    expect(claims).toHaveLength(1);
    expect(claims[0].mergedCandidateIds.sort()).toEqual(['CAND-1', 'CAND-2']);
  });

  it('rule 4: semantic collapse is vetoed by a conflicting actor', () => {
    const first = candidate({ id: 'CAND-1', lines: undefined, actor: 'any caller' });
    const second = candidate({ id: 'CAND-2', lines: undefined, actor: 'privileged admin' });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 4: semantic collapse requires the shared-token floor', () => {
    // Identical claims except one shares a single token — below the floor,
    // so no collapse even though containment similarity would be 1.0.
    const base = claimFingerprintForCandidate(candidate({ lines: undefined }));
    const oneSharedToken = [...base.semanticTokens][0];
    const below = { ...base, semanticTokens: new Set([oneSharedToken, 'qqqq', 'zzzz']) };
    expect(claimFingerprintsMatch(base, below)).toBe(false);
  });

  it('rule 4: semantic collapse requires sufficient weighted similarity', () => {
    // Same type/file/function/family ('other'), above the token floor, but
    // mostly disjoint semantics → containment below the 0.6 threshold.
    const first = candidate({
      id: 'CAND-1',
      type: 'access-control',
      lines: undefined,
      hypothesis: 'upgrade can be invoked by anyone because the guard is absent.',
      evidence: 'upgradeTo has no onlyOwner modifier on the proxy.',
      rootCause: 'missing onlyOwner guard on upgrade path',
      invariant: 'Upgrade must be admin gated.',
      invariantTarget: 'Upgrade path must be admin gated.',
      actor: 'any caller',
      impactAsset: 'implementation authority',
    });
    const second = candidate({
      id: 'CAND-2',
      type: 'access-control',
      lines: undefined,
      hypothesis: 'fresh proxy instances start with zeroed slots until setup runs.',
      evidence: 'no constructor writes the admin slot in the logic contract.',
      rootCause: 'uninitialized proxy storage slots',
      invariant: 'Fresh instances must not expose zeroed privileged slots.',
      invariantTarget: 'Fresh instances must not expose zeroed privileged slots.',
      actor: 'first caller',
      impactAsset: 'deployment integrity',
    });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 4: different files never collapse even with identical semantics', () => {
    const first = candidate({ id: 'CAND-1', lines: undefined });
    const second = candidate({ id: 'CAND-2', lines: undefined, file: 'contracts/OtherVault.sol' });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });
});

describe('source evidence status resolution', () => {
  it('resolves loaded (whole-repo, file bytes present)', () => {
    const record = resolveCandidateSourceEvidence(candidate(), {
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });
    expect(record.status).toBe('loaded');
    expect(record.provenance).toBeUndefined();
  });

  it('resolves missing (whole-repo, file bytes absent)', () => {
    const record = resolveCandidateSourceEvidence(candidate(), {
      primaryContents: new Map(),
    });
    expect(record.status).toBe('missing');
    expect(record.reason).toContain('not loaded');
  });

  it('resolves resolved-primary with content-hashed provenance (scoped)', () => {
    const record = resolveCandidateSourceEvidence(candidate(), {
      policy: scopedPolicy(),
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });
    expect(record.status).toBe('resolved-primary');
    expect(record.provenance).toMatchObject({
      path: 'contracts/Vault.sol',
      corpusRole: 'primary',
      scopeSource: 'test-scope',
    });
  });

  it('resolves missing for primary-declared but never-loaded files (scoped)', () => {
    const record = resolveCandidateSourceEvidence(candidate(), {
      policy: scopedPolicy(),
      primaryContents: new Map(),
    });
    expect(record.status).toBe('missing');
    expect(record.reason).toContain('never loaded');
    expect(record.provenance).toBeUndefined();
  });

  it('resolves resolved-evidence for evidence-cited files (scoped)', () => {
    const record = resolveCandidateSourceEvidence(candidate({ file: 'docs/Helper.md' }), {
      policy: scopedPolicy(),
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
      evidenceContents: new Map([['docs/Helper.md', '# helper docs\n']]),
    });
    expect(record.status).toBe('resolved-evidence');
    expect(record.provenance).toMatchObject({ corpusRole: 'evidence' });
  });

  it('resolves out-of-scope for undeclared files (scoped)', () => {
    const record = resolveCandidateSourceEvidence(candidate({ file: 'other/Phantom.sol' }), {
      policy: scopedPolicy(),
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });
    expect(record.status).toBe('out-of-scope');
    expect(record.provenance).toBeUndefined();
  });

  it('resolves unsafe for containment-failing citation paths', () => {
    expect(resolveCandidateSourceEvidence(candidate({ file: '../outside.sol' }), {
      policy: scopedPolicy(),
      primaryContents: new Map(),
    }).status).toBe('unsafe');
    expect(resolveCandidateSourceEvidence(candidate({ file: '/etc/passwd.sol' })).status).toBe('unsafe');
  });
});

describe('discovery recall v2 metric split', () => {
  it('splits emitted artifacts from canonical claims and counts unresolved sources', () => {
    const duplicate = candidate({ id: 'CAND-DUP', hunter: 'second-hunter' });
    const missing = candidate({
      id: 'CAND-MISSING',
      file: 'contracts/Unloaded.sol',
      lines: [5, 9],
    });
    const candidates = [candidate({ id: 'CAND-1' }), duplicate, missing];
    const claims = canonicalizeDiscoveryClaims(candidates, {
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });

    const summary = summarizeDiscoveryRecall(candidates, [], claims);

    // Artifact level: all three concrete candidates counted.
    expect(summary.v2.artifactFamilies['oracle-boundary']).toBe(3);
    // Claim level: the same-span duplicate collapsed away.
    expect(summary.v2.duplicatesCollapsed).toBe(1);
    expect(Object.values(summary.v2.uniqueClaimFamilies).reduce((a, b) => a + b, 0)).toBe(2);
    expect(summary.v2.unresolvedSourceCandidates).toBe(1);
    expect(summary.v2.totalEntries).toBe(summary.entries.length);
    expect(summary.v2.displayedEntries).toBe(summary.entries.length);
  });

  it('canonicalizes internally when no claim set is supplied', () => {
    const summary = summarizeDiscoveryRecall([candidate({ id: 'CAND-1' }), candidate({ id: 'CAND-2' })], []);
    expect(summary.v2.duplicatesCollapsed).toBe(1);
    // No source context → nothing counted as unresolved.
    expect(summary.v2.unresolvedSourceCandidates).toBe(0);
  });
});
