import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import {
  canonicalizeDiscoveryClaims,
  claimFingerprintForCandidate,
  claimFingerprintsMatch,
  resolveCandidateSourceEvidence,
  serializeCanonicalClaims,
} from '../../src/phases/canonical-claims.js';
import { summarizeDiscoveryRecall } from '../../src/phases/discovery-recall.js';
import type { FindingV2 } from '../../src/types/index.js';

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

  it('rule 3: a conflicting invariantId vetoes collapse even with overlapping ranges', () => {
    // Post-enrichment sink identity (review finding 4): two candidates at the
    // same location, mapped to DIFFERENT invariant targets, are different
    // claims.
    const first = candidate({ id: 'CAND-1', lines: [10, 20], invariantTargetId: 'target-freshness' });
    const second = candidate({ id: 'CAND-2', lines: [12, 18], invariantTargetId: 'target-authorization' });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 3: a conflicting enrichment-assigned sink distinguishes same-location candidates', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20] });
    const second = candidate({
      id: 'CAND-2',
      lines: [12, 18],
      invariantTargetId: 'target-authorization',
      invariantTarget: 'Only authorized keepers may invoke settlement.',
    });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 3: semantically-equal root causes with different wording still collapse (marked semantic)', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20] });
    const second = candidate({
      id: 'CAND-2',
      lines: [15, 25],
      // Same root cause as the default, differently worded — exact slug
      // equality would under-collapse here (review finding 10).
      rootCause: 'oracle price staleness reaching settlement logic',
      invariant: 'Settlement consumes only fresh oracle price data.',
    });

    const claims = canonicalizeDiscoveryClaims([first, second]);
    expect(claims).toHaveLength(1);
    expect(claims[0].mergeRationale).toHaveLength(1);
    expect(claims[0].mergeRationale[0].mode).toBe('concrete');
  });

  it('unknown keys never substitute for identity — unknown-backed merges are marked lower-confidence', () => {
    const first = candidate({ id: 'CAND-1', lines: [10, 20] });
    // Underspecified second candidate: no root cause, sink, actor, or asset.
    const second = candidate({
      id: 'CAND-2',
      lines: [15, 25],
      rootCause: undefined,
      invariant: undefined,
      invariantTarget: undefined,
      actor: undefined,
      impactAsset: undefined,
    });

    const claims = canonicalizeDiscoveryClaims([first, second]);
    // The strong identity signal (concrete span overlap + same type/file/
    // function) still allows the collapse…
    expect(claims).toHaveLength(1);
    // …but the merge is explicitly marked as resting on unknown keys.
    expect(claims[0].mergeRationale[0].keyAgreement).toBe('unknown');
  });

  it('rule 4: generic tokens alone never collapse two other-family candidates', () => {
    // Adversarial near-collision (review finding 11): short generic
    // candidates sharing only 'balance'/'transfer'/'withdraw'-class tokens.
    const first = candidate({
      id: 'CAND-1',
      type: 'accounting',
      lines: undefined,
      rootCause: 'withdraw lacks balance verification',
      hypothesis: 'withdraw transfers the full balance to any caller',
      evidence: 'the withdraw path moves balance without checks',
      nextProbe: 'Write a foundry test that calls withdraw and verifies the payout amount.',
      invariant: undefined,
      invariantTarget: undefined,
      actor: undefined,
      impactAsset: undefined,
    });
    const second = candidate({
      id: 'CAND-2',
      type: 'accounting',
      lines: undefined,
      rootCause: 'deposit balance accounting is wrong',
      hypothesis: 'deposit credits the wrong balance after transfer',
      evidence: 'deposit updates balance post transfer',
      nextProbe: 'Write a foundry test that deposits and verifies the credited balance.',
      invariant: undefined,
      invariantTarget: undefined,
      actor: undefined,
      impactAsset: undefined,
    });

    // Both land in the broad 'other' family and share generic tokens only.
    expect(claimFingerprintForCandidate(first).family).toBe('other');
    expect(claimFingerprintForCandidate(second).family).toBe('other');
    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('rule 4: the other family computes floor and similarity on non-generic tokens only', () => {
    const base = claimFingerprintForCandidate(candidate({ lines: undefined }));
    // Generic tokens only — containment is 1.0 yet must NOT collapse.
    const genericOnly = {
      ...base,
      family: 'other',
      span: undefined,
      semanticTokens: new Set(['balance', 'transfer', 'zzzz-alpha']),
    };
    const genericBase = {
      ...base,
      family: 'other',
      span: undefined,
      semanticTokens: new Set(['balance', 'transfer']),
    };
    expect(claimFingerprintsMatch(genericBase, genericOnly)).toBe(false);

    // Two shared non-generic tokens but 0.5 non-generic containment — under
    // the similarity bar.
    const left = { ...base, family: 'other', span: undefined, semanticTokens: new Set(['alpha', 'beta', 'gamma', 'delta']) };
    const belowBar = { ...base, family: 'other', span: undefined, semanticTokens: new Set(['alpha', 'beta', 'epsilon', 'zeta']) };
    expect(claimFingerprintsMatch(left, belowBar)).toBe(false);
    // 3/4 non-generic containment clears the bar. Generic padding on top
    // must not change the outcome either way.
    const aboveBar = { ...base, family: 'other', span: undefined, semanticTokens: new Set(['alpha', 'beta', 'gamma', 'balance', 'transfer']) };
    expect(claimFingerprintsMatch(left, aboveBar)).toBe(true);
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

  it('resolves unsafe for Windows drive-letter and UNC citation paths on any host', () => {
    // Review finding 9: platform-native isAbsolute alone misclassifies these
    // on POSIX — both semantics are checked now.
    expect(resolveCandidateSourceEvidence(candidate({ file: 'C:\\repos\\Vault.sol' })).status).toBe('unsafe');
    expect(resolveCandidateSourceEvidence(candidate({ file: '\\\\server\\share\\Vault.sol' })).status).toBe('unsafe');
    expect(resolveCandidateSourceEvidence(candidate({ file: 'C:/repos/Vault.sol' })).status).toBe('unsafe');
  });

  it('resolves missing for evidence-declared files whose bytes were never loaded', () => {
    // Review finding 7: declared-but-unloaded evidence is NOT
    // resolved-evidence — there is no content hash to vouch for it.
    const record = resolveCandidateSourceEvidence(candidate({ file: 'docs/Helper.md' }), {
      policy: scopedPolicy(),
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
      // evidenceContents deliberately empty: bytes never loaded.
    });
    expect(record.status).toBe('missing');
    expect(record.provenance).toBeUndefined();
    expect(record.reason).toContain('never loaded');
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

  it('computes duplicatesCollapsed and artifact families from RAW emitted artifacts', () => {
    // Review findings 16/17: the collapse metric measures raw emitted
    // candidates → canonical claims, and the split family maps count
    // comparable populations.
    const raw = [
      candidate({ id: 'CAND-1' }),
      candidate({ id: 'CAND-DUP', hunter: 'second-hunter' }),
      candidate({ id: 'CAND-OTHER', lines: [100, 110] }),
    ];
    const claims = canonicalizeDiscoveryClaims(raw, {
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });
    expect(claims).toHaveLength(2);

    // The recall lane reads the canonical representatives; rawCandidates
    // carries the pre-collapse population.
    const summary = summarizeDiscoveryRecall(
      claims.map((claim) => claim.candidate),
      [],
      claims,
      { rawCandidates: raw },
    );

    expect(summary.v2.duplicatesCollapsed).toBe(1); // 3 raw − 2 claims
    expect(summary.v2.candidateArtifactFamilies['oracle-boundary']).toBe(3);
    expect(Object.values(summary.v2.canonicalCandidateFamilies).reduce((a, b) => a + b, 0)).toBe(2);
    // Backward-compatible aliases stay in sync with the split maps.
    expect(summary.v2.uniqueClaimFamilies).toEqual(summary.v2.canonicalCandidateFamilies);
    expect(summary.v2.artifactFamilies).toEqual(summary.families);
  });

  it('keeps finding artifact families as their own comparable population', () => {
    const finding = {
      id: 'F-1',
      type: 'oracle-boundary',
      description: 'settle consumes a stale oracle price before payout.',
      file: 'contracts/Vault.sol',
      lines: [10, 20],
      severity: 'high',
    } as unknown as FindingV2;

    const summary = summarizeDiscoveryRecall([candidate({ id: 'CAND-1' })], [finding]);
    expect(summary.v2.candidateArtifactFamilies['oracle-boundary']).toBe(1);
    expect(summary.v2.findingArtifactFamilies['oracle-boundary']).toBe(1);
    expect(summary.v2.artifactFamilies['oracle-boundary']).toBe(2);
  });
});

// ─── Deterministic, non-transitivity-safe clustering (review findings 3/12/13) ─

describe('canonical claim clustering', () => {
  function bridgable(id: string, lines: [number, number], severityGuess: CandidateV2['severityGuess'] = 'high'): CandidateV2 {
    return candidate({ id, lines, severityGuess });
  }

  it('never bridges mutually-incompatible ranges through a middle candidate (A-B-C case, both orders)', () => {
    // A(1-10), B(8-20), C(18-30): A overlaps B, B overlaps C, A does NOT
    // overlap C. Representative-based greedy merging could end up with a
    // claim containing A and C; member-wise compatibility cannot.
    const a = bridgable('CAND-A', [1, 10]);
    const b = bridgable('CAND-B', [8, 20]);
    const c = bridgable('CAND-C', [18, 30]);

    for (const order of [[a, b, c], [c, b, a], [b, a, c]] as const) {
      const claims = canonicalizeDiscoveryClaims([...order]);
      expect(claims).toHaveLength(2);
      for (const claim of claims) {
        const ids = claim.mergedCandidateIds;
        // No claim may contain both A and C.
        expect(ids.includes('CAND-A') && ids.includes('CAND-C')).toBe(false);
      }
      // B — the bridge — merges with whichever endpoint outranks/orders
      // first; with equal ranks the deterministic tie-break picks A's side.
      const withB = claims.find((claim) => claim.mergedCandidateIds.includes('CAND-B'))!;
      expect(withB.mergedCandidateIds.sort()).toEqual(['CAND-A', 'CAND-B']);
    }
  });

  it('is arrival-order independent: same claimIds, representatives, and memberships for shuffled input', () => {
    const duplicates = [
      candidate({ id: 'CAND-1', severityGuess: 'critical' }),
      candidate({ id: 'CAND-2', hunter: 'second-hunter', severityGuess: 'medium' }),
      candidate({ id: 'CAND-3', hunter: 'third-hunter', severityGuess: 'high' }),
      candidate({ id: 'CAND-DISTINCT', lines: [100, 110] }),
    ];
    const shuffled = [duplicates[2], duplicates[3], duplicates[0], duplicates[1]];

    const first = canonicalizeDiscoveryClaims(duplicates.map((c) => ({ ...c })));
    const second = canonicalizeDiscoveryClaims(shuffled.map((c) => ({ ...c })));

    expect(second.map((claim) => claim.claimId).sort()).toEqual(first.map((claim) => claim.claimId).sort());
    expect(second.map((claim) => claim.candidate.id).sort()).toEqual(first.map((claim) => claim.candidate.id).sort());
    // Highest rank wins regardless of arrival order (CAND-1 is critical).
    const merged = first.find((claim) => claim.mergedCandidateIds.length === 3)!;
    expect(merged.candidate.id).toBe('CAND-1');
  });

  it('breaks rank ties deterministically by fingerprint identity, then candidate id', () => {
    // Equal ranks on both candidates: the winner must not depend on arrival
    // order (review finding 12).
    const first = candidate({ id: 'CAND-ZZZ' });
    const second = candidate({ id: 'CAND-AAA' });

    const forward = canonicalizeDiscoveryClaims([{ ...first }, { ...second }]);
    const reverse = canonicalizeDiscoveryClaims([{ ...second }, { ...first }]);

    expect(forward).toHaveLength(1);
    expect(reverse).toHaveLength(1);
    expect(forward[0].candidate.id).toBe(reverse[0].candidate.id);
    expect(forward[0].claimId).toBe(reverse[0].claimId);
  });

  it('claimId is a stable hash of the fingerprint identity — not the representative id', () => {
    const claims = canonicalizeDiscoveryClaims([candidate({ id: 'CAND-1' })]);
    expect(claims[0].claimId).toMatch(/^claim-[0-9a-f]{16}$/);
    // Same claim content under a different candidate id → same claimId.
    const renamed = canonicalizeDiscoveryClaims([candidate({ id: 'CAND-RENAMED' })]);
    expect(renamed[0].claimId).toBe(claims[0].claimId);
  });

  it('preserves full structured contributions for every merged raw artifact', () => {
    // Review findings 1/14: reduction must not discard contributing
    // evidence — every raw artifact survives on the claim.
    const first = candidate({ id: 'CAND-1', hunter: 'oracle-hunter', round: 1, batch: 0 });
    const second = candidate({
      id: 'CAND-2',
      hunter: 'economic-invariants',
      round: 2,
      batch: 1,
      evidence: 'second hunter saw the same stale-price payout via maxSettle quote drift',
      hypothesis: 'settle pays out against a stale price feed reading.',
    });

    const claims = canonicalizeDiscoveryClaims([first, second], {
      primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]),
    });
    expect(claims).toHaveLength(1);

    const claim = claims[0];
    expect(claim.mergedCandidateIds.sort()).toEqual(['CAND-1', 'CAND-2']);
    expect(claim.contributingHunters.sort()).toEqual(['economic-invariants', 'oracle-hunter']);
    expect(claim.contributions).toHaveLength(2);
    const loser = claim.contributions.find((contribution) => contribution.candidateId === 'CAND-2')!;
    expect(loser).toMatchObject({
      hunter: 'economic-invariants',
      round: 2,
      batch: 1,
      evidence: 'second hunter saw the same stale-price payout via maxSettle quote drift',
      hypothesis: 'settle pays out against a stale price feed reading.',
    });
    expect(loser.sourceEvidence.status).toBe('loaded');
    // The representative carries the merge signal for novelty scoring.
    expect(claim.candidate.duplicateRisk).toContain('same canonical discovery claim');
  });

  it('serializes the canonical claim set for the JSON report', () => {
    // Review finding 15: claimId, fingerprint, representative, contributions
    // with per-contribution source status, and concrete-vs-semantic merge
    // rationale must all survive JSON serialization.
    const claims = canonicalizeDiscoveryClaims(
      [candidate({ id: 'CAND-1' }), candidate({ id: 'CAND-2', hunter: 'second-hunter' })],
      { primaryContents: new Map([['contracts/Vault.sol', VAULT_CONTENT]]) },
    );
    const serialized = serializeCanonicalClaims(claims);

    // Round-trips through JSON (fingerprint.semanticTokens is a Set
    // in-memory — serialized as a sorted array).
    const roundTripped = JSON.parse(JSON.stringify(serialized));
    expect(roundTripped).toHaveLength(1);
    const claim = roundTripped[0];
    expect(claim.claimId).toMatch(/^claim-[0-9a-f]{16}$/);
    expect(claim.fingerprint.file).toBe('contracts/Vault.sol');
    expect(claim.fingerprint.family).toBe('oracle-boundary');
    expect(Array.isArray(claim.fingerprint.semanticTokens)).toBe(true);
    expect(claim.mergedCandidateIds.sort()).toEqual(['CAND-1', 'CAND-2']);
    expect(claim.contributions).toHaveLength(2);
    for (const contribution of claim.contributions) {
      expect(contribution.sourceStatus).toBe('loaded');
    }
    expect(claim.mergeRationale).toHaveLength(1);
    expect(claim.mergeRationale[0].mode).toBe('concrete');
  });

  it('caps serialized contributions at 25 with a truncation count', () => {
    // In-memory claims keep every contribution; only the JSON view
    // truncates, so a pathologically merged claim cannot bloat the report.
    const duplicates = Array.from({ length: 27 }, (_, index) =>
      candidate({ id: `CAND-${index}`, hunter: `hunter-${index}` }));
    const claims = canonicalizeDiscoveryClaims(duplicates);
    expect(claims).toHaveLength(1);
    expect(claims[0].contributions).toHaveLength(27); // in-memory: unbounded

    const [serialized] = serializeCanonicalClaims(claims) as Array<{
      contributions: unknown[];
      contributionsTruncated: number;
    }>;
    expect(serialized.contributions).toHaveLength(25);
    expect(serialized.contributionsTruncated).toBe(2);
  });
});
