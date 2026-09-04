import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { buildInvariantTargets, enrichCandidatesWithInvariantLinks } from '../../src/invariants/targets.js';
import { canonicalizeDiscoveryClaims } from '../../src/phases/canonical-claims.js';
import { prepareCandidatesForFalsification } from '../../src/phases/candidate-promotion.js';
import { summarizeDiscoveryRecall } from '../../src/phases/discovery-recall.js';
import type { AuditContext, CodebaseProfile, FileContent } from '../../src/types/index.js';

/**
 * Phase 4 rework — pipeline integration coverage (review findings 1/2/4/5).
 *
 * The full orchestrator needs live hunters, so this file runs the REAL
 * enrichment → canonicalization → promotion → recall chain the orchestrator
 * wires together (a previous version additionally grepped orchestrator
 * source text as a call-site guard; those assertions were formatting-
 * sensitive and were removed in favor of this behavioral coverage).
 */

// ─── Behavioral: the real enrichment → canonicalization → promotion chain ───

const profile = {
  chain: 'evm',
  language: 'solidity',
  framework: 'foundry',
  entryPoints: [],
  contracts: [],
  externalIntegrations: [],
  accessControlModel: { type: 'none' },
  upgradeability: { upgradeable: false },
  securityMechanisms: {
    reentrancyGuard: false,
    pausable: false,
    rateLimit: false,
    slippageProtection: false,
  },
  riskIndicators: [],
} as CodebaseProfile;

const files: FileContent[] = [{
  path: 'contracts/Vault.sol',
  content: [
    'contract Vault {',
    ...Array.from({ length: 8 }, (_, i) => `  function filler${i}() external {}`),
    '  function settle(uint256 amount) external {',
    '    uint256 payout = amount * price / 1e18;',
    '    token.transfer(msg.sender, payout);',
    '  }',
    '}',
  ].join('\n'),
  chars: 300,
}];

const context = { auditId: 'audit-p4', profile } as AuditContext;

function rawCandidate(overrides: Partial<CandidateV2>): CandidateV2 {
  return {
    id: 'CAND-RAW',
    type: 'oracle-boundary',
    status: 'unproven',
    severityGuess: 'high',
    file: 'contracts/Vault.sol',
    function: 'settle',
    lines: [10, 12],
    hypothesis: 'settle consumes a stale oracle price and pays out wrong amounts.',
    evidence: 'settle reads priceFeed.latestAnswer without freshness check before payout transfer.',
    nextProbe: 'Write a fork test that settles after a stale oracle update and asserts payout difference.',
    rootCause: 'stale oracle price consumed by settlement',
    invariant: 'Settlement must use fresh finalized oracle data.',
    actor: 'any caller',
    impactAsset: 'payout tokens',
    hunter: 'oracle-hunter',
    round: 1,
    batch: 0,
    ...overrides,
  };
}

describe('enrichment → canonicalization → promotion chain (behavioral)', () => {
  it('post-enrichment sink identity distinguishes same-location candidates, and promotion keeps both claims', () => {
    // Two RAW candidates at the same location with NO sink identity yet —
    // pre-enrichment canonicalization would have collapsed them (review
    // findings 2/4). Enrichment assigns each a different invariant target.
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['payout tokens'],
      reconInvariants: [
        {
          property: 'Settlement must only consume fresh finalized oracle data.',
          type: 'oracle-boundary',
          components: ['Vault.settle'],
          critical: true,
        },
        {
          property: 'Payout arithmetic must round in favor of the protocol under flow pressure.',
          type: 'precision-boundary',
          components: ['Vault.settle'],
          critical: true,
        },
      ],
      hypotheses: [],
    });
    expect(targets).toHaveLength(2);

    const first = rawCandidate({ id: 'CAND-FRESH', invariantTargetId: targets[0].id });
    const second = rawCandidate({
      id: 'CAND-ROUNDING',
      hunter: 'precision-boundaries',
      invariantTargetId: targets[1].id,
      hypothesis: 'settle payout rounding favors the caller under boundary amounts.',
      evidence: 'mulDiv-style payout arithmetic truncates toward the caller at line 11.',
      rootCause: 'payout rounding direction favors the withdrawer',
      invariant: 'Payout arithmetic must round against the caller.',
      // Force the second target's link: identical (type, file, function,
      // span) means the comparator's veto must come from the enriched
      // sink/invariantId keys, not the base identity.
      lines: [10, 12],
    });

    // The single boundary: enrich FIRST, canonicalize ONCE.
    const enriched = enrichCandidatesWithInvariantLinks([first, second], targets);
    expect(enriched[0].invariantTarget).toBe(targets[0].property);
    expect(enriched[1].invariantTarget).toBe(targets[1].property);

    const claims = canonicalizeDiscoveryClaims(enriched, {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });
    // Conflicting invariantId + sink keys veto the collapse: two claims at
    // the same location survive.
    expect(claims).toHaveLength(2);
    expect(claims[0].claimId).not.toBe(claims[1].claimId);

    // Promotion consumes the claims directly; different invariantTargetIds
    // produce different path keys, so BOTH claims stay promotable.
    const promotion = prepareCandidatesForFalsification(claims, [], context, files);
    expect(promotion.assessmentFindings).toHaveLength(2);

    // Recall accounting measures the raw → canonical collapse (here: none)
    // against the raw artifact population.
    const recall = summarizeDiscoveryRecall(
      claims.map((claim) => claim.candidate),
      [],
      claims,
      { rawCandidates: [first, second] },
    );
    expect(recall.v2.duplicatesCollapsed).toBe(0);
    expect(Object.values(recall.v2.canonicalCandidateFamilies).reduce((a, b) => a + b, 0)).toBe(2);
  });

  it('raw duplicate artifacts collapse into one claim with all contributions preserved', () => {
    const raw = [
      rawCandidate({ id: 'CAND-A', hunter: 'oracle-hunter' }),
      rawCandidate({ id: 'CAND-B', hunter: 'economic-invariants', round: 2 }),
      rawCandidate({ id: 'CAND-C', hunter: 'adversarial', round: 3 }),
    ];
    const enriched = enrichCandidatesWithInvariantLinks(raw, []);
    const claims = canonicalizeDiscoveryClaims(enriched, {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });

    expect(claims).toHaveLength(1);
    const claim = claims[0];
    expect(claim.mergedCandidateIds.sort()).toEqual(['CAND-A', 'CAND-B', 'CAND-C']);
    expect(claim.contributingHunters.sort()).toEqual(['adversarial', 'economic-invariants', 'oracle-hunter']);
    // Every raw artifact's round/batch/evidence survives on the claim.
    expect(claim.contributions.map((c) => c.round).sort()).toEqual([1, 2, 3]);

    const recall = summarizeDiscoveryRecall([claim.candidate], [], claims, { rawCandidates: raw });
    expect(recall.v2.duplicatesCollapsed).toBe(2); // 3 raw − 1 claim
    expect(recall.v2.candidateArtifactFamilies['oracle-boundary']).toBe(3);
    expect(recall.v2.canonicalCandidateFamilies['oracle-boundary']).toBe(1);
  });

  it('keeps invariant target id and property atomic before canonicalization', () => {
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['payout tokens'],
      reconInvariants: [
        {
          property: 'Settlement must only consume fresh finalized oracle data.',
          type: 'oracle-boundary', components: ['Vault.settle'], critical: true,
        },
        {
          property: 'Payout arithmetic must preserve the recipient amount floor.',
          type: 'accounting', components: ['Vault.settle'], critical: true,
        },
      ],
      hypotheses: [],
    });
    const candidate = rawCandidate({
      invariantTargetId: targets[1].id,
      invariantTarget: targets[0].property,
      hypothesis: targets[0].property,
      rootCause: 'freshness is not checked before settlement',
    });

    const [enriched] = enrichCandidatesWithInvariantLinks([candidate], targets);

    expect(enriched.invariantTargetId).toBe(targets[1].id);
    expect(enriched.invariantTarget).toBe(targets[1].property);
  });

  it('collapses duplicate falsifier inputs after canonical invariant-pair repair', () => {
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['payout tokens'],
      reconInvariants: [
        {
          property: 'Settlement must only consume fresh finalized oracle data.',
          type: 'oracle-boundary', components: ['Vault.settle'], critical: true,
        },
        {
          property: 'Payout arithmetic must preserve the recipient amount floor.',
          type: 'accounting', components: ['Vault.settle'], critical: true,
        },
      ],
      hypotheses: [],
    });
    const first = rawCandidate({ id: 'CAND-A', invariantTargetId: targets[0].id });
    const second = rawCandidate({
      id: 'CAND-B',
      hunter: 'adversarial',
      invariantTargetId: targets[0].id,
      invariantTarget: targets[1].property,
    });

    const claims = canonicalizeDiscoveryClaims(
      enrichCandidatesWithInvariantLinks([first, second], targets),
      { primaryContents: new Map(files.map((file) => [file.path, file.content])) },
    );
    const promotion = prepareCandidatesForFalsification(claims, [], context, files);

    expect(claims).toHaveLength(1);
    expect(claims[0].mergedCandidateIds.sort()).toEqual(['CAND-A', 'CAND-B']);
    expect(promotion.assessmentFindings).toHaveLength(1);
  });
});
