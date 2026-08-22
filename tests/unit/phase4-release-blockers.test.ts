import { describe, expect, it } from 'vitest';

import { rawCandidatesToV2, type CandidateV2 } from '../../src/agents/coordinator.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import type { RawCandidate } from '../../src/engine/tools.js';
import {
  buildInvariantTargets,
  enrichCandidatesWithInvariantLinks,
  reannotateClaimRepresentatives,
} from '../../src/invariants/targets.js';
import {
  canonicalizeDiscoveryClaims,
  claimFingerprintForCandidate,
  claimKeyCompatibility,
  discoveryFamilyForCandidate,
  resolveCandidateSourceEvidence,
  serializeCanonicalClaims,
} from '../../src/phases/canonical-claims.js';
import { promoteHighEvidenceCandidates } from '../../src/phases/candidate-promotion.js';
import { summarizeDiscoveryRecall } from '../../src/phases/discovery-recall.js';
import { buildLeadQueue, leadQueueToInvariantTargets } from '../../src/phases/lead-queue.js';
import {
  bindingForFinding,
  claimHashForFinding,
  isBindingFresh,
} from '../../src/verify/evidence-ledger.js';
import { generateMarkdownReport, type AuditResult } from '../../src/orchestrator-v2.js';
import type { AuditContext, CodebaseProfile, FileContent } from '../../src/types/index.js';

/**
 * Release-blocking + medium review fixes on the Phase-4 canonical-claims
 * work: globally-unique candidate ids, identity-freeze ordering, claimId
 * propagation, claim-level policy reductions, visible exact-key collisions,
 * comparator tightening, and normalization policy.
 */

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

const context = { auditId: 'audit-rb', profile } as AuditContext;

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

function claimsFor(candidates: CandidateV2[]) {
  return canonicalizeDiscoveryClaims(candidates, {
    primaryContents: new Map(files.map((file) => [file.path, file.content])),
  });
}

// ─── Blocker 1: globally-unique ids at raw conversion ───────────────────────

describe('globally-unique candidate ids at raw conversion (blocker 1)', () => {
  const raw = (id: string): RawCandidate => ({
    id,
    type: 'accounting',
    status: 'unproven',
    severityGuess: 'high',
    location: { file: 'contracts/Vault.sol', function: 'withdraw', line: 10, endLine: 18 },
    hypothesis: 'Withdraw uses total balance as free balance.',
    evidence: 'line 12 require(totalBalance >= amount)',
    nextProbe: 'Create reserved balance, call withdraw, and assert liabilities exceed token balance.',
  });

  it('namespaces emitted ids with hunter+round+batch', () => {
    const [converted] = rawCandidatesToV2([raw('CAND-001')], 'oracle-hunter', 2, 1);
    expect(converted.id).toBe('oracle-hunter_r2_bh1_CAND-001');
    expect(converted.hunter).toBe('oracle-hunter');
    expect(converted.round).toBe(2);
    expect(converted.batch).toBe(1);
  });

  it('normalizes line ranges at conversion (reversed spans ordered, non-finite rejected)', () => {
    const [reversed] = rawCandidatesToV2([
      { ...raw('CAND-R'), location: { file: 'contracts/Vault.sol', line: 18, endLine: 10 } },
    ], 'hunter', 0, 0);
    expect(reversed.lines).toEqual([10, 18]);
    const [negative] = rawCandidatesToV2([
      { ...raw('CAND-N'), location: { file: 'contracts/Vault.sol', line: -3, endLine: 10 } },
    ], 'hunter', 0, 0);
    expect(negative.lines).toBeUndefined();
  });

  it('disambiguates repeated emitted ids within one batch', () => {
    const converted = rawCandidatesToV2([raw('CAND-001'), raw('CAND-001')], 'oracle-hunter', 1, 0);
    expect(converted[0].id).toBe('oracle-hunter_r1_bh0_CAND-001');
    expect(converted[1].id).toBe('oracle-hunter_r1_bh0_CAND-001~2');
  });

  it('lane letter prevents round-0 collisions between targeted and meta lanes', () => {
    // Review fix: round 0 is shared by targeted discovery (batch = global
    // taskIdx) and meta hunters (batch = per-hunter batchIdx), and a
    // targeted task can itself be typed 'chain-hunter'. Without the lane
    // discriminator both lanes emit `chain-hunter_r0_b0_CAND-001` and the
    // id-keyed claimId/policy maps silently overwrite.
    const fromTargeted = rawCandidatesToV2([raw('CAND-001')], 'chain-hunter', 0, 0, 't');
    const fromMeta = rawCandidatesToV2([raw('CAND-001')], 'chain-hunter', 0, 0, 'm');
    const fromPattern = rawCandidatesToV2([raw('CAND-001')], 'chain-hunter', 0, 0, 'h');
    const ids = new Set([fromTargeted[0].id, fromMeta[0].id, fromPattern[0].id]);
    expect(ids.size).toBe(3);
  });

  it('duplicate raw ids across distinct claims never collide downstream', () => {
    // Two hunters emit the SAME raw id for DIFFERENT paths (non-overlapping
    // spans → distinct claims). Namespacing keeps the representatives apart.
    const fromA = rawCandidatesToV2([raw('CAND-001')], 'oracle-hunter', 1, 0);
    const fromB = rawCandidatesToV2([
      { ...raw('CAND-001'), location: { file: 'contracts/Vault.sol', function: 'withdraw', line: 30, endLine: 40 } },
    ], 'economic-invariants', 1, 0);
    expect(fromA[0].id).not.toBe(fromB[0].id);

    const claims = canonicalizeDiscoveryClaims([...fromA, ...fromB]);
    expect(claims).toHaveLength(2);
    expect(new Set(claims.map((claim) => claim.candidate.id)).size).toBe(2);
    expect(new Set(claims.map((claim) => claim.claimId)).size).toBe(2);
  });

  it('duplicate raw ids inside one merged claim keep both namespaced ids', () => {
    // Same path emitted by two hunters under the same raw id → ONE claim,
    // both contributions addressable by their unique ids.
    const fromA = rawCandidatesToV2([raw('CAND-001')], 'oracle-hunter', 1, 0);
    const fromB = rawCandidatesToV2([raw('CAND-001')], 'economic-invariants', 2, 0);

    const claims = canonicalizeDiscoveryClaims([...fromA, ...fromB]);
    expect(claims).toHaveLength(1);
    expect(claims[0].mergedCandidateIds.sort()).toEqual([
      'economic-invariants_r2_bh0_CAND-001',
      'oracle-hunter_r1_bh0_CAND-001',
    ]);
    expect(claims[0].contributions.map((contribution) => contribution.candidateId).sort())
      .toEqual(claims[0].mergedCandidateIds.slice().sort());
  });

  it('no post-hoc id desync: claim.candidate.id === serialized representative id === promotion input id', () => {
    const claims = claimsFor([candidate({ id: 'hunter_r1_b0_CAND-9' })]);
    const serialized = serializeCanonicalClaims(claims);
    expect(serialized[0].representativeCandidateId).toBe(claims[0].candidate.id);

    const promotion = promoteHighEvidenceCandidates(claims, [], context, files);
    expect(promotion.promoted).toHaveLength(1);
    expect(promotion.promoted[0].originalFindingId).toBe(claims[0].candidate.id);
  });
});

// ─── Blocker 2: identity freeze + post-boundary re-annotation ───────────────

describe('post-canonicalization identity freeze (blocker 2)', () => {
  const baseTargets = buildInvariantTargets({
    profile,
    valueLocations: ['payout tokens'],
    reconInvariants: [{
      property: 'Settlement must only consume fresh finalized oracle data before any payout transfer.',
      type: 'oracle-boundary',
      components: ['Vault.settle'],
      critical: true,
    }],
    hypotheses: [],
  });

  it('re-annotation refreshes guidance without touching claim identity and drops stale target refs', () => {
    const oracleCandidate = candidate({
      id: 'hunter_r1_b0_CAND-ORACLE',
      type: 'oracle-boundary',
      function: 'settle',
      invariantTargetId: undefined,
      invariantTarget: undefined,
      invariantScore: undefined,
      hypothesis: 'settle consumes a stale oracle price and pays out wrong amounts.',
      evidence: 'settle reads priceFeed.latestAnswer without freshness check before payout transfer.',
      rootCause: 'stale oracle price consumed by settlement',
      invariant: 'Settlement must use fresh finalized oracle data.',
      impactAsset: 'payout tokens',
    });

    // Canonicalization happens on the once-enriched raw set (base targets).
    const enriched = enrichCandidatesWithInvariantLinks([oracleCandidate], baseTargets);
    const claims = canonicalizeDiscoveryClaims(enriched, {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });
    const claimIdBefore = claims[0].claimId;
    const fingerprintBefore = JSON.stringify({ ...claims[0].fingerprint, semanticTokens: [...claims[0].fingerprint.semanticTokens].sort() });

    // Lead/target derivation runs on the canonical claims.
    const claimIds = new Map(claims.map((claim) => [claim.candidate.id, claim.claimId]));
    const policies = new Map(claims.map((claim) => [claim.candidate.id, claim.policy]));
    const leads = buildLeadQueue(context, claims.map((claim) => claim.candidate), claimIds, policies);
    const leadTargets = leadQueueToInvariantTargets(leads);
    const finalTargets = [...baseTargets, ...leadTargets];

    // Simulate the old bug: a provisional (pre-boundary) pass stamped a
    // target id that is absent from the FINAL target set.
    claims[0].candidate.invariantTargetId = 'lead-cand-provisional-ghost-1';
    reannotateClaimRepresentatives(claims, finalTargets);

    // The stale reference is re-linked to a live target — the representative
    // never retains a target absent from the final set.
    const finalIds = new Set(finalTargets.map((target) => target.id));
    expect(claims[0].candidate.invariantTargetId).toBeDefined();
    expect(finalIds.has(claims[0].candidate.invariantTargetId!)).toBe(true);

    // Identity is frozen: claimId and fingerprint unchanged by re-annotation.
    expect(claims[0].claimId).toBe(claimIdBefore);
    const fingerprintAfter = JSON.stringify({ ...claims[0].fingerprint, semanticTokens: [...claims[0].fingerprint.semanticTokens].sort() });
    expect(fingerprintAfter).toBe(fingerprintBefore);
  });

  it('keeps model-emitted target ids that ARE in the final set', () => {
    const linked = candidate({
      id: 'hunter_r1_b0_CAND-LINKED',
      invariantTargetId: baseTargets[0].id,
    });
    const claims = canonicalizeDiscoveryClaims([linked], {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });
    reannotateClaimRepresentatives(claims, baseTargets);
    expect(claims[0].candidate.invariantTargetId).toBe(baseTargets[0].id);
  });
});

// ─── Blocker 3: claimId propagation ─────────────────────────────────────────

describe('claimId propagation (blocker 3)', () => {
  it('threads claimId onto leads, lead-derived invariant targets, promoted findings, and evidence bindings', () => {
    const claims = claimsFor([candidate({ id: 'hunter_r1_b0_CAND-7' })]);
    const claim = claims[0];

    const claimIds = new Map([[claim.candidate.id, claim.claimId]]);
    const policies = new Map([[claim.candidate.id, claim.policy]]);
    const leads = buildLeadQueue(context, [claim.candidate], claimIds, policies);
    expect(leads).toHaveLength(1);
    expect(leads[0].claimId).toBe(claim.claimId);

    const targets = leadQueueToInvariantTargets(leads);
    expect(targets.length).toBeGreaterThan(0);
    expect(targets[0].claimId).toBe(claim.claimId);

    const promotion = promoteHighEvidenceCandidates(claims, [], context, files);
    expect(promotion.promoted).toHaveLength(1);
    const finding = promotion.promoted[0];
    expect(finding.claimId).toBe(claim.claimId);

    // Evidence-ledger binding joins back to the canonical claim AND the
    // claimId is bound into the claim hash (no cross-claim replay).
    const binding = bindingForFinding(finding);
    expect(binding.claimId).toBe(claim.claimId);
    expect(isBindingFresh(binding, finding)).toBe(true);
    expect(claimHashForFinding({ ...finding, claimId: 'claim-other' })).not.toBe(binding.claimHash);
    expect(isBindingFresh(binding, { ...finding, claimId: 'claim-other' })).toBe(false);
  });
});

// ─── Blocker 4: claim-level policy reductions ───────────────────────────────

describe('claim-level policy reductions (blocker 4)', () => {
  it('a losing contribution\'s notABugRuleMatch is retained as context without blocking material source-backed review', () => {
    const representative = candidate({ id: 'hunter_r1_b0_CAND-REP' });
    const loser = candidate({
      id: 'hunter_r2_b0_CAND-LOSER',
      hunter: 'economic-invariants',
      round: 2,
      severityGuess: 'medium',
      notABugRuleMatch: {
        ruleId: 'nab-documented-design',
        killReason: 'Behavior is documented protocol design per the audit README.',
        score: 0.7,
        confidence: 'high',
      },
    });

    const claims = claimsFor([representative, loser]);
    expect(claims).toHaveLength(1);
    const claim = claims[0];
    // The representative outranks the loser and carries NO tag itself…
    expect(claim.candidate.id).toBe(representative.id);
    expect(claim.candidate.notABugRuleMatch).toBeUndefined();
    // …but the claim-level reduction sees the losing contributor's match.
    expect(claim.policy.anyAuthoritativeKnownRisk).toBe(true);
    expect(claim.policy.knownRiskContributorIds).toEqual([loser.id]);
    expect(claim.policy.knownRiskKinds).toEqual(['not-a-bug-rule']);
    expect(claim.policy.conflictingSeverity).toBe(true);

    const result = promoteHighEvidenceCandidates(claims, [], context, files);
    expect(result.promoted).toHaveLength(1);
    expect(claim.policy.knownRiskKinds).toContain('not-a-bug-rule');
  });

  it('claim-level known risk annotates the lead and excludes it from probe targets', () => {
    const representative = candidate({ id: 'hunter_r1_b0_CAND-REP' });
    const loser = candidate({
      id: 'hunter_r2_b0_CAND-LOSER',
      hunter: 'economic-invariants',
      round: 2,
      severityGuess: 'medium',
      auditRediscoveryMatch: { matchedClass: 'historical accounting drift class', phraseHits: 2, overlapCount: 5, overlapRatio: 0.6 },
    });
    const claims = claimsFor([representative, loser]);
    expect(claims[0].policy.knownRiskKinds).toEqual(['audit-rediscovery']);

    const claimIds = new Map([[claims[0].candidate.id, claims[0].claimId]]);
    const policies = new Map([[claims[0].candidate.id, claims[0].policy]]);
    const leads = buildLeadQueue(context, [claims[0].candidate], claimIds, policies);
    expect(leads).toHaveLength(1);
    expect(leads[0].lifecycle).toBe('annotated-known-risk');
    expect(leads[0].duplicateRisk).toContain('audit-rediscovery');
    // annotated-known-risk leads never become probe targets.
    expect(leadQueueToInvariantTargets(leads)).toHaveLength(0);

    // Without the claim-policy map the lead would have stayed 'open' —
    // the representative itself is clean.
    const unsoundLeads = buildLeadQueue(context, [claims[0].candidate], claimIds);
    expect(unsoundLeads[0].lifecycle).not.toBe('annotated-known-risk');
  });

  it('runtime blockers union across contributors onto the promoted finding', () => {
    const representative = candidate({
      id: 'hunter_r1_b0_CAND-REP',
      runtimeDependency: 'requires the L2 sequencer uptime feed address',
    });
    const loser = candidate({
      id: 'hunter_r2_b0_CAND-LOSER',
      hunter: 'economic-invariants',
      round: 2,
      severityGuess: 'medium',
      runtimeDependency: 'requires the deployed proxy implementation slot layout',
    });

    const claims = claimsFor([representative, loser]);
    expect(claims).toHaveLength(1);
    expect(claims[0].policy.runtimeDependencies.sort()).toEqual([
      'requires the L2 sequencer uptime feed address',
      'requires the deployed proxy implementation slot layout',
    ]);

    const result = promoteHighEvidenceCandidates(claims, [], context, files);
    expect(result.promoted).toHaveLength(1);
    const prerequisites = (result.promoted[0]!.prerequisites ?? []).join('\n');
    expect(prerequisites).toContain('Runtime dependency: requires the L2 sequencer uptime feed address');
    expect(prerequisites).toContain('Runtime dependency: requires the deployed proxy implementation slot layout');
  });

  it('contributions carry the contributor-level policy state', () => {
    const representative = candidate({ id: 'hunter_r1_b0_CAND-REP' });
    const loser = candidate({
      id: 'hunter_r2_b0_CAND-LOSER',
      hunter: 'economic-invariants',
      round: 2,
      severityGuess: 'medium',
      status: 'needs-poc',
      probeType: 'fork',
      falsificationCondition: 'payout must equal the quoted amount',
      controlledVariables: ['amount', 'recipient'],
      notABugRuleMatch: { ruleId: 'nab-1', killReason: 'documented', score: 0.7, confidence: 'high' },
    });
    const claims = claimsFor([representative, loser]);
    const contribution = claims[0].contributions.find((entry) => entry.candidateId === loser.id)!;
    expect(contribution).toMatchObject({
      status: 'needs-poc',
      severityGuess: 'medium',
      probeType: 'fork',
      falsificationCondition: 'payout must equal the quoted amount',
      controlledVariables: ['amount', 'recipient'],
    });
    expect(contribution.notABugRuleMatch?.ruleId).toBe('nab-1');
    expect(claims[0].policy.conflictingStatus).toBe(true);
    expect(claims[0].policy.distinctStatuses.sort()).toEqual(['needs-context', 'needs-poc']);
  });
});

// ─── Blocker 5: exact existing-finding collision is visible ─────────────────

describe('exact existing-finding key collision (blocker 5)', () => {
  it('comparator-distinct claims colliding on the exact key land in the visible withheld bucket', () => {
    const existing = promoteHighEvidenceCandidates(claimsFor([candidate()]), [], context, files).promoted[0];

    // Same exact promotion path key (invariantTargetId/file/function/lines)
    // but a conflicting root cause + sink — the canonical comparator keeps
    // it DISTINCT from the existing finding.
    const distinct = candidate({
      id: 'hunter_r1_b0_CAND-DISTINCT',
      rootCause: 'missing reentrancy guard on the withdraw callback path',
      invariant: 'State must settle before any external callback executes.',
      invariantTarget: 'Withdraw settles all state before external calls.',
      hypothesis: 'Withdraw invokes an external callback before settling user balances.',
      evidence: 'line 14 token.call triggers the callback before the balance write at line 16',
    });

    const result = promoteHighEvidenceCandidates(claimsFor([distinct]), [existing], context, files);
    expect(result.promoted).toHaveLength(0);
    // Not silently dropped: visible in the withheld bucket with the reason.
    expect(result.withheldPathCollisionCandidates.map((entry) => entry.id)).toEqual([distinct.id]);
    expect(distinct.promotionReason).toContain('collides-with-existing-finding');
  });

  it('promotion compares existing findings against the FROZEN claim fingerprint, not the re-annotated representative', () => {
    const existing = promoteHighEvidenceCandidates(claimsFor([candidate()]), [], context, files).promoted[0];

    // Same type/file/function/lines and root-cause text as the existing
    // finding, but a DIFFERENT invariant target at the canonicalization
    // boundary — the frozen fingerprint conflicts on invariantId + sinkKey,
    // so the claim is distinct at the boundary.
    const distinctAtBoundary = candidate({
      id: 'hunter_r1_bh0_CAND-RETARGETED',
      invariantTargetId: 'target-reentrancy-guard',
      invariantTarget: 'State settles before any external callback executes.',
    });
    const claims = claimsFor([distinctAtBoundary]);

    // Post-boundary re-annotation re-links the REPRESENTATIVE onto the
    // existing finding's target (lead-derived re-enrichment does this).
    // Recomputing the fingerprint now would match the existing finding and
    // silently drop the claim; the frozen fingerprint must decide instead.
    claims[0].candidate.invariantTargetId = existing.invariantTargetId;
    claims[0].candidate.invariantTarget = existing.invariantTarget;

    const result = promoteHighEvidenceCandidates(claims, [existing], context, files);
    expect(result.promoted.map((finding) => finding.originalFindingId)).toEqual([distinctAtBoundary.id]);
  });
});

// ─── Medium 7: claimId rank stability ───────────────────────────────────────

describe('claimId stability boundary (medium 7)', () => {
  it('same identity fields → same claimId even when rank flips the representative', () => {
    const highRanked = candidate({ id: 'hunter_r1_b0_CAND-HIGH', severityGuess: 'critical', status: 'unproven' });
    const lowRanked = candidate({ id: 'hunter_r1_b0_CAND-LOW', severityGuess: 'low', status: 'likely-low' });

    const first = canonicalizeDiscoveryClaims([highRanked, lowRanked]);
    // Flip ONLY rank-driven inputs — identity fields are unchanged.
    const flipped = canonicalizeDiscoveryClaims([
      { ...highRanked, severityGuess: 'low' as const, status: 'likely-low' as const },
      { ...lowRanked, severityGuess: 'critical' as const, status: 'unproven' as const },
    ]);

    expect(first).toHaveLength(1);
    expect(flipped).toHaveLength(1);
    expect(first[0].candidate.id).not.toBe(flipped[0].candidate.id); // representative changed
    expect(flipped[0].claimId).toBe(first[0].claimId); // claimId did not
  });
});

// ─── Medium 9: auditable merge rationale ────────────────────────────────────

describe('auditable merge rationale (medium 9)', () => {
  it('records matched members, span overlap, token stats, and per-key compatibility', () => {
    const representative = candidate({ id: 'hunter_r1_b0_CAND-REP' });
    const merged = candidate({ id: 'hunter_r2_b0_CAND-MERGED', hunter: 'economic-invariants', round: 2 });

    const claims = claimsFor([representative, merged]);
    expect(claims).toHaveLength(1);
    expect(claims[0].mergeRationale).toHaveLength(1);
    const record = claims[0].mergeRationale[0];
    expect(record.candidateId).toBe(merged.id);
    expect(record.mode).toBe('concrete');
    expect(record.matchedMemberIds).toEqual([representative.id]);
    expect(record.spanOverlap).toBe(true);
    expect(record.sharedTokenCount).toBeGreaterThan(0);
    expect(record.similarity).toBeGreaterThan(0);
    expect(record.keyCompatibility).toEqual({
      invariant: 'exact',
      sink: 'exact',
      rootCause: 'exact',
      actor: 'exact',
      asset: 'exact',
    });

    // The detail survives JSON serialization (operators audit from the report).
    const [serialized] = JSON.parse(JSON.stringify(serializeCanonicalClaims(claims)));
    expect(serialized.mergeRationale[0].keyCompatibility.sink).toBe('exact');
    expect(serialized.mergeRationale[0].spanOverlap).toBe(true);
    expect(serialized.policy.anyAuthoritativeKnownRisk).toBe(false);
  });
});

// ─── Medium 10: concrete-range merge tightening ─────────────────────────────

describe('concrete-range merge tightening (medium 10)', () => {
  // Two overlapping-span candidates whose root-cause keys share exactly the
  // 2-token floor but miss the containment bar ('stale oracle' shared of
  // 5-token keys → 0.4 containment → WEAK semantic).
  const weakRootCauseA = 'stale oracle price consumed by settlement';
  const weakRootCauseB = 'stale oracle twap window misconfigured';

  it('weak two-token key overlap alone cannot merge overlapping ranges', () => {
    const first = candidate({
      id: 'hunter_r1_b0_CAND-A',
      invariantTargetId: undefined,
      invariantTarget: undefined,
      impactAsset: undefined,
      rootCause: weakRootCauseA,
      invariant: undefined,
    });
    const second = candidate({
      id: 'hunter_r1_b0_CAND-B',
      invariantTargetId: undefined,
      invariantTarget: undefined,
      impactAsset: undefined,
      rootCause: weakRootCauseB,
      invariant: undefined,
    });

    // The keys are 'semantic' (floor cleared) but NOT strong (containment
    // 0.4 < 0.5), and no structured dimension agrees → no merge.
    expect(claimKeyCompatibility(
      claimFingerprintForCandidate(first).rootCauseKey,
      claimFingerprintForCandidate(second).rootCauseKey,
    )).toBe('semantic');
    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(2);
  });

  it('weak-semantic keys are tolerated when ≥2 structured dimensions agree', () => {
    const first = candidate({
      id: 'hunter_r1_b0_CAND-A',
      rootCause: weakRootCauseA,
      invariant: undefined,
    });
    const second = candidate({
      id: 'hunter_r1_b0_CAND-B',
      hunter: 'economic-invariants',
      rootCause: weakRootCauseB,
      invariant: undefined,
    });

    // invariantId exact + sink exact + asset exact ≥ 2 agreeing dimensions →
    // the weak root-cause agreement is tolerated, marked 'semantic'.
    const claims = canonicalizeDiscoveryClaims([first, second]);
    expect(claims).toHaveLength(1);
    expect(claims[0].mergeRationale[0].keyCompatibility.rootCause).toBe('semantic');
    expect(claims[0].mergeRationale[0].keyAgreement).toBe('semantic');
  });

  it('strong semantic keys (floor + containment) still merge on their own', () => {
    const first = candidate({
      id: 'hunter_r1_b0_CAND-A',
      invariantTargetId: undefined,
      invariantTarget: undefined,
      impactAsset: undefined,
      rootCause: 'stale oracle price consumed by settlement',
      invariant: undefined,
    });
    const second = candidate({
      id: 'hunter_r1_b0_CAND-B',
      hunter: 'economic-invariants',
      invariantTargetId: undefined,
      invariantTarget: undefined,
      impactAsset: undefined,
      // 4/5 meaningful tokens shared → containment 0.8 ≥ 0.5 → strong.
      rootCause: 'stale oracle price consumed during payout',
      invariant: undefined,
    });

    expect(canonicalizeDiscoveryClaims([first, second])).toHaveLength(1);
  });
});

// ─── Medium 11: identity keys are never truncated ───────────────────────────

describe('identity keys are never truncated (medium 11)', () => {
  it('keys differing only past 96 chars stay distinct (and veto overlap merges)', () => {
    const sharedPrefix = 'a'.repeat(100); // slug truncates to 96 chars under the old policy
    const first = candidate({ id: 'hunter_r1_b0_CAND-A', rootCause: `${sharedPrefix} beta` });
    const second = candidate({
      id: 'hunter_r1_b0_CAND-B',
      hunter: 'economic-invariants',
      rootCause: `${sharedPrefix} gamma`,
    });

    const firstKey = claimFingerprintForCandidate(first).rootCauseKey!;
    const secondKey = claimFingerprintForCandidate(second).rootCauseKey!;
    expect(firstKey.length).toBeGreaterThan(96);
    expect(firstKey).not.toBe(secondKey);
    expect(claimKeyCompatibility(firstKey, secondKey)).not.toBe('exact');

    // Overlapping spans + conflicting (untruncated) root causes → distinct claims.
    const claims = canonicalizeDiscoveryClaims([first, second]);
    expect(claims).toHaveLength(2);
    expect(claims[0].claimId).not.toBe(claims[1].claimId);
  });
});

// ─── Medium 12: range normalization before fingerprinting ───────────────────

describe('range normalization (medium 12)', () => {
  it('orders reversed spans, rounds fractions, rejects non-positive and non-finite bounds', () => {
    expect(claimFingerprintForCandidate(candidate({ lines: [18, 10] })).span).toEqual({ start: 10, end: 18 });
    expect(claimFingerprintForCandidate(candidate({ lines: [10.6, 12.2] })).span).toEqual({ start: 11, end: 12 });
    expect(claimFingerprintForCandidate(candidate({ lines: [-5, 10] })).span).toBeUndefined();
    expect(claimFingerprintForCandidate(candidate({ lines: [Number.NaN, 10] })).span).toBeUndefined();
    expect(claimFingerprintForCandidate(candidate({ lines: [10, Number.POSITIVE_INFINITY] })).span).toBeUndefined();
  });

  it('reversed spans fingerprint identically to ordered spans', () => {
    const ordered = claimFingerprintForCandidate(candidate({ id: 'hunter_r1_b0_CAND-O', lines: [10, 18] }));
    const reversed = claimFingerprintForCandidate(candidate({ id: 'hunter_r1_b0_CAND-R', lines: [18, 10] }));
    const claims = canonicalizeDiscoveryClaims([
      candidate({ id: 'hunter_r1_b0_CAND-O', lines: [10, 18] }),
      candidate({ id: 'hunter_r1_b0_CAND-R', hunter: 'economic-invariants', lines: [18, 10] }),
    ]);
    expect(ordered.span).toEqual(reversed.span);
    expect(claims).toHaveLength(1);
  });
});

// ─── Medium 13: path/function normalization policy ──────────────────────────

describe('path/function normalization policy (medium 13)', () => {
  it('equivalent path spellings share one identity', () => {
    const spellings = [
      'contracts/Vault.sol',
      './contracts/Vault.sol',
      '././contracts/Vault.sol',
      'contracts//Vault.sol',
      'contracts/./Vault.sol',
      'contracts\\Vault.sol',
    ];
    const claims = canonicalizeDiscoveryClaims(
      spellings.map((file, index) => candidate({ id: `hunter_r1_b${index}_CAND-P`, file })),
    );
    expect(claims).toHaveLength(1);
    expect(claims[0].mergedCandidateIds).toHaveLength(spellings.length);
  });

  it("normalizes '::' to '.' prefix form but preserves parameter signatures", () => {
    const merged = canonicalizeDiscoveryClaims([
      candidate({ id: 'hunter_r1_b0_CAND-A', function: 'Vault.withdraw' }),
      candidate({ id: 'hunter_r1_b1_CAND-B', hunter: 'economic-invariants', function: 'Vault::withdraw' }),
    ]);
    expect(merged).toHaveLength(1);

    // Overloads are legitimately distinct — signatures are NOT stripped.
    const overloads = canonicalizeDiscoveryClaims([
      candidate({ id: 'hunter_r1_b0_CAND-A', function: 'withdraw(uint256)' }),
      candidate({ id: 'hunter_r1_b1_CAND-B', hunter: 'economic-invariants', function: 'withdraw(uint256,uint256)' }),
    ]);
    expect(overloads).toHaveLength(2);
  });
});

// ─── Medium 14: excluded citations under an unscoped policy ─────────────────

describe('excluded citations under an unscoped policy (medium 14)', () => {
  it('classifies policy-excluded files as out-of-scope, not missing', () => {
    const policy = buildRepositoryAccessPolicy('/repo', null, new Set(['contracts/Excluded.sol']));
    expect(policy.scoped).toBe(false);

    const record = resolveCandidateSourceEvidence(candidate({ file: 'contracts/Excluded.sol' }), {
      policy,
      // Bytes were even loaded — exclusion still wins ('out-of-scope', never 'missing').
      primaryContents: new Map([['contracts/Excluded.sol', 'contract Excluded {}\n']]),
    });
    expect(record.status).toBe('out-of-scope');
    expect(record.reason).toContain('excluded');
  });
});

// ─── Mediums 15/16: comparable family metrics ───────────────────────────────

describe('family metric comparability (mediums 15/16)', () => {
  it('raw-artifact and canonical-claim family maps classify from the same pre-enrichment inputs', () => {
    // The raw artifact classifies 'other'; enrichment text mentioning
    // oracle/price would flip the POST-enrichment classification — the maps
    // must not drift apart because of it.
    const raw = candidate({ id: 'hunter_r1_b0_CAND-DRIFT', invariantTarget: undefined });
    const enriched = {
      ...raw,
      invariantTarget: 'Settlement must only consume fresh finalized oracle price data before payout.',
    };
    expect(discoveryFamilyForCandidate(raw)).toBe('other');
    expect(discoveryFamilyForCandidate(enriched)).toBe('oracle-boundary');

    const claims = canonicalizeDiscoveryClaims([enriched], {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });
    const recall = summarizeDiscoveryRecall(
      claims.map((claim) => claim.candidate),
      [],
      claims,
      { rawCandidates: [raw] },
    );
    expect(recall.v2.candidateArtifactFamilies['other']).toBe(1);
    // No drift: the canonical map used the same pre-enrichment family.
    expect(recall.v2.canonicalCandidateFamilies['other']).toBe(1);
    expect(recall.v2.canonicalCandidateFamilies['oracle-boundary']).toBeUndefined();
  });

  it('candidateArtifactFamilies counts ALL raw emitted candidates; the concrete-only map is parallel', () => {
    const concrete = candidate({ id: 'hunter_r1_b0_CAND-CONCRETE' });
    const vague = candidate({
      id: 'hunter_r1_b0_CAND-VAGUE',
      lines: undefined,
      nextProbe: 'look closer',
    });
    const claims = canonicalizeDiscoveryClaims([concrete], {
      primaryContents: new Map(files.map((file) => [file.path, file.content])),
    });

    const recall = summarizeDiscoveryRecall(
      claims.map((claim) => claim.candidate),
      [],
      claims,
      { rawCandidates: [concrete, vague] },
    );
    // Both raw artifacts counted in the headline map…
    expect(recall.v2.candidateArtifactFamilies['other']).toBe(2);
    // …while the concrete-only restriction survives as its own map.
    expect(recall.v2.concreteCandidateArtifactFamilies['other']).toBe(1);
    expect(recall.v2.duplicatesCollapsed).toBe(1); // 2 raw − 1 claim
  });
});

// ─── Medium 17: AuditResult exposes the canonical claim set ─────────────────

describe('AuditResult canonical claim exposure (medium 17)', () => {
  it('exposes canonicalClaims/rawCandidates/withheld buckets with uncapped in-memory contributions', () => {
    const raw = Array.from({ length: 27 }, (_, index) =>
      candidate({ id: `hunter_r1_b${index}_CAND-${index}`, hunter: `hunter-${index}` }));
    const claims = claimsFor(raw);
    expect(claims).toHaveLength(1);

    // Compile-time exposure: these fields are part of the AuditResult contract.
    const resultSlice: Pick<AuditResult, 'canonicalClaims' | 'rawCandidates' | 'withheldPathCollisionCandidates'> = {
      canonicalClaims: claims,
      rawCandidates: raw,
      withheldPathCollisionCandidates: [],
    };
    // Contributions >25 are accessible programmatically (serialization caps
    // at 25; the in-memory claim set on AuditResult does not).
    expect(resultSlice.canonicalClaims[0].contributions).toHaveLength(27);
    expect(resultSlice.rawCandidates).toHaveLength(27);

    const [serialized] = serializeCanonicalClaims(claims) as Array<{ contributions: unknown[]; contributionsTruncated: number }>;
    expect(serialized.contributions).toHaveLength(25);
    expect(serialized.contributionsTruncated).toBe(2);
  });
});

// ─── Medium 18: markdown separates promotion prioritization from scope gate ──

describe('markdown promotion-prioritization counter (medium 18)', () => {
  it('renders path-collision withholding as its own line, not inside the scope gate', () => {
    const withheld = candidate({
      id: 'hunter_r1_b0_CAND-WITHHELD',
      promotionReason: "Withheld: collides-with-existing-finding — exact invariant path key 'x' is already reported by an existing finding.",
    });

    const markdown = generateMarkdownReport(
      'audit-md-rb',
      '/tmp/repo',
      [],
      profile,
      0,
      [withheld],
      [],
      [],
      [],
      null,
      [],
      { evidenceOnly: [], outOfScope: [], pathCollision: [withheld] },
    );

    expect(markdown).toContain('**Promotion prioritization:** 1 path-collision-withheld');
    // No scope-gate items were supplied — the scope-gate line must not appear
    // just because a prioritization-withheld candidate exists.
    expect(markdown).not.toContain('**Scope gate:**');
  });
});
