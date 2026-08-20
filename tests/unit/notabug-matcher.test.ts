import { describe, expect, it } from 'vitest';

import { matchNotABugRules, pickActiveMatch, __test } from '../../src/verify/notabug-matcher.js';
import type { NotABugRule } from '../../src/types/notabug-rule.js';
import type { FindingV2 } from '../../src/types/index.js';

const { compileFilePattern, matchesFile, matchesAttackClass, countKeywordHits, scoreRule } = __test;

function makeFinding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-test',
    type: 'missing-initializer',
    severity: 'high',
    confidence: 0.5,
    chain: 'evm',
    file: 'packages/token-distribution/contracts/GraphTokenLockWallet.sol',
    lines: [10, 12],
    function: 'initialize',
    codeSnippet: 'function initialize() public {}',
    description: 'GraphTokenLockWallet.initialize() lacks initializer modifier; anyone can reinitialize the contract.',
    brokenAssumption: 'no reinit guard on initialize',
    exploitScenario: ['attacker calls initialize() with attacker-owned args'],
    prerequisites: [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit-1',
    ...overrides,
  } as FindingV2;
}

const gtlwRule: NotABugRule = {
  id: 'graph-gtlw-isinitialized-base-guard',
  appliesTo: {
    protocols: ['graph-horizon'],
    filePatterns: ['**/GraphTokenLockWallet*.sol', '**/GraphTokenLock*.sol'],
    attackClasses: ['missing-initializer', 'uninitialized-storage', 'reinitialization'],
    descriptionKeywords: ['initializer', 'initialize', 'reinit', 'isInitialized'],
    minKeywordHits: 2,
  },
  verdict: 'downgrade-to-context',
  confidence: 'high',
  killReason: 'Base GraphTokenLock has require(!isInitialized) guard.',
  rationale: 'recurring FP',
  evidenceSource: 'GraphTokenLock.sol:111',
  addedAt: '2026-05-31',
};

describe('notABug typed rules — filePattern compilation', () => {
  it('compiles double-star glob to regex', () => {
    const re = compileFilePattern('**/GraphTokenLock*.sol');
    expect(re.test('packages/token-distribution/contracts/GraphTokenLockWallet.sol')).toBe(true);
    expect(re.test('GraphTokenLock.sol')).toBe(true);
    expect(re.test('Foo.sol')).toBe(false);
  });

  it('compiles single-star glob to non-slash regex', () => {
    const re = compileFilePattern('contracts/*.sol');
    expect(re.test('contracts/Foo.sol')).toBe(true);
    expect(re.test('contracts/sub/Foo.sol')).toBe(false);
  });

  it('passes raw regex through when starting with ^', () => {
    const re = compileFilePattern('^packages/horizon/.+\\.sol$');
    expect(re.test('packages/horizon/contracts/X.sol')).toBe(true);
    expect(re.test('packages/contracts/X.sol')).toBe(false);
  });
});

describe('notABug typed rules — matchesFile', () => {
  it('returns true on empty patterns', () => {
    expect(matchesFile('any/file.sol', [])).toBe(true);
  });

  it('returns true if any pattern matches', () => {
    expect(matchesFile('contracts/Foo.sol', ['**/Bar.sol', '**/Foo.sol'])).toBe(true);
  });

  it('returns false if no pattern matches', () => {
    expect(matchesFile('contracts/Foo.sol', ['**/Bar.sol'])).toBe(false);
  });
});

describe('notABug typed rules — matchesAttackClass', () => {
  it('substring matches case-insensitively', () => {
    expect(matchesAttackClass('Missing-Initializer', ['missing-initializer'])).toBe(true);
    expect(matchesAttackClass('access-control', ['access'])).toBe(true);
    expect(matchesAttackClass('rounding', ['reentrancy'])).toBe(false);
  });
});

describe('notABug typed rules — countKeywordHits', () => {
  it('counts unique token hits with stopwords filtered', () => {
    const { hits, matched } = countKeywordHits(
      'The initializer modifier on initialize is missing',
      ['initializer', 'initialize', 'reinit'],
    );
    expect(hits).toBe(2);
    expect(matched).toContain('initializer');
    expect(matched).toContain('initialize');
  });

  it('counts multi-word keywords via substring', () => {
    const { hits, matched } = countKeywordHits(
      'OZ initializer pattern absent here',
      ['OpenZeppelin initializer', 'OZ initializer'],
    );
    expect(hits).toBe(1);
    expect(matched).toContain('OZ initializer');
  });

  it('returns 0 on empty keywords', () => {
    expect(countKeywordHits('text', []).hits).toBe(0);
  });
});

describe('notABug typed rules — scoreRule', () => {
  it('scores the GTLW rule above 0.6 on a matching candidate', () => {
    const finding = makeFinding();
    const match = scoreRule(finding, gtlwRule, { protocolId: 'graph-horizon' });
    expect(match).not.toBeNull();
    expect(match!.score).toBeGreaterThanOrEqual(0.6);
    expect(match!.matchedFields).toContain('protocol');
    expect(match!.matchedFields).toContain('file');
    expect(match!.matchedFields).toContain('attackClass');
    expect(match!.matchedFields).toContain('keywords');
  });

  it('returns null on wrong protocol', () => {
    const finding = makeFinding();
    const match = scoreRule(finding, gtlwRule, { protocolId: 'ens-v2' });
    expect(match).toBeNull();
  });

  it('returns null on non-matching file', () => {
    const finding = makeFinding({ file: 'contracts/Foo.sol' });
    const match = scoreRule(finding, gtlwRule, { protocolId: 'graph-horizon' });
    expect(match).toBeNull();
  });

  it('returns null on non-matching attack class', () => {
    const finding = makeFinding({ type: 'integer-underflow' });
    const match = scoreRule(finding, gtlwRule, { protocolId: 'graph-horizon' });
    expect(match).toBeNull();
  });

  it('returns null when keywords are below minKeywordHits', () => {
    const finding = makeFinding({
      description: 'unrelated description with no init words',
      brokenAssumption: 'unrelated',
      exploitScenario: ['unrelated'],
      codeSnippet: 'function foo() {}',
    });
    const match = scoreRule(finding, gtlwRule, { protocolId: 'graph-horizon' });
    expect(match).toBeNull();
  });
});

describe('notABug typed rules — matchNotABugRules orchestration', () => {
  it('returns ranked matches above minScore', () => {
    const finding = makeFinding();
    const otherRule: NotABugRule = {
      ...gtlwRule,
      id: 'other',
      appliesTo: { ...gtlwRule.appliesTo, descriptionKeywords: ['initializer'] },
    };
    const matches = matchNotABugRules(
      finding,
      [gtlwRule, otherRule],
      { protocolId: 'graph-horizon' },
      { minScore: 0.4 },
    );
    expect(matches.length).toBeGreaterThanOrEqual(1);
    expect(matches[0].score).toBeGreaterThanOrEqual(matches[matches.length - 1].score);
  });

  it('skips obsolete rules', () => {
    const obsoleted: NotABugRule = {
      ...gtlwRule,
      obsoletedAt: '2025-01-01',
    };
    const matches = matchNotABugRules(
      makeFinding(),
      [obsoleted],
      { protocolId: 'graph-horizon' },
    );
    expect(matches).toEqual([]);
  });
});

describe('notABug typed rules — dead-rule warning', () => {
  it('flags a keywords-only rule as dead (max < 0.6)', async () => {
    const { maxPossibleRuleScore, validateNotABugRulesAtLoad, __test } =
      await import('../../src/verify/notabug-matcher.js');
    // Clear module-level dedup for test isolation.
    (__test.warnedRuleIds as Set<string>).clear();
    const dead: NotABugRule = {
      id: 'dead-keywords-only',
      appliesTo: { descriptionKeywords: ['gtlw', 'usedAmount'] },
      verdict: 'downgrade-to-context',
      confidence: 'high',
      killReason: 'r',
      rationale: 'r',
      evidenceSource: 's',
      addedAt: '2026-05-31',
    };
    expect(maxPossibleRuleScore(dead)).toBeLessThan(0.6);
    const logs: string[] = [];
    const res = validateNotABugRulesAtLoad([dead], { logger: (m) => logs.push(m) });
    expect(res.warnedCount).toBe(1);
    expect(logs[0]).toContain('DEAD RULE');
    expect(logs[0]).toContain('dead-keywords-only');
  });

  it('does NOT flag a rule with protocol + file + keywords', async () => {
    const { maxPossibleRuleScore, validateNotABugRulesAtLoad, __test } =
      await import('../../src/verify/notabug-matcher.js');
    (__test.warnedRuleIds as Set<string>).clear();
    const live: NotABugRule = {
      id: 'live-multi-dim',
      appliesTo: {
        protocols: ['x'],
        filePatterns: ['**/*.sol'],
        descriptionKeywords: ['a', 'b'],
      },
      verdict: 'downgrade-to-context',
      confidence: 'high',
      killReason: 'r',
      rationale: 'r',
      evidenceSource: 's',
      addedAt: '2026-05-31',
    };
    expect(maxPossibleRuleScore(live)).toBeGreaterThanOrEqual(0.6);
    const res = validateNotABugRulesAtLoad([live], { logger: () => undefined });
    expect(res.warnedCount).toBe(0);
  });

  it('warns at most once per rule id across calls', async () => {
    const { validateNotABugRulesAtLoad, __test } =
      await import('../../src/verify/notabug-matcher.js');
    (__test.warnedRuleIds as Set<string>).clear();
    const dead: NotABugRule = {
      id: 'dead-once',
      appliesTo: { descriptionKeywords: ['x'] },
      verdict: 'downgrade-to-context',
      confidence: 'high',
      killReason: 'r',
      rationale: 'r',
      evidenceSource: 's',
      addedAt: '2026-05-31',
    };
    let warnCount = 0;
    validateNotABugRulesAtLoad([dead], { logger: () => warnCount++ });
    validateNotABugRulesAtLoad([dead], { logger: () => warnCount++ });
    expect(warnCount).toBe(1);
  });
});

describe('notABug typed rules — pickActiveMatch', () => {
  it('picks highest-confidence match above threshold', () => {
    const high: NotABugRule = { ...gtlwRule, id: 'high-rule', confidence: 'high' };
    const low: NotABugRule = { ...gtlwRule, id: 'low-rule', confidence: 'low' };
    const finding = makeFinding();
    const matches = matchNotABugRules(finding, [low, high], { protocolId: 'graph-horizon' });
    const picked = pickActiveMatch(matches, 'medium');
    expect(picked).not.toBeNull();
    expect(picked!.rule.id).toBe('high-rule');
  });

  it('returns null when no match clears the bar', () => {
    const low: NotABugRule = { ...gtlwRule, confidence: 'low' };
    const finding = makeFinding();
    const matches = matchNotABugRules(finding, [low], { protocolId: 'graph-horizon' });
    expect(pickActiveMatch(matches, 'high')).toBeNull();
  });
});

// ─── Integration: shipped graph-horizon rules vs freeform hunter vocabulary ──
//
// These tests assert each of the 10 shipped typed rules fires against
// REAL freeform `type` strings sampled from data/memory/candidate-ledger.ndjson.
// The first iteration of the rules used canonical VulnerabilityType strings
// (`missing-initializer` etc.) that hunters do NOT actually emit — they emit
// freeform LLM labels like `unprotected-reinitializer`, `share-accounting-
// inflation`, `function-selector-collision`. Each rule must fire against ≥3
// of the realistic labels to be considered live.

import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';

const __filename = fileURLToPath(import.meta.url);
const __testDir = dirname(__filename);

const shippedRules: NotABugRule[] = (() => {
  const raw = readFileSync(
    resolve(__testDir, '../../src/knowledge/protocols/graph-horizon.json'),
    'utf-8',
  );
  return (JSON.parse(raw).notABugRules ?? []) as NotABugRule[];
})();

function fpFiring(
  ruleId: string,
  fixtures: Array<{ type: string; file: string; finding: Partial<FindingV2> }>,
): { type: string; matched: boolean; score: number }[] {
  return fixtures.map(({ type, file, finding }) => {
    const f = makeFinding({ ...finding, type: type as any, file });
    const matches = matchNotABugRules(f, shippedRules, { protocolId: 'graph-horizon' });
    const targeted = matches.find((m) => m.rule.id === ruleId);
    return {
      type,
      matched: Boolean(targeted && targeted.score >= 0.6),
      score: targeted?.score ?? 0,
    };
  });
}

describe('shipped graph-horizon rules vs freeform hunter vocabulary', () => {
  it('rule loads from JSON', () => {
    expect(shippedRules.length).toBe(10);
  });

  // FP #6 — GTLW reinit. Hunter vocab observed in candidate-ledger:
  // `unprotected-initializer`, `unprotected-reinitializer`, `initializer-access-control`,
  // `proxy-initialization`, `uninitialized-uups-proxy`, `access-control`, `missing-initializer`.
  it('graph-gtlw-isinitialized-base-guard fires on observed reinit vocabulary', () => {
    const fixtures = [
      'unprotected-initializer',
      'unprotected-reinitializer',
      'proxy-initialization',
      'uninitialized-uups-proxy',
      'missing-initialization-guard',
      'access-control',
    ].map((type) => ({
      type,
      file: 'packages/token-distribution/contracts/GraphTokenLockWallet.sol',
      finding: {
        function: 'initialize',
        description: 'GraphTokenLockWallet.initialize lacks initializer modifier and isInitialized guard — anyone can reinitialize',
        brokenAssumption: 'no reinit guard on initialize',
      },
    }));
    const results = fpFiring('graph-gtlw-isinitialized-base-guard', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(5);
  });

  // FP #10 — ServiceRegistry onlyImpl. Same hunter vocab.
  it('graph-managed-onlyimpl-reinit-equivalent fires on Managed-derived initializer FPs', () => {
    const fixtures = [
      'unprotected-initializer',
      'proxy-initialization',
      'access-control',
      'missing-initialization-guard',
      'open-reinitializer-test-upgrade',
    ].map((type) => ({
      type,
      file: 'packages/contracts/contracts/discovery/ServiceRegistry.sol',
      finding: {
        function: 'initialize',
        description: 'ServiceRegistry.initialize is missing the OpenZeppelin initializer modifier — anyone can re-initialize',
        brokenAssumption: 'no Initializable usage; initialize callable repeatedly',
      },
    }));
    const results = fpFiring('graph-managed-onlyimpl-reinit-equivalent', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(4);
  });

  // FP #3/#5/#8 — callhook speculation.
  it('graph-payments-callhook-nonreentrant-and-trycatch-present fires on callhook reentrancy FPs', () => {
    const fixtures = [
      { type: 'reentrancy', desc: 'collect() callhook may cause cross-contract reentrancy into downstream HorizonStaking mint' },
      { type: 'reentrancy-cross-contract', desc: 'callhook from L2 gateway into RecurringCollector lets attacker reenter after mint' },
      { type: 'access-control-bypass-via-callhook', desc: 'callhook may be reentered after downstream HorizonStaking mint' },
      { type: 'callhook-allowlist-weaponization', desc: 'callhook downstream of mint enables cross-contract callback into Horizon' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/horizon/contracts/payments/collectors/RecurringCollector.sol',
      finding: {
        function: '_collect',
        description: desc,
        brokenAssumption: 'callhook composition with mint allows speculative downstream invariant break',
      },
    }));
    const results = fpFiring('graph-payments-callhook-nonreentrant-and-trycatch-present', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(3);
  });

  // FP #4 — reclaim reason/address internal-only.
  it('graph-rewards-reason-and-reclaim-address-internal-only fires on parameter-control FPs', () => {
    const fixtures = [
      { type: 'access-control', desc: 'attacker controls reclaimAddress via reason parameter in reclaimRewards' },
      { type: 'authority-boundary', desc: 'reclaimRewards reason is attacker-controlled, redirecting RewardsCondition routing' },
      { type: 'address-confusion', desc: 'reclaimAddress mapping can be manipulated via reason input in reclaimRewards' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/contracts/contracts/rewards/RewardsManager.sol',
      finding: {
        function: 'reclaimRewards',
        description: desc,
        brokenAssumption: 'reason and reclaimAddress are user-controlled inputs',
      },
    }));
    const results = fpFiring('graph-rewards-reason-and-reclaim-address-internal-only', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(2);
  });

  // FP #7 — take-reclaim mutex.
  it('graph-rewards-take-reclaim-mutual-exclusion fires on double-mint accounting FPs', () => {
    const fixtures = [
      { type: 'accounting-invariant-break', desc: 'attacker can call reclaimRewards then takeRewards to double-mint rewards via stale snapshot' },
      { type: 'accounting-boundary-double-count', desc: 'takeRewards after reclaimRewards causes reward double-mint via snapshot reuse' },
      { type: 'reward-duplication', desc: 'reclaim then take composition yields double reward mint to same allocation' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/contracts/contracts/rewards/RewardsManager.sol',
      finding: {
        function: 'takeRewards',
        description: desc,
        brokenAssumption: 'no mutual exclusion between takeRewards and reclaimRewards; snapshot reused',
      },
    }));
    const results = fpFiring('graph-rewards-take-reclaim-mutual-exclusion', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(2);
  });

  // FP #11 — share inflation.
  it('graph-horizon-min-delegation-share-inflation-refuted fires on share-inflation FPs', () => {
    const fixtures = [
      { type: 'share-inflation', desc: 'first depositor donation attack inflates share price on empty delegation pool' },
      { type: 'share-accounting-inflation', desc: 'empty delegation pool allows 1-wei share inflation via donation' },
      { type: 'token-first-depositor', desc: 'first depositor share inflation in delegation pool' },
      { type: 'pool-inflation', desc: 'pool inflation via donation when pool tokens is zero' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/horizon/contracts/staking/HorizonStaking.sol',
      finding: {
        function: '_delegate',
        description: desc,
        brokenAssumption: 'empty pool allows share inflation via donation before second depositor',
      },
    }));
    const results = fpFiring('graph-horizon-min-delegation-share-inflation-refuted', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(3);
  });

  // FP #9 — selector collision.
  it('graph-selector-collision-natspec-documented fires on selector/function-clash FPs', () => {
    const fixtures = [
      { type: 'function-selector-collision', desc: 'function selector collision between Horizon and legacy staking proxy' },
      { type: 'selector-collision', desc: 'selector collision causes proxy mis-routing to legacy impl' },
      { type: 'proxy-function-clashing', desc: 'function clashing between Horizon and legacy in proxy routing' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/horizon/contracts/staking/HorizonStaking.sol',
      finding: {
        function: undefined,
        description: desc,
        brokenAssumption: 'selectors overlap between Horizon and legacy staking',
      },
    }));
    const results = fpFiring('graph-selector-collision-natspec-documented', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(3);
  });

  // FP #13 — issuance residual.
  it('graph-issuance-residual-burned-not-overdistributed fires on residual/rounding FPs', () => {
    const fixtures = [
      { type: 'rounding', desc: 'rounding residual in _distributePendingProportionally can be captured by attacker' },
      { type: 'accounting-drift', desc: 'rounding residual in issuance distribution accumulates and over-distributes' },
      { type: 'accumulator-precision-boundary', desc: 'residual from rounding in issuance _distributePendingProportionally lost' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/issuance/contracts/allocate/IssuanceAllocator.sol',
      finding: {
        function: '_distributePendingProportionally',
        description: desc,
        brokenAssumption: 'rounding residual goes to attacker-controlled target',
      },
    }));
    const results = fpFiring('graph-issuance-residual-burned-not-overdistributed', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(2);
  });

  // FP #14 — legacy withdraw nonce.
  it('graph-legacy-withdraw-disjoint-storage fires on legacy/replay FPs', () => {
    const fixtures = [
      { type: 'storage-collision', desc: 'legacy withdraw thawing nonce collides with new thaw request lists across slash' },
      { type: 'replay-attack', desc: 'slash + legacy withdraw nonce replay across thaw request lists' },
      { type: 'nonce-replay', desc: 'legacy thawing nonce reused in new path after slash' },
      { type: 'cross-storage', desc: 'cross-storage drift between legacy tokensLocked and thaw request lists' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/horizon/contracts/staking/HorizonStaking.sol',
      finding: {
        function: 'withdrawDelegated',
        description: desc,
        brokenAssumption: 'legacy thawing nonce replayable in new storage layout',
      },
    }));
    const results = fpFiring('graph-legacy-withdraw-disjoint-storage', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(3);
  });

  // Generic Immunefi slashing exclusion.
  it('graph-slashing-excluded-from-critical-bracket fires on slashing severity FPs', () => {
    const fixtures = [
      { type: 'slashing', desc: 'attacker forces excessive indexer slashing via arbitrator manipulation' },
      { type: 'indexer-slash', desc: 'indexer stake can be over-slashed via DisputeManager edge case' },
      { type: 'delegator-slash', desc: 'delegator stake slashed beyond delegationRatio cap' },
      { type: 'fund-loss', desc: 'slashing accounting drift causes fund loss to honest indexer stake' },
    ].map(({ type, desc }) => ({
      type,
      file: 'packages/horizon/contracts/staking/HorizonStaking.sol',
      finding: {
        function: 'slash',
        description: desc,
        brokenAssumption: 'slashing math allows indexer stake loss beyond intent',
        severity: 'critical' as const,
      },
    }));
    const results = fpFiring('graph-slashing-excluded-from-critical-bracket', fixtures);
    const matched = results.filter((r) => r.matched);
    expect(matched.length).toBeGreaterThanOrEqual(3);
  });
});
