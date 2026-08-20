import { describe, expect, it } from 'vitest';
import { readFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { dirname, resolve } from 'path';

import { falsifyFinding, type FalsificationContext } from '../../src/verify/falsifier.js';
import {
  matchNotABugRules,
  maxPossibleRuleScore,
  pickActiveMatch,
} from '../../src/verify/notabug-matcher.js';
import { loadProtocols } from '../../src/context/protocol-context.js';
import { Tracer } from '../../src/trace/tracer.js';
import type { FindingV2 } from '../../src/types/index.js';
import type { ProtocolMatch, ProtocolEntry } from '../../src/context/protocol-context.js';
import type { NotABugRule } from '../../src/types/notabug-rule.js';

/**
 * TASK 1 + TASK 2 guards.
 *
 * TASK 1 — falsifier OOS demotion: a finding that matches a HIGH-CONFIDENCE
 * TYPED notABugRule (verdict=kill, score >= 0.6) must terminate at
 * `excluded_notabug` (survived=false), NOT land in triage/needs-context.
 * A PROSE-only match must still only annotate (never hard-exclude).
 *
 * TASK 2 — the 6 previously-DEAD polymarket rules now reach max-possible
 * score >= the 0.60 active threshold, so they can actually fire.
 */

const __testDir = dirname(fileURLToPath(import.meta.url));

const polymarketRules: NotABugRule[] = (() => {
  const raw = readFileSync(
    resolve(__testDir, '../../src/knowledge/protocols/polymarket.json'),
    'utf-8',
  );
  return (JSON.parse(raw).notABugRules ?? []) as NotABugRule[];
})();

function makeFinding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-oos',
    type: 'accounting-over-mint',
    severity: 'high',
    confidence: 0.5,
    chain: 'evm',
    file: 'src/CtfCollateralAdapter.sol',
    lines: [150, 170],
    function: 'redeemPositions',
    codeSnippet: 'usdc.transfer(msg.sender, usdc.balanceOf(address(this)));',
    description:
      'redeemPositions sweeps the full USDC.e balance of the adapter and mints pUSD to msg.sender with no per-call delta accounting — an unrelated caller can over-mint stranded inventory.',
    brokenAssumption: 'adapter mints on per-call delta, not full balance',
    exploitScenario: [
      'attacker waits until inventory is parked in the adapter',
      'attacker calls redeemPositions which sweeps the full balance and mints pUSD to msg.sender',
    ],
    prerequisites: [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit-oos',
    ...overrides,
  } as FindingV2;
}

function protocolEntry(overrides: Partial<ProtocolEntry> = {}): ProtocolEntry {
  return {
    id: 'polymarket',
    type: 'prediction-market',
    notABugRules: polymarketRules,
    ...overrides,
  } as ProtocolEntry;
}

function ctxFor(entry: ProtocolEntry, finding: FindingV2): FalsificationContext {
  const fileContentMap = new Map<string, string>();
  // Give the deterministic evidence gate a file body long enough to cover the
  // cited line range so the finding reaches the notABug branch instead of
  // tripping the out-of-range static gate. The body is benign (no guard the
  // source-read gate would use to refute the claim).
  const lineCount = Math.max((finding.lines?.[1] ?? 0) + 5, 200);
  const body = Array.from({ length: lineCount }, (_, i) =>
    i === (finding.lines?.[0] ?? 1) - 1 ? (finding.codeSnippet ?? `// line ${i + 1}`) : `// line ${i + 1}`,
  ).join('\n');
  fileContentMap.set(finding.file, body);
  return {
    fileContentMap,
    protocolMatch: {
      entry,
      genericEntry: null,
      confidence: 1,
      matchReason: 'test',
      relevantExploits: [],
      overflowChecksEnabled: null,
      readmeSnippet: '',
    } as ProtocolMatch,
  };
}

describe('TASK 1 — falsifier hard-demotes typed kill rules to excluded_notabug', () => {
  it('a finding matching a high-confidence typed kill rule lands in excluded_notabug, NOT triage/needs-context', async () => {
    const finding = makeFinding();
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'test');

    const out = await falsifyFinding(finding, ctxFor(protocolEntry(), finding), tracer, root);

    expect(out.falsification?.status).toBe('excluded_notabug');
    expect(out.proofStatus).toBe('excluded_notabug');
    expect(out.falsification?.survived).toBe(false);
    // Must NOT be parked in a surviving bucket.
    expect(out.falsification?.status).not.toBe('triage');
    expect(out.falsification?.status).not.toBe('needs-context');
    expect(out.reportabilityBlocker).toContain('EXCLUDED-NOTABUG');
  });

  it('the OOS demotion fires even on a high-severity material-impact claim (typed rule is structural, not severity-gated)', async () => {
    const finding = makeFinding({
      severity: 'critical',
      description:
        'redeemPositions sweeps the full USDC.e balance and mints unbacked pUSD letting an attacker drain stranded inventory — direct theft of protocol funds.',
      exploitScenario: [
        'attacker parks inventory in the adapter then calls redeem',
        'the full balance is swept and unbacked pUSD is minted, draining protocol funds',
      ],
    });
    const tracer = new Tracer();
    const root = tracer.startSpan('audit', 'test');

    const out = await falsifyFinding(finding, ctxFor(protocolEntry(), finding), tracer, root);
    expect(out.falsification?.status).toBe('excluded_notabug');
  });

  it('hard-demotes refuted combinatorial multi-op recomposition candidates', () => {
    const finding = makeFinding({
      id: 'F-combinatorial-recompose',
      type: 'rounding-recomposition' as unknown as FindingV2['type'],
      severity: 'medium',
      file: 'polymarket-v2-deployed/src/modules/CombinatorialModule.sol',
      function: 'inject',
      description:
        'Fractional legs can make decomposed claims round down while recomposition mints a full NO claim with a larger rounded payout; a multi-op loop can exceed backing versus the atomic position.',
      brokenAssumption: 'decomposed redemption cannot exceed atomic redemption',
      exploitScenario: [
        'attacker extracts fractional combinatorial legs',
        'attacker injects/recomposes into a full NO and redeems more than atomic backing',
      ],
      codeSnippet: 'function inject(...) external { /* recomposition */ }',
    });
    const matches = matchNotABugRules(finding, polymarketRules, { protocolId: 'polymarket' });
    const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'medium');
    expect(active?.rule.id).toBe('pm-refuted-combinatorial-multi-op-recomposition');
    expect(active?.rule.verdict).toBe('kill');
  });

  it('hard-demotes migrated NegRisk native reportResult resolver-trust candidates', () => {
    const finding = makeFinding({
      id: 'F-native-report-result',
      type: 'accounting-invariant-violation' as unknown as FindingV2['type'],
      severity: 'high',
      file: 'polymarket-v2-deployed/src/modules/NegRiskModule.sol',
      function: 'reportResult',
      description:
        'Migrated neg-risk conditions may be finalized through native NegRiskModule.reportResult, skipping _redeemLegacyPositions and _settleLegacyCollateralToVault so legacy backing remains stranded while V2 positions redeem.',
      brokenAssumption: 'migration conditions always settle legacy backing before V2 redemption',
      exploitScenario: [
        'resolver calls native reportResult on a migrated condition',
        'the migrated condition resolves without legacy settlement',
      ],
      codeSnippet: 'function reportResult(bytes32 _conditionId, uint256 _result) external onlyResolver',
    });
    const matches = matchNotABugRules(finding, polymarketRules, { protocolId: 'polymarket' });
    const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'high');
    expect(active?.rule.id).toBe('pm-oos-migrated-negrisk-native-reportresult-resolver-trust');
    expect(active?.rule.verdict).toBe('kill');
  });

  it('hard-demotes non-canonical migration payout normalization without a non-admin path', () => {
    const finding = makeFinding({
      id: 'F-migration-payout-normalization',
      type: 'precision-boundary' as unknown as FindingV2['type'],
      severity: 'medium',
      file: 'polymarket-v2-deployed/src/modules/migration/BaseMigrationMixin.sol',
      function: '_resolveMigrationCondition',
      description:
        'A migrated legacy condition with non-canonical payout numerators whose denominator does not divide 1e6 can over-credit the NO side during normalization.',
      brokenAssumption: 'legacy payout numerators always normalize exactly into V2 ppm',
      exploitScenario: [
        'legacy payoutNumerators are [1,2]',
        'migration normalization floors YES and complements NO, creating a one-ppm over-credit',
      ],
      codeSnippet: 'result_[0] = legacyPayout0 * RESULT_DENOMINATOR / payoutDenominator;',
    });
    const matches = matchNotABugRules(finding, polymarketRules, { protocolId: 'polymarket' });
    const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'medium');
    expect(active?.rule.id).toBe('pm-oos-migration-noncanonical-legacy-payout-admin-only');
    expect(active?.rule.verdict).toBe('kill');
  });

  it('a finding OUTSIDE every typed rule surface produces NO kill-eligible active match (no false demotion)', () => {
    // The typed-kill branch's precondition: an active match that is
    // confidence=high + verdict=kill + score>=0.6. A finding on a file/type
    // none of the polymarket rules encode must not produce one — otherwise a
    // genuinely-new bug could be masked. Asserted at the matcher boundary so
    // it stays deterministic (the falsifyFinding fall-through would hit the
    // real LLM, which has no place in a unit test).
    const finding = makeFinding({
      file: 'src/SomeUnrelatedThing.sol',
      function: 'doStuff',
      type: 'reentrancy' as unknown as FindingV2['type'],
      description: 'an entirely novel reentrancy on an unrelated contract not covered by any profile rule',
      brokenAssumption: 'no reentrancy guard',
      exploitScenario: ['attacker re-enters doStuff during an external call and double-spends'],
      codeSnippet: 'externalCall(); state += 1;',
    });
    const matches = matchNotABugRules(finding, polymarketRules, { protocolId: 'polymarket' });
    const active = pickActiveMatch(matches.filter((m) => m.score >= 0.6), 'medium');
    const killEligible =
      active &&
      active.rule.confidence === 'high' &&
      active.rule.verdict === 'kill' &&
      active.score >= 0.6;
    expect(killEligible).toBeFalsy();
  });

  it('a PROSE-only notABug match is NOT kill-eligible (prose annotates, never hard-excludes)', () => {
    // Prose rules carry no verdict/confidence/score in the typed sense; they
    // are matched by matchesNotABug and routed through the severity-aware
    // downgrade — they can never reach the TIER-1 excluded_notabug branch,
    // which only consumes typed rules. Verify a profile whose ONLY rule is
    // prose yields no kill-eligible typed match.
    const finding = makeFinding({
      file: 'src/Whatever.sol',
      type: 'documented-design' as unknown as FindingV2['type'],
      description: 'the protocol intentionally allows operators to pause markets by design as documented',
      brokenAssumption: 'operators should not be able to pause',
      exploitScenario: ['operator pauses a market'],
    });
    const typedMatches = matchNotABugRules(finding, [], { protocolId: 'polymarket' });
    const active = pickActiveMatch(typedMatches.filter((m) => m.score >= 0.6), 'medium');
    expect(active).toBeNull();
  });
});

describe('TASK 2 — the 6 previously-DEAD polymarket rules now reach the active threshold', () => {
  const ACTIVE_THRESHOLD = 0.6;
  const previouslyDead = [
    'pm-oos-third-party-oracle-data',
    'pm-oos-gnosis-ctf-internal',
    'pm-oos-donated-funds',
    'pm-oos-key-compromise',
    'pm-oos-redeem-rounding-sub-dollar',
    'pm-repo-ahead-not-deployed',
  ];

  it('every shipped polymarket rule has max-possible score >= the active threshold (no dead rules)', () => {
    for (const rule of polymarketRules) {
      expect(
        maxPossibleRuleScore(rule),
        `rule ${rule.id} is structurally inert (max < ${ACTIVE_THRESHOLD})`,
      ).toBeGreaterThanOrEqual(ACTIVE_THRESHOLD);
    }
  });

  it('each of the 6 previously-dead rules is present and now firing-capable', () => {
    for (const id of previouslyDead) {
      const rule = polymarketRules.find((r) => r.id === id);
      expect(rule, `missing rule ${id}`).toBeDefined();
      expect(maxPossibleRuleScore(rule!)).toBeGreaterThanOrEqual(ACTIVE_THRESHOLD);
      expect(rule!.verdict).toBe('kill');
      expect(rule!.confidence).toBe('high');
    }
  });

  it('pm-oos-third-party-oracle-data actually fires on a UMA-adapter oracle finding', () => {
    const finding = makeFinding({
      file: 'src/UmaCtfAdapter.sol',
      function: 'resolve',
      type: 'oracle-manipulation' as unknown as FindingV2['type'],
      description: 'the oracle returned wrong price / incorrect data because UMA holders voted maliciously in the DVM vote',
      brokenAssumption: 'oracle data is correct',
    });
    const matches = matchNotABugRules(finding, polymarketRules, { protocolId: 'polymarket' });
    const hit = matches.find((m) => m.rule.id === 'pm-oos-third-party-oracle-data');
    expect(hit).toBeDefined();
    expect(hit!.score).toBeGreaterThanOrEqual(0.6);
    expect(pickActiveMatch([hit!], 'high')).not.toBeNull();
  });
});

describe('TASK 2 — polymarket.json loads via loadProtocols with the new rules', () => {
  it('loadProtocols returns the polymarket entry with verdict=kill typed rules', async () => {
    const protocols = await loadProtocols();
    const pm = protocols.find((p) => p.id === 'polymarket');
    expect(pm, 'polymarket profile failed to load').toBeDefined();
    const rules = pm!.notABugRules ?? [];
    expect(rules.length).toBeGreaterThanOrEqual(19);
    // All must be well-formed kill rules clearing the threshold.
    for (const rule of rules) {
      expect(maxPossibleRuleScore(rule)).toBeGreaterThanOrEqual(0.6);
      expect(rule.verdict).toBe('kill');
    }
  });
});
