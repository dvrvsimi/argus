import { describe, expect, it } from 'vitest';

import {
  buildInvariantTargets,
  enrichCandidatesWithInvariantLinks,
  linkCandidateToInvariant,
} from '../../src/invariants/targets.js';
import type { CandidateV2 } from '../../src/agents/coordinator.js';
import type { CodebaseProfile } from '../../src/types/index.js';

const profile: CodebaseProfile = {
  chain: 'evm',
  language: 'solidity',
  framework: 'foundry',
  entryPoints: [
    {
      file: 'contracts/VulnerableVault.sol',
      line: 11,
      name: 'withdraw',
      visibility: 'external',
      modifiers: [],
      parameters: [{ name: 'amount', type: 'uint256' }],
      stateChanges: ['balances'],
      externalCalls: [{ line: 14, target: 'msg.sender', callType: 'call' }],
    },
  ],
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
};

const candidate: CandidateV2 = {
  id: 'withdraw-stale-balance',
  type: 'reentrancy',
  status: 'needs-poc',
  severityGuess: 'high',
  file: 'contracts/VulnerableVault.sol',
  function: 'withdraw',
  lines: [11, 18],
  hypothesis: 'withdraw sends ETH to msg.sender before decrementing balances[msg.sender], allowing reentry against stale balance',
  evidence: 'Line 14 performs msg.sender.call before the unchecked balance decrement at line 18.',
  nextProbe: 'Write a Foundry invariant harness with a reentering receive hook and assert vault liabilities break.',
  rootCause: 'External control before balance effect',
  invariant: 'User withdrawals must reduce recorded balance before any attacker-controlled external call.',
  actor: 'attacker contract',
  controlledVariables: ['amount', 'receive hook recursion depth'],
  impactAsset: 'native ETH',
  falsificationCondition: 'The harness cannot reenter or cannot receive more ETH than credited balance.',
  probeType: 'invariant',
  hunter: 'reentrancy',
  round: 1,
  batch: 0,
};

describe('invariant targets', () => {
  it('normalizes protocol and recon invariants into concrete search work items', () => {
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['native ETH'],
      protocolMatch: {
        entry: {
          id: 'vault-generic',
          displayName: 'Generic Vault',
          type: 'vault',
          fingerprint: {},
          trustModel: 'Vault users are untrusted.',
          invariants: ['User withdrawals must reduce recorded balance before any attacker-controlled external call.'],
          historicalExploitClasses: [],
          notABug: [],
          auditorHeuristics: [],
        },
        genericEntry: null,
        confidence: 0.25,
        matchReason: 'test',
        relevantExploits: [],
        overflowChecksEnabled: true,
        readmeSnippet: '',
      },
      reconInvariants: [{
        property: 'Contract ETH balance must remain at least the sum of recorded user balances.',
        type: 'accounting',
        components: ['VulnerableVault'],
        critical: true,
      }],
      hypotheses: [],
    });

    expect(targets.length).toBe(2);
    expect(targets[0].assets).toContain('native-asset');
    expect(targets[0].expectedProbeType).toBe('invariant');
  });

  it('tolerates fixRegressionChecks lacking probeIdeas/falsifiesIf/targets (regression: pipeline crash on polymarket profile)', () => {
    const run = () =>
      buildInvariantTargets({
        profile,
        protocolMatch: {
          entry: {
            id: 'regression-min',
            displayName: 'Regression Min',
            type: 'vault',
            fingerprint: {},
            trustModel: 'x',
            invariants: [],
            historicalExploitClasses: [],
            notABug: [],
            auditorHeuristics: [],
            // Only the required fields — no probeIdeas, falsifiesIf, or targets.
            fixRegressionChecks: [
              { issue: 'Issue A', lesson: 'Lesson A', attackerObjective: 'Drain backing' },
            ],
          },
          genericEntry: null,
          confidence: 0.25,
          matchReason: 'test',
          relevantExploits: [],
          overflowChecksEnabled: true,
          readmeSnippet: '',
        },
        reconInvariants: [],
        hypotheses: [],
      });

    expect(run).not.toThrow();
    const targets = run();
    const regression = targets.find((t) => t.source === 'regression');
    expect(regression).toBeDefined();
    expect(regression!.property).toContain('Issue A');
    // The optional fields must not leak the string "undefined" into the property.
    expect(regression!.property).not.toContain('undefined');
  });

  it('links high-evidence candidates to invariant targets and assigns harness lifecycle', () => {
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['native ETH'],
      reconInvariants: [{
        property: 'User withdrawals must reduce recorded balance before any attacker-controlled external call.',
        type: 'reentrancy',
        components: ['VulnerableVault.withdraw'],
        critical: true,
      }],
      hypotheses: [],
    });

    const link = linkCandidateToInvariant(candidate, targets);
    const [enriched] = enrichCandidatesWithInvariantLinks([candidate], targets);

    expect(link.target?.id).toBe(targets[0].id);
    expect(link.lifecycleStage).toBe('harness-ready');
    expect(enriched.invariantTargetId).toBe(targets[0].id);
    expect(enriched.nextAction).toContain('harness');
  });

  it('attaches a structured predicate (shape + expected guard) from the recipe library', () => {
    const targets = buildInvariantTargets({
      profile,
      valueLocations: ['native ETH'],
      reconInvariants: [{
        property: 'User withdrawals must reduce recorded balance before any attacker-controlled external call.',
        type: 'reentrancy',
        components: ['VulnerableVault.withdraw'],
        critical: true,
      }],
      hypotheses: [],
    });
    const t = targets[0];
    expect(t.predicate).toBeDefined();
    // External-call-before-effects text → external-call-ordering recipe.
    expect(t.predicate!.recipeId).toBe('external-call-ordering');
    expect(t.predicate!.shape.length).toBeGreaterThan(10);
    expect(t.predicate!.expectedGuard.join(' ').toLowerCase()).toContain('reentrancy');
    expect(t.predicate!.stateVars).toEqual(t.accountingVariables);
    expect(t.predicate!.breakCondition).toContain(t.predicate!.shape);
  });

  it('never attaches the oracle predicate to a naming-protocol invariant', () => {
    const targets = buildInvariantTargets({
      profile,
      protocolMatch: {
        entry: {
          id: 'ens',
          displayName: 'ENS',
          type: 'naming',
          fingerprint: {},
          trustModel: 'Registrants are untrusted.',
          invariants: ['Resolver price oracle staleness round proof must not corrupt name pricing.'],
          historicalExploitClasses: [],
          notABug: [],
          auditorHeuristics: [],
        },
        genericEntry: null,
        confidence: 1,
        matchReason: 'test',
        relevantExploits: [],
        overflowChecksEnabled: true,
        readmeSnippet: '',
      },
      hypotheses: [],
    });
    expect(targets[0].predicate?.recipeId).not.toBe('oracle-freshness');
  });

  it('models public preview/max division-by-zero as a unit-testable invariant target', () => {
    const targets = buildInvariantTargets({
      profile,
      reconInvariants: [{
        property: 'Public maxWithdraw and previewWithdraw views must not panic when downstream capacity is zero; denominator-sensitive Math.mulDiv must be guarded.',
        type: 'precision-boundary',
        components: ['VaultBridgeToken._simulateWithdraw'],
        critical: false,
      }],
      hypotheses: [],
    });

    expect(targets[0].breakSignals).toContain('view-zero-denominator');
    expect(targets[0].expectedProbeType).toBe('unit');
    expect(targets[0].predicate?.recipeId).toBe('bounded-view-arithmetic');
  });
});
