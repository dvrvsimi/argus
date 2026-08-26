import { describe, expect, it } from 'vitest';

import type { CandidateV2 } from '../../src/agents/coordinator.js';
import { buildLeadQueue, leadQueueToInvariantTargets, synchronizeLeadAssessmentLifecycle } from '../../src/phases/lead-queue.js';
import type { AuditContext, FindingV2, RelationalGraph } from '../../src/types/index.js';

function candidate(overrides: Partial<CandidateV2> = {}): CandidateV2 {
  return {
    id: 'CAND-LEAD-1',
    type: 'accounting',
    status: 'needs-poc',
    severityGuess: 'high',
    file: 'contracts/Vault.sol',
    function: 'redeem',
    lines: [20, 40],
    hypothesis: 'redeem prices shares before syncing liabilities and can overpay.',
    evidence: 'redeem reads totalAssets but does not include pendingClaims before transfer.',
    nextProbe: 'Write an invariant test that creates pending claims, calls redeem, and asserts asset coverage.',
    rootCause: 'valuation omits pending claim liability',
    invariant: 'Assets must cover shares plus pending claims before redemption.',
    actor: 'shareholder',
    controlledVariables: ['shares', 'claim timing'],
    impactAsset: 'vault collateral',
    falsificationCondition: 'The valuation includes pendingClaims before payout.',
    probeType: 'invariant',
    hunter: 'accounting-invariants',
    round: 1,
    batch: 0,
    ...overrides,
  };
}

describe('lead queue', () => {
  it('preserves medium+ hunter candidates with explicit proof obligations', () => {
    const queue = buildLeadQueue({} as AuditContext, [candidate()]);

    expect(queue).toHaveLength(1);
    expect(queue[0].source).toBe('hunter-candidate');
    expect(queue[0].lifecycle).toBe('needs-proof');
    expect(queue[0].proofObligations.map((item) => item.kind)).toContain('value-movement');
    expect(queue[0].proofObligations.map((item) => item.kind)).toContain('invariant-break');
  });

  it('marks candidate leads as under assessment when their canonical claim enters falsification', () => {
    const claimIds = new Map([['CAND-LEAD-1', 'claim-synthetic']]);
    const queue = buildLeadQueue({} as AuditContext, [candidate()], claimIds);
    synchronizeLeadAssessmentLifecycle(queue, [{
      claimId: 'claim-synthetic', originalFindingId: 'CAND-LEAD-1',
    } as FindingV2]);
    expect(queue[0].lifecycle).toBe('under-assessment');
  });

  it('keeps known-risk candidates as annotations instead of dropping them', () => {
    const queue = buildLeadQueue({} as AuditContext, [
      candidate({
        auditRediscoveryMatch: {
          matchedClass: 'Known historical issue shape',
          phraseHits: 2,
          overlapCount: 8,
          overlapRatio: 0.7,
        },
      }),
    ]);

    expect(queue).toHaveLength(1);
    expect(queue[0].lifecycle).toBe('annotated-known-risk');
    expect(queue[0].duplicateRisk).toBe('Known historical issue shape');
  });

  it('keeps low-severity concrete arithmetic boundary discoveries as probe targets', () => {
    const queue = buildLeadQueue({} as AuditContext, [
      candidate({
        id: 'PB-CAND-002',
        type: 'precision-boundaries',
        status: 'likely-qa',
        severityGuess: 'low',
        file: 'src/VaultBridgeToken.sol',
        function: '_simulateWithdraw',
        lines: [621, 621],
        hypothesis: '_simulateWithdraw can divide by zero when maxWithdraw_ is zero in the public preview/max view path.',
        evidence: 'Math.mulDiv uses maxWithdraw_ as denominator after the reserve-insufficient branch.',
        nextProbe: 'Write a Foundry unit test with downstream maxWithdraw returning zero and assert public preview/max paths do not Panic(0x12).',
        rootCause: 'denominator-sensitive view arithmetic is not dominated by a maxWithdraw_ > 0 guard',
        invariant: 'Public preview/max views must return bounded values or domain errors instead of division-by-zero panics.',
        impactAsset: undefined,
        actor: undefined,
      }),
    ]);
    const targets = leadQueueToInvariantTargets(queue);

    expect(queue).toHaveLength(1);
    expect(targets).toHaveLength(1);
    expect(targets[0].breakSignals).toContain('view-zero-denominator');
    expect(targets[0].expectedProbeType).toBe('unit');
  });

  it('converts deterministic structural leads into probe targets', () => {
    const context = {
      guardAsymmetryLeads: [{
        sinkKind: 'slot',
        sinkId: 'Vault::owner',
        sinkName: 'owner',
        weak: { id: 'weak', name: 'initialize', file: 'contracts/Vault.sol', visibility: 'public', guards: [] },
        strong: { id: 'strong', name: 'setOwner', guards: ['mod:onlyowner'] },
        missingGuards: ['mod:onlyowner'],
        score: 0.82,
        rationale: 'owner is written by initialize without the guard enforced by setOwner',
      }],
    } as unknown as AuditContext;

    const queue = buildLeadQueue(context, []);
    const targets = leadQueueToInvariantTargets(queue);

    expect(queue).toHaveLength(1);
    expect(queue[0].source).toBe('guard-asymmetry');
    expect(targets).toHaveLength(1);
    expect(targets[0].source).toBe('lead');
    expect(targets[0].breakSignals).toContain('authority-boundary');
  });

  it('persists semantic-depth facts as durable lead and probe work items', () => {
    const graph: RelationalGraph = {
      extractor: 'slither',
      nodes: new Map([
        ['contracts/Vault.sol::Vault::execute(bytes)', {
          id: 'contracts/Vault.sol::Vault::execute(bytes)',
          file: 'contracts/Vault.sol',
          contract: 'Vault',
          name: 'execute',
          kind: 'function',
          line: 40,
          signature: 'execute(bytes)',
          visibility: 'external',
          mutability: 'nonpayable',
          semanticSummary: {
            extractor: 'slither-semantic',
            cfgNodeCount: 4,
            operationCount: 2,
            externalCallCount: 1,
            lowLevelCallCount: 1,
            valueMovementCount: 1,
            guardCount: 0,
            transitionCount: 0,
            operations: [{
              id: 'op-call-1',
              kind: 'call',
              callType: 'external',
              target: 'token.transferFrom',
              method: 'transferFrom',
              line: 44,
              taintSources: ['data.selector', 'to'],
              movement: {
                sink: 'token.transferFrom',
                method: 'transferFrom',
                kind: 'transferFrom',
                line: 44,
              },
            }],
          },
        }],
      ]),
      edges: [],
      semanticStats: {
        schemaVersion: '1',
        extractor: 'slither-semantic',
        functions: 1,
        operations: 2,
        valueMovements: 1,
        guards: 0,
        stateTransitions: 0,
        diagnostics: [],
      },
    };

    const queue = buildLeadQueue({ relationalGraph: graph } as AuditContext, []);
    const semanticLead = queue.find((entry) => entry.source === 'semantic-depth');
    const targets = leadQueueToInvariantTargets(queue);
    const semanticTarget = targets.find((target) => target.leadId === semanticLead?.id);

    expect(semanticLead).toBeDefined();
    expect(semanticLead?.lifecycle).toBe('needs-proof');
    expect(semanticLead?.evidence).toContain('lead only');
    expect(semanticLead?.evidence).not.toMatch(/\bconfirmed\b/i);
    expect(semanticLead?.proofObligations.map((item) => item.kind)).toEqual(expect.arrayContaining([
      'path-feasibility',
      'guard-dominance',
      'value-movement',
      'cross-path-reuse',
      'single-use-state',
    ]));
    expect(semanticTarget).toBeDefined();
    expect(semanticTarget?.source).toBe('lead');
    expect(semanticTarget?.expectedProbeType).toBe('invariant');
    expect(semanticTarget?.proofObligations?.map((item) => item.kind)).toContain('cross-path-reuse');
  });
});
