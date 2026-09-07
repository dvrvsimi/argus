import { randomUUID } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { partitionFindings } from '../../src/phases/post-hunt.js';
import {
  applyDerivedState, bindingForFinding, finalizeFalsificationOutcome,
  finalizeOperationalArtifactExclusion, reduceFindingEvidence, type ProofAttemptRecord,
} from '../../src/verify/evidence-ledger.js';
import type { DeploymentStatus, FalsificationStatus, FindingV2 } from '../../src/types/index.js';

function finding(deploymentStatus: DeploymentStatus = 'deployed'): FindingV2 {
  return {
    id: randomUUID(), audit_id: randomUUID(), trace_id: randomUUID(),
    type: 'access-control-missing', severity: 'medium', confidence: 0.8, chain: 'evm',
    file: 'src/Fixture.sol', lines: [1, 4], function: 'read', codeSnippet: 'synthetic source',
    description: 'synthetic candidate', brokenAssumption: 'synthetic invariant', exploitScenario: [],
    recommendation: 'synthetic remediation', references: [], validated: false, excluded: false,
    perspective: 'fixture', deploymentStatus,
  };
}

function proven(base = finding()): FindingV2 {
  const record: ProofAttemptRecord = {
    id: randomUUID(), producer: 'invariant-probe', recordedAt: new Date().toISOString(),
    outcomeStatus: 'confirmed', proofLevel: 'invariant',
    result: {
      disposition: 'proved', binding: bindingForFinding(base),
      artifact: { kind: 'invariant-violation', proofLevel: 'invariant', summary: 'synthetic proof',
        observation: 'synthetic observation', assertion: 'SYNTHETIC_ASSERTION' },
    },
  };
  return applyDerivedState(base, [record], reduceFindingEvidence(base, [record]));
}

describe('submission readiness follows current evidence reportability', () => {
  it.each(['deployed', 'both'] as const)('counts a fresh reportable %s finding', (deployment) => {
    const current = proven(finding(deployment));
    expect(current.derived?.reportability).toBe('reportable');
    expect(partitionFindings([current]).submittableNow).toEqual([current]);
  });

  it.each(['needs-poc', 'needs-context', 'triage', 'pre-deployment-regression', 'unassessed', 'confirmed'] satisfies FalsificationStatus[])(
    'does not turn an unproven deployed %s finding into submission readiness', (status) => {
      const base = finding();
      const current = finalizeFalsificationOutcome(base, {
        finding_id: base.id, trace_id: base.trace_id, status,
        survived: status !== 'unassessed', proofLevel: 'static', attempts: [],
      });
      expect(partitionFindings([current]).submittableNow).toEqual([]);
    },
  );

  it.each(['local-only', 'unknown'] as const)('does not submit proof with %s deployment', (deployment) => {
    expect(partitionFindings([proven(finding(deployment))]).submittableNow).toEqual([]);
  });

  it('retains context obligations even with positive proof', () => {
    const current = proven();
    const blocked = finalizeFalsificationOutcome(current, {
      finding_id: current.id, trace_id: current.trace_id, status: 'needs-context',
      survived: true, proofLevel: 'static', attempts: [], reportabilityBlocker: 'synthetic scope context unresolved',
    });
    expect(blocked.derived?.reportability).toBe('needs-context');
    expect(partitionFindings([blocked]).submittableNow).toEqual([]);
  });

  it('does not submit an excluded proof-backed finding', () => {
    const current = finalizeOperationalArtifactExclusion(proven(), 'synthetic operational artifact');
    expect(partitionFindings([current]).submittableNow).toEqual([]);
  });

  it('rejects stale evidence despite a cached reportable state', () => {
    const current = proven();
    current.lines = [8, 11];
    expect(current.derived?.reportability).toBe('reportable');
    expect(partitionFindings([current]).submittableNow).toEqual([]);
  });

  it('does not mutate the finding while checking readiness', () => {
    const current = proven();
    const before = JSON.stringify(current);
    partitionFindings([current]);
    expect(JSON.stringify(current)).toBe(before);
  });

  it('does not revive evidence rejected by a harness-aware reduction', () => {
    const current = proven();
    const attempts = current.proofAttempts!;
    const result = attempts[0]!.result;
    if (!('binding' in result) || !result.binding) throw new Error('synthetic proof must carry a binding');
    result.binding.harnessHash = 'synthetic-harness-a';
    const state = reduceFindingEvidence(current, attempts, { harnessHash: 'synthetic-harness-b' });
    const stale = applyDerivedState(current, attempts, state);
    expect(stale.derived?.staleAttemptIds).toContain(attempts[0]!.id);
    expect(partitionFindings([stale]).submittableNow).toEqual([]);
  });
});
