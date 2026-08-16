import { describe, expect, it } from 'vitest';

import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';
import type { PoCResult } from '../../src/poc/poc-generator.js';
import type { FalsificationResult, FindingV2 } from '../../src/types/index.js';
import {
  appendProofAttempt,
  applyDerivedState,
  bindingForFinding,
  claimHashForFinding,
  falsifierAttemptRecord,
  finalizeFalsificationOutcome,
  invariantProbeAttemptRecord,
  isBindingFresh,
  pocAttemptRecord,
  PROOF_RANK,
  reduceFindingEvidence,
  seedEvidenceFromFalsification,
  strongestProofLevel,
  strongestVerifiedNegative,
  strongestVerifiedPositive,
} from '../../src/verify/evidence-ledger.js';

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'F-ledger',
    type: 'access-control',
    severity: 'high',
    confidence: 0.8,
    chain: 'evm',
    file: 'Vault.sol',
    lines: [1, 5],
    function: 'withdraw',
    codeSnippet: 'function withdraw(uint amount) public { token.transfer(msg.sender, amount); }',
    description: 'Attacker-controlled caller reaches token transfer.',
    brokenAssumption: 'withdraw() must enforce access control.',
    exploitScenario: ['Attacker calls withdraw(100)'],
    validated: false,
    excluded: false,
    recommendation: 'Add access control.',
    references: [],
    trace_id: 'trace',
    audit_id: 'audit',
    perspective: 'test',
    hunterExploitPath: {
      entryPoint: 'Vault.sol:1:Vault.withdraw',
      sinkOperation: 'token.transfer',
      attackerControlAtSink: 'partial',
    },
    ...overrides,
  };
}

function falsification(overrides: Partial<FalsificationResult> = {}): FalsificationResult {
  return {
    finding_id: 'F-ledger',
    trace_id: 'trace',
    survived: true,
    status: 'needs-poc',
    proofLevel: 'static',
    reportabilityBlocker: 'Executable proof required',
    attempts: [{
      method: 'invariant_check',
      description: 'validator verdict',
      result: 'inconclusive',
      evidence: 'needs executable proof',
    }],
    ...overrides,
  };
}

function pocResult(overrides: Partial<PoCResult> = {}): PoCResult {
  return {
    findingId: 'F-ledger',
    success: false,
    compilerRounds: [],
    ...overrides,
  };
}

function probe(overrides: Partial<InvariantExecutionProbeResult> = {}): InvariantExecutionProbeResult {
  return {
    tool: 'forge',
    command: ['forge', 'test', '--match-test', 'testInvariant'],
    status: 'failed',
    durationMs: 10,
    stdout: 'Failing tests:\n  testInvariant',
    stderr: '',
    name: 'probe-1',
    reason: 'profile invariant probe for solvency',
    targetIds: ['inv-1'],
    plan: {
      id: 'probe-1',
      kind: 'profile-provided',
      runner: 'foundry',
      command: ['forge', 'test', '--match-test', 'testInvariant'],
      targetIds: ['inv-1'],
      confidence: 0.9,
      reason: 'profile invariant probe for solvency',
      source: 'profile',
      executable: true,
    },
    ...overrides,
  };
}

describe('evidence ledger: attempt recording per producer', () => {
  it('records a falsifier confirmation as a proved attempt with a positive artifact', () => {
    const f = finding();
    const record = falsifierAttemptRecord(f, falsification({
      status: 'confirmed',
      proofLevel: 'invariant',
      attempts: [{
        method: 'invariant_check',
        description: 'invariant probe violated solvency',
        result: 'confirmed',
        evidence: 'probe failed on the cited path',
      }],
    }));

    expect(record.producer).toBe('falsifier');
    expect(record.outcomeStatus).toBe('confirmed');
    expect(record.result.disposition).toBe('proved');
    if (record.result.disposition === 'proved') {
      expect(record.result.artifact.kind).toBe('invariant-violation');
      expect(record.result.artifact.proofLevel).toBe('invariant');
      expect(record.result.binding.claimHash).toBe(claimHashForFinding(f));
    }
  });

  it('records a falsifier disproval as a refuted attempt with a counterexample artifact', () => {
    const record = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'disproved',
      proofLevel: 'static',
      attempts: [{
        method: 'invariant_check',
        description: 'Guard present on cited path blocks the claimed premise',
        result: 'disproved',
        evidence: 'onlyOwner modifier present at Vault.sol:2',
      }],
    }));

    expect(record.result.disposition).toBe('refuted');
    if (record.result.disposition === 'refuted') {
      expect(record.result.artifact.kind).toBe('necessary-premise-blocked');
      expect(record.result.artifact.invalidatedPremise).toContain('Guard present');
      expect(record.result.artifact.binding.claimHash).toBe(claimHashForFinding(finding()));
    }
  });

  it('records provider refusal and validator errors as inconclusive, never refuted', () => {
    const refusal = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'unassessed',
      unassessedReason: 'provider-refusal',
      proofLevel: 'none',
    }));
    expect(refusal.result.disposition).toBe('inconclusive');
    if (refusal.result.disposition === 'inconclusive') {
      expect(refusal.result.code).toBe('provider-refusal');
      expect(refusal.result.stage).toBe('generation');
    }

    const providerError = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'unassessed',
      unassessedReason: 'provider-error',
      proofLevel: 'none',
    }));
    expect(providerError.result.disposition).toBe('inconclusive');
    if (providerError.result.disposition === 'inconclusive') {
      expect(providerError.result.code).toBe('provider-error');
    }

    const parseError = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'validator-parse-error',
      proofLevel: 'none',
    }));
    expect(parseError.result.disposition).toBe('inconclusive');
    if (parseError.result.disposition === 'inconclusive') {
      expect(parseError.result.code).toBe('unparseable-response');
    }

    const eligibility = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'failed-validation',
      proofLevel: 'none',
    }));
    expect(eligibility.result.disposition).toBe('inconclusive');
    if (eligibility.result.disposition === 'inconclusive') {
      expect(eligibility.result.stage).toBe('eligibility');
    }
  });

  it('records a passing claim-bound PoC as proved executable evidence', () => {
    const f = finding({ proofLevel: 'static', falsification: falsification() });
    const record = pocAttemptRecord(f, pocResult({
      success: true,
      testSource: 'contract T { function testExploit() public { vault.withdraw(1); assertGt(stolen, 0); } }',
      observationProof: {
        findingId: f.id,
        sourceHash: 'abc123',
        targetInteraction: 'vault.withdraw(1)',
        observation: 'token.balanceOf(attacker)',
        assertion: 'assertGt(stolen, 0)',
      },
    }), true);

    expect(record.result.disposition).toBe('proved');
    expect(record.proofLevel).toBe('executable');
    if (record.result.disposition === 'proved') {
      expect(record.result.artifact.kind).toBe('poc-execution');
      expect(record.result.artifact.observation).toBe('token.balanceOf(attacker)');
      expect(record.result.binding.harnessHash).toBe('abc123');
    }
  });

  it('maps every PoC failure category to inconclusive with the right stage/code', () => {
    const cases: Array<[NonNullable<PoCResult['failureCategory']>, string, string]> = [
      ['provider-refusal', 'generation', 'provider-refusal'],
      ['reasoning', 'generation', 'generation-failed'],
      ['syntactic', 'compile', 'compile-error'],
      ['harness', 'structure', 'setup-failure'],
      ['foundry-missing', 'compile', 'tool-missing'],
      ['timeout', 'execution', 'timeout'],
      ['invariant', 'execution', 'assertion-failed'],
    ];
    for (const [failureCategory, stage, code] of cases) {
      const record = pocAttemptRecord(finding(), pocResult({
        failureCategory,
        failureReason: `failed: ${failureCategory}`,
      }), false);
      expect(record.result.disposition).toBe('inconclusive');
      if (record.result.disposition === 'inconclusive') {
        expect(record.result.stage).toBe(stage);
        expect(record.result.code).toBe(code);
      }
    }

    const integrityFailure = pocAttemptRecord(finding(), pocResult({
      success: true,
      testSource: 'contract T {}',
      execution: { passed: true, output: '1 passed', balanceDeltas: [] },
    }), false);
    expect(integrityFailure.result.disposition).toBe('inconclusive');
    if (integrityFailure.result.disposition === 'inconclusive') {
      expect(integrityFailure.result.stage).toBe('observation-validation');
      expect(integrityFailure.result.code).toBe('proof-integrity-failed');
    }
  });

  it('records finding-specific proof-backed probe failures as proved invariant evidence', () => {
    const record = invariantProbeAttemptRecord(finding(), probe(), {
      proofBacked: true,
      findingSpecific: true,
    });
    expect(record.result.disposition).toBe('proved');
    expect(record.proofLevel).toBe('invariant');
    if (record.result.disposition === 'proved') {
      expect(record.result.artifact.kind).toBe('invariant-violation');
    }
  });

  it('records unbound or environment probe failures as inconclusive, never refuted', () => {
    const unbound = invariantProbeAttemptRecord(finding(), probe(), {
      proofBacked: true,
      findingSpecific: false,
    });
    expect(unbound.result.disposition).toBe('inconclusive');
    expect(unbound.proofLevel).toBe('invariant');
    if (unbound.result.disposition === 'inconclusive') {
      expect(unbound.result.code).toBe('unbound-evidence');
    }

    const compileFailure = invariantProbeAttemptRecord(finding(), probe({ failureKind: 'compile-error' }), {
      proofBacked: false,
      findingSpecific: false,
    });
    expect(compileFailure.result.disposition).toBe('inconclusive');
    if (compileFailure.result.disposition === 'inconclusive') {
      expect(compileFailure.result.stage).toBe('compile');
      expect(compileFailure.result.code).toBe('compile-error');
    }

    const timeout = invariantProbeAttemptRecord(finding(), probe({ status: 'timeout', failureKind: 'timeout' }), {
      proofBacked: false,
      findingSpecific: false,
    });
    expect(timeout.result.disposition).toBe('inconclusive');
    if (timeout.result.disposition === 'inconclusive') {
      expect(timeout.result.code).toBe('timeout');
    }

    const passed = invariantProbeAttemptRecord(finding(), probe({ status: 'passed', failureKind: 'none' }), {
      proofBacked: false,
      findingSpecific: true,
    });
    expect(passed.result.disposition).toBe('inconclusive');
  });
});

describe('evidence ledger: reducer outcomes', () => {
  it('confirms with fresh positive evidence only', () => {
    const f = finding({ falsification: falsification() });
    const attempts = appendProofAttempt(
      seedEvidenceFromFalsification(f),
      pocAttemptRecord(f, pocResult({
        success: true,
        observationProof: {
          findingId: f.id, sourceHash: 'h', targetInteraction: 'vault.withdraw(1)',
          observation: 'token.balanceOf(attacker)', assertion: 'assertGt(gained, 0)',
        },
      }), true),
    );
    const derived = reduceFindingEvidence(f, attempts);
    expect(derived.technical).toBe('confirmed');
    expect(derived.status).toBe('confirmed');
    expect(derived.proofLevel).toBe('executable');
    expect(derived.reportability).toBe('reportable');
    expect(derived.survived).toBe(true);
    expect(derived.reportabilityBlocker).toBeUndefined();
  });

  it('disproves with fresh negative evidence only', () => {
    const f = finding();
    const record = falsifierAttemptRecord(f, falsification({
      survived: false,
      status: 'disproved',
      attempts: [{
        method: 'invariant_check',
        description: 'guard present',
        result: 'disproved',
        evidence: 'onlyOwner present',
      }],
    }));
    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.technical).toBe('disproved');
    expect(derived.status).toBe('disproved');
    expect(derived.survived).toBe(false);
  });

  it('marks conflicting valid positive and negative evidence as contested, never silently demoted', () => {
    const f = finding();
    const positive = falsifierAttemptRecord(f, falsification({ status: 'confirmed', proofLevel: 'deterministic' }));
    const negative = falsifierAttemptRecord(f, falsification({
      survived: false,
      status: 'disproved',
      attempts: [{ method: 'invariant_check', description: 'guard present', result: 'disproved', evidence: 'x' }],
    }));
    const derived = reduceFindingEvidence(f, [positive, negative]);
    expect(derived.technical).toBe('contested');
    expect(derived.status).toBe('needs-context');
    expect(derived.reportabilityBlocker).toContain('CONTESTED');
    expect(derived.positive).toBeDefined();
    expect(derived.negative).toBeDefined();
  });

  it('stays pending (candidate) with only inconclusive attempts', () => {
    const f = finding();
    const record = falsifierAttemptRecord(f, falsification({ status: 'triage' }));
    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.technical).toBe('candidate');
    expect(derived.status).toBe('triage');
    expect(derived.survived).toBe(true);
  });

  it('derives unassessed/provider-degraded from provider refusal outcomes', () => {
    const f = finding();
    const record = falsifierAttemptRecord(f, falsification({
      survived: false,
      status: 'unassessed',
      unassessedReason: 'provider-refusal',
      proofLevel: 'none',
      reportabilityBlocker: 'provider-refusal: finding was never falsified',
    }));
    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.technical).toBe('unassessed');
    expect(derived.status).toBe('unassessed');
    expect(derived.reportability).toBe('provider-degraded');
    expect(derived.survived).toBe(false);
  });

  it('keeps a needs-context finding pending even with positive proof (no silent promotion)', () => {
    const f = finding({ falsification: falsification({ status: 'needs-context' }) });
    const attempts = appendProofAttempt(
      seedEvidenceFromFalsification(f),
      pocAttemptRecord(f, pocResult({
        success: true,
        observationProof: {
          findingId: f.id, sourceHash: 'h', targetInteraction: 'vault.withdraw(1)',
          observation: 'o', assertion: 'a',
        },
      }), true),
    );
    const derived = reduceFindingEvidence(f, attempts);
    expect(derived.technical).toBe('confirmed');
    expect(derived.status).toBe('needs-context');
  });
});

describe('evidence ledger: stale bindings', () => {
  it('rejects artifacts whose claim hash no longer matches a mutated claim', () => {
    const original = finding();
    const record = falsifierAttemptRecord(original, falsification({ status: 'confirmed', proofLevel: 'deterministic' }));
    expect(record.result.disposition).toBe('proved');
    if (record.result.disposition !== 'proved') return;

    // Mutate the claim (source range moved) — the artifact must go stale.
    const mutated = finding({ lines: [10, 14] });
    expect(isBindingFresh(record.result.binding, mutated)).toBe(false);

    const derived = reduceFindingEvidence(mutated, [record]);
    expect(derived.positive).toBeUndefined();
    expect(derived.technical).toBe('candidate');
    expect(derived.status).toBe('triage');
    expect(derived.staleAttemptIds).toContain(record.id);
  });

  it('accepts artifacts bound to the current claim', () => {
    const f = finding();
    const binding = bindingForFinding(f);
    expect(binding.findingId).toBe(f.id);
    expect(isBindingFresh(binding, f)).toBe(true);
  });
});

describe('evidence ledger: monotonic proof strength (§5.4)', () => {
  it('ranks proof levels per the roadmap', () => {
    expect(PROOF_RANK.none).toBe(0);
    expect(PROOF_RANK['path-hint']).toBe(1);
    expect(PROOF_RANK.static).toBe(2);
    expect(PROOF_RANK.executable).toBe(3);
    expect(PROOF_RANK.fork).toBe(4);
    expect(PROOF_RANK.invariant).toBe(5);
    expect(PROOF_RANK.deterministic).toBe(6);
  });

  it('a new executable artifact cannot downgrade an existing fork proof', () => {
    const f = finding({ proofLevel: 'fork', falsification: falsification({ status: 'confirmed', proofLevel: 'fork' }) });
    const attempts = appendProofAttempt(
      seedEvidenceFromFalsification(f),
      pocAttemptRecord(f, pocResult({
        success: true,
        observationProof: {
          findingId: f.id, sourceHash: 'h', targetInteraction: 'vault.withdraw(1)',
          observation: 'o', assertion: 'a',
        },
      }), true),
    );
    const derived = reduceFindingEvidence(f, attempts);
    expect(derived.proofLevel).toBe('fork');
    expect(strongestVerifiedPositive(attempts, f)?.proofLevel).toBe('fork');
  });

  it('a stronger later artifact raises the proof level', () => {
    const f = finding();
    const executableRecord = pocAttemptRecord(f, pocResult({
      success: true,
      observationProof: {
        findingId: f.id, sourceHash: 'h', targetInteraction: 'vault.withdraw(1)',
        observation: 'o', assertion: 'a',
      },
    }), true);
    const first = reduceFindingEvidence(f, [executableRecord]);
    expect(first.proofLevel).toBe('executable');

    const invariantRecord = invariantProbeAttemptRecord(f, probe(), {
      proofBacked: true,
      findingSpecific: true,
    });
    const second = reduceFindingEvidence(f, appendProofAttempt([executableRecord], invariantRecord));
    expect(second.proofLevel).toBe('invariant');
    expect(strongestProofLevel('executable', 'invariant')).toBe('invariant');
  });
});

describe('evidence ledger: inconclusive never becomes refuted', () => {
  it('refusal, compile, and timeout failures never disprove a finding', () => {
    for (const failureCategory of ['provider-refusal', 'syntactic', 'timeout', 'foundry-missing', 'harness'] as const) {
      const f = finding({ falsification: falsification() });
      const attempts = appendProofAttempt(
        seedEvidenceFromFalsification(f),
        pocAttemptRecord(f, pocResult({ failureCategory, failureReason: 'x' }), false),
      );
      const derived = reduceFindingEvidence(f, attempts);
      expect(derived.technical).not.toBe('disproved');
      expect(derived.status).not.toBe('disproved');
      expect(derived.negative).toBeUndefined();
      expect(strongestVerifiedNegative(attempts, f)).toBeUndefined();
    }
  });
});

describe('evidence ledger: compatibility adapter', () => {
  it('populates legacy FindingV2 and FalsificationResult fields from derived state', () => {
    const f = finding({ falsification: falsification() });
    const out = finalizeFalsificationOutcome(f, falsification({
      status: 'confirmed',
      proofLevel: 'invariant',
      reportabilityBlocker: undefined,
    }));

    expect(out.proofAttempts?.length).toBe(1);
    expect(out.falsification?.status).toBe('confirmed');
    expect(out.falsification?.survived).toBe(true);
    expect(out.falsification?.proofLevel).toBe('invariant');
    expect(out.proofStatus).toBe('confirmed');
    expect(out.proofLevel).toBe('invariant');
    expect(out.reportabilityBlocker).toBeUndefined();
  });

  it('populates pending fields from the reducer, preserving the falsifier bucket', () => {
    const f = finding();
    const out = finalizeFalsificationOutcome(f, falsification({
      status: 'needs-poc',
      reportabilityBlocker: 'Executable proof required',
    }));

    expect(out.falsification?.status).toBe('needs-poc');
    expect(out.proofStatus).toBe('needs-poc');
    expect(out.proofLevel).toBe('static');
    expect(out.reportabilityBlocker).toBe('Executable proof required');
  });

  it('applyDerivedState synchronizes the falsification object with the derived state', () => {
    const f = finding();
    const attempts = [falsifierAttemptRecord(f, falsification({ status: 'triage' }))];
    const derived = reduceFindingEvidence(f, attempts);
    const out = applyDerivedState(f, attempts, derived, falsification({ status: 'triage' }));
    expect(out.proofAttempts).toHaveLength(1);
    expect(out.falsification?.status).toBe(derived.status);
    expect(out.falsification?.survived).toBe(derived.survived);
  });
});
