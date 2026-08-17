import { describe, expect, it } from 'vitest';

import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';
import type { PoCResult } from '../../src/poc/poc-generator.js';
import type { FalsificationResult, FindingV2, ProofLevel } from '../../src/types/index.js';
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
  type PositiveProofArtifact,
  type ProofAttemptRecord,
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

let testRecordSequence = 0;

/** Hand-built execution-grade counterexample record (§6.5 shape). */
function counterexampleRecord(
  f: FindingV2,
  artifactOverrides: {
    blocker?: Record<string, string>;
    invalidatedPremise?: string;
    alternativesChecked?: string[];
    residualPaths?: string[];
  } = {},
): ProofAttemptRecord {
  const binding = bindingForFinding(f);
  return {
    id: `${f.id}:falsifier:test-${++testRecordSequence}`,
    producer: 'falsifier',
    recordedAt: new Date().toISOString(),
    outcomeStatus: 'disproved',
    proofLevel: 'static',
    result: {
      disposition: 'refuted',
      binding,
      artifact: {
        kind: 'necessary-premise-blocked',
        binding,
        reachedEntryPoint: true,
        blocker: artifactOverrides.blocker ?? { sourceLocation: 'Vault.sol:2', guardId: 'onlyOwner' },
        invalidatedPremise: artifactOverrides.invalidatedPremise ?? 'caller bypasses access control',
        coverage: {
          mode: 'necessary-premise',
          alternativesChecked: artifactOverrides.alternativesChecked ?? ['direct call', 'via relay'],
          residualPaths: artifactOverrides.residualPaths ?? [],
        },
      },
    },
  };
}

/** Hand-built proved record with a controllable positive artifact. */
function provedRecord(
  f: FindingV2,
  artifact: Partial<PositiveProofArtifact> = {},
  proofLevel: ProofLevel = 'executable',
): ProofAttemptRecord {
  const binding = bindingForFinding(f);
  return {
    id: `${f.id}:poc:test-${++testRecordSequence}`,
    producer: 'poc',
    recordedAt: new Date().toISOString(),
    outcomeStatus: 'confirmed',
    proofLevel,
    result: {
      disposition: 'proved',
      binding,
      artifact: {
        kind: 'poc-execution',
        proofLevel,
        summary: 'test proof',
        observation: 'token.balanceOf(attacker)',
        assertion: 'assertGt(gained, 0)',
        ...artifact,
      },
    },
  };
}

describe('evidence ledger: attempt recording per producer', () => {
  it('records a falsifier confirmation as an adjudicated-positive judgment, never a fabricated execution artifact (H1/H2)', () => {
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
    // The falsifier did not execute anything — the record must not claim an
    // execution artifact kind. Real proof arrives on the separately-recorded
    // probe/PoC attempts.
    expect(record.result.disposition).toBe('adjudicated');
    if (record.result.disposition === 'adjudicated') {
      expect(record.result.artifact.polarity).toBe('positive');
      expect(record.result.artifact.basis).toBe('validator-judgment');
      expect(record.result.artifact.binding.claimHash).toBe(claimHashForFinding(f));
    }
    // Proof level capped at the recorded level, never inflated.
    expect(record.proofLevel).toBe('invariant');
  });

  it('defaults a falsifier confirmation without a recorded proof level to the WEAKEST level, never the strongest (H1)', () => {
    const record = falsifierAttemptRecord(finding(), falsification({
      status: 'confirmed',
      proofLevel: undefined,
    }));
    expect(record.result.disposition).toBe('adjudicated');
    expect(record.proofLevel).toBe('static');
  });

  it('records a falsifier disproval as adjudicated-negative, NOT a fabricated §6.5 counterexample (C1)', () => {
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

    expect(record.result.disposition).toBe('adjudicated');
    if (record.result.disposition === 'adjudicated') {
      expect(record.result.artifact.polarity).toBe('negative');
      expect(record.result.artifact.basis).toBe('validator-judgment');
      expect(record.result.artifact.rationale).toContain('Guard present');
      expect(record.result.artifact.binding.claimHash).toBe(claimHashForFinding(finding()));
    }
    // Capped at static — a judgment never carries execution-grade strength.
    expect(record.proofLevel).toBe('static');
  });

  it('labels out-of-scope class and not_a_bug rule exclusions with their adjudication basis (C1)', () => {
    const oos = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'disproved',
      proofLevel: 'static',
      reportabilityBlocker: 'Out-of-scope attack class (griefing): program text',
      attempts: [{
        method: 'invariant_check',
        description: 'Candidate falls under program-published out-of-scope attack class',
        result: 'disproved',
        evidence: 'Class: griefing',
      }],
    }));
    expect(oos.result.disposition).toBe('adjudicated');
    if (oos.result.disposition === 'adjudicated') {
      expect(oos.result.artifact.basis).toBe('out-of-scope-class');
    }

    const notabug = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'excluded_notabug',
      proofLevel: 'static',
      attempts: [{
        method: 'invariant_check',
        description: 'Auto-demoted by high-confidence typed not_a_bug rule (verdict=kill)',
        result: 'disproved',
        evidence: 'rule matched',
      }],
    }));
    expect(notabug.result.disposition).toBe('adjudicated');
    if (notabug.result.disposition === 'adjudicated') {
      expect(notabug.result.artifact.basis).toBe('rule-match');
    }

    const deployment = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'disproved',
      proofLevel: 'static',
      attempts: [{
        method: 'invariant_check',
        description: 'Deployment-context check',
        result: 'disproved',
        evidence: 'depends on unconfirmed token behavior',
      }],
    }));
    if (deployment.result.disposition === 'adjudicated') {
      expect(deployment.result.artifact.basis).toBe('deployment-context');
    }
  });

  it('maps deterministic failed-validation rejections to adjudicated-negative (deterministic-gate), not open candidates (M6)', () => {
    const record = falsifierAttemptRecord(finding(), falsification({
      survived: false,
      status: 'failed-validation',
      proofLevel: 'none',
      attempts: [{
        method: 'invariant_check',
        description: 'source-read gate: cited guard is present',
        result: 'inconclusive',
        evidence: 'onlyOwner present at Vault.sol:2',
      }],
    }));
    expect(record.result.disposition).toBe('adjudicated');
    if (record.result.disposition === 'adjudicated') {
      expect(record.result.artifact.polarity).toBe('negative');
      expect(record.result.artifact.basis).toBe('deterministic-gate');
    }

    const f = finding();
    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.technical).toBe('disproved');
    expect(derived.status).toBe('failed-validation');
    expect(derived.verdictBasis).toBe('adjudicated-judgment');
    expect(derived.survived).toBe(false);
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

  it('disproves with fresh negative adjudication and marks the verdict basis honestly (C1)', () => {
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
    // Adjudicated-negative, NOT execution-refuted — the distinction is
    // readable on the derived state.
    expect(derived.verdictBasis).toBe('adjudicated-judgment');
    expect(derived.adjudicated?.id).toBe(record.id);
    expect(derived.negative).toBeUndefined();
  });

  it('disproves with a real execution counterexample and marks it execution-artifact (§6.5)', () => {
    const f = finding();
    const derived = reduceFindingEvidence(f, [counterexampleRecord(f)]);
    expect(derived.technical).toBe('disproved');
    expect(derived.status).toBe('disproved');
    expect(derived.verdictBasis).toBe('execution-artifact');
    expect(derived.negative).toBeDefined();
  });

  it('marks conflicting valid positive and negative evidence as contested, never silently demoted', () => {
    const f = finding();
    const positive = provedRecord(f);
    const negative = counterexampleRecord(f);
    const derived = reduceFindingEvidence(f, [positive, negative]);
    expect(derived.technical).toBe('contested');
    expect(derived.status).toBe('needs-context');
    expect(derived.reportabilityBlocker).toContain('CONTESTED');
    expect(derived.positive).toBeDefined();
    expect(derived.negative).toBeDefined();
  });

  it('contests execution proof against an opposing adjudicated negative judgment', () => {
    const f = finding();
    const positive = provedRecord(f);
    const judgment = falsifierAttemptRecord(f, falsification({
      survived: false,
      status: 'disproved',
      attempts: [{ method: 'invariant_check', description: 'validator says false-positive', result: 'disproved', evidence: 'x' }],
    }));
    const derived = reduceFindingEvidence(f, [judgment, positive]);
    expect(derived.technical).toBe('contested');
    expect(derived.status).toBe('needs-context');
    expect(derived.positive?.id).toBe(positive.id);
    expect(derived.adjudicated?.id).toBe(judgment.id);
  });

  it('judgment-vs-judgment disagreement is NOT contested — the most recent adjudication supersedes', () => {
    // Deliberate change (C1): §6.5 contested requires execution-grade
    // evidence on at least one side. Two model/rule judgments in conflict
    // resolve to the newest falsifier run's outcome.
    const f = finding();
    const positive = falsifierAttemptRecord(f, falsification({ status: 'confirmed', proofLevel: 'deterministic' }));
    const negative = falsifierAttemptRecord(f, falsification({
      survived: false,
      status: 'disproved',
      attempts: [{ method: 'invariant_check', description: 'guard present', result: 'disproved', evidence: 'x' }],
    }));
    const derived = reduceFindingEvidence(f, [positive, negative]);
    expect(derived.technical).toBe('disproved');
    expect(derived.status).toBe('disproved');
    expect(derived.verdictBasis).toBe('adjudicated-judgment');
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
    expect(record.result.disposition).toBe('adjudicated');
    if (record.result.disposition !== 'adjudicated') return;

    // Mutate the claim (source range moved) — the artifact must go stale.
    const mutated = finding({ lines: [10, 14] });
    expect(isBindingFresh(record.result.binding, mutated)).toBe(false);

    const derived = reduceFindingEvidence(mutated, [record]);
    expect(derived.positive).toBeUndefined();
    expect(derived.adjudicated).toBeUndefined();
    expect(derived.technical).toBe('candidate');
    expect(derived.status).toBe('triage');
    expect(derived.staleAttemptIds).toContain(record.id);
  });

  it('mutating the attacker-control shape stales the binding (M1: actor coverage)', () => {
    const f = finding();
    const binding = bindingForFinding(f);
    expect(isBindingFresh(binding, f)).toBe(true);
    const mutated = finding({
      hunterExploitPath: {
        entryPoint: 'Vault.sol:1:Vault.withdraw',
        sinkOperation: 'token.transfer',
        attackerControlAtSink: 'full',
      },
    });
    expect(isBindingFresh(binding, mutated)).toBe(false);
  });

  it('harness identity participates in freshness when both sides carry it (M2)', () => {
    const f = finding();
    const bound = bindingForFinding(f, 'harness-A');
    expect(isBindingFresh(bound, f, 'harness-A')).toBe(true);
    expect(isBindingFresh(bound, f, 'harness-B')).toBe(false);
    // No harness on the current side → no harness veto (back-compat).
    expect(isBindingFresh(bound, f)).toBe(true);
    // Sentinel-bound records are never harness-stale.
    const harnessless = bindingForFinding(f);
    expect(isBindingFresh(harnessless, f, 'harness-B')).toBe(true);
  });

  it('a PoC re-run under a different harness stales the prior verdict in the reducer (M2)', () => {
    const f = finding({ falsification: falsification() });
    const oldProof = pocAttemptRecord(f, pocResult({
      success: true,
      observationProof: {
        findingId: f.id, sourceHash: 'harness-old', targetInteraction: 'vault.withdraw(1)',
        observation: 'o', assertion: 'a',
      },
    }), true);
    const attempts = appendProofAttempt(seedEvidenceFromFalsification(f), oldProof);
    const derived = reduceFindingEvidence(f, attempts, { harnessHash: 'harness-new' });
    expect(derived.positive).toBeUndefined();
    expect(derived.staleAttemptIds).toContain(oldProof.id);
    expect(derived.technical).toBe('candidate');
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
    // Deliberate change (H1): the legacy confirmed seed is adjudicated, not
    // proved — the only VERIFIED positive is the executable PoC record. The
    // monotonic guarantee lives on derived.proofLevel above.
    expect(strongestVerifiedPositive(attempts, f)?.proofLevel).toBe('executable');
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

describe('evidence ledger: artifact substance validation (C2)', () => {
  it('rejects a poc-execution artifact without its claim-bound observation/assertion', () => {
    const f = finding({ falsification: falsification() });
    const hollow = provedRecord(f, { observation: undefined, assertion: undefined });
    const derived = reduceFindingEvidence(f, [hollow]);
    expect(derived.positive).toBeUndefined();
    expect(derived.technical).not.toBe('confirmed');
    expect(derived.status).not.toBe('confirmed');
    expect(derived.invalidArtifacts).toHaveLength(1);
    expect(derived.invalidArtifacts[0]).toMatchObject({
      attemptId: hollow.id,
      code: 'invalid-artifact',
    });
  });

  it('rejects a fork-execution artifact without executionProof', () => {
    const f = finding();
    const hollow = provedRecord(f, { kind: 'fork-execution', executionProof: undefined }, 'fork');
    expect(strongestVerifiedPositive([hollow], f)).toBeUndefined();
    const derived = reduceFindingEvidence(f, [hollow]);
    expect(derived.invalidArtifacts[0]?.reason).toContain('executionProof');
  });

  it('rejects an invariant-violation artifact without observation/assertion', () => {
    const f = finding();
    const hollow = provedRecord(f, {
      kind: 'invariant-violation',
      observation: undefined,
      assertion: undefined,
    }, 'invariant');
    expect(strongestVerifiedPositive([hollow], f)).toBeUndefined();
  });

  it('accepts a fully-substantiated positive artifact', () => {
    const f = finding();
    const solid = provedRecord(f);
    expect(strongestVerifiedPositive([solid], f)?.id).toBe(solid.id);
    const derived = reduceFindingEvidence(f, [solid]);
    expect(derived.technical).toBe('confirmed');
    expect(derived.verdictBasis).toBe('execution-artifact');
    expect(derived.invalidArtifacts).toHaveLength(0);
  });

  it('rejects a counterexample without blocker identity, premise, or coverage (§6.5)', () => {
    const f = finding();
    const noBlocker = counterexampleRecord(f, { blocker: {} });
    const noPremise = counterexampleRecord(f, { invalidatedPremise: '  ' });
    const noCoverage = counterexampleRecord(f, { alternativesChecked: [] });
    for (const record of [noBlocker, noPremise, noCoverage]) {
      const derived = reduceFindingEvidence(f, [record]);
      expect(derived.negative).toBeUndefined();
      expect(derived.technical).not.toBe('disproved');
      expect(derived.invalidArtifacts.map((d) => d.attemptId)).toContain(record.id);
    }
    expect(strongestVerifiedNegative([noBlocker, noPremise, noCoverage], f)).toBeUndefined();
  });

  it('rejects an exhausted-domain counterexample that still lists residual paths', () => {
    const f = finding();
    const binding = bindingForFinding(f);
    const record: ProofAttemptRecord = {
      id: `${f.id}:falsifier:test-exhaustive`,
      producer: 'falsifier',
      recordedAt: new Date().toISOString(),
      outcomeStatus: 'disproved',
      proofLevel: 'static',
      result: {
        disposition: 'refuted',
        binding,
        artifact: {
          kind: 'bounded-domain-exhausted',
          binding,
          reachedEntryPoint: true,
          blocker: { sourceLocation: 'Vault.sol:2' },
          invalidatedPremise: 'domain covered',
          coverage: { mode: 'exhaustive', alternativesChecked: ['all paths'], residualPaths: ['path-not-checked'] },
        },
      },
    };
    const derived = reduceFindingEvidence(f, [record]);
    expect(derived.negative).toBeUndefined();
    expect(derived.invalidArtifacts[0]?.reason).toContain('residual');
  });

  it('accepts a fully-substantiated counterexample', () => {
    const f = finding();
    const solid = counterexampleRecord(f);
    expect(strongestVerifiedNegative([solid], f)?.id).toBe(solid.id);
    const derived = reduceFindingEvidence(f, [solid]);
    expect(derived.technical).toBe('disproved');
    expect(derived.invalidArtifacts).toHaveLength(0);
  });
});

describe('evidence ledger: pending branch never resurrects verdict statuses (M3/M4)', () => {
  it('a stale-only confirmed verdict falls back to needs-poc, never confirmed', () => {
    const original = finding();
    const seed = falsifierAttemptRecord(original, falsification({ status: 'confirmed', proofLevel: 'deterministic' }));
    // The mutated finding still carries the legacy confirmed label — the
    // reducer must not re-attach it from the fallback (M3).
    const mutated = finding({
      lines: [20, 25],
      falsification: falsification({ status: 'confirmed', proofLevel: 'deterministic', survived: true }),
    });
    const derived = reduceFindingEvidence(mutated, [seed]);
    expect(derived.status).toBe('needs-poc');
    expect(derived.technical).toBe('candidate');
    expect(derived.staleAttemptIds).toContain(seed.id);
  });

  it('a stale-only disproved verdict falls back to triage, never disproved', () => {
    const original = finding();
    const seed = falsifierAttemptRecord(original, falsification({
      survived: false,
      status: 'disproved',
      attempts: [{ method: 'invariant_check', description: 'guard present', result: 'disproved', evidence: 'x' }],
    }));
    const mutated = finding({
      lines: [20, 25],
      falsification: falsification({ status: 'disproved', survived: false }),
    });
    const derived = reduceFindingEvidence(mutated, [seed]);
    expect(derived.status).toBe('triage');
    expect(derived.technical).toBe('candidate');
  });

  it('an inconclusive PoC record never carries a verdict status (M4)', () => {
    const f = finding({
      falsification: falsification({ status: 'confirmed', proofLevel: 'deterministic', survived: true }),
    });
    const record = pocAttemptRecord(f, pocResult({ failureCategory: 'timeout', failureReason: 'x' }), false);
    expect(record.result.disposition).toBe('inconclusive');
    expect(VERDICT_FREE.has(record.outcomeStatus)).toBe(true);
  });

  it('an inconclusive record bound to a mutated claim does not drive the pending bucket (M4)', () => {
    const original = finding();
    // Inconclusive falsifier outcome bound to the ORIGINAL claim.
    const pendingRecord = falsifierAttemptRecord(original, falsification({ status: 'unassessed', unassessedReason: 'provider-refusal', proofLevel: 'none' }));
    const mutated = finding({ lines: [30, 33] });
    const derived = reduceFindingEvidence(mutated, [pendingRecord]);
    // The stale inconclusive record must not re-derive 'unassessed' for the
    // mutated claim; the finding falls back to a generic pending bucket.
    expect(derived.status).toBe('triage');
    expect(derived.staleAttemptIds).toContain(pendingRecord.id);
  });
});

const VERDICT_FREE: ReadonlySet<string> = new Set([
  'triage', 'needs-poc', 'needs-context', 'pre-deployment-regression',
  'validator-error', 'validator-parse-error', 'validator-inconclusive', 'unassessed',
]);

describe('evidence ledger: legacy confirmed seeding (H1)', () => {
  it('a legacy confirmed finding seeds an adjudicated-positive record capped at the recorded level', () => {
    const f = finding({
      falsification: falsification({ status: 'confirmed', proofLevel: 'deterministic', survived: true }),
      proofLevel: 'deterministic',
    });
    const [seed] = seedEvidenceFromFalsification(f);
    expect(seed.result.disposition).toBe('adjudicated');
    if (seed.result.disposition === 'adjudicated') {
      expect(seed.result.artifact.polarity).toBe('positive');
    }
    expect(seed.proofLevel).toBe('deterministic');

    // The legacy bucket is preserved for report compatibility, but the
    // derived state honestly marks it judgment-backed, not execution-backed.
    const derived = reduceFindingEvidence(f, [seed]);
    expect(derived.status).toBe('confirmed');
    expect(derived.technical).toBe('confirmed');
    expect(derived.verdictBasis).toBe('adjudicated-judgment');
    expect(derived.positive).toBeUndefined();
  });
});

describe('evidence ledger: contested visibility end-to-end (H3)', () => {
  it('carries technical contested from the reducer onto the finding and into JSON', () => {
    const f = finding();
    const positive = provedRecord(f);
    const negative = counterexampleRecord(f);
    const attempts = [positive, negative];
    const derived = reduceFindingEvidence(f, attempts);
    const out = applyDerivedState(f, attempts, derived, falsification());

    expect(out.derived?.technical).toBe('contested');
    expect(out.derived?.verdictBasis).toBeUndefined();
    expect(out.proofStatus).toBe('needs-context');
    expect(out.falsification?.status).toBe('needs-context');
    expect(out.reportabilityBlocker).toContain('CONTESTED');

    // JSON report path: the finding (and its derived state) serializes
    // wholesale — contested must survive the round trip.
    const roundTripped = JSON.parse(JSON.stringify(out)) as FindingV2;
    expect(roundTripped.derived?.technical).toBe('contested');
    expect(roundTripped.derived?.positive?.id).toBe(positive.id);
    expect(roundTripped.derived?.negative?.id).toBe(negative.id);
  });

  it('applyDerivedState writes deploymentStatus from the derived state (H3c)', () => {
    const f = finding();
    const result = falsification({ status: 'needs-poc', deploymentStatus: 'local-only' });
    const out = finalizeFalsificationOutcome(f, result);
    expect(out.deploymentStatus).toBe('local-only');
    expect(out.falsification?.deploymentStatus).toBe('local-only');
    expect(out.derived?.deploymentStatus).toBe('local-only');
  });

  it('applyDerivedState does not stamp the unknown deployment sentinel onto an untagged finding', () => {
    const f = finding();
    const out = finalizeFalsificationOutcome(f, falsification({ status: 'needs-poc' }));
    expect(out.deploymentStatus).toBeUndefined();
    expect(out.derived?.deploymentStatus).toBe('unknown');
  });
});
