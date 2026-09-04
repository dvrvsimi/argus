import { describe, expect, it } from 'vitest';

import {
  enforceProofFirstStatus,
  isFindingSpecificInvariantProbe,
  isResurrectablePendingStatus,
  isInvariantProbeRelevantToFinding,
  type FalsificationContext,
} from '../../src/verify/falsifier.js';
import type { FindingV2, FalsificationStatus, FalsificationResult } from '../../src/types/index.js';
import type { InvariantExecutionProbeResult } from '../../src/verify/execution.js';

/**
 * Guards for the §1a falsifier-inversion fix (enforceProofFirstStatus). The
 * resurrection branch — a failing invariant probe promoting a finding to
 * `confirmed` — must NOT (a) override an explicit validator disproval, or
 * (b) fire on a probe bound to the finding only by generic token overlap.
 *
 * The first block tests the GATE end-to-end (it executes enforceProofFirstStatus,
 * not just its helpers) — this is what catches a mis-wired branch. The second
 * block keeps the helper-level unit tests.
 */

function finding(overrides: Partial<FindingV2> = {}): FindingV2 {
  return {
    id: 'cand-x',
    type: 'accounting-invariant-break',
    severity: 'high',
    confidence: 0,
    chain: 'evm',
    file: 'src/staking/HorizonStaking.sol',
    lines: [88, 120],
    function: 'delegatePool',
    codeSnippet: 'pool.shares += amount;',
    description: 'delegation pool share inflation rounding lets an attacker mint excess shares',
    brokenAssumption: 'share accounting conserves value across delegate/undelegate',
    exploitScenario: ['attacker inflates pool shares via rounding'],
    prerequisites: [],
    recommendation: '',
    references: [],
    validated: false,
    excluded: false,
    trace_id: '',
    audit_id: 'audit',
    invariantTargetId: 'horizon-staking-conservation-3',
    ...overrides,
  } as FindingV2;
}

function proofProbe(opts: {
  targetIds: string[];
  command: string[];
  reason?: string;
}): InvariantExecutionProbeResult {
  // A FAILING probe classified as proof-failure (isProofBackedInvariantFailure).
  const reason =
    opts.reason ??
    'delegation pool share inflation rounding conservation invariant for staking';
  return {
    tool: 'forge',
    command: opts.command,
    status: 'failed',
    failureKind: 'proof-failure',
    durationMs: 1,
    stdout: 'Ran 1 test ... test result: FAILED. 1 failed',
    stderr: '',
    name: 'p',
    reason,
    targetIds: opts.targetIds,
    plan: {
      id: 'p',
      kind: 'profile-provided',
      runner: 'foundry',
      command: opts.command,
      targetIds: opts.targetIds,
      confidence: 0.9,
      reason,
      source: 'profile',
      executable: true,
      artifactKind: 'executable-test',
      binding: {
        targetIds: opts.targetIds,
        targetFiles: [],
        claimIds: [],
        findingIds: [],
        expectedTests: ['test_claim'],
        assertionIds: ['ARGUS_ASSERT_CLAIM'],
        polarity: 'failure-proves-violation',
      },
    },
    verification: {
      proofCapable: true,
      identityVerified: true,
      observedTests: ['test_claim'],
      observedAssertions: ['ARGUS_ASSERT_CLAIM'],
      verdict: 'claim-supported',
      reason: 'explicit fixture binding',
    },
  };
}

function parsed(status: FalsificationStatus): FalsificationResult {
  return {
    finding_id: 'cand-x',
    trace_id: '',
    survived: status !== 'disproved',
    status,
    attempts: [],
  };
}

function ctx(probes: InvariantExecutionProbeResult[]): FalsificationContext {
  return {
    fileContentMap: new Map(),
    invariantProbeResults: probes,
    invariantTargets: [],
  };
}

describe('enforceProofFirstStatus — resurrection gate (end-to-end)', () => {
  // Finding-specific (target-matched) AND proof-backed.
  const specificProbe = proofProbe({
    targetIds: ['horizon-staking-conservation-3'],
    command: ['forge', 'test', '--match-contract', 'HorizonStaking'],
  });

  it('NEVER resurrects a validator-DISPROVED finding, even with a finding-specific proof-backed probe', () => {
    const out = enforceProofFirstStatus(finding(), parsed('disproved'), ctx([specificProbe]), null);
    expect(out.status).toBe('disproved');
    expect(out.survived).not.toBe(true);
  });

  it('DOES resurrect a genuinely-pending finding when the probe is finding-specific + proof-backed', () => {
    const out = enforceProofFirstStatus(finding(), parsed('needs-poc'), ctx([specificProbe]), null);
    expect(out.status).toBe('confirmed');
    expect(out.survived).toBe(true);
  });

  it('does NOT resurrect a pending finding from a GENERIC overlap-only probe (finding-specific gate fires inside the branch)', () => {
    // Loosely relevant (shares >=4 tokens → in relevantProbeResults, so
    // proofLevel reaches 'invariant' and canConfirmWithProof is true) but NOT
    // finding-specific (no target/path/function match). The branch must reject it.
    const genericProbe = proofProbe({
      targetIds: ['rewards-manager-mutex-1'],
      command: ['forge', 'test', '--match-contract', 'RewardsManager'],
      reason: 'delegation pool share inflation rounding generic regression suite',
    });
    const out = enforceProofFirstStatus(finding(), parsed('needs-poc'), ctx([genericProbe]), null);
    expect(out.status).toBe('needs-poc');
    expect(out.proofLevel).not.toBe('invariant');
  });

  it('demotes a model-only deterministic confirmation until a verified artifact is attached', () => {
    const claimed = parsed('confirmed');
    claimed.proofLevel = 'deterministic';
    const out = enforceProofFirstStatus(finding(), claimed, ctx([]), null);
    expect(out.status).toBe('triage');
    expect(out.proofLevel).toBe('static');
  });

  it('keeps a confirmation when an exact verified probe artifact is attached', () => {
    const claimed = parsed('confirmed');
    claimed.proofLevel = 'deterministic';
    const out = enforceProofFirstStatus(finding(), claimed, ctx([specificProbe]), null);
    expect(out.status).toBe('confirmed');
    expect(out.proofLevel).toBe('invariant');
  });

  it('does not erase a needs-context blocker merely because technical proof exists', () => {
    const unresolved = parsed('needs-context');
    unresolved.survived = true;
    unresolved.reportabilityBlocker = 'deployment identity unresolved';
    const out = enforceProofFirstStatus(finding(), unresolved, ctx([specificProbe]), null);
    expect(out.status).toBe('needs-context');
    expect(out.proofLevel).toBe('invariant');
    expect(out.reportabilityBlocker).toBe('deployment identity unresolved');
  });
});

describe('isResurrectablePendingStatus (helper)', () => {
  it('allows only genuinely-pending statuses', () => {
    for (const s of ['triage', 'needs-poc'] as FalsificationStatus[]) {
      expect(isResurrectablePendingStatus(s)).toBe(true);
    }
  });

  it('NEVER allows a validator rejection or an already-confirmed/regression status', () => {
    for (const s of [
      'disproved',
      'failed-validation',
      'validator-error',
      'validator-parse-error',
      'validator-inconclusive',
      'needs-context',
      'confirmed',
      'pre-deployment-regression',
    ] as FalsificationStatus[]) {
      expect(isResurrectablePendingStatus(s)).toBe(false);
    }
  });
});

describe('isFindingSpecificInvariantProbe (helper)', () => {
  it('accepts a probe sharing the finding invariant target id', () => {
    const p = proofProbe({
      targetIds: ['horizon-staking-conservation-3'],
      command: ['forge', 'test', '--match-contract', 'SomethingElse'],
    });
    expect(isFindingSpecificInvariantProbe(finding(), p)).toBe(true);
  });

  it('rejects a probe whose command merely references the finding function without a binding', () => {
    const p = proofProbe({
      targetIds: ['unrelated-target'],
      command: ['forge', 'test', '--match-test', 'test_delegatePool_rounding'],
    });
    expect(isFindingSpecificInvariantProbe(finding(), p)).toBe(false);
  });

  it('rejects a target-file-only binding because one file can contain unrelated claims', () => {
    const p = proofProbe({
      targetIds: ['unrelated-target'],
      command: ['forge', 'test', '--match-test', 'test_claim'],
    });
    p.plan.binding.targetFiles = ['src/staking/HorizonStaking.sol'];
    expect(isFindingSpecificInvariantProbe(finding(), p)).toBe(false);
  });

  it('attaches an exact finding binding even without lexical or target overlap', () => {
    const p = proofProbe({
      targetIds: ['unrelated-target'],
      command: ['forge', 'test', '--match-test', 'test_completely_opaque'],
      reason: 'opaque generated probe',
    });
    p.plan.binding.findingIds = ['cand-x'];
    expect(isInvariantProbeRelevantToFinding(finding(), p)).toBe(true);
    expect(isFindingSpecificInvariantProbe(finding(), p)).toBe(true);
  });

  it('REJECTS a probe bound only by generic token overlap — while the loose relevance check accepts it', () => {
    const p = proofProbe({
      targetIds: ['rewards-manager-mutex-1'],
      command: ['forge', 'test', '--match-contract', 'RewardsManager'],
    });
    expect(isFindingSpecificInvariantProbe(finding({ invariantTargetId: undefined }), p)).toBe(false);
    // Divergence proof: the OLD loose check would have attached this same probe.
    expect(isInvariantProbeRelevantToFinding(finding({ invariantTargetId: undefined }), p)).toBe(true);
  });
});
