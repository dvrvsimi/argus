import { mkdtemp } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

import { runInvariantExecutionProbes, selectExecutableInvariantProbePlans } from '../../src/verify/execution.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';

const target: InvariantTarget = {
  id: 'protocol-reward-conservation-1',
  source: 'protocol',
  property: 'Reward accumulator must be monotonic and reward conservation must hold for share holders.',
  type: 'reward-accounting',
  critical: true,
  components: ['RewardVault'],
  assets: ['rewards'],
  accountingVariables: ['accRewardPerShare'],
  entrypoints: ['contracts/RewardVault.sol:claimRewards'],
  expectedProbeType: 'invariant',
  breakSignals: ['accounting-drift'],
};

function match(command: string[]): ProtocolMatch {
  return {
    entry: {
      id: 'probe-fixture',
      displayName: 'Probe Fixture',
      type: 'staking',
      fingerprint: {},
      trustModel: 'test',
      invariants: [target.property],
      historicalExploitClasses: [],
      notABug: [],
      auditorHeuristics: [],
      executableProbes: [{
        name: 'node reward invariant probe',
        command,
        reason: 'Exercises reward conservation invariant.',
        invariantKeywords: ['reward conservation', 'accEthPerShare'],
      }],
    },
    genericEntry: null,
    confidence: 1,
    matchReason: 'test',
    relevantExploits: [],
    overflowChecksEnabled: null,
    readmeSnippet: '',
  };
}

describe('invariant execution probes', () => {
  it('does not execute target-provided commands unless explicitly authorized', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-disabled-'));
    const run = await runInvariantExecutionProbes(
      repo,
      'evm',
      [target],
      match([process.execPath, '-e', 'process.exit(99)']),
    );

    expect(run.results).toHaveLength(0);
    expect(run.executionSkippedReason).toContain('target execution disabled');
  });

  it('removes provider secrets from explicitly enabled target commands', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-env-'));
    const previous = process.env.OPENAI_API_KEY;
    process.env.OPENAI_API_KEY = 'must-not-reach-target';
    try {
      const run = await runInvariantExecutionProbes(
        repo,
        'evm',
        [target],
        match([process.execPath, '-e', 'console.log(process.env.OPENAI_API_KEY || "redacted")']),
        { allowTargetExecution: true },
      );
      expect(run.results[0]?.stdout).toContain('redacted');
      expect(run.results[0]?.stdout).not.toContain('must-not-reach-target');
    } finally {
      if (previous === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = previous;
    }
  });

  it('prioritizes high-risk executable probes over earlier smoke checks', () => {
    const plan = (
      id: string,
      reason: string,
      command: string[] = [process.execPath, '-e', 'process.exit(0)'],
    ): InvariantProbePlan => ({
      id,
      kind: 'profile-provided',
      runner: 'npm',
      command,
      targetIds: [target.id],
      confidence: 0.9,
      reason,
      source: 'profile',
      executable: command.length > 0,
    });

    const selected = selectExecutableInvariantProbePlans([
      plan('profile-smoke-1', 'Basic deployment and lifecycle smoke test.'),
      plan('profile-conservation-2', 'General balance conservation regression.'),
      plan('profile-solvency-3', 'Delayed settlement over-credit probe for insolvent commingled debt.'),
    ], 1);

    expect(selected.map((item) => item.id)).toEqual(['profile-solvency-3']);
  });

  it('runs profile-selected probes and maps them back to invariant targets', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-'));
    const run = await runInvariantExecutionProbes(
      repo,
      'evm',
      [target],
      match([process.execPath, '-e', 'console.log("reward invariant ok")']),
      { allowTargetExecution: true },
    );

    const { results } = run;
    expect(run.plans.some((plan) => plan.kind === 'profile-provided')).toBe(true);
    expect(results).toHaveLength(1);
    expect(results[0].status).toBe('passed');
    expect(results[0].stdout).toContain('reward invariant ok');
    expect(results[0].targetIds).toContain(target.id);
  });

  it('records failing invariant probes as failed evidence without throwing', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-'));
    const { results } = await runInvariantExecutionProbes(
      repo,
      'evm',
      [target],
      match([process.execPath, '-e', 'process.exit(7)']),
      { allowTargetExecution: true },
    );

    expect(results).toHaveLength(1);
    expect(results[0].status).toBe('failed');
  });
});
