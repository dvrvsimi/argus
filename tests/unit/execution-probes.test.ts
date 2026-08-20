import { mkdir, mkdtemp, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

import { runInvariantExecutionProbes, selectExecutableInvariantProbePlans } from '../../src/verify/execution.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';
import { planInvariantProbes } from '../../src/invariants/probe-planner.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import { SecretValue } from '../../src/utils/secrets.js';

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
  it('keeps broad scoped profile commands non-executable and binds exact test paths', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-scoped-'));
    await mkdir(join(repo, 'test'), { recursive: true });
    await writeFile(join(repo, 'test', 'RewardVault.t.sol'), 'contract RewardVaultTest {}\n');
    const policy = buildRepositoryAccessPolicy(repo, {
      primaryFiles: ['contracts/RewardVault.sol'],
      evidenceFiles: ['test/RewardVault.t.sol'],
      excludedFiles: [],
      declaration: {
        source: 'test', kind: 'caller-globs', platform: 'unknown',
        includes: [], excludes: [], authoritative: true,
      },
      diagnostics: [],
    }, new Set());

    const broad = planInvariantProbes({
      repoPath: repo, chain: 'evm', targets: [target], accessPolicy: policy,
      protocolMatch: match(['forge', 'test', '--no-match-test', '^invariant']),
    }).find((plan) => plan.kind === 'profile-provided');
    expect(broad?.executable).toBe(false);
    expect(broad?.artifactKind).toBe('non-executable-blueprint');
    expect(broad?.scopeStatus).toBe('needs-context');
    const broadPlans = planInvariantProbes({
      repoPath: repo, chain: 'evm', targets: [target], accessPolicy: policy,
      protocolMatch: match(['forge', 'test', '--no-match-test', '^invariant']),
    });
    expect(broadPlans.some((plan) => plan.source === 'generic-recipe' && plan.targetIds.includes(target.id))).toBe(true);

    const bounded = planInvariantProbes({
      repoPath: repo, chain: 'evm', targets: [target], accessPolicy: policy,
      protocolMatch: match(['forge', 'test', '--match-path', 'test/RewardVault.t.sol']),
    }).find((plan) => plan.kind === 'profile-provided');
    expect(bounded?.executable).toBe(true);
    expect(bounded?.artifactKind).toBe('executable-test');
    expect(bounded?.scopeStatus).toBe('bounded');
    expect(bounded?.authorizedPaths).toEqual(['test/RewardVault.t.sol']);
  });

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

  it('uses the audit-scoped scratch directory for unknown profile commands', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-scratch-'));
    const executionContext = await createTargetExecutionContext();
    try {
      const run = await runInvariantExecutionProbes(
        repo,
        'evm',
        [target],
        match([
          process.execPath,
          '-e',
          'console.log([process.env.TMPDIR, process.env.TMP, process.env.TEMP].join("|"))',
        ]),
        { allowTargetExecution: true, executionContext },
      );
      expect(run.results[0]?.stdout.trim()).toBe(
        [executionContext.tempDir, executionContext.tempDir, executionContext.tempDir].join('|'),
      );
    } finally {
      await executionContext.dispose();
    }
  });

  it('redacts audit-scoped secrets before probe output leaves the execution boundary', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-redaction-'));
    const executionContext = await createTargetExecutionContext();
    const rpcUrl = 'https://rpc.example/v3/private-key';
    // Register the selected secret exactly as a fork-enabled Foundry command
    // would, then make a synthetic target command echo it.
    executionContext.envFor('foundry', { rpcUrl: new SecretValue(rpcUrl) });
    try {
      const run = await runInvariantExecutionProbes(
        repo,
        'evm',
        [target],
        match([process.execPath, '-e', `console.log(${JSON.stringify(rpcUrl)})`]),
        { allowTargetExecution: true, executionContext },
      );
      expect(run.results[0]?.stdout).toContain('[redacted]');
      expect(run.results[0]?.stdout).not.toContain('private-key');
    } finally {
      await executionContext.dispose();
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
      artifactKind: 'executable-test',
      binding: {
        targetIds: [target.id], targetFiles: [], claimIds: [], findingIds: [],
        expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
      },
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
    expect(results[0].verification.verdict).toBe('diagnostic');
  });

  it('requires an explicit test/assertion/binding contract before a red test becomes proof', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-proof-'));
    const proofMatch = match([
      process.execPath,
      '-e',
      'console.log("test_reward_conservation ARGUS_ASSERT_SOLVENCY assertion failed"); process.exit(1)',
    ]);
    proofMatch.entry.executableProbes![0] = {
      ...proofMatch.entry.executableProbes![0],
      expectedTests: ['test_reward_conservation'],
      assertionIds: ['ARGUS_ASSERT_SOLVENCY'],
      proofPolarity: 'failure-proves-violation',
      targetIds: [target.id],
    };

    const run = await runInvariantExecutionProbes(repo, 'evm', [target], proofMatch, {
      allowTargetExecution: true,
    });

    expect(run.results[0].failureKind).toBe('proof-failure');
    expect(run.results[0].verification).toMatchObject({
      proofCapable: true,
      identityVerified: true,
      verdict: 'claim-supported',
    });
  });

  it('does not accept larger lookalike tokens as exact test/assertion identities', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-identity-'));
    const proofMatch = match([
      process.execPath,
      '-e',
      'console.log("test_reward_conservation_extra NOT_ARGUS_ASSERT_SOLVENCY assertion failed"); process.exit(1)',
    ]);
    proofMatch.entry.executableProbes![0] = {
      ...proofMatch.entry.executableProbes![0],
      expectedTests: ['test_reward_conservation'],
      assertionIds: ['ARGUS_ASSERT_SOLVENCY'],
      proofPolarity: 'failure-proves-violation',
      targetIds: [target.id],
    };

    const run = await runInvariantExecutionProbes(repo, 'evm', [target], proofMatch, {
      allowTargetExecution: true,
    });
    expect(run.results[0].verification).toMatchObject({
      proofCapable: true,
      identityVerified: false,
      verdict: 'identity-mismatch',
    });
  });
});
