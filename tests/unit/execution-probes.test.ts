import { mkdir, mkdtemp, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it, vi } from 'vitest';

import {
  isProofGradeSandboxBinding,
  classifyProbeFailure,
  runInvariantExecutionProbes,
  selectExecutableInvariantProbePlans,
  verifyInvariantProbeExecution,
  type ExecutionProbeResult,
  type SandboxExecutionHarness,
} from '../../src/verify/execution.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';
import { planInvariantProbes } from '../../src/invariants/probe-planner.js';
import { buildRepositoryAccessPolicy } from '../../src/context/repository-access-policy.js';
import { SecretValue } from '../../src/utils/secrets.js';
import type { TargetSandboxBackend, TargetSandboxResult } from '../../src/inspection/target-sandbox.js';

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

it('accepts hash-bound macOS system files whose inode exceeds the safe-integer range', () => {
  const hash = 'a'.repeat(64);
  const roots = ['target', 'harness', 'build', 'scratch', 'evidence'] as const;
  expect(isProofGradeSandboxBinding({
    expectedTargetSha256: hash,
    targetHashBefore: hash,
    targetHashAfter: hash,
    expectedHarnessSha256: hash,
    harnessHashBefore: hash,
    harnessHashAfter: hash,
    executableSha256: hash,
    invocationSha256: hash,
    environmentSha256: hash,
    profileSha256: hash,
    expectedToolchain: [
      { path: '/tool/forge', sha256: hash },
      { path: '/tool/solc', sha256: hash },
    ],
    rootManifest: roots.map((role, index) => ({
      role,
      path: `/root/${role}`,
      dev: 1,
      ino: index === 0 ? Number.MAX_SAFE_INTEGER + 2 : index + 1,
    })),
    toolchainManifest: [
      { path: '/tool/forge', sha256: hash, dev: 1, ino: 2 },
      { path: '/tool/solc', sha256: hash, dev: 1, ino: 3 },
    ],
    profileDependencyManifest: [
      { path: '/System/profile.sb', sha256: hash, dev: 1, ino: Number.MAX_SAFE_INTEGER + 2 },
    ],
    evidence: [{ path: '/evidence/stdout', media: 'stdout', sha256: hash, bytes: 1 }],
    diagnostic: 'complete',
  })).toBe(true);
});

function match(command: string[], targetFiles = ['contracts/RewardVault.sol']): ProtocolMatch {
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
        targetFiles,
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
  it('classifies a successful Forge process that selected no tests as no work', () => {
    expect(classifyProbeFailure({
      status: 'passed',
      stdout: 'No tests found in project!',
      stderr: '',
    })).toBe('no-test-work');
  });

  it('fails a bound Forge probe when the sandbox reports that no tests were selected', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-empty-target-'));
    const harnessRoot = await mkdtemp(join(tmpdir(), 'argus-probe-empty-harness-'));
    await mkdir(join(repo, 'test'), { recursive: true });
    await writeFile(join(repo, 'test', 'Synthetic.t.sol'), 'contract SyntheticTest {}\n');
    const policy = buildRepositoryAccessPolicy(repo, {
      primaryFiles: ['contracts/Synthetic.sol'],
      evidenceFiles: ['test/Synthetic.t.sol'],
      excludedFiles: [],
      declaration: {
        source: 'test', kind: 'caller-globs', platform: 'unknown',
        includes: [], excludes: [], authoritative: true,
      },
      diagnostics: [],
    }, new Set());
    const hash = 'a'.repeat(64);
    const backendRun = vi.fn<TargetSandboxBackend['run']>(async (request): Promise<TargetSandboxResult> => ({
      status: 'ok', code: 0, signal: null,
      stdout: 'No tests found in project!', stderr: '',
      stdoutBytes: 26, stderrBytes: 0,
      stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
      sandboxed: true, evidence: [{ path: `${request.evidenceRoot}/stdout`, media: 'stdout', sha256: hash, bytes: 26 }],
      targetHashBefore: hash, targetHashAfter: hash,
      harnessHashBefore: hash, harnessHashAfter: hash,
      executableSha256: hash, profileSha256: hash,
      invocationSha256: hash, environmentSha256: hash,
      rootManifest: [
        { role: 'target', path: request.targetRoot, dev: 1, ino: 1 },
        { role: 'harness', path: request.harnessRoot, dev: 1, ino: 2 },
        { role: 'build', path: request.buildRoot, dev: 1, ino: 3 },
        { role: 'scratch', path: request.scratchRoot, dev: 1, ino: 4 },
        { role: 'evidence', path: request.evidenceRoot, dev: 1, ino: 5 },
      ],
      toolchainManifest: [], profileDependencyManifest: [], diagnostic: 'complete',
    }));
    const executionContext = await createTargetExecutionContext(process.env, {
      sandboxBackend: { platform: 'darwin-sandbox-exec', run: backendRun },
    });
    const identity = { expectedSha256: hash, verifySha256: async () => hash };
    const sandboxHarness: SandboxExecutionHarness = {
      targetRoot: repo,
      targetIdentity: identity,
      harnessRoot,
      harnessIdentity: identity,
      foundry: {
        forgePath: '/tool/forge', forgeSha256: hash,
        compilerPath: '/tool/solc', compilerSha256: hash,
      },
      harnessFiles: ['test/Synthetic.t.sol'],
      foundryTestContracts: ['SyntheticTest'],
      createRunRoots: async () => {
        const root = await mkdtemp(join(tmpdir(), 'argus-probe-empty-run-'));
        const buildRoot = join(root, 'build');
        const scratchRoot = join(root, 'scratch');
        const evidenceRoot = join(root, 'evidence');
        await Promise.all([buildRoot, scratchRoot, evidenceRoot].map((path) => mkdir(path)));
        return { buildRoot, scratchRoot, evidenceRoot };
      },
    };
    const profile = match(
      ['forge', 'test', '--match-path', 'test/Synthetic.t.sol'],
      ['contracts/Synthetic.sol'],
    );

    try {
      const run = await runInvariantExecutionProbes(repo, 'evm', [target], profile, {
        allowTargetExecution: true,
        executionContext,
        sandboxHarness,
        accessPolicy: policy,
      });
      const result = run.results.find((item) => item.plan.kind === 'profile-provided');
      expect(result).toMatchObject({ status: 'failed', failureKind: 'no-test-work' });
      expect(run.admittedPlanIds).toContain(result?.plan.id);
      expect(result?.reason).toContain('no invariant work executed');
      expect(backendRun).toHaveBeenCalled();

      sandboxHarness.harnessFiles = [];
      const unmatched = await runInvariantExecutionProbes(repo, 'evm', [target], profile, {
        allowTargetExecution: true,
        executionContext,
        sandboxHarness,
        accessPolicy: policy,
      });
      expect(unmatched.results).toEqual([]);
      expect(unmatched.admittedPlanIds).toEqual([]);
      expect(unmatched.executionSkippedReason).toContain('sealed execution harness contains no exact test');
      expect(backendRun).toHaveBeenCalledTimes(1);
    } finally {
      await executionContext.dispose();
    }
  });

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

  it('binds an exact profile probe to the independently sealed harness when target scope excludes the test path', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-independent-harness-'));
    const policy = buildRepositoryAccessPolicy(repo, {
      primaryFiles: ['contracts/RewardVault.sol'],
      evidenceFiles: [],
      excludedFiles: [],
      declaration: {
        source: 'test', kind: 'caller-globs', platform: 'unknown',
        includes: [], excludes: [], authoritative: true,
      },
      diagnostics: [],
    }, new Set());

    const bounded = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      targets: [target],
      accessPolicy: policy,
      sealedHarnessFiles: ['test/RewardVault.t.sol'],
      protocolMatch: match(['forge', 'test', '--match-path', 'test/RewardVault.t.sol']),
    }).find((plan) => plan.kind === 'profile-provided');

    expect(bounded).toMatchObject({
      executable: true,
      artifactKind: 'executable-test',
      scopeStatus: 'bounded',
      authorizedPaths: ['test/RewardVault.t.sol'],
    });

    const outsideSource = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      targets: [target],
      accessPolicy: policy,
      sealedHarnessFiles: ['test/RewardVault.t.sol'],
      protocolMatch: match(
        ['forge', 'test', '--match-path', 'test/RewardVault.t.sol'],
        ['contracts/OutsideScope.sol'],
      ),
    }).find((plan) => plan.kind === 'profile-provided');
    expect(outsideSource).toMatchObject({
      executable: false,
      artifactKind: 'non-executable-blueprint',
      scopeStatus: 'needs-context',
    });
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

  it('refuses explicitly enabled target commands without a bound sandbox request', async () => {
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
      expect(run.results).toHaveLength(0);
      expect(run.executionSkippedReason).toContain('sandbox backend unavailable');
    } finally {
      if (previous === undefined) delete process.env.OPENAI_API_KEY;
      else process.env.OPENAI_API_KEY = previous;
    }
  });

  it('does not treat an environment-only execution context as a sandbox binding', async () => {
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
      expect(run.results).toHaveLength(0);
      expect(run.executionSkippedReason).toContain('sandbox backend unavailable');
    } finally {
      await executionContext.dispose();
    }
  });

  it('does not call an injected backend when the broker/harness binding is absent', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-unbound-backend-'));
    const backendRun = vi.fn<TargetSandboxBackend['run']>();
    const executionContext = await createTargetExecutionContext(process.env, {
      sandboxBackend: { platform: 'darwin-sandbox-exec', run: backendRun },
    });
    try {
      const run = await runInvariantExecutionProbes(
        repo, 'evm', [target], match(['forge', 'test', '--match-path', 'test/Synthetic.t.sol']),
        { allowTargetExecution: true, executionContext },
      );
      expect(run.results).toHaveLength(0);
      expect(run.executionSkippedReason).toContain('broker-bound target identity');
      expect(backendRun).not.toHaveBeenCalled();
    } finally {
      await executionContext.dispose();
    }
  });

  it('does not execute a secret-bearing command without a bound sandbox request', async () => {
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
      expect(run.results).toHaveLength(0);
      expect(run.executionSkippedReason).toContain('sandbox backend unavailable');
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

  it('plans profile-selected probes but does not run them without sandbox bindings', async () => {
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
    expect(results).toHaveLength(0);
    expect(run.executionSkippedReason).toContain('sandbox backend unavailable');
  });

  it('does not manufacture failing evidence when execution is unbound', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-'));
    const { results } = await runInvariantExecutionProbes(
      repo,
      'evm',
      [target],
      match([process.execPath, '-e', 'process.exit(7)']),
      { allowTargetExecution: true },
    );

    expect(results).toHaveLength(0);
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
    const plan = run.plans.find((item) => item.kind === 'profile-provided')!;
    const verification = verifyInvariantProbeExecution(plan, {
      tool: 'forge', command: plan.command, status: 'failed', failureKind: 'proof-failure', durationMs: 1,
      stdout: JSON.stringify({ 'test/Reward.t.sol:RewardTest': { test_results: {
        'test_reward_conservation()': { status: 'Failure', reason: 'ARGUS_ASSERT_SOLVENCY assertion failed' },
      } } }), stderr: '',
    } satisfies ExecutionProbeResult);
    expect(verification).toMatchObject({
      proofCapable: true,
      identityVerified: true,
      verdict: 'claim-supported',
    });
  });

  it('keeps a file-only red probe diagnostic even with test and assertion identities', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-probe-file-routing-only-'));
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
      targetIds: undefined,
      claimIds: undefined,
      findingIds: undefined,
    };

    const run = await runInvariantExecutionProbes(repo, 'evm', [target], proofMatch, {
      allowTargetExecution: true,
    });
    const plan = run.plans.find((item) => item.kind === 'profile-provided')!;
    const verification = verifyInvariantProbeExecution(plan, {
      tool: 'forge', command: plan.command, status: 'failed', failureKind: 'proof-failure', durationMs: 1,
      stdout: 'test_reward_conservation ARGUS_ASSERT_SOLVENCY assertion failed', stderr: '',
    } satisfies ExecutionProbeResult);

    expect(plan.binding).toMatchObject({
      targetFiles: ['contracts/RewardVault.sol'],
      polarity: 'diagnostic-only',
    });
    expect(verification).toMatchObject({ proofCapable: false, verdict: 'diagnostic' });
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
    const plan = run.plans.find((item) => item.kind === 'profile-provided')!;
    const verification = verifyInvariantProbeExecution(plan, {
      tool: 'forge', command: plan.command, status: 'failed', failureKind: 'proof-failure', durationMs: 1,
      stdout: 'test_reward_conservation_extra NOT_ARGUS_ASSERT_SOLVENCY assertion failed', stderr: '',
    } satisfies ExecutionProbeResult);
    expect(verification).toMatchObject({
      proofCapable: true,
      identityVerified: false,
      verdict: 'identity-mismatch',
    });
  });
});
