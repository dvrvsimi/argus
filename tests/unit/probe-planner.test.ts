import { mkdtemp } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

import { detectProbeRunners, planInvariantProbes } from '../../src/invariants/probe-planner.js';
import type { FileContent } from '../../src/types/index.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import type { ProtocolMatch } from '../../src/context/protocol-context.js';

const accountingTarget: InvariantTarget = {
  id: 'protocol-asset-conservation-1',
  source: 'protocol',
  property: 'Contract token balance must remain greater than or equal to total user liabilities after deposit and withdraw.',
  type: 'vault',
  critical: true,
  components: ['Vault'],
  assets: ['token'],
  accountingVariables: ['balance', 'totalLiabilities'],
  entrypoints: ['contracts/Vault.sol:withdraw'],
  expectedProbeType: 'invariant',
  breakSignals: ['accounting-drift'],
};

const boundedViewTarget: InvariantTarget = {
  id: 'lead-view-zero-denominator-1',
  source: 'lead',
  property: 'Public maxWithdraw/previewWithdraw view must not panic when downstream maxWithdraw is zero and Math.mulDiv denominator would be zero.',
  type: 'hunter-candidate',
  critical: false,
  components: ['src/VaultBridgeToken.sol', '_simulateWithdraw'],
  assets: [],
  accountingVariables: ['maxWithdraw'],
  entrypoints: ['src/VaultBridgeToken.sol:_simulateWithdraw'],
  expectedProbeType: 'unit',
  breakSignals: ['view-zero-denominator'],
};

describe('invariant probe planner', () => {
  it('detects framework-neutral test runners from config files and package metadata', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const files: FileContent[] = [
      { path: 'hardhat.config.ts', content: 'export default {};', chars: 18 },
      { path: 'package.json', content: '{"devDependencies":{"vitest":"^2.0.0"}}', chars: 42 },
    ];

    const runners = detectProbeRunners(repo, files);

    expect(runners).toContain('hardhat');
    expect(runners).toContain('npm');
  });

  it('selects existing tests by semantic overlap with invariant targets', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const files: FileContent[] = [
      { path: 'hardhat.config.ts', content: 'export default {};', chars: 18 },
      {
        path: 'test/vault/accounting.test.ts',
        content: 'describe("asset conservation", () => it("keeps token balance above total user liabilities after withdraw", async () => {}));',
        chars: 119,
      },
    ];

    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      files,
      allRepoFiles: files.map((file) => file.path),
      targets: [accountingTarget],
    });

    expect(plans[0].kind).toBe('existing-test');
    expect(plans[0].runner).toBe('hardhat');
    expect(plans[0].command).toEqual(['npx', 'hardhat', 'test', 'test/vault/accounting.test.ts']);
    expect(plans[0].targetIds).toContain(accountingTarget.id);
  });

  it('falls back to a generic non-executable recipe when no matching test exists', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      files: [],
      allRepoFiles: [],
      targets: [accountingTarget],
    });

    expect(plans[0].source).toBe('generic-recipe');
    expect(plans[0].executable).toBe(false);
    expect(plans[0].recipe?.id).toBe('asset-conservation');
    expect(plans[0].targetIds).toEqual([accountingTarget.id]);
  });

  it('carries lead proof obligations into generic probe work items', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const leadTarget: InvariantTarget = {
      ...accountingTarget,
      id: 'lead-semantic-call-1',
      source: 'lead',
      leadId: 'semantic-call-vault-execute',
      discoveryScore: 0.72,
      proofObligations: [
        { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove the semantic call path is reachable.' },
        { kind: 'guard-dominance', status: 'partially-supported', question: 'Prove no guard dominates the semantic sink.' },
        { kind: 'value-movement', status: 'partially-supported', question: 'Tie the sink to value movement.' },
        { kind: 'cross-path-reuse', status: 'unchecked', question: 'Check weaker alternate public paths.' },
        { kind: 'single-use-state', status: 'unchecked', question: 'Check nonce/order/terminal-state consumption.' },
      ],
      probeExecutableHint: 'Build a lead-only probe; do not claim confirmation.',
    };

    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      files: [],
      allRepoFiles: [],
      targets: [leadTarget],
    });

    expect(plans[0].source).toBe('generic-recipe');
    expect(plans[0].reason).toContain('Lead-only probe work item');
    expect(plans[0].leadIds).toEqual(['semantic-call-vault-execute']);
    expect(plans[0].priorityScore).toBe(0.72);
    expect(plans[0].probeExecutableHint).toContain('lead-only probe');
    expect(plans[0].proofObligations?.map((item) => item.kind)).toEqual(expect.arrayContaining([
      'path-feasibility',
      'guard-dominance',
      'value-movement',
      'cross-path-reuse',
      'single-use-state',
    ]));
  });

  it('selects the bounded-view arithmetic recipe for zero-denominator preview/max leads', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const files: FileContent[] = [
      { path: 'foundry.toml', content: '[profile.default]', chars: 17 },
    ];

    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      files,
      allRepoFiles: files.map((file) => file.path),
      targets: [boundedViewTarget],
    });

    expect(plans[0].source).toBe('generic-recipe');
    expect(plans[0].recipe?.id).toBe('bounded-view-arithmetic');
    expect(plans[0].kind).toBe('generated-unit-test');
    expect(plans[0].runner).toBe('foundry');
  });

  it('keeps a profile node probe as a blueprint when its declared script is absent', async () => {
    const repo = await mkdtemp(join(tmpdir(), 'argus-planner-'));
    const protocolMatch = {
      entry: {
        id: 'synthetic', displayName: 'Synthetic', type: 'unknown', fingerprint: {},
        trustModel: '', invariants: [], historicalExploitClasses: [], notABug: [], auditorHeuristics: [],
        executableProbes: [{
          name: 'missing script',
          command: ['node', './missing-probe.mjs'],
          reason: 'synthetic missing script check',
          targetIds: [accountingTarget.id],
        }],
      },
      genericEntry: null,
      confidence: 1,
      matchReason: 'unit test',
      relevantExploits: [],
      overflowChecksEnabled: null,
      readmeSnippet: '',
    } satisfies ProtocolMatch;

    const plans = planInvariantProbes({
      repoPath: repo,
      chain: 'evm',
      files: [],
      allRepoFiles: [],
      targets: [accountingTarget],
      protocolMatch,
    });
    const profilePlan = plans.find((plan) => plan.source === 'profile');

    expect(profilePlan?.executable).toBe(false);
    expect(profilePlan?.artifactKind).toBe('non-executable-blueprint');
    expect(profilePlan?.nonExecutableReason).toContain("no script 'missing-probe.mjs'");
  });
});
