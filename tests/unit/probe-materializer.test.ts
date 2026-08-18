import { mkdtemp, readFile, rm } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';
import { describe, expect, it } from 'vitest';

import { materializeInvariantProbePlans } from '../../src/invariants/probe-materializer.js';
import type { InvariantProbePlan } from '../../src/invariants/probe-planner.js';
import type { InvariantTarget } from '../../src/invariants/targets.js';
import { selectGenericProbeRecipe } from '../../src/invariants/probe-recipes.js';

const target: InvariantTarget = {
  id: 'protocol-asset-conservation-1',
  source: 'protocol',
  property: 'Contract token balance must cover total user liabilities.',
  type: 'vault',
  critical: true,
  components: ['Vault'],
  assets: ['token'],
  accountingVariables: ['balance', 'totalLiabilities'],
  entrypoints: ['contracts/Vault.sol:withdraw'],
  expectedProbeType: 'invariant',
  breakSignals: ['accounting-drift'],
  leadId: 'semantic-call-vault-execute',
  proofObligations: [
    { kind: 'path-feasibility', status: 'partially-supported', question: 'Prove the semantic call path is reachable.' },
    { kind: 'guard-dominance', status: 'partially-supported', question: 'Prove no guard dominates the semantic sink.' },
    { kind: 'value-movement', status: 'partially-supported', question: 'Tie the sink to value movement.' },
    { kind: 'cross-path-reuse', status: 'unchecked', question: 'Check weaker alternate public paths.' },
    { kind: 'single-use-state', status: 'unchecked', question: 'Check nonce/order/terminal-state consumption.' },
  ],
  probeExecutableHint: 'Build a lead-only semantic probe.',
};

const plan: InvariantProbePlan = {
  id: 'recipe-asset-conservation-1',
  kind: 'generated-invariant-test',
  runner: 'hardhat',
  command: [],
  targetIds: [target.id],
  confidence: 0.35,
  reason: 'No matching executable test was selected; use a generic asset conservation recipe.',
  source: 'generic-recipe',
  recipe: selectGenericProbeRecipe(target.property, target.breakSignals),
  executable: false,
  artifactKind: 'non-executable-blueprint',
  binding: {
    targetIds: [target.id], targetFiles: [], claimIds: [], findingIds: [],
    expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
  },
};

const boundedTarget: InvariantTarget = {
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

const boundedPlan: InvariantProbePlan = {
  id: 'recipe-bounded-view-arithmetic-1',
  kind: 'generated-unit-test',
  runner: 'foundry',
  command: [],
  targetIds: [boundedTarget.id],
  confidence: 0.42,
  reason: 'No matching executable test was selected; use a bounded-view arithmetic recipe.',
  source: 'generic-recipe',
  recipe: selectGenericProbeRecipe(boundedTarget.property, boundedTarget.breakSignals),
  executable: false,
  artifactKind: 'non-executable-blueprint',
  binding: {
    targetIds: [boundedTarget.id], targetFiles: [], claimIds: [], findingIds: [],
    expectedTests: [], assertionIds: [], polarity: 'diagnostic-only',
  },
};

describe('probe materializer', () => {
  it('writes manifests, markdown, and framework-shaped skeletons for recipe plans', async () => {
    const outputDir = await mkdtemp(join(tmpdir(), 'argus-probe-materializer-'));
    const set = await materializeInvariantProbePlans(
      `unit-${Date.now()}`,
      [plan],
      [target],
      {
        outputDir,
        files: [
          { path: 'test/fixtures/deployVault.ts', content: 'export async function deployVaultFixture() {}', chars: 44 },
          { path: 'package.json', content: '{"scripts":{"test":"vitest run","hardhat:test":"hardhat test"}}', chars: 64 },
        ],
      },
    );

    try {
      expect(set.artifacts).toHaveLength(1);
      expect(set.manifestPath).toContain('manifest.json');

      const markdownPath = set.artifacts[0].files.find((file) => file.endsWith('.md'));
      const skeletonPath = set.artifacts[0].files.find((file) => file.endsWith('.blueprint.ts'));
      expect(markdownPath).toBeTruthy();
      expect(skeletonPath).toBeTruthy();

      const markdown = await readFile(markdownPath!, 'utf-8');
      const skeleton = await readFile(skeletonPath!, 'utf-8');

      expect(markdown).toContain(target.property);
      expect(markdown).toContain('Asset conservation');
      expect(markdown).toContain('Lead Proof Context');
      expect(markdown).toContain('cross-path-reuse');
      expect(markdown).toContain('single-use-state');
      expect(markdown).toContain('Setup Discovery');
      expect(markdown).toContain('test/fixtures/deployVault.ts');
      expect(skeleton).toContain('describe.skip');
      expect(skeleton).toContain('cross-path-reuse');
      expect(skeleton).toContain('test/fixtures/deployVault.ts');
      expect(skeleton).toContain('TODO: deploy or load target fixture');
      expect(set.artifacts[0].artifactKind).toBe('non-executable-blueprint');
    } finally {
      await rm(outputDir, { recursive: true, force: true });
    }
  });

  it('writes a bounded-view arithmetic Foundry skeleton for zero-denominator leads', async () => {
    const outputDir = await mkdtemp(join(tmpdir(), 'argus-probe-materializer-'));
    const set = await materializeInvariantProbePlans(
      `unit-${Date.now()}`,
      [boundedPlan],
      [boundedTarget],
      { outputDir, files: [{ path: 'foundry.toml', content: '[profile.default]', chars: 17 }] },
    );

    try {
      const skeletonPath = set.artifacts[0].files.find((file) => file.endsWith('.blueprint.sol'));
      expect(skeletonPath).toBeTruthy();
      const skeleton = await readFile(skeletonPath!, 'utf-8');
      expect(skeleton).toContain('ArgusBoundedViewArithmeticProbe');
      expect(skeleton).toContain('Panic(0x12)');
      expect(skeleton).toContain('maxWithdraw/maxRedeem returns 0');
      expect(skeleton).toContain('_assertNotDivisionByZeroPanic');
      expect(skeleton).toContain('BLUEPRINT ONLY');
      expect(skeleton).not.toContain('function testPublicPreview');
      expect(set.artifacts[0].executable).toBe(false);
      expect(set.artifacts[0].artifactKind).toBe('non-executable-blueprint');
      expect(set.artifacts[0].reason).toContain('NON-EXECUTABLE BLUEPRINT');
    } finally {
      await rm(outputDir, { recursive: true, force: true });
    }
  });
});
