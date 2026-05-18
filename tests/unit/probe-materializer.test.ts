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
      const skeletonPath = set.artifacts[0].files.find((file) => file.endsWith('.test.ts'));
      expect(markdownPath).toBeTruthy();
      expect(skeletonPath).toBeTruthy();

      const markdown = await readFile(markdownPath!, 'utf-8');
      const skeleton = await readFile(skeletonPath!, 'utf-8');

    expect(markdown).toContain(target.property);
    expect(markdown).toContain('Asset conservation');
    expect(markdown).toContain('Setup Discovery');
    expect(markdown).toContain('test/fixtures/deployVault.ts');
    expect(skeleton).toContain('describe.skip');
    expect(skeleton).toContain('test/fixtures/deployVault.ts');
    expect(skeleton).toContain('TODO: deploy or load target fixture');
    } finally {
      await rm(outputDir, { recursive: true, force: true });
    }
  });
});
