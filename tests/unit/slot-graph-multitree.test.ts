/**
 * Tests for multi-tree slot-graph extraction (FIX 4).
 *
 * Root cause this pins: an audit pointed at a PARENT dir that holds several
 * `*-deployed/` foundry subtrees (each its own framework project) but has NO
 * foundry.toml at the parent. crytic-compile's standalone-solc platform then
 * rejects the bare directory target — "Expected a Solidity file when not
 * using a compilation framework" — and the slot-graph dies. The fix runs the
 * extractor PER framework subtree and merges the artifacts.
 *
 * These tests exercise the pure, slither-free helpers: framework-root
 * detection, subtree discovery (scope-intersection), and artifact combining.
 */

import { mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  isFrameworkRoot,
  discoverFrameworkSubtrees,
  combineArtifacts,
} from '../../src/static-analysis/slot-graph-loader.js';
import type { SlotGraphArtifact, SiteDescriptor } from '../../src/static-analysis/slot-graph-types.js';

const TMP_ROOT = resolve(tmpdir(), 'argus-slot-multitree-tests');

async function write(path: string, content = ''): Promise<void> {
  await mkdir(resolve(path, '..'), { recursive: true });
  await writeFile(path, content, 'utf-8');
}

beforeEach(async () => {
  await rm(TMP_ROOT, { recursive: true, force: true });
  await mkdir(TMP_ROOT, { recursive: true });
});

afterEach(async () => {
  await rm(TMP_ROOT, { recursive: true, force: true });
});

describe('isFrameworkRoot', () => {
  it('is true when foundry.toml is present', async () => {
    const dir = join(TMP_ROOT, 'foundry');
    await write(join(dir, 'foundry.toml'));
    expect(isFrameworkRoot(dir)).toBe(true);
  });

  it('is true when hardhat.config.ts is present', async () => {
    const dir = join(TMP_ROOT, 'hh');
    await write(join(dir, 'hardhat.config.ts'));
    expect(isFrameworkRoot(dir)).toBe(true);
  });

  it('is false for a bare parent dir (the failing case)', async () => {
    const dir = join(TMP_ROOT, 'bare');
    await write(join(dir, 'README.md'));
    expect(isFrameworkRoot(dir)).toBe(false);
  });
});

describe('discoverFrameworkSubtrees', () => {
  async function buildParent(): Promise<string> {
    const root = join(TMP_ROOT, 'parent');
    // Two framework subtrees + one plain dir, no foundry.toml at parent.
    await write(join(root, 'tree-a/foundry.toml'));
    await write(join(root, 'tree-a/src/A.sol'), 'contract A {}');
    await write(join(root, 'tree-b/foundry.toml'));
    await write(join(root, 'tree-b/src/B.sol'), 'contract B {}');
    await write(join(root, 'docs/README.md'));
    return root;
  }

  it('discovers all framework subtrees when no scope is given', async () => {
    const root = await buildParent();
    const subtrees = await discoverFrameworkSubtrees(root, []);
    expect(subtrees).toEqual(['tree-a', 'tree-b']);
  });

  it('only returns subtrees that intersect the scope files', async () => {
    const root = await buildParent();
    const subtrees = await discoverFrameworkSubtrees(root, ['tree-a/src/A.sol']);
    expect(subtrees).toEqual(['tree-a']);
  });

  it('returns [] when the root has no framework subtrees', async () => {
    const root = join(TMP_ROOT, 'flat');
    await write(join(root, 'src/X.sol'), 'contract X {}');
    const subtrees = await discoverFrameworkSubtrees(root, []);
    expect(subtrees).toEqual([]);
  });

  it('excludes build-output / dependency / cache dirs even with a stray foundry.toml', async () => {
    const root = join(TMP_ROOT, 'with-junk');
    await write(join(root, 'tree-a/foundry.toml'));
    await write(join(root, 'tree-a/src/A.sol'), 'contract A {}');
    // A `forge build` (or vendored dep) left a foundry.toml inside these —
    // they must NEVER be treated as source subtrees.
    await write(join(root, 'out/foundry.toml'));
    await write(join(root, 'node_modules/foundry.toml'));
    await write(join(root, 'lib/foundry.toml'));
    await write(join(root, 'cache/foundry.toml'));
    const subtrees = await discoverFrameworkSubtrees(root, []);
    expect(subtrees).toEqual(['tree-a']);
  });
});

describe('combineArtifacts', () => {
  function site(contract: string, fn: string, slotId: string): SiteDescriptor {
    return {
      contract,
      function: fn,
      slotId,
      file: `${contract}.sol`,
      line: 1,
      endLine: 1,
      functionVisibility: 'external',
    };
  }

  function artifact(name: string, sites: { writes: SiteDescriptor[]; reads: SiteDescriptor[] }): SlotGraphArtifact {
    return {
      schemaVersion: '2.0',
      generatedAt: '2026-01-01T00:00:00Z',
      repoPath: `/tmp/${name}`,
      scopeGlobs: [`${name}/**`],
      slitherVersion: '0.10.0',
      slots: [],
      writes: sites.writes,
      reads: sites.reads,
      pairs: [],
      diagnostics: [{ level: 'info', message: `${name} diag` }],
    };
  }

  it('unions slots/writes/reads/pairs/diagnostics across trees', () => {
    const a = artifact('a', { writes: [site('A', 'setX', 's1')], reads: [] });
    const b = artifact('b', { writes: [], reads: [site('B', 'getX', 's1')] });
    const combined = combineArtifacts('/tmp/parent', [a, b]);

    expect(combined.repoPath).toBe('/tmp/parent');
    expect(combined.writes).toHaveLength(1);
    expect(combined.reads).toHaveLength(1);
    expect(combined.scopeGlobs).toEqual(['a/**', 'b/**']);
    // Per-tree diagnostics are preserved.
    expect(combined.diagnostics.some((d) => d.message === 'a diag')).toBe(true);
    expect(combined.diagnostics.some((d) => d.message === 'b diag')).toBe(true);
  });

  it('surfaces cross-tree seams (same slot, different contract) as diagnostics', () => {
    // A writes s1, B reads s1 → a cross-contract seam mergeSlotGraphs finds.
    const a = artifact('a', { writes: [site('A', 'setX', 's1')], reads: [] });
    const b = artifact('b', { writes: [], reads: [site('B', 'getX', 's1')] });
    const combined = combineArtifacts('/tmp/parent', [a, b]);
    expect(combined.diagnostics.some((d) => /cross-tree/.test(d.message))).toBe(true);
  });
});
