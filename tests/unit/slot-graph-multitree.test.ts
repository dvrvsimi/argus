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

import { chmod, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  isFrameworkRoot,
  discoverFrameworkSubtrees,
  combineArtifacts,
  loadSlotGraphMultiTree,
} from '../../src/static-analysis/slot-graph-loader.js';
import type { SlotGraphArtifact, SiteDescriptor } from '../../src/static-analysis/slot-graph-types.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';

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
      repoPath: `/tmp/parent/${name}`,
      scopeGlobs: ['src/**'],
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
    expect(combined.scopeGlobs).toEqual(['a/src/**', 'b/src/**']);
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

  it('re-anchors all file-bearing provenance to the parent repository', () => {
    const root = join(TMP_ROOT, 'parent');
    const a = artifact('a', { writes: [site('A', 'setX', 's1')], reads: [] });
    const b = artifact('b', { writes: [], reads: [site('B', 'getX', 's1')] });
    a.repoPath = join(root, 'tree-a');
    b.repoPath = join(root, 'tree-b');
    a.writes[0].file = 'src/A.sol';
    b.reads[0].file = 'src/B.sol';
    a.pairs.push({
      slotId: 's1',
      write: a.writes[0],
      read: { ...a.writes[0], function: 'getX', file: 'src/A.sol' },
      reentrant: false,
      viaCallback: false,
      extractedGates: [{
        kind: 'require',
        file: 'src/Auth.sol',
        line: 4,
        predicate: 'msg.sender == owner',
        readsSlots: [],
      }],
    });
    a.diagnostics.push({ level: 'warn', message: 'source diagnostic', file: 'src/A.sol' });

    const combined = combineArtifacts(root, [a, b]);

    expect(combined.writes[0].file).toBe('tree-a/src/A.sol');
    expect(combined.reads[0].file).toBe('tree-b/src/B.sol');
    expect(combined.pairs[0].write.file).toBe('tree-a/src/A.sol');
    expect(combined.pairs[0].extractedGates?.[0].file).toBe('tree-a/src/Auth.sol');
    expect(combined.diagnostics.find((d) => d.message === 'source diagnostic')?.file)
      .toBe('tree-a/src/A.sol');
    expect(combined.crossTreeChains?.[0].seedWrite.file).toBe('tree-a/src/A.sol');
    expect(combined.crossTreeChains?.[0].crossSites[0].file).toBe('tree-b/src/B.sol');
    expect(combined.scopeGlobs).toEqual(['tree-a/src/**', 'tree-b/src/**']);
  });

  it('preserves sibling provenance inside the parent and drops paths outside it', () => {
    const root = join(TMP_ROOT, 'parent-provenance');
    const a = artifact('a', {
      writes: [site('A', 'setShared', 's1'), site('A', 'setOutside', 's2')],
      reads: [],
    });
    a.repoPath = join(root, 'tree-a');
    a.writes[0].file = '../shared/Shared.sol';
    a.writes[1].file = '../../../outside/Outside.sol';

    const combined = combineArtifacts(root, [a]);

    expect(combined.writes.map((site) => site.file)).toEqual(['shared/Shared.sol']);
    expect(combined.scopeGlobs).toEqual(['tree-a/src/**']);
    expect(combined.diagnostics.some((diagnostic) => /Dropped 1/.test(diagnostic.message))).toBe(true);
  });
});

describe('loadSlotGraphMultiTree', () => {
  it('propagates the audit execution context into subtree extraction', async () => {
    const root = join(TMP_ROOT, 'context-parent');
    await write(join(root, 'tree-a/foundry.toml'));
    await write(join(root, 'tree-a/src/A.sol'), 'contract A {}');
    const fakeExtractor = join(TMP_ROOT, 'context-extractor.sh');
    await write(fakeExtractor, `#!/bin/sh
printf '{"schemaVersion":"2.0","generatedAt":"2026-01-01T00:00:00Z","repoPath":"%s","scopeGlobs":[],"slitherVersion":"fake","slots":[],"writes":[],"reads":[],"pairs":[],"diagnostics":[{"level":"info","message":"HOME=%s"}]}' "$2" "$HOME"
`);
    await chmod(fakeExtractor, 0o755);
    const executionContext = await createTargetExecutionContext();
    try {
      const outcome = await loadSlotGraphMultiTree({
        repoPath: root,
        scopeFiles: ['tree-a/src/A.sol'],
        pythonBin: fakeExtractor,
        cacheDir: join(TMP_ROOT, 'context-cache'),
        skipApiProbe: true,
        forceRefresh: true,
        executionContext,
      });
      expect(outcome.ok).toBe(true);
      if (!outcome.ok) return;
      expect(outcome.result.artifact.diagnostics.some(
        (diagnostic) => diagnostic.message === `HOME=${executionContext.homeDir}`,
      )).toBe(true);
    } finally {
      await executionContext.dispose();
    }
  });
});
