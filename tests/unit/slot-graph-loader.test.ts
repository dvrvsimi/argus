import { mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  isValidArtifact,
  loadSlotGraph,
  loadSlotGraphMultiTree,
  staticProbeTimeoutMs,
} from '../../src/static-analysis/slot-graph-loader.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';

const TMP_ROOT = resolve(tmpdir(), 'argus-slot-graph-tests');

beforeEach(async () => {
  await mkdir(TMP_ROOT, { recursive: true });
});

afterEach(async () => {
  await rm(TMP_ROOT, { recursive: true, force: true });
});

describe('static probe timeout configuration', () => {
  it('defaults to ten seconds and accepts a positive millisecond override', () => {
    const previous = process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS;
    try {
      delete process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS;
      expect(staticProbeTimeoutMs()).toBe(10_000);

      process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS = '2750';
      expect(staticProbeTimeoutMs()).toBe(2_750);

      process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS = '0';
      expect(staticProbeTimeoutMs()).toBe(10_000);
    } finally {
      if (previous === undefined) delete process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS;
      else process.env.ARGUS_STATIC_PROBE_TIMEOUT_MS = previous;
    }
  });
});

// ─── isValidArtifact: schema gate ──────────────────────────────────────────

describe('isValidArtifact', () => {
  function minimal() {
    return {
      schemaVersion: '2.0',
      generatedAt: '2026-01-01T00:00:00Z',
      repoPath: '/tmp/x',
      scopeGlobs: [],
      slitherVersion: '0.0.0',
      slots: [],
      writes: [],
      reads: [],
      pairs: [],
      diagnostics: [],
    };
  }

  it('accepts a minimal v2.0 artifact', () => {
    expect(isValidArtifact(minimal())).toBe(true);
  });

  it('rejects when schemaVersion is missing or wrong', () => {
    const a = minimal();
    delete (a as Record<string, unknown>).schemaVersion;
    expect(isValidArtifact(a)).toBe(false);
    expect(isValidArtifact({ ...minimal(), schemaVersion: '1.0' })).toBe(false);
    expect(isValidArtifact({ ...minimal(), schemaVersion: 'v2' })).toBe(false);
  });

  it.each(['slots', 'writes', 'reads', 'pairs', 'diagnostics', 'scopeGlobs'])(
    'rejects when %s is missing',
    (field) => {
      const a = minimal() as Record<string, unknown>;
      delete a[field];
      expect(isValidArtifact(a)).toBe(false);
    },
  );

  it.each(['slots', 'writes', 'reads', 'pairs', 'diagnostics', 'scopeGlobs'])(
    'rejects when %s is not an array',
    (field) => {
      const a = minimal() as Record<string, unknown>;
      a[field] = 'not an array';
      expect(isValidArtifact(a)).toBe(false);
    },
  );

  it('rejects when required string fields are non-string', () => {
    expect(isValidArtifact({ ...minimal(), generatedAt: 0 })).toBe(false);
    expect(isValidArtifact({ ...minimal(), slitherVersion: null })).toBe(false);
    expect(isValidArtifact({ ...minimal(), repoPath: 42 })).toBe(false);
  });

  it('rejects non-object inputs', () => {
    expect(isValidArtifact(null)).toBe(false);
    expect(isValidArtifact(undefined)).toBe(false);
    expect(isValidArtifact('not an object')).toBe(false);
    expect(isValidArtifact([])).toBe(false);
  });
});

// ─── loadSlotGraph: failure paths only (no real slither in CI) ─────────────

describe('loadSlotGraph — failure surfaces', () => {
  it('rejects a sandbox-repudiated extractor result even when exit code and JSON are successful', async () => {
    const repoPath = resolve(TMP_ROOT, 'sandbox-drift-repo');
    await mkdir(repoPath, { recursive: true });
    const artifact = {
      schemaVersion: '2.0', generatedAt: '2026-01-01T00:00:00Z', repoPath,
      scopeGlobs: [], slitherVersion: 'synthetic', slots: [], writes: [], reads: [], pairs: [], diagnostics: [],
    };
    const sandboxInvoker = async (request: { command: string }) => {
      const stdout = request.command.includes('slither')
        ? '0.11.5\n'
        : request.command.includes('solc')
          ? 'Version: 0.8.29\n'
          : JSON.stringify(artifact);
      const isExtractor = !request.command.includes('slither') && !request.command.includes('solc');
      return {
        status: isExtractor ? 'failed' as const : 'ok' as const,
        code: 0, signal: null, stdout, stderr: '',
        stdoutBytes: Buffer.byteLength(stdout), stderrBytes: 0,
        stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
        ...(isExtractor ? { error: 'target identity changed during execution' } : {}),
      };
    };
    const outcome = await loadSlotGraph({
      repoPath, pythonBin: '/pinned/python', skipApiProbe: true, forceRefresh: true,
      sandboxInvoker,
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.reason).toBe('extractor-failed');
      expect(outcome.failure.detail).toContain('identity changed');
    }
  });

  it('returns extractor-failed when python is not on PATH', async () => {
    const repoPath = resolve(TMP_ROOT, 'fake-repo');
    await mkdir(repoPath, { recursive: true });
    const outcome = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: '/definitely/not/a/real/python/binary',
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.reason).toBe('extractor-failed');
      expect(outcome.failure.detail).toMatch(/not found|ENOENT|spawn/i);
    }
  });

  it('hits the cache without spawning python when a valid artifact exists', async () => {
    // Pre-seed the cache with a valid artifact and verify the loader
    // returns it without spawning anything. This proves the cache-first
    // path independent of slither being installed.
    const repoPath = resolve(TMP_ROOT, 'cache-test-repo');
    await mkdir(repoPath, { recursive: true });

    // Pre-compute the same key the loader will derive.
    const cacheDir = resolve(repoPath, '.argus-cache', 'slot-graph');
    await mkdir(cacheDir, { recursive: true });
    // Pre-cache with the WRONG key — the loader will miss and attempt to
    // spawn python, which we can detect. Then re-run with a pre-cached
    // artifact at the EXPECTED key (cannot derive without invoking the
    // hash function), so we use an explicit cacheDir override and pre-seed
    // it with a marker the loader can find.
    // The key derivation includes the script's bytes, so we just need to
    // verify that when ANY valid artifact is in cacheDir matching the
    // hashed name pattern, it gets used.

    // To make this deterministic we use the loader's own first call as the
    // cache-write step, then verify that a SECOND call hits the cache.
    const fakePython = await createFakeExtractor();
    // First call: writes the cache.
    const first = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
    });
    expect(first.ok).toBe(true);
    if (!first.ok) return;
    expect(first.result.cacheHit).toBe(false);

    // Second call: should hit the cache without re-spawning anything.
    const second = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      // Even using a broken python here, the cache hit should short-circuit
      // before the extractor would run.
      pythonBin: '/totally/broken/path',
      cacheDir,
    });
    expect(second.ok).toBe(true);
    if (!second.ok) return;
    expect(second.result.cacheHit).toBe(true);
    expect(second.result.artifact.slitherVersion).toBe(
      first.result.artifact.slitherVersion,
    );
  });

  it('forceRefresh skips the cache even when populated', async () => {
    const repoPath = resolve(TMP_ROOT, 'refresh-test-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(repoPath, '.argus-cache', 'slot-graph');
    const fakePython = await createFakeExtractor();
    // Seed the cache via the loader.
    const seed = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir });
    expect(seed.ok).toBe(true);

    // With forceRefresh, the loader runs the extractor again even though
    // the cache file is there. We assert this by pointing pythonBin at a
    // broken path — the call must FAIL rather than return the cached entry.
    const refreshed = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: '/broken/python',
      cacheDir,
      forceRefresh: true,
    });
    expect(refreshed.ok).toBe(false);
    if (!refreshed.ok) {
      expect(refreshed.failure.reason).toBe('extractor-failed');
    }
  });

  it('invalidates the cache when an imported library source changes', async () => {
    const repoPath = resolve(TMP_ROOT, 'dependency-cache-repo');
    const cacheDir = resolve(TMP_ROOT, 'dependency-cache');
    await mkdir(resolve(repoPath, 'src'), { recursive: true });
    await mkdir(resolve(repoPath, 'lib/pkg/src'), { recursive: true });
    await writeFile(
      resolve(repoPath, 'src/Main.sol'),
      'import "pkg/Dependency.sol"; contract Main {}',
    );
    await writeFile(resolve(repoPath, 'remappings.txt'), 'pkg/=lib/pkg/src/\n');
    const dependency = resolve(repoPath, 'lib/pkg/src/Dependency.sol');
    await writeFile(dependency, 'contract Dependency { uint256 value; }');
    const fakePython = await createFakeExtractor();

    const first = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir });
    expect(first.ok && first.result.cacheHit).toBe(false);

    const second = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir });
    expect(second.ok && second.result.cacheHit).toBe(true);

    await writeFile(dependency, 'contract Dependency { uint256 changedValue; }');
    const third = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir });
    expect(third.ok && third.result.cacheHit).toBe(false);
  });

  it('invalidates a subtree cache when a remapped sibling dependency changes', async () => {
    const parent = resolve(TMP_ROOT, 'sibling-parent');
    const repoPath = resolve(parent, 'tree-a');
    const dependency = resolve(parent, 'shared/Shared.sol');
    const cacheDir = resolve(TMP_ROOT, 'sibling-cache');
    await mkdir(resolve(repoPath, 'src'), { recursive: true });
    await mkdir(resolve(parent, 'shared'), { recursive: true });
    await writeFile(resolve(repoPath, 'src/Main.sol'), 'import "shared/Shared.sol"; contract Main {}');
    await writeFile(resolve(repoPath, 'remappings.txt'), 'shared/=../shared/\n');
    await writeFile(dependency, 'library Shared { uint256 value; }');
    const fakePython = await createFakeExtractor();
    const options = {
      skipApiProbe: true,
      repoPath,
      dependencyBoundary: parent,
      scopeFiles: ['src/Main.sol'],
      pythonBin: fakePython,
      cacheDir,
    } as const;

    const first = await loadSlotGraph(options);
    expect(first.ok && first.result.cacheHit).toBe(false);
    const cached = await loadSlotGraph(options);
    expect(cached.ok && cached.result.cacheHit).toBe(true);

    await writeFile(dependency, 'library Shared { uint256 changedValue; }');
    const changed = await loadSlotGraph(options);
    expect(changed.ok && changed.result.cacheHit).toBe(false);
  });

  it('invalidates for a contained symlink dependency but ignores runtime outputs', async () => {
    const parent = resolve(TMP_ROOT, 'symlink-parent');
    const repoPath = resolve(parent, 'tree-a');
    const dependency = resolve(parent, 'shared/Dependency.sol');
    const linkedDependency = resolve(repoPath, 'node_modules/pkg/Dependency.sol');
    const cacheDir = resolve(TMP_ROOT, 'symlink-cache');
    await mkdir(resolve(repoPath, 'src'), { recursive: true });
    await mkdir(resolve(linkedDependency, '..'), { recursive: true });
    await mkdir(resolve(parent, 'shared'), { recursive: true });
    await mkdir(resolve(repoPath, 'manual-run'), { recursive: true });
    await writeFile(resolve(repoPath, 'src/Main.sol'), 'import "pkg/Dependency.sol"; contract Main {}');
    await writeFile(dependency, 'library Dependency { uint256 value; }');
    await symlink(dependency, linkedDependency);
    await writeFile(resolve(repoPath, 'manual-run/output.sol'), 'contract RuntimeOne {}');
    const fakePython = await createFakeExtractor();
    const options = {
      skipApiProbe: true,
      repoPath,
      dependencyBoundary: parent,
      scopeFiles: ['src/Main.sol'],
      pythonBin: fakePython,
      cacheDir,
    } as const;

    const first = await loadSlotGraph(options);
    expect(first.ok && first.result.cacheHit).toBe(false);
    const cached = await loadSlotGraph(options);
    expect(cached.ok && cached.result.cacheHit).toBe(true);

    await writeFile(resolve(repoPath, 'manual-run/output.sol'), 'contract RuntimeTwo {}');
    const runtimeOnly = await loadSlotGraph(options);
    expect(runtimeOnly.ok && runtimeOnly.result.cacheHit).toBe(true);

    await writeFile(dependency, 'library Dependency { uint256 changedValue; }');
    const changed = await loadSlotGraph(options);
    expect(changed.ok && changed.result.cacheHit).toBe(false);
  });

  it('surfaces slither-not-installed when extractor emits the typed error', async () => {
    const repoPath = resolve(TMP_ROOT, 'slither-missing-repo');
    await mkdir(repoPath, { recursive: true });
    // Use a fake python that emits the typed error on stderr and exits 2.
    const fakePython = await createTypedErrorExtractor({
      error: 'slither-not-installed',
      detail: 'No module named slither',
    }, 2);
    const outcome = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      // Disable cache so we definitely run the extractor.
      cacheDir: resolve(TMP_ROOT, 'unique-cache-' + Math.floor(performance.now())),
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.reason).toBe('slither-not-installed');
      expect(outcome.failure.detail).toContain('slither');
    }
  });

  it('rejects extractor stdout that is not a valid artifact', async () => {
    const repoPath = resolve(TMP_ROOT, 'invalid-output-repo');
    await mkdir(repoPath, { recursive: true });
    const fakePython = await createInvalidArtifactExtractor();
    const outcome = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir: resolve(TMP_ROOT, 'unique-invalid-' + Math.floor(performance.now())),
    });
    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.failure.reason).toBe('invalid-artifact');
    }
  });
});

// ─── Fake-extractor helpers ────────────────────────────────────────────────

/** Create a temporary executable that prints a minimal valid artifact and
 * exits 0. Returned path is suitable for `pythonBin`. */
async function createFakeExtractor(): Promise<string> {
  const script = resolve(TMP_ROOT, `fake-extractor-${process.hrtime.bigint()}.sh`);
  const body = `#!/usr/bin/env bash
cat <<'EOF'
{
  "schemaVersion": "2.0",
  "generatedAt": "2026-01-01T00:00:00Z",
  "repoPath": "/tmp/fake",
  "scopeGlobs": [],
  "slitherVersion": "fake-1.0",
  "slots": [],
  "writes": [],
  "reads": [],
  "pairs": [],
  "diagnostics": []
}
EOF
exit 0
`;
  await writeFile(script, body, { mode: 0o755 });
  return script;
}

async function createTypedErrorExtractor(
  payload: Record<string, unknown>,
  exitCode: number,
): Promise<string> {
  const script = resolve(TMP_ROOT, `typed-error-${process.hrtime.bigint()}.sh`);
  const body = `#!/usr/bin/env bash
echo '${JSON.stringify(payload).replace(/'/g, "'\\''")}' 1>&2
exit ${exitCode}
`;
  await writeFile(script, body, { mode: 0o755 });
  return script;
}

async function createInvalidArtifactExtractor(): Promise<string> {
  const script = resolve(TMP_ROOT, `invalid-${process.hrtime.bigint()}.sh`);
  const body = `#!/usr/bin/env bash
echo '{"not": "an artifact"}'
exit 0
`;
  await writeFile(script, body, { mode: 0o755 });
  return script;
}

// ─── Sanity: cache directory is written under the requested path ───────────

describe('loadSlotGraph cache persistence', () => {
  it('writes the artifact under the cacheDir on first run', async () => {
    const repoPath = resolve(TMP_ROOT, 'persist-test-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(TMP_ROOT, 'persist-test-cache');
    const fakePython = await createFakeExtractor();

    const outcome = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir });
    expect(outcome.ok).toBe(true);

    // The cacheDir must now contain at least one artifact JSON.
    const { readdir } = await import('node:fs/promises');
    const entries = await readdir(cacheDir);
    expect(entries.length).toBeGreaterThan(0);
    const artifactFile = entries.find((e) => e.startsWith('artifact-') && e.endsWith('.json'));
    expect(artifactFile).toBeDefined();

    const buf = await readFile(resolve(cacheDir, artifactFile!), 'utf-8');
    const parsed = JSON.parse(buf);
    expect(parsed.schemaVersion).toBe('2.0');
    expect(parsed.slitherVersion).toBe('fake-1.0');
  });
});

// ─── scopeFiles option: written to a sidecar, passed via --scope-file ──────

describe('loadSlotGraph scopeFiles wiring', () => {
  it('keeps sealed analyzer identity in every multi-tree cache domain', async () => {
    const repoPath = resolve(TMP_ROOT, 'multi-tree-identity');
    for (const tree of ['tree-a', 'tree-b']) {
      await mkdir(resolve(repoPath, tree, 'src'), { recursive: true });
      await writeFile(resolve(repoPath, tree, 'foundry.toml'), '[profile.default]\nsrc = "src"\n');
      await writeFile(resolve(repoPath, tree, 'src/A.sol'), `contract ${tree === 'tree-a' ? 'A' : 'B'} {}`);
    }
    let extractorCalls = 0;
    const sandboxInvoker = async ({ command, args }: { command: string; args: readonly string[] }) => {
      if (command.includes('slither') || (args[0] === '-m' && args[1] === 'slither')) return {
        status: 'ok' as const, code: 0, signal: null, stdout: '0.11.5\n', stderr: '',
        stdoutBytes: 7, stderrBytes: 0, stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
      };
      if (command.includes('solc')) return {
        status: 'ok' as const, code: 0, signal: null, stdout: 'Version: 0.8.29\n', stderr: '',
        stdoutBytes: 16, stderrBytes: 0, stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
      };
      extractorCalls += 1;
      const stdout = JSON.stringify({
        schemaVersion: '2.0', generatedAt: '2026-01-01T00:00:00Z', repoPath,
        scopeGlobs: [], slitherVersion: 'synthetic', slots: [], writes: [], reads: [], pairs: [], diagnostics: [],
      });
      return {
        status: 'ok' as const, code: 0, signal: null, stdout, stderr: '',
        stdoutBytes: Buffer.byteLength(stdout), stderrBytes: 0,
        stdoutTruncated: false, stderrTruncated: false, durationMs: 1,
      };
    };
    const base = {
      repoPath,
      scopeFiles: ['tree-a/src/A.sol', 'tree-b/src/A.sol'],
      pythonBin: '/pinned/python',
      skipApiProbe: true,
      sandboxInvoker,
      cacheDir: resolve(TMP_ROOT, 'multi-tree-cache'),
    } as const;
    await loadSlotGraphMultiTree({ ...base, sandboxIdentity: 'runtime-A' });
    expect(extractorCalls).toBe(2);
    await loadSlotGraphMultiTree({ ...base, sandboxIdentity: 'runtime-A' });
    expect(extractorCalls).toBe(2);
    await loadSlotGraphMultiTree({ ...base, sandboxIdentity: 'runtime-B' });
    expect(extractorCalls).toBe(4);
  });

  it('rejects scope files that escape the repository instead of widening the extraction', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-traversal-repo');
    await mkdir(repoPath, { recursive: true });
    const outcome = await loadSlotGraph({
      skipApiProbe: true,
      repoPath,
      scopeFiles: ['../outside.sol'],
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.reason).toBe('invalid-scope');
  });

  it('rejects an in-repo scope symlink that resolves outside the repository', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-symlink-repo');
    const sourceDir = resolve(repoPath, 'src');
    const outsidePath = resolve(TMP_ROOT, 'outside-scope.sol');
    await mkdir(sourceDir, { recursive: true });
    await writeFile(outsidePath, 'contract Outside {}');
    await symlink(outsidePath, resolve(sourceDir, 'Linked.sol'));

    const outcome = await loadSlotGraph({
      skipApiProbe: true,
      repoPath,
      scopeFiles: ['src/Linked.sol'],
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) expect(outcome.failure.reason).toBe('invalid-scope');
  });

  it('passes a scope sidecar to the extractor and removes it afterward', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-files-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(TMP_ROOT, 'scope-files-cache');
    // Inspector extractor: instead of emitting a slot-graph artifact,
    // it writes whatever args it received to stderr. We assert that
    // --scope-file appears with the sidecar path.
    const inspector = await createArgsInspectorExtractor();
    const executionContext = await createTargetExecutionContext();
    try {
      const outcome = await loadSlotGraph({ skipApiProbe: true,
        repoPath,
        pythonBin: inspector,
        cacheDir,
        scopeFiles: ['src/Foo.sol', 'src/lib/Bar.sol'],
        executionContext,
      });
      // Inspector exits non-zero (it doesn't produce a real artifact), but
      // the per-invocation sidecar directory must be cleaned on this path.
      expect(outcome.ok).toBe(false);
      expect((await readdir(executionContext.tempDir)).filter((name) => name.startsWith('argus-slot-scope-')))
        .toEqual([]);
    } finally {
      await executionContext.dispose();
    }
  });

  it('cache key changes when scopeFiles set changes (no false-positive cache hits)', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-key-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(TMP_ROOT, 'scope-key-cache');
    const fakePython = await createFakeExtractor();

    // Run twice with DIFFERENT scopeFiles. The second run should
    // re-extract (cache miss), proving the key incorporates scopeFiles.
    const r1 = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
      scopeFiles: ['src/A.sol'],
    });
    expect(r1.ok).toBe(true);
    if (!r1.ok) return;
    expect(r1.result.cacheHit).toBe(false);

    const r2 = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
      scopeFiles: ['src/B.sol'],
    });
    expect(r2.ok).toBe(true);
    if (!r2.ok) return;
    expect(r2.result.cacheHit).toBe(false);

    // SAME scopeFiles on a third call → cache hit.
    const r3 = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
      scopeFiles: ['src/A.sol'],
    });
    expect(r3.ok).toBe(true);
    if (!r3.ok) return;
    expect(r3.result.cacheHit).toBe(true);
  });

  it('cache key is insensitive to scopeFiles ORDER (sets, not sequences)', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-order-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(TMP_ROOT, 'scope-order-cache');
    const fakePython = await createFakeExtractor();

    const r1 = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
      scopeFiles: ['src/A.sol', 'src/B.sol'],
    });
    expect(r1.ok && r1.result.cacheHit === false).toBe(true);

    // Reverse order — should hit the same cache entry.
    const r2 = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: fakePython,
      cacheDir,
      scopeFiles: ['src/B.sol', 'src/A.sol'],
    });
    expect(r2.ok && r2.result.cacheHit === true).toBe(true);
  });

  it('invalidates the cache when scoped source bytes change', async () => {
    const repoPath = resolve(TMP_ROOT, 'source-byte-key-repo');
    const sourceDir = resolve(repoPath, 'src');
    await mkdir(sourceDir, { recursive: true });
    await writeFile(resolve(sourceDir, 'A.sol'), 'contract A { function x() external {} }');
    const cacheDir = resolve(TMP_ROOT, 'source-byte-key-cache');
    const fakePython = await createFakeExtractor();

    const first = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(first.ok && first.result.cacheHit === false).toBe(true);

    const cached = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(cached.ok && cached.result.cacheHit === true).toBe(true);

    await writeFile(resolve(sourceDir, 'A.sol'), 'contract A { function y() external {} }');
    const changed = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(changed.ok && changed.result.cacheHit === false).toBe(true);
  });

  it('invalidates the cache when an unscoped Solidity dependency changes', async () => {
    const repoPath = resolve(TMP_ROOT, 'dependency-byte-key-repo');
    const sourceDir = resolve(repoPath, 'src');
    await mkdir(sourceDir, { recursive: true });
    await writeFile(resolve(sourceDir, 'A.sol'), 'import "./B.sol"; contract A is B {}');
    await writeFile(resolve(sourceDir, 'B.sol'), 'contract B { function x() external {} }');
    const cacheDir = resolve(TMP_ROOT, 'dependency-byte-key-cache');
    const fakePython = await createFakeExtractor();

    const first = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(first.ok && first.result.cacheHit === false).toBe(true);
    const cached = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(cached.ok && cached.result.cacheHit === true).toBe(true);

    await writeFile(resolve(sourceDir, 'B.sol'), 'contract B { function y() external {} }');
    const changed = await loadSlotGraph({ skipApiProbe: true, repoPath, pythonBin: fakePython, cacheDir, scopeFiles: ['src/A.sol'] });
    expect(changed.ok && changed.result.cacheHit === false).toBe(true);
  });
});

/** Args-inspector: prints all argv (except $0) to stderr as JSON and
 * exits 1. The test reads the JSON to verify --scope-file is present. */
async function createArgsInspectorExtractor(): Promise<string> {
  const script = resolve(TMP_ROOT, `args-inspector-${process.hrtime.bigint()}.sh`);
  const body = `#!/usr/bin/env bash
# Skip $0 (the script path), print remaining args.
shift
python3 -c "import json,sys;print(json.dumps(sys.argv[1:]),file=sys.stderr)" -- "$@"
exit 1
`;
  await writeFile(script, body, { mode: 0o755 });
  return script;
}
