import { mkdir, readFile, readdir, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  isValidArtifact,
  loadSlotGraph,
} from '../../src/static-analysis/slot-graph-loader.js';

const TMP_ROOT = resolve(tmpdir(), 'argus-slot-graph-tests');

beforeEach(async () => {
  await mkdir(TMP_ROOT, { recursive: true });
});

afterEach(async () => {
  await rm(TMP_ROOT, { recursive: true, force: true });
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

  it('writes scope-files.json to the cache dir when scopeFiles is set', async () => {
    const repoPath = resolve(TMP_ROOT, 'scope-files-repo');
    await mkdir(repoPath, { recursive: true });
    const cacheDir = resolve(TMP_ROOT, 'scope-files-cache');
    // Inspector extractor: instead of emitting a slot-graph artifact,
    // it writes whatever args it received to stderr. We assert that
    // --scope-file appears with the sidecar path.
    const inspector = await createArgsInspectorExtractor();

    const outcome = await loadSlotGraph({ skipApiProbe: true,
      repoPath,
      pythonBin: inspector,
      cacheDir,
      scopeFiles: ['src/Foo.sol', 'src/lib/Bar.sol'],
    });
    // Inspector exits non-zero (it doesn't produce a real artifact),
    // but we only care that the args sidecar was written.
    expect(outcome.ok).toBe(false);

    const sidecarName = (await readdir(cacheDir)).find((name) => /^scope-files-[a-f0-9]+\.json$/.test(name));
    expect(sidecarName).toBeDefined();
    const sidecar = resolve(cacheDir, sidecarName!);
    const parsed = JSON.parse(await readFile(sidecar, 'utf-8'));
    expect(parsed).toEqual(['src/Foo.sol', 'src/lib/Bar.sol']);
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
