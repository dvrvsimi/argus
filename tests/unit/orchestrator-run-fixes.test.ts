/**
 * Regression tests for the three orchestrator bugs that wrecked the
 * Polymarket audit run:
 *
 *   BUG-1: Recon narrowed 522 → 24 implementation files but the narrowing
 *          was DISCARDED — recon's selection was purely additive, so every
 *          hunter saw the whole 522-file repo (context-bloat → max_turns).
 *          Fixed by `decideReconNarrow` + the no-explicit-scope narrowing
 *          step in audit().
 *
 *   BUG-2: a caller --include glob anchored at the parent (src/...sol)
 *          matched 0 files (src/ lived one level down) and the run SILENTLY
 *          fell back to auditing all 522 files.
 *          Fixed by depth-anchored retry + hard-fail on a 0-match caller
 *          scope. (Exercised here at the resolveHostSolc / decision layer;
 *          the hard-fail path is covered structurally.)
 *
 *   BUG-3: The slither api-probe died because the host's active solc-select
 *          global was 0.5.10 (Intel-only on macOS arm64, "install Rosetta"),
 *          so crytic-compile crashed before any version switch. Fixed by
 *          resolveHostSolcVersion(), which pins SOLC_VERSION to a
 *          host-runnable installed solc for both the probe and extractor.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { glob } from 'glob';
import { afterEach, describe, expect, it } from 'vitest';

import {
  decideReconNarrow,
  decideReconNarrowUnderScope,
  resolveExplicitScopeFile,
} from '../../src/orchestrator-v2.js';
import {
  resolveHostSolcVersion,
  __resetHostSolcVersionCacheForTests,
} from '../../src/static-analysis/slot-graph-loader.js';

// ─── BUG-1: recon narrowing decision ────────────────────────────────────────

describe('decideReconNarrow (BUG-1: recon selection must constrain the hunt set)', () => {
  it('narrows when recon picks a meaningful, shrinking subset', () => {
    // The Polymarket shape: 522 loaded, recon kept 24 valid impl files.
    const d = decideReconNarrow({ loadedCount: 522, reconValidCount: 24 });
    expect(d.narrow).toBe(true);
    expect(d.keptCount).toBe(24);
  });

  it('does NOT narrow when recon picked too few files (degenerate / hallucinated)', () => {
    // Below the default min-picks (3) — keep the full set rather than
    // gut the audit on a bad recon.
    expect(decideReconNarrow({ loadedCount: 522, reconValidCount: 2 }).narrow).toBe(false);
  });

  it('does NOT narrow when the result would dip below the floor ratio', () => {
    // 2% floor of 1000 = 20. 5 survivors is above min-picks but below the
    // floor → suspiciously aggressive, keep everything.
    const d = decideReconNarrow({ loadedCount: 1000, reconValidCount: 5 });
    expect(d.floor).toBe(20);
    expect(d.narrow).toBe(false);
  });

  it('does NOT narrow when recon selected everything (no shrink)', () => {
    expect(decideReconNarrow({ loadedCount: 30, reconValidCount: 30 }).narrow).toBe(false);
    // recon naming MORE than loaded still cannot shrink.
    expect(decideReconNarrow({ loadedCount: 30, reconValidCount: 40 }).narrow).toBe(false);
  });

  it('honors a custom floor ratio and min-picks', () => {
    // Tighter floor (1%) lets a smaller subset through.
    const d = decideReconNarrow({
      loadedCount: 1000,
      reconValidCount: 10,
      floorRatio: 0.01,
      narrowMin: 3,
    });
    expect(d.floor).toBe(10);
    expect(d.narrow).toBe(true);
  });
});

// ─── FIX 3: recon narrowing UNDER explicit scope ────────────────────────────
//
// The operator-facing case: recon found the right 68 files inside a curated
// scope of 774. Previously the explicit-scope path discarded recon entirely.
// Now it narrows the primary hunt set to the in-scope intersection — but only
// when that intersection is a STRICT SUBSET of the scope, with the same
// guardrails as the no-scope path.

describe('decideReconNarrowUnderScope (FIX 3: explicit scope respects recon)', () => {
  it('narrows when recon is a meaningful strict subset of the scope', () => {
    // The exact run shape: 774 scoped, recon validated 68 inside scope.
    const d = decideReconNarrowUnderScope({ scopeCount: 774, reconInScopeCount: 68 });
    expect(d.narrow).toBe(true);
    expect(d.keptCount).toBe(68);
  });

  it('does NOT narrow when recon matches the ENTIRE scope (not a strict subset)', () => {
    // recon kept every scoped file → nothing to narrow, keep the scope as-is.
    expect(
      decideReconNarrowUnderScope({ scopeCount: 30, reconInScopeCount: 30 }).narrow,
    ).toBe(false);
  });

  it('does NOT narrow when recon matched nothing in scope (would empty the audit)', () => {
    expect(
      decideReconNarrowUnderScope({ scopeCount: 100, reconInScopeCount: 0 }).narrow,
    ).toBe(false);
  });

  it('does NOT narrow on a degenerate (too-few) recon intersection', () => {
    // 2 picks is below the default min (3) — keep the full scope.
    expect(
      decideReconNarrowUnderScope({ scopeCount: 500, reconInScopeCount: 2 }).narrow,
    ).toBe(false);
  });

  it('respects the floor ratio (suspiciously aggressive narrowing is rejected)', () => {
    // 2% floor of 1000 = 20; 5 in-scope picks is below it → keep everything.
    const d = decideReconNarrowUnderScope({ scopeCount: 1000, reconInScopeCount: 5 });
    expect(d.floor).toBe(20);
    expect(d.narrow).toBe(false);
  });
});

// ─── BUG-2: caller glob anchor mismatch ─────────────────────────────────────
//
// The orchestrator's recovery transform (in audit(): caller-scope branch)
// reattempts a 0-match unanchored glob with a `**/` prefix. We reproduce the
// exact anchor mismatch on disk and assert: (a) the literal glob misses, and
// (b) the depth-anchored retry recovers — the behavior the fix relies on.

const REANCHOR = (p: string) =>
  !p.startsWith('**/') && !p.startsWith('/') ? `**/${p}` : p;

describe('caller glob anchor recovery (BUG-2)', () => {
  let repo: string;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
  });

  it('depth-anchors a 0-match caller glob when sources live one level down', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-glob-'));
    // Mirror the Polymarket layout: src/ is NOT at the repo root, it lives
    // inside each cloned subtree.
    await mkdir(join(repo, 'ctf-exchange', 'src'), { recursive: true });
    await writeFile(join(repo, 'ctf-exchange', 'src', 'Exchange.sol'), 'contract E {}');
    await mkdir(join(repo, 'neg-risk', 'src'), { recursive: true });
    await writeFile(join(repo, 'neg-risk', 'src', 'Adapter.sol'), 'contract A {}');

    const literal = await glob(['src/**/*.sol'], { cwd: repo, nodir: true, posix: true });
    expect(literal).toHaveLength(0); // the bug: anchored at parent → 0 matches

    const retry = await glob(['src/**/*.sol'].map(REANCHOR), {
      cwd: repo,
      nodir: true,
      posix: true,
    });
    expect(retry.length).toBe(2); // recovery: depth-anchored finds both
    expect(retry.some((p) => p.endsWith('Exchange.sol'))).toBe(true);
  });

  it('leaves already depth-anchored / absolute patterns untouched', () => {
    expect(REANCHOR('**/*.sol')).toBe('**/*.sol');
    expect(REANCHOR('/abs/path.sol')).toBe('/abs/path.sol');
    expect(REANCHOR('src/**/*.sol')).toBe('**/src/**/*.sol');
  });
});

// ─── BUG-3: host-compatible solc resolution ─────────────────────────────────

describe('explicit scope-file enforcement', () => {
  let repo: string;

  afterEach(async () => {
    if (repo) await rm(repo, { recursive: true, force: true });
  });

  it('expands positive globs and removes files matched by negated globs', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-file-'));
    await mkdir(join(repo, 'src', 'internal'), { recursive: true });
    await writeFile(join(repo, 'src', 'Included.sol'), 'contract Included {}');
    await writeFile(join(repo, 'src', 'Excluded.sol'), 'contract Excluded {}');
    await writeFile(join(repo, 'src', 'internal', 'Helper.sol'), 'contract Helper {}');

    const resolved = await resolveExplicitScopeFile(
      repo,
      ['src/**/*.sol', '!src/Excluded.sol', '!src/internal/**'].join('\n'),
    );

    expect(resolved.inScope).toEqual(['src/Included.sol']);
    expect(resolved.outOfScope).toEqual([
      'src/Excluded.sol',
      'src/internal/Helper.sol',
    ]);
  });

  it('merges caller exclusions before selecting primary files', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-file-caller-exclude-'));
    await mkdir(join(repo, 'src'), { recursive: true });
    await writeFile(join(repo, 'src', 'A.sol'), 'contract A {}');
    await writeFile(join(repo, 'src', 'B.sol'), 'contract B {}');

    const resolved = await resolveExplicitScopeFile(repo, 'src/**/*.sol', ['src/B.sol']);

    expect(resolved.inScope).toEqual(['src/A.sol']);
    expect(resolved.outOfScope).toEqual(['src/B.sol']);
  });

  it('fails closed for empty, exclusion-only, and fully-negated scopes', async () => {
    repo = await mkdtemp(join(tmpdir(), 'argus-scope-file-empty-'));
    await mkdir(join(repo, 'src'), { recursive: true });
    await writeFile(join(repo, 'src', 'Only.sol'), 'contract Only {}');

    await expect(
      resolveExplicitScopeFile(repo, '# no positive scope entries'),
    ).rejects.toThrow(/resolved zero primary files; refusing whole-repository fallback/);
    await expect(
      resolveExplicitScopeFile(repo, '!src/**/*.sol'),
    ).rejects.toThrow(/resolved zero primary files; refusing whole-repository fallback/);
    await expect(
      resolveExplicitScopeFile(repo, ['src/**/*.sol', '!src/**/*.sol'].join('\n')),
    ).rejects.toThrow(/resolved zero primary files; refusing whole-repository fallback/);
    await expect(
      resolveExplicitScopeFile(repo, 'missing/**/*.sol'),
    ).rejects.toThrow(/resolved zero primary files; refusing whole-repository fallback/);
  });
});

describe('resolveHostSolcVersion (BUG-3: don\'t crash on an Intel-only solc-select global)', () => {
  const savedSolc = process.env.SOLC_VERSION;
  const savedArgus = process.env.ARGUS_SLOT_GRAPH_SOLC;

  afterEach(() => {
    if (savedSolc === undefined) delete process.env.SOLC_VERSION;
    else process.env.SOLC_VERSION = savedSolc;
    if (savedArgus === undefined) delete process.env.ARGUS_SLOT_GRAPH_SOLC;
    else process.env.ARGUS_SLOT_GRAPH_SOLC = savedArgus;
    __resetHostSolcVersionCacheForTests();
  });

  it('honors an explicit ARGUS_SLOT_GRAPH_SOLC override', async () => {
    delete process.env.SOLC_VERSION;
    process.env.ARGUS_SLOT_GRAPH_SOLC = '0.8.99';
    __resetHostSolcVersionCacheForTests();
    expect(await resolveHostSolcVersion()).toBe('0.8.99');
  });

  it('honors an explicit SOLC_VERSION override', async () => {
    delete process.env.ARGUS_SLOT_GRAPH_SOLC;
    process.env.SOLC_VERSION = '0.8.77';
    __resetHostSolcVersionCacheForTests();
    expect(await resolveHostSolcVersion()).toBe('0.8.77');
  });

  it('resolves a host-runnable version when solc-select is installed (>= 0.8.5 on macOS arm64)', async () => {
    delete process.env.SOLC_VERSION;
    delete process.env.ARGUS_SLOT_GRAPH_SOLC;
    __resetHostSolcVersionCacheForTests();
    const v = await resolveHostSolcVersion();
    // Either solc-select isn't installed (''), or we got a concrete version.
    if (v !== '') {
      const m = v.match(/^(\d+)\.(\d+)\.(\d+)/);
      expect(m).not.toBeNull();
      if (process.platform === 'darwin' && process.arch === 'arm64' && m) {
        const [maj, min, patch] = [Number(m[1]), Number(m[2]), Number(m[3])];
        const runnable =
          maj > 0 || min > 8 || (min === 8 && patch >= 5);
        // Critically: must NEVER hand back an Intel-only (<0.8.5) solc on
        // Apple Silicon — that is the exact crash this fix prevents.
        expect(runnable).toBe(true);
      }
    }
  });

  it('caches within a process (cheap repeat calls)', async () => {
    process.env.ARGUS_SLOT_GRAPH_SOLC = '0.8.42';
    __resetHostSolcVersionCacheForTests();
    const a = await resolveHostSolcVersion();
    // Change the env AFTER first resolve — cache should still return the
    // first value until explicitly reset.
    process.env.ARGUS_SLOT_GRAPH_SOLC = '0.8.43';
    const b = await resolveHostSolcVersion();
    expect(a).toBe('0.8.42');
    expect(b).toBe('0.8.42');
  });
});
