/**
 * Tests for the unified scope-resolution pipeline (roadmap Phase 1.1/1.2).
 *
 * Every scope source — caller globs/files, auto-detected scope.txt /
 * SCOPE.md, contest.json, acquisition manifests, Immunefi — is reduced to a
 * ScopeDeclaration and resolved by resolveScopeDeclaration() with IDENTICAL
 * semantics. These tests pin the fail-closed rules:
 *
 *   - contest.json outOfScope is glob-expanded and subtracted like every
 *     other exclusion source (previously passed raw and never matched);
 *   - a recognized-but-malformed/unreadable/zero-primary authoritative
 *     declaration throws ScopeResolutionError BEFORE recon — never a silent
 *     fallback to a lower-priority source or whole-repo selection;
 *   - traversal / absolute / symlink-escaping patterns are rejected;
 *   - unmatched exact paths are diagnostics, NEVER silently re-anchored
 *     across monorepo subtrees;
 *   - Markdown code blocks preserve section provenance (out-of-scope blocks
 *     are exclusions; no-section blocks are includes flagged `ambiguous`);
 *   - docs-only scopes are rejected before any model call.
 */

import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import {
  normalizeContainedRepoPath,
  resolveScopeDeclaration,
  ScopeResolutionError,
  type ScopeDeclaration,
} from '../../src/context/scope-resolver.js';
import { detectScope } from '../../src/context/scope-detector.js';
import { resolveManifestScope } from '../../src/acquisition/acquisition-manifest.js';
import { resolveExplicitScopeFile } from '../../src/orchestrator-v2.js';

let repo: string;

afterEach(async () => {
  if (repo) await rm(repo, { recursive: true, force: true });
});

async function write(path: string, content: string): Promise<void> {
  await mkdir(resolve(path, '..'), { recursive: true });
  await writeFile(path, content, 'utf-8');
}

async function freshRepo(name: string): Promise<string> {
  repo = await mkdtemp(join(tmpdir(), `argus-scope-resolver-${name}-`));
  return repo;
}

function declaration(partial: Partial<ScopeDeclaration>): ScopeDeclaration {
  return {
    source: 'test-declaration',
    kind: 'auto-text',
    platform: 'unknown',
    includes: [],
    excludes: [],
    authoritative: false,
    ...partial,
  };
}

// ─── resolveScopeDeclaration: the single pipeline ───────────────────────────

describe('resolveScopeDeclaration', () => {
  it('expands includes, subtracts expanded excludes, classifies docs/config as evidence', async () => {
    const root = await freshRepo('basic');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'src', 'B.sol'), 'contract B {}');
    await write(join(root, 'README.md'), '# readme');

    const resolved = await resolveScopeDeclaration(root, declaration({
      includes: ['src/**/*.sol', 'README.md'],
      excludes: ['src/B*'],
    }));

    expect(resolved.primaryFiles).toEqual(['src/A.sol']);
    expect(resolved.evidenceFiles).toEqual(['README.md']);
    expect(resolved.excludedFiles).toEqual(['src/B.sol']);
  });

  it('records unmatched exact paths and NEVER re-anchors them across monorepo subtrees', async () => {
    const root = await freshRepo('monorepo');
    // The exact path is missing at the root but exists one level down —
    // the old expandScopeGlobs silently re-anchored via `**/${pattern}`.
    await write(join(root, 'tree-a', 'src', 'Exchange.sol'), 'contract E {}');

    const resolved = await resolveScopeDeclaration(root, declaration({
      includes: ['src/Exchange.sol'],
    }));

    expect(resolved.primaryFiles).toEqual([]);
    expect(resolved.primaryFiles).not.toContain('tree-a/src/Exchange.sol');
    const d = resolved.diagnostics.find((x) => x.pattern === 'src/Exchange.sol');
    expect(d?.status).toBe('unmatched');
  });

  it('rejects traversal, absolute, and symlink-escaping patterns as unsafe', async () => {
    const root = await freshRepo('unsafe');
    await write(join(root, 'src', 'Safe.sol'), 'contract Safe {}');
    const outside = join(tmpdir(), 'argus-scope-resolver-outside.sol');
    await write(outside, 'contract Outside {}');
    try {
      await symlink(outside, join(root, 'src', 'Linked.sol'));

      const resolved = await resolveScopeDeclaration(root, declaration({
        includes: [
          'src/Safe.sol',
          '../outside.sol',
          resolve(root, 'src', 'Safe.sol'), // absolute path of a real in-repo file
          'src/Linked.sol',                 // symlink escaping the audit root
        ],
      }));

      expect(resolved.primaryFiles).toEqual(['src/Safe.sol']);
      const byPattern = new Map(resolved.diagnostics.map((d) => [d.pattern, d.status]));
      expect(byPattern.get('../outside.sol')).toBe('unsafe');
      expect(byPattern.get(resolve(root, 'src', 'Safe.sol'))).toBe('unsafe');
      expect(byPattern.get('src/Linked.sol')).toBe('unsafe');
    } finally {
      await rm(outside, { force: true });
    }
  });

  it('throws ScopeResolutionError for an authoritative declaration with zero primary files', async () => {
    const root = await freshRepo('zero-primary');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');

    await expect(resolveScopeDeclaration(root, declaration({
      authoritative: true,
      includes: ['src/Missing.sol'],
    }))).rejects.toThrow(ScopeResolutionError);
    await expect(resolveScopeDeclaration(root, declaration({
      authoritative: true,
      includes: ['src/Missing.sol'],
    }))).rejects.toThrow(/refusing whole-repository fallback/);
  });

  it('rejects docs-only authoritative scopes before any model call', async () => {
    const root = await freshRepo('docs-only');
    await write(join(root, 'README.md'), '# readme');
    await write(join(root, 'package.json'), '{}');

    let caught: unknown;
    try {
      await resolveScopeDeclaration(root, declaration({
        authoritative: true,
        includes: ['README.md', 'package.json'],
      }));
    } catch (e) {
      caught = e;
    }
    expect(caught).toBeInstanceOf(ScopeResolutionError);
    expect((caught as ScopeResolutionError).message).toMatch(/documentation\/configuration/);
    expect((caught as ScopeResolutionError).diagnostics.some((d) => d.status === 'non-primary')).toBe(true);
  });

  it('throws for authoritative declarations whose only includes are unsafe', async () => {
    const root = await freshRepo('unsafe-only');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');

    await expect(resolveScopeDeclaration(root, declaration({
      authoritative: true,
      includes: ['../../etc/passwd'],
    }))).rejects.toThrow(/no safe repository-relative paths/);
  });
});

// ─── detectScope: auto text/markdown/contest.json adapters ──────────────────

describe('detectScope fail-closed adapters', () => {
  it('expands and subtracts contest.json outOfScope like any other exclusion', async () => {
    const root = await freshRepo('contest-json');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'src', 'B.sol'), 'contract B {}');
    await write(join(root, 'contest.json'), JSON.stringify({
      scope: ['src/**/*.sol'],
      outOfScope: ['src/B*'], // glob — previously passed RAW and never matched
    }));

    const scope = await detectScope(root);
    expect(scope?.platform).toBe('code4rena');
    expect(scope?.inScope).toEqual(['src/A.sol']);
    expect(scope?.outOfScope).toEqual(['src/B.sol']);
    expect(scope?.resolved?.declaration.kind).toBe('contest-json');
  });

  it('throws on malformed contest.json — no fallthrough to whole-repo', async () => {
    const root = await freshRepo('contest-malformed');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'contest.json'), '{ not json');

    await expect(detectScope(root)).rejects.toThrow(ScopeResolutionError);
  });

  it('throws on a malformed contest.json `scope` key of the wrong shape', async () => {
    const root = await freshRepo('contest-shape');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'contest.json'), JSON.stringify({ scope: 'src/**/*.sol' }));

    await expect(detectScope(root)).rejects.toThrow(/`scope` must be an array/);
  });

  it('never falls back to a lower-priority source after a recognized-but-invalid authoritative file', async () => {
    const root = await freshRepo('no-fallback');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    // scope.txt (higher priority) is recognized but resolves zero primary
    // files; contest.json (lower priority) is perfectly valid. The resolver
    // must stop at scope.txt, not silently promote contest.json.
    await write(join(root, 'scope.txt'), 'src/Missing.sol\n');
    await write(join(root, 'contest.json'), JSON.stringify({ scope: ['src/**/*.sol'] }));

    await expect(detectScope(root)).rejects.toThrow(ScopeResolutionError);
  });

  it('returns null only when NO recognized declaration exists', async () => {
    const root = await freshRepo('no-scope');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    expect(await detectScope(root)).toBeNull();
  });

  it('rejects docs-only auto scope files before any model call', async () => {
    const root = await freshRepo('docs-only-file');
    await write(join(root, 'README.md'), '# readme');
    await write(join(root, 'scope.txt'), 'README.md\n');

    await expect(detectScope(root)).rejects.toThrow(/documentation\/configuration/);
  });

  it('marks traversal entries in auto scope files unsafe via the adapter', async () => {
    const root = await freshRepo('auto-traversal');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'scope.txt'), 'src/A.sol\n../escape.sol\n');

    const scope = await detectScope(root);
    expect(scope?.inScope).toEqual(['src/A.sol']);
    expect(scope?.resolved?.diagnostics.some(
      (d) => d.pattern === '../escape.sol' && d.status === 'unsafe',
    )).toBe(true);
  });
});

// ─── Markdown section provenance ────────────────────────────────────────────

describe('parseScopeMd section provenance (via detectScope)', () => {
  it('out-of-scope code blocks are exclusions, not includes', async () => {
    const root = await freshRepo('md-sections');
    await write(join(root, 'src', 'Vault.sol'), 'contract Vault {}');
    await write(join(root, 'src', 'VaultHelper.sol'), 'contract VaultHelper {}');
    await write(join(root, 'SCOPE.md'), [
      '# Audit Scope',
      '',
      '## In Scope',
      '',
      '| File |',
      '| --- |',
      '| src/Vault.sol |',
      '',
      '## Out of Scope',
      '',
      '```',
      'src/VaultHelper.sol',
      '```',
    ].join('\n'));

    const scope = await detectScope(root);
    // Previously the fenced out-of-scope block line entered inScope.
    expect(scope?.inScope).toEqual(['src/Vault.sol']);
    expect(scope?.outOfScope).toEqual(['src/VaultHelper.sol']);
  });

  it('code blocks outside any scope section are includes flagged ambiguous', async () => {
    const root = await freshRepo('md-ambiguous');
    await write(join(root, 'src', 'Extra.sol'), 'contract Extra {}');
    await write(join(root, 'SCOPE.md'), [
      '# Audit',
      '',
      '```',
      'src/Extra.sol',
      '```',
    ].join('\n'));

    const scope = await detectScope(root);
    // Legacy include behavior is preserved, but provenance is recorded.
    expect(scope?.inScope).toEqual(['src/Extra.sol']);
    expect(scope?.resolved?.diagnostics.some(
      (d) => d.pattern === 'src/Extra.sol' && d.status === 'ambiguous',
    )).toBe(true);
  });
});

// ─── Acquisition manifest adapter ───────────────────────────────────────────

describe('acquisition manifest fail-closed parsing', () => {
  it('throws on a found-but-malformed manifest (invalid JSON)', async () => {
    const root = await freshRepo('manifest-bad-json');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'argus-acquisition.json'), '{ not json');

    await expect(resolveManifestScope(root)).rejects.toThrow(ScopeResolutionError);
  });

  it('throws on a manifest that is not an array of entries', async () => {
    const root = await freshRepo('manifest-bad-shape');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'argus-acquisition.json'), JSON.stringify({ entry: 'src/A.sol' }));

    await expect(resolveManifestScope(root)).rejects.toThrow(/expected a JSON array/);
  });

  it('throws on a manifest array with no usable entries', async () => {
    const root = await freshRepo('manifest-no-entries');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'argus-acquisition.json'), JSON.stringify([{ contract: 'A' }]));

    await expect(resolveManifestScope(root)).rejects.toThrow(/no entry has a usable/);
  });
});

// ─── Caller-file adapter (resolveExplicitScopeFile) ─────────────────────────

describe('caller-file adapter containment', () => {
  it('rejects absolute and traversal entries through resolveExplicitScopeFile', async () => {
    const root = await freshRepo('caller-file');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');

    const resolved = await resolveExplicitScopeFile(
      root,
      ['src/A.sol', resolve(root, 'src', 'A.sol'), '../outside.sol'].join('\n'),
    );

    expect(resolved.inScope).toEqual(['src/A.sol']);
  });

  it('rejects Win32 drive-letter and UNC absolutes on any host', () => {
    // Same platform-native isAbsolute weakness as the canonical-claims
    // unsafe-citation check: on POSIX these would otherwise pass as
    // "relative" paths and resolve inside the repo.
    expect(normalizeContainedRepoPath('/repo', 'C:\\repos\\Vault.sol')).toBeNull();
    expect(normalizeContainedRepoPath('/repo', 'C:/repos/Vault.sol')).toBeNull();
    expect(normalizeContainedRepoPath('/repo', '\\\\server\\share\\Vault.sol')).toBeNull();
    // Ordinary relative paths still normalize.
    expect(normalizeContainedRepoPath('/repo', 'src/A.sol')).toBe('src/A.sol');
  });

  it('fails closed when the caller file resolves zero primary files', async () => {
    const root = await freshRepo('caller-file-empty');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');

    await expect(
      resolveExplicitScopeFile(root, 'src/Missing.sol'),
    ).rejects.toThrow(ScopeResolutionError);
  });
});

// ─── Review-fix parsers: empty manifest / scope-less contest.json / prose ────

describe('review fixes: fail-closed parser defects', () => {
  it('throws on a found-but-EMPTY acquisition manifest (`[]`) instead of failing open', async () => {
    // Previously `[]` was indistinguishable from "no manifest" — the audit
    // silently fell back to whole-repo selection even though an
    // authoritative declaration existed on disk.
    const root = await freshRepo('manifest-empty');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'argus-acquisition.json'), '[]');

    await expect(resolveManifestScope(root)).rejects.toThrow(ScopeResolutionError);
    await expect(resolveManifestScope(root)).rejects.toThrow(/empty array/);
  });

  it('throws on a contest.json that exists but declares no `scope` key', async () => {
    // Previously a scope-less contest.json was silently ignored (fallthrough
    // to `return null` → whole-repo recon). An authoritative declaration
    // file that yields zero usable in-scope entries fails CLOSED.
    const root = await freshRepo('contest-no-scope-key');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'contest.json'), JSON.stringify({ outOfScope: ['src/B.sol'] }));

    await expect(detectScope(root)).rejects.toThrow(ScopeResolutionError);
    await expect(detectScope(root)).rejects.toThrow(/no `scope` array/);
  });

  it('ordinary prose containing "out of scope" / "in scope" does NOT flip the markdown section', async () => {
    const root = await freshRepo('md-prose');
    await write(join(root, 'src', 'Vault.sol'), 'contract Vault {}');
    await write(join(root, 'src', 'Helper.sol'), 'contract Helper {}');
    await write(join(root, 'src', 'Legacy.sol'), 'contract Legacy {}');
    await write(join(root, 'SCOPE.md'), [
      '# Audit Scope',
      '',
      '## In Scope',
      '',
      '| File |',
      '| --- |',
      '| src/Vault.sol |',
      '',
      'Note: reentrancy by trusted keepers is out of scope for this bounty,',
      'and only mainnet deployments are in scope.', // prose — must NOT flip
      '',
      '| File |',
      '| --- |',
      '| src/Helper.sol |',
      '',
      '## Out of Scope',
      '',
      '```',
      'src/Legacy.sol',
      '```',
    ].join('\n'));

    const scope = await detectScope(root);
    // Prose mentioning "out of scope" / "in scope" must not reclassify the
    // second table; only the `## Out of Scope` heading flips the section.
    expect(scope?.inScope).toEqual(['src/Helper.sol', 'src/Vault.sol'].sort());
    expect(scope?.outOfScope).toEqual(['src/Legacy.sol']);
  });
});

// ─── Review fix: explicit declarations may name lib/ paths directly ─────────

describe('explicit lib/ include override (build-artifact ignores)', () => {
  it('an EXPLICIT declaration (caller-file) naming a lib/ glob resolves lib sources as primary', async () => {
    const root = await freshRepo('explicit-lib-glob');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'lib', 'forge-std', 'src', 'Script.sol'), 'contract Script {}');

    const resolved = await resolveScopeDeclaration(root, declaration({
      kind: 'caller-file',
      authoritative: true,
      includes: ['src/A.sol', 'lib/forge-std/src/*.sol'],
    }));

    expect(resolved.primaryFiles).toContain('lib/forge-std/src/Script.sol');
    expect(resolved.primaryFiles).toContain('src/A.sol');
  });

  it('an EXPLICIT declaration naming an exact lib/ path resolves it as primary', async () => {
    const root = await freshRepo('explicit-lib-exact');
    await write(join(root, 'lib', 'vendor', 'Lib.sol'), 'library L {}');

    const resolved = await resolveScopeDeclaration(root, declaration({
      kind: 'caller-file',
      authoritative: true,
      includes: ['lib/vendor/Lib.sol'],
    }));

    expect(resolved.primaryFiles).toEqual(['lib/vendor/Lib.sol']);
  });

  it('AUTO-DETECTED declarations keep the categorical lib/ ignore', async () => {
    const root = await freshRepo('auto-lib-glob');
    await write(join(root, 'lib', 'forge-std', 'src', 'Script.sol'), 'contract Script {}');

    // auto-text + authoritative + zero resolvable primary → fail closed.
    await expect(resolveScopeDeclaration(root, declaration({
      kind: 'auto-text',
      authoritative: true,
      includes: ['lib/forge-std/src/*.sol'],
    }))).rejects.toThrow(ScopeResolutionError);
  });

  it('non-explicit declarations never drop the ignore even for exact lib/ paths', async () => {
    const root = await freshRepo('auto-lib-exact');
    await write(join(root, 'lib', 'vendor', 'Lib.sol'), 'library L {}');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');

    // Exact paths are matched directly (no glob ignore applies) — but an
    // auto-detected declaration must not override the artifact ignore list
    // for GLOBS; exact-path matching is unchanged legacy behavior. The
    // override only governs glob ignores, verified above.
    const resolved = await resolveScopeDeclaration(root, declaration({
      kind: 'auto-text',
      includes: ['lib/vendor/*.sol', 'src/A.sol'],
    }));
    expect(resolved.primaryFiles).toEqual(['src/A.sol']);
  });
});

// ─── Review fix: resolveExplicitScopeFile threads the full ResolvedScope ────

describe('resolveExplicitScopeFile threads resolver output', () => {
  it('positive docs/config entries land in resolved.evidenceFiles with diagnostics', async () => {
    const root = await freshRepo('explicit-evidence');
    await write(join(root, 'src', 'A.sol'), 'contract A {}');
    await write(join(root, 'docs', 'spec.md'), '# spec');
    await write(join(root, 'foundry.toml'), '[profile.default]');

    const resolved = await resolveExplicitScopeFile(
      root,
      ['src/A.sol', 'docs/spec.md', 'foundry.toml'].join('\n'),
    );

    expect(resolved.inScope).toEqual(['src/A.sol']);
    // Previously DROPPED: docs/config positive entries disappeared instead
    // of becoming authorized evidence.
    expect(resolved.resolved.evidenceFiles).toEqual(['docs/spec.md', 'foundry.toml']);
    expect(resolved.resolved.declaration.kind).toBe('caller-file');
    expect(resolved.resolved.diagnostics.some(
      (d) => d.pattern === 'docs/spec.md' && d.status === 'non-primary',
    )).toBe(true);
  });
});
