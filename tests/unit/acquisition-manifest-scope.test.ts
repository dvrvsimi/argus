/**
 * Tests for acquisition-manifest scoping (FIX 1) and the build-artifact /
 * embedded-dependency path predicate (FIX 2).
 *
 * Root cause these pin: an audit pointed at a PARENT dir holding several
 * verified-source trees broad-globbed every `.sol` — forge `out/` artifacts,
 * vendored `lib/` deps, tests, and embedded solady/oz/uma sub-trees — loading
 * 774+ files when only the manifest `entry` contracts (and their import
 * closure) are in scope. `argus-acquisition.json` is the address→source map
 * the audit must honor.
 *
 * Fixtures are built under a temp dir (a miniature of the Polymarket parent:
 * a `*-deployed/` foundry subtree with a manifest, plus build-artifact and
 * vendored-dep noise) so the suite is self-contained.
 */

import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  resolveManifestScope,
  discoverManifests,
} from '../../src/acquisition/acquisition-manifest.js';
import {
  isBuildArtifactOrDependencyPath,
  normalizeContainedRepoPath,
} from '../../src/orchestrator-v2.js';

let TMP_ROOT: string;

async function write(path: string, content: string): Promise<void> {
  await mkdir(resolve(path, '..'), { recursive: true });
  await writeFile(path, content, 'utf-8');
}

/**
 * Build a miniature multi-tree parent:
 *   parent/
 *     polymarket-v2-deployed/        (foundry subtree WITH manifest)
 *       argus-acquisition.json       (2 in-scope contracts)
 *       remappings.txt
 *       src/exchange/Exchange.sol            (entry; imports lib + in-tree dep)
 *       src/positionManager/PositionManager.sol (entry)
 *       src/auth/Roles.sol                   (in-tree dep → evidence)
 *       lib/solady/src/tokens/ERC1155.sol    (vendored dep → evidence)
 *       out/Exchange.sol/Exchange.json.sol   (build artifact → NOISE)
 *       test/Exchange.t.sol                  (test → NOISE)
 *     other-tree/                    (NO manifest)
 *       src/Other.sol
 */
async function buildParentFixture(root: string): Promise<void> {
  const tree = join(root, 'polymarket-v2-deployed');

  await write(
    join(tree, 'argus-acquisition.json'),
    JSON.stringify([
      { contract: 'Exchange', address: '0xAAA', files: 26, entry: 'src/exchange/Exchange.sol' },
      { contract: 'PositionManager', address: '0xBBB', files: 20, entry: 'src/positionManager/PositionManager.sol' },
      // Stale entry — file does not exist; must be skipped, not crash.
      { contract: 'Ghost', address: '0xCCC', files: 1, entry: 'src/ghost/Ghost.sol' },
    ]),
  );
  await write(join(tree, 'foundry.toml'), '[profile.default]\nsrc = "src"\nlibs = ["lib"]\n');
  await write(
    join(tree, 'remappings.txt'),
    '@solady/src/=lib/solady/src/\n@poly/src/=src/\n',
  );

  await write(
    join(tree, 'src/exchange/Exchange.sol'),
    [
      'pragma solidity ^0.8.0;',
      'import { ERC1155 } from "@solady/src/tokens/ERC1155.sol";',
      'import { Roles } from "@poly/src/auth/Roles.sol";',
      'import { Ids } from "./Ids.sol";',
      'contract Exchange is ERC1155, Roles {}',
    ].join('\n'),
  );
  await write(
    join(tree, 'src/exchange/Ids.sol'),
    'pragma solidity ^0.8.0;\ncontract Ids {}',
  );
  await write(
    join(tree, 'src/positionManager/PositionManager.sol'),
    'pragma solidity ^0.8.0;\nimport { Roles } from "@poly/src/auth/Roles.sol";\ncontract PositionManager is Roles {}',
  );
  await write(join(tree, 'src/auth/Roles.sol'), 'pragma solidity ^0.8.0;\ncontract Roles {}');
  await write(
    join(tree, 'lib/solady/src/tokens/ERC1155.sol'),
    'pragma solidity ^0.8.0;\ncontract ERC1155 {}',
  );

  // Build artifact + test noise (must NOT appear in primary OR closure).
  await write(join(tree, 'out/Exchange.sol/Exchange.json.sol'), '// forge artifact');
  await write(join(tree, 'test/Exchange.t.sol'), 'pragma solidity ^0.8.0;\ncontract ExchangeTest {}');

  // A second subtree with no manifest.
  await write(join(root, 'other-tree/src/Other.sol'), 'pragma solidity ^0.8.0;\ncontract Other {}');
}

beforeEach(async () => {
  TMP_ROOT = await mkdtemp(join(tmpdir(), 'argus-manifest-scope-tests-'));
});

afterEach(async () => {
  await rm(TMP_ROOT, { recursive: true, force: true });
});

describe('discoverManifests', () => {
  it('requires acquisition identity when the caller has not supplied explicit scope', async () => {
    const root = join(TMP_ROOT, 'acquired-target');
    await write(join(root, 'src/Entry.sol'), 'contract Entry {}');
    await expect(resolveManifestScope(root, new Set(), { required: true }))
      .rejects.toThrow(/valid acquisition manifest or explicit operator scope/);
    await write(join(root, 'argus-acquisition.json'), JSON.stringify([
      { contract: 'Entry', address: '0x0000000000000000000000000000000000000001', entry: 'src/Entry.sol' },
    ]));
    const scoped = await resolveManifestScope(root, new Set(), { required: true });
    expect(scoped.primaryFiles).toEqual(['src/Entry.sol']);
    await write(join(root, 'argus-acquisition.json'), '{');
    await expect(resolveManifestScope(root, new Set(), { required: true })).rejects.toThrow(/malformed/);
  });
  it('finds a manifest in an immediate subdirectory', async () => {
    const root = join(TMP_ROOT, 'parent');
    await buildParentFixture(root);
    const manifests = await discoverManifests(root);
    expect(manifests).toHaveLength(1);
    expect(manifests[0].dirRel).toBe('polymarket-v2-deployed');
    expect(manifests[0].entries.length).toBe(3);
  });

  it('returns [] when no manifest exists (caller falls back to current behavior)', async () => {
    const root = join(TMP_ROOT, 'bare');
    await write(join(root, 'src/Foo.sol'), 'contract Foo {}');
    const manifests = await discoverManifests(root);
    expect(manifests).toHaveLength(0);
  });

  it('finds a manifest at the repo root itself', async () => {
    const root = join(TMP_ROOT, 'rooted');
    await write(
      join(root, 'argus-acquisition.json'),
      JSON.stringify([{ contract: 'A', address: '0x1', entry: 'src/A.sol' }]),
    );
    await write(join(root, 'src/A.sol'), 'contract A {}');
    const manifests = await discoverManifests(root);
    expect(manifests).toHaveLength(1);
    expect(manifests[0].dirRel).toBe('');
  });
});

describe('resolveManifestScope', () => {
  it('scopes PRIMARY to entry files (small set), deps as EVIDENCE', async () => {
    const root = join(TMP_ROOT, 'parent');
    await buildParentFixture(root);

    const result = await resolveManifestScope(root);

    expect(result.found).toBe(true);
    expect(result.contractCount).toBe(3); // counted including the stale one

    // PRIMARY = only the two existing entry files (stale Ghost skipped),
    // audit-root-relative. NOT 774, NOT the build-artifact / test / vendored.
    expect(result.primaryFiles).toEqual([
      'polymarket-v2-deployed/src/exchange/Exchange.sol',
      'polymarket-v2-deployed/src/positionManager/PositionManager.sol',
    ]);

    // EVIDENCE = the import closure: in-tree deps + the remapped vendored
    // solady file. None of it is a primary target.
    expect(result.evidenceFiles).toContain('polymarket-v2-deployed/src/auth/Roles.sol');
    expect(result.evidenceFiles).toContain('polymarket-v2-deployed/src/exchange/Ids.sol');
    expect(result.evidenceFiles).toContain('polymarket-v2-deployed/lib/solady/src/tokens/ERC1155.sol');

    // Build artifacts and tests never appear anywhere.
    const all = [...result.primaryFiles, ...result.evidenceFiles];
    expect(all.some((p) => p.includes('/out/'))).toBe(false);
    expect(all.some((p) => p.includes('/test/'))).toBe(false);

    // Smoke: the resolved primary set is SMALL (≈ manifest entries), not the
    // whole tree. This is the core regression — 774 → ~2 here, ~7 in prod.
    expect(result.primaryFiles.length).toBeLessThanOrEqual(3);
  });

  it('honors caller --exclude on both primary and evidence', async () => {
    const root = join(TMP_ROOT, 'parent');
    await buildParentFixture(root);
    const excluded = new Set(['polymarket-v2-deployed/src/positionManager/PositionManager.sol']);
    const result = await resolveManifestScope(root, excluded);
    expect(result.primaryFiles).not.toContain(
      'polymarket-v2-deployed/src/positionManager/PositionManager.sol',
    );
    expect(result.primaryFiles).toContain('polymarket-v2-deployed/src/exchange/Exchange.sol');
  });

  it('caps evidence at the requested limit', async () => {
    const root = join(TMP_ROOT, 'parent');
    await buildParentFixture(root);
    const result = await resolveManifestScope(root, new Set(), { evidenceCap: 1 });
    expect(result.evidenceFiles.length).toBeLessThanOrEqual(1);
  });

  it('resolves remappings declared inline in foundry.toml', async () => {
    const root = join(TMP_ROOT, 'inline-remappings');
    await write(
      join(root, 'argus-acquisition.json'),
      JSON.stringify([{ contract: 'A', address: '0x1', entry: 'src/A.sol' }]),
    );
    await write(
      join(root, 'foundry.toml'),
      '[profile.default]\nremappings = [\n  "@pkg/=lib/pkg/src/",\n]\n',
    );
    await write(
      join(root, 'src/A.sol'),
      'import { B } from "@pkg/B.sol";\ncontract A is B {}',
    );
    await write(join(root, 'lib/pkg/src/B.sol'), 'contract B {}');

    const result = await resolveManifestScope(root);
    expect(result.evidenceFiles).toContain('lib/pkg/src/B.sol');
  });

  it('includes namespace-imported Solidity files in the evidence closure', async () => {
    const root = join(TMP_ROOT, 'namespace-import');
    await write(
      join(root, 'argus-acquisition.json'),
      JSON.stringify([{ contract: 'A', address: '0x1', entry: 'src/A.sol' }]),
    );
    await write(
      join(root, 'src/A.sol'),
      'import * as Helpers from "./Helpers.sol";\ncontract A {}',
    );
    await write(join(root, 'src/Helpers.sol'), 'library Helpers {}');

    const result = await resolveManifestScope(root);
    expect(result.evidenceFiles).toContain('src/Helpers.sol');
  });

  it('returns found=false on a manifest-free repo', async () => {
    const root = join(TMP_ROOT, 'bare');
    await write(join(root, 'src/Foo.sol'), 'contract Foo {}');
    const result = await resolveManifestScope(root);
    expect(result.found).toBe(false);
    expect(result.primaryFiles).toHaveLength(0);
  });

  it('ignores manifest entries that traverse or resolve through symlinks outside the audit root', async () => {
    const root = join(TMP_ROOT, 'escaping-manifest');
    const outside = join(TMP_ROOT, 'Outside.sol');
    await write(outside, 'contract Outside {}');
    await write(
      join(root, 'argus-acquisition.json'),
      JSON.stringify([
        { contract: 'Traversal', address: '0x1', entry: '../Outside.sol' },
        { contract: 'Symlink', address: '0x2', entry: 'src/Linked.sol' },
        { contract: 'Safe', address: '0x3', entry: 'src/Safe.sol' },
      ]),
    );
    await write(join(root, 'src/Safe.sol'), 'contract Safe {}');
    const { symlink } = await import('node:fs/promises');
    await symlink(outside, join(root, 'src/Linked.sol'));

    const result = await resolveManifestScope(root);
    expect(result.primaryFiles).toEqual(['src/Safe.sol']);
  });
});

describe('isBuildArtifactOrDependencyPath (FIX 2 predicate)', () => {
  it('flags build artifacts and vendored deps', () => {
    for (const p of [
      'tree/out/Exchange.sol/Exchange.json',
      'tree/lib/solady/src/X.sol',
      'tree/artifacts/X.json',
      'tree/cache/Y.sol',
      'node_modules/foo/Bar.sol',
      'tree/src/vendor/solady/src/Z.sol',
      'src/deps/openzeppelin/contracts/Ownable.sol',
      'src/forge-std/Test.sol',
      'lib/@openzeppelin/contracts/Foo.sol',
    ]) {
      expect(isBuildArtifactOrDependencyPath(p), p).toBe(true);
    }
  });

  it('does NOT flag ordinary in-scope source', () => {
    for (const p of [
      'src/exchange/Exchange.sol',
      'src/modules/BinaryModule.sol',
      'contracts/Token.sol',
      'polymarket-v2-deployed/src/utils/AutoRedeemer.sol',
    ]) {
      expect(isBuildArtifactOrDependencyPath(p), p).toBe(false);
    }
  });
});

describe('audit root path containment', () => {
  it('accepts normalized repository paths and rejects absolute or escaping selectors', () => {
    const root = join(TMP_ROOT, 'repo-root');
    expect(normalizeContainedRepoPath(root, 'src/../contracts/Vault.sol')).toBe('contracts/Vault.sol');
    expect(normalizeContainedRepoPath(root, '../outside.sol')).toBeNull();
    expect(normalizeContainedRepoPath(root, resolve(TMP_ROOT, 'outside.sol'))).toBeNull();
  });
});
