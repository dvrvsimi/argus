import { createHash } from 'node:crypto';
import { link, mkdir, mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';

import { assertCompleteSourceInventory, EXECUTION_SOURCE_EXCLUSIONS } from '../../src/inspection/source-inventory.js';
import { verifyPinnedRoot } from '../../src/research/watchman-identity.js';
import { RootIdentitySchema } from '../../src/research/watchman-schema.js';

// These fresh roots contain synthetic fixtures only and are disposable.
const disposableRoots: string[] = [];
afterEach(async () => {
  await Promise.all(disposableRoots.splice(0).map((root) => rm(root, { recursive: true, force: true })));
});

async function fixture() {
  const parent = await realpath(await mkdtemp(join(tmpdir(), 'argus-source-inventory-')));
  disposableRoots.push(parent);
  const root = join(parent, 'source');
  await mkdir(join(root, 'src'), { recursive: true });
  const content = 'synthetic source';
  await writeFile(join(root, 'src/input.txt'), content);
  const identity = {
    root,
    files: [{ path: 'src/input.txt', bytes: Buffer.byteLength(content), sha256: createHash('sha256').update(content).digest('hex') }],
    expectedSha256: createHash('sha256').update('src/input.txt\0').update(content).update('\0').digest('hex'),
  };
  return { root, parent, identity };
}

describe('complete source inventory', () => {
  it('pins explicitly declared empty directories into the root identity', async () => {
    const { root, identity } = await fixture();
    await mkdir(join(root, 'empty/nested'), { recursive: true });
    const directories = ['empty/nested'];
    const declared = RootIdentitySchema.parse({ ...identity, directories });
    await expect(verifyPinnedRoot(declared)).rejects.toThrow('identity-aggregate-drift');
    const expectedSha256 = createHash('sha256').update('src/input.txt\0synthetic source\0')
      .update('directories\0').update(JSON.stringify(directories)).update('\0').digest('hex');
    expect((await verifyPinnedRoot({ ...declared, expectedSha256 })).sha256).toBe(expectedSha256);
    await mkdir(join(root, 'empty/unlisted'));
    await expect(verifyPinnedRoot({ ...declared, expectedSha256 })).rejects.toThrow('source-inventory-unexpected-directory');
  });

  it.each(['missing', 'file', 'symlink'] as const)('rejects a declared directory changed to %s', async (change) => {
    const { root, parent } = await fixture();
    const path = join(root, 'empty');
    await mkdir(path);
    const verify = () => assertCompleteSourceInventory(root, ['src/input.txt'], { directories: ['empty'] });
    await expect(verify()).resolves.toBeUndefined();
    await rm(path, { recursive: true });
    if (change === 'file') await writeFile(path, 'synthetic replacement');
    if (change === 'symlink') await symlink(parent, path);
    await expect(verify()).rejects.toThrow(change === 'missing' ? 'source-inventory-missing-directory'
      : change === 'file' ? 'source-inventory-directory-type-changed' : 'source-inventory-symlink');
  });

  it('rejects conflicting directory pins and unlisted files inside pinned directories', async () => {
    const { root } = await fixture();
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], { directories: ['src/input.txt'] }))
      .rejects.toThrow('source-inventory-file-directory-conflict');
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], { directories: ['src', 'src'] }))
      .rejects.toThrow('source-inventory-duplicate-directory');
    await mkdir(join(root, 'empty'));
    await writeFile(join(root, 'empty/unlisted.txt'), 'synthetic addition');
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], { directories: ['empty'] }))
      .rejects.toThrow('source-inventory-unexpected-file');
  });

  it('accepts exactly declared nested files and deduplicates a shared config path', async () => {
    const { root, identity } = await fixture();
    await expect(assertCompleteSourceInventory(root, ['src/input.txt', 'src/input.txt'])).resolves.toBeUndefined();
    expect((await verifyPinnedRoot(identity)).sha256).toBe(identity.expectedSha256);
  });

  it.each(['src/new.txt', 'new-root.txt'])('rejects unlisted file %s before and after identity verification', async (path) => {
    const { root, identity } = await fixture();
    await verifyPinnedRoot(identity);
    await writeFile(join(root, path), 'new synthetic source');
    await expect(verifyPinnedRoot(identity)).rejects.toThrow('source-inventory-unexpected-file');
  });

  it('rejects unlisted directory additions, including empty directories', async () => {
    const { root, identity } = await fixture();
    await mkdir(join(root, 'new-directory'));
    await expect(verifyPinnedRoot(identity)).rejects.toThrow('source-inventory-unexpected-directory');
  });

  it.each(['outside', 'inside'])('rejects %s hardlink aliases on pinned files', async (location) => {
    const { root, parent, identity } = await fixture();
    await link(join(root, 'src/input.txt'), join(location === 'outside' ? parent : root, 'alias.txt'));
    await expect(verifyPinnedRoot(identity)).rejects.toThrow(/source-inventory-(hardlink|unexpected-file)/u);
  });

  it.each(['file', 'directory'])('rejects %s symlink aliases without traversing them', async (kind) => {
    const { root, parent, identity } = await fixture();
    const destination = kind === 'file' ? join(root, 'src/input.txt') : parent;
    await symlink(destination, join(root, 'alias'));
    await expect(verifyPinnedRoot(identity)).rejects.toThrow('source-inventory-symlink');
  });

  it('rejects missing files and noncanonical declared paths', async () => {
    const { root, identity } = await fixture();
    await expect(assertCompleteSourceInventory(root, ['src/input.txt', 'src/missing.txt'])).rejects.toThrow('source-inventory-missing-file');
    await expect(verifyPinnedRoot({ ...identity, files: [{ ...identity.files[0]!, path: 'src/./input.txt' }] })).rejects.toThrow('source-inventory-path-invalid');
  });

  it('requires explicit metadata exclusion and never follows an excluded alias', async () => {
    const { root, parent, identity } = await fixture();
    await mkdir(join(root, '.git'));
    await writeFile(join(root, '.git/HEAD'), 'synthetic metadata');
    await expect(verifyPinnedRoot(identity)).rejects.toThrow('source-inventory-unexpected-directory');
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], {
      excludedPaths: EXECUTION_SOURCE_EXCLUSIONS,
    })).resolves.toBeUndefined();
    await rm(join(root, '.git'), { recursive: true });
    await symlink(parent, join(root, '.git'));
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], {
      excludedPaths: EXECUTION_SOURCE_EXCLUSIONS,
    })).rejects.toThrow('source-inventory-symlink');
  });

  it('bounds namespace discovery independently of file content', async () => {
    const { root } = await fixture();
    await expect(assertCompleteSourceInventory(root, ['src/input.txt'], { maxEntries: 1 })).rejects.toThrow('source-inventory-entry-limit');
  });
});
