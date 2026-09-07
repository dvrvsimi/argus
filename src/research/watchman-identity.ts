import { createHash } from 'node:crypto';
import { lstat, readFile, readdir, realpath, stat } from 'node:fs/promises';
import { basename, join, relative, resolve, sep } from 'node:path';

import type { RootIdentity } from './watchman-schema.js';
import { assertCompleteSourceInventory } from '../inspection/source-inventory.js';

const MAX_IDENTITY_BYTES = 1024 * 1024 * 1024;

function containedBy(path: string, root: string): boolean {
  return path === root || path.startsWith(`${root}${sep}`);
}

export async function sha256File(path: string): Promise<{ sha256: string; bytes: number }> {
  const content = await readFile(path);
  return { sha256: createHash('sha256').update(content).digest('hex'), bytes: content.byteLength };
}

export async function verifyPinnedRoot(identity: RootIdentity): Promise<{
  root: string;
  sha256: string;
  files: number;
  bytes: number;
  dev: number;
  ino: number;
}> {
  const requestedRoot = resolve(identity.root);
  const root = await realpath(requestedRoot);
  if (requestedRoot !== root) throw new Error('identity-root-alias');
  const rootInfo = await stat(root);
  if (!rootInfo.isDirectory()) throw new Error('identity-root-not-directory');

  const paths = identity.files.map((entry) => entry.path);
  if (new Set(paths).size !== paths.length) throw new Error('identity-duplicate-path');
  await assertCompleteSourceInventory(root, paths, { directories: identity.directories });
  const aggregate = createHash('sha256');
  let bytes = 0;
  for (const entry of [...identity.files].sort((a, b) => a.path.localeCompare(b.path))) {
    const requestedPath = resolve(root, entry.path);
    if (!containedBy(requestedPath, root)) throw new Error('identity-path-escape');
    const path = await realpath(requestedPath);
    if (path !== requestedPath || !containedBy(path, root)) throw new Error('identity-path-alias');
    const info = await lstat(path);
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1) throw new Error('identity-entry-not-regular');
    if (info.size !== entry.bytes) throw new Error('identity-byte-drift');
    bytes += info.size;
    if (bytes > MAX_IDENTITY_BYTES) throw new Error('identity-aggregate-too-large');
    const content = await readFile(path);
    const observed = createHash('sha256').update(content).digest('hex');
    if (observed !== entry.sha256) throw new Error('identity-file-drift');
    aggregate.update(entry.path).update('\0').update(content).update('\0');
  }
  if ((identity.directories?.length ?? 0) > 0) {
    aggregate.update('directories\0').update(JSON.stringify([...identity.directories!].sort())).update('\0');
  }
  const sha256 = aggregate.digest('hex');
  if (sha256 !== identity.expectedSha256) throw new Error('identity-aggregate-drift');
  return { root, sha256, files: identity.files.length, bytes, dev: rootInfo.dev, ino: rootInfo.ino };
}

export async function canonicalDirectoryIdentity(path: string): Promise<{ path: string; dev: number; ino: number }> {
  const requested = resolve(path);
  const canonical = await realpath(requested);
  if (requested !== canonical) throw new Error('directory-alias');
  const info = await stat(canonical);
  if (!info.isDirectory()) throw new Error('directory-not-directory');
  return { path: canonical, dev: info.dev, ino: info.ino };
}

export function sameDirectory(
  left: { path: string; dev: number; ino: number },
  right: { path: string; dev: number; ino: number },
): boolean {
  return left.path === right.path || (left.dev === right.dev && left.ino === right.ino);
}

export function directoriesOverlap(left: string, right: string): boolean {
  return containedBy(left, right) || containedBy(right, left);
}

/** Worker bootstrap/cache writes must never consume inner sandbox freshness. */
export async function verifyWatchmanWorkerRoots(executionRoot: string): Promise<string> {
  const roots = await Promise.all(['worker-tmp', 'control', 'build', 'scratch', 'evidence']
    .map((name) => canonicalDirectoryIdentity(join(executionRoot, name))));
  for (let index = 0; index < roots.length; index++) {
    for (const other of roots.slice(index + 1)) {
      if (sameDirectory(roots[index]!, other) || directoriesOverlap(roots[index]!.path, other.path)) {
        throw new Error('worker-inner-root-overlap');
      }
    }
  }
  return roots[0]!.path;
}

export async function hashPinnedRuntimePaths(paths: readonly string[]): Promise<string> {
  const aggregate = createHash('sha256');
  let entries = 0;
  let bytes = 0;
  for (const [rootIndex, requested] of paths.entries()) {
    const canonical = await realpath(resolve(requested));
    const label = `${rootIndex}:${basename(canonical)}`;
    const visit = async (path: string): Promise<void> => {
      entries += 1;
      if (entries > 100_000) throw new Error('runtime-entry-limit');
      const info = await lstat(path);
      if (info.isSymbolicLink()) throw new Error('runtime-symlink');
      const display = path === canonical ? label : `${label}/${relative(canonical, path).split(sep).join('/')}`;
      if (info.isDirectory()) {
        aggregate.update('dir\0').update(display).update('\0');
        for (const entry of (await readdir(path, { withFileTypes: true })).sort((a, b) => a.name.localeCompare(b.name))) {
          await visit(join(path, entry.name));
        }
      } else if (info.isFile()) {
        bytes += info.size;
        if (bytes > MAX_IDENTITY_BYTES) throw new Error('runtime-byte-limit');
        aggregate.update('file\0').update(display).update('\0').update(await readFile(path)).update('\0');
      } else {
        throw new Error('runtime-entry-unsupported');
      }
    };
    await visit(canonical);
  }
  return aggregate.digest('hex');
}
