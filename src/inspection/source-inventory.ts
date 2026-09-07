import { lstat, opendir, realpath } from 'node:fs/promises';
import { isAbsolute, join, resolve, sep } from 'node:path';

/** Git administrative data is not executable input; the sandbox denies its reads. */
export const EXECUTION_SOURCE_EXCLUSIONS = ['.git'] as const;

export function isNormalizedSourceInventoryPath(path: string): boolean {
  return !isAbsolute(path) && !/[\\\p{Cc}]/u.test(path) &&
    path.split('/').every((part) => part.length > 0 && part !== '.' && part !== '..');
}

/**
 * Validate the complete namespace before reading any source bytes. File contents
 * are checked by the caller's pinned identity; this closes the unlisted-file and
 * alias gaps in a list-only digest. Exclusions must also be denied by the runner.
 */
export async function assertCompleteSourceInventory(
  root: string,
  expectedFiles: readonly string[],
  options: { directories?: readonly string[]; excludedPaths?: readonly string[]; maxEntries?: number } = {},
): Promise<void> {
  const canonical = await realpath(root);
  if (resolve(root) !== canonical) throw new Error('source-inventory-root-alias');
  const expected = new Set<string>();
  const directories = new Set<string>();
  const declaredDirectories = new Set(options.directories ?? []);
  if (declaredDirectories.size !== (options.directories ?? []).length) {
    throw new Error('source-inventory-duplicate-directory');
  }
  const exclusions = new Set(options.excludedPaths ?? []);
  for (const path of [...expectedFiles, ...declaredDirectories, ...exclusions]) {
    if (!isNormalizedSourceInventoryPath(path)) throw new Error('source-inventory-path-invalid');
  }
  for (const path of [...expectedFiles, ...declaredDirectories]) {
    if ([...exclusions].some((excluded) => path === excluded || path.startsWith(`${excluded}/`))) {
      throw new Error('source-inventory-excluded-file');
    }
    const components = path.split('/');
    for (let end = 1; end < components.length; end++) directories.add(components.slice(0, end).join('/'));
  }
  for (const path of declaredDirectories) directories.add(path);
  for (const path of expectedFiles) {
    if (directories.has(path)) throw new Error('source-inventory-file-directory-conflict');
    expected.add(path);
  }
  let entries = 0;
  const visit = async (directory: string, prefix: string): Promise<void> => {
    for await (const entry of await opendir(directory)) {
      if (++entries > (options.maxEntries ?? 40_000)) throw new Error('source-inventory-entry-limit');
      const path = prefix ? `${prefix}/${entry.name}` : entry.name;
      const absolute = join(directory, entry.name);
      const info = await lstat(absolute);
      if (info.isSymbolicLink()) throw new Error('source-inventory-symlink');
      if (exclusions.has(path)) {
        // Never follow an excluded metadata alias, even though execution cannot
        // read it. Regular .git files (worktrees) remain a metadata-only concern.
        if (!info.isDirectory() && (!info.isFile() || info.nlink !== 1)) {
          throw new Error('source-inventory-exclusion-alias');
        }
        continue;
      }
      if (info.isDirectory()) {
        if (!directories.has(path)) throw new Error('source-inventory-unexpected-directory');
        if (await realpath(absolute) !== `${canonical}${sep}${path.split('/').join(sep)}`) {
          throw new Error('source-inventory-path-alias');
        }
        declaredDirectories.delete(path);
        await visit(absolute, path);
      } else if (info.isFile()) {
        if (declaredDirectories.has(path)) throw new Error('source-inventory-directory-type-changed');
        if (info.nlink !== 1) throw new Error('source-inventory-hardlink');
        if (!expected.delete(path)) throw new Error('source-inventory-unexpected-file');
        if (await realpath(absolute) !== `${canonical}${sep}${path.split('/').join(sep)}`) {
          throw new Error('source-inventory-path-alias');
        }
      } else {
        throw new Error('source-inventory-entry-not-regular');
      }
    }
  };
  await visit(canonical, '');
  if (expected.size > 0) throw new Error('source-inventory-missing-file');
  if (declaredDirectories.size > 0) throw new Error('source-inventory-missing-directory');
}
