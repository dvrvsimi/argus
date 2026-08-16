import { basename, dirname, isAbsolute, join, sep } from 'path';
import { ripGrep } from './ripgrep.js';

export function extractGlobBaseDirectory(pattern: string): {
  baseDir: string;
  relativePattern: string;
} {
  const match = pattern.match(/[*?[{]/);

  if (!match || match.index === undefined) {
    return {
      baseDir: dirname(pattern),
      relativePattern: basename(pattern),
    };
  }

  const staticPrefix = pattern.slice(0, match.index);
  const lastSepIndex = Math.max(
    staticPrefix.lastIndexOf('/'),
    staticPrefix.lastIndexOf(sep),
  );

  if (lastSepIndex === -1) {
    return { baseDir: '', relativePattern: pattern };
  }

  let baseDir = staticPrefix.slice(0, lastSepIndex);
  const relativePattern = pattern.slice(lastSepIndex + 1);

  if (baseDir === '' && lastSepIndex === 0) {
    baseDir = '/';
  }

  if (process.platform === 'win32' && /^[A-Za-z]:$/.test(baseDir)) {
    baseDir = `${baseDir}${sep}`;
  }

  return { baseDir, relativePattern };
}

export async function glob(
  pattern: string,
  cwd: string,
  limit: number,
  abortSignal: AbortSignal,
  extraIgnoreGlobs: string[] = [],
): Promise<{ files: string[]; truncated: boolean }> {
  let searchDir = cwd;
  let searchPattern = pattern;

  if (isAbsolute(pattern)) {
    const extracted = extractGlobBaseDirectory(pattern);
    if (extracted.baseDir) {
      searchDir = extracted.baseDir;
      searchPattern = extracted.relativePattern;
    }
  }

  const args = [
    '--files',
    '--glob',
    searchPattern,
    '--sort=modified',
    '--hidden',
    '--glob', '!**/.git/**',
    '--glob', '!**/.svn/**',
    '--glob', '!**/.hg/**',
    '--glob', '!**/.bzr/**',
    '--glob', '!**/.jj/**',
    '--glob', '!**/.sl/**',
    '--glob', '!**/node_modules/**',
    '--glob', '!**/dist/**',
    '--glob', '!**/build/**',
    '--glob', '!**/target/**',
    '--glob', '!**/coverage/**',
  ];
  // Policy-driven exclusions come LAST so they override the include pattern
  // (ripgrep's glob override matcher applies later rules on top).
  for (const ignore of extraIgnoreGlobs) {
    args.push('--glob', ignore);
  }

  const paths = await ripGrep(args, searchDir, abortSignal);
  const absolutePaths = paths.map((path) =>
    isAbsolute(path) ? path : join(searchDir, path),
  );

  return {
    files: absolutePaths.slice(0, limit),
    truncated: absolutePaths.length > limit,
  };
}
