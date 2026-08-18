/**
 * Malicious Foundry config guard (roadmap §3.2/§3.4).
 *
 * A target-controlled foundry.toml can turn `forge build` into code execution
 * or filesystem access (`ffi = true`, `fs_permissions`, or a path-based `solc`
 * pointing at a repo-shipped binary). Every code path that runs forge inside a
 * directory Argus did not scaffold itself — the PoC workDir AND repository
 * execution probes — must apply this guard first.
 */

import { existsSync, readFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';

/**
 * Returns a refusal reason when `workDir/foundry.toml` exists and enables
 * ffi, grants filesystem permissions, or selects a path-based compiler.
 * Returns null when no config exists or the config is safe to build under.
 */
export function existingFoundryConfigError(workDir: string): string | null {
  const configPath = join(workDir, 'foundry.toml');
  if (!existsSync(configPath)) return null;
  let content: string;
  try {
    content = readFileSync(configPath, 'utf-8');
  } catch (error) {
    return `Could not read existing foundry.toml: ${error instanceof Error ? error.message : String(error)}`;
  }
  if (/^\s*ffi\s*=\s*true\b/im.test(content)) {
    return 'Existing Foundry project enables ffi; refusing to execute target-controlled code';
  }
  if (/^\s*fs_permissions\s*=/im.test(content)) {
    return 'Existing Foundry project grants filesystem permissions; refusing to execute target-controlled code';
  }
  const solcSetting = content.match(/^\s*solc\s*=\s*["']([^"']+)["']/im)?.[1];
  if (solcSetting && /[\\/]/.test(solcSetting)) {
    return 'Existing Foundry project selects a path-based compiler; refusing to execute target-controlled binaries';
  }
  return null;
}

/**
 * Resolve the project root Forge will use for an invocation. `--root` may be
 * written as two arguments or `--root=<path>` and relative values are rooted
 * at the subprocess cwd, not Argus's own cwd.
 */
export function effectiveFoundryRoot(cwd: string, args: readonly string[]): string {
  const equalsRoot = args.find((arg) => arg.startsWith('--root='));
  if (equalsRoot) {
    const value = equalsRoot.slice('--root='.length);
    if (!value) throw new Error('Forge --root requires a non-empty path');
    return isAbsolute(value) ? value : resolve(cwd, value);
  }
  const index = args.indexOf('--root');
  if (index >= 0) {
    const value = args[index + 1];
    if (!value || value.startsWith('-')) throw new Error('Forge --root requires a path argument');
    return isAbsolute(value) ? value : resolve(cwd, value);
  }

  // Forge discovers a project config above a nested working directory. Walk
  // upward so a probe launched below the repository root cannot bypass the
  // guard by relying on parent configuration discovery.
  let current = resolve(cwd);
  while (true) {
    if (existsSync(join(current, 'foundry.toml'))) return current;
    const parent = dirname(current);
    if (parent === current) return resolve(cwd);
    current = parent;
  }
}

/** Validate the effective Foundry project for any target-affecting command. */
export function foundryInvocationConfigError(
  cwd: string,
  args: readonly string[],
): string | null {
  try {
    return existingFoundryConfigError(effectiveFoundryRoot(cwd, args));
  } catch (error) {
    return error instanceof Error ? error.message : String(error);
  }
}
