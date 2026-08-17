import { chmod, mkdtemp, rm, writeFile } from 'fs/promises';
import { tmpdir } from 'os';
import { join } from 'path';

import { afterEach, describe, expect, it } from 'vitest';

import { detectFoundry } from '../../src/poc/poc-generator.js';
import {
  detectSlitherVersion,
  detectSolcVersion,
} from '../../src/static-analysis/slot-graph-loader.js';
import { createTargetExecutionContext } from '../../src/utils/execution-context.js';

const tmpDirs: string[] = [];

afterEach(async () => {
  for (const dir of tmpDirs.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function fakeBin(name: string, script: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), 'argus-version-probe-'));
  tmpDirs.push(dir);
  const bin = join(dir, name);
  await writeFile(bin, `#!/bin/bash\n${script}\n`, 'utf-8');
  await chmod(bin, 0o755);
  return dir;
}

// Review M1: toolchain version probes must go through runTargetProcess
// (absolute resolution against the supplied env PATH, deadline, bounded
// output, allowlisted/context env) — not raw execFile with ambient env.
describe('toolchain version probes', () => {
  it('detectSolcVersion probes through the execution context env', async () => {
    // The fake solc reports $HOME as its "version": a correct answer proves
    // the probe ran with the per-audit context home, not the ambient env.
    const binDir = await fakeBin('solc', 'printf "Version: %s\\n" "$HOME"');
    const ctx = await createTargetExecutionContext({ PATH: binDir });
    try {
      await expect(detectSolcVersion(ctx)).resolves.toBe(ctx.homeDir);
    } finally {
      await ctx.dispose();
    }
  });

  it('detectSolcVersion returns "unknown" when solc is missing', async () => {
    const binDir = await fakeBin('not-solc', 'exit 0');
    const ctx = await createTargetExecutionContext({ PATH: binDir });
    try {
      await expect(detectSolcVersion(ctx)).resolves.toBe('unknown');
    } finally {
      await ctx.dispose();
    }
  });

  it('detectSlitherVersion probes through the execution context env', async () => {
    const binDir = await fakeBin('slither', 'echo "slither 9.9.9-fake"');
    const ctx = await createTargetExecutionContext({ PATH: binDir });
    try {
      await expect(detectSlitherVersion('python3', ctx)).resolves.toBe('slither 9.9.9-fake');
    } finally {
      await ctx.dispose();
    }
  });

  it('detectFoundry probes forge through the hardened runner', async () => {
    const binDir = await fakeBin('forge', 'echo "forge 1.0.0-fake"');
    const previousPath = process.env.PATH;
    process.env.PATH = binDir;
    try {
      await expect(detectFoundry()).resolves.toBe('forge 1.0.0-fake');
    } finally {
      process.env.PATH = previousPath;
    }
  });

  it('detectFoundry returns null when forge is missing', async () => {
    const binDir = await fakeBin('not-forge', 'exit 0');
    const previousPath = process.env.PATH;
    process.env.PATH = binDir;
    try {
      await expect(detectFoundry()).resolves.toBeNull();
    } finally {
      process.env.PATH = previousPath;
    }
  });
});
