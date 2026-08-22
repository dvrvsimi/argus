import { mkdtemp, rm } from 'fs/promises';
import { existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  acquisitionGroupRootFor,
  blackboardsDir,
  ensureRuntimeScaffold,
  manualRunDir,
  memoryDir,
  reportsDir,
  vulnerableReposDir,
} from '../../src/runtime/paths.js';

describe('runtime scaffold', () => {
  let runtimeRoot: string | undefined;

  afterEach(async () => {
    delete process.env.ARGUS_RUNTIME_ROOT;
    if (runtimeRoot) await rm(runtimeRoot, { recursive: true, force: true });
    runtimeRoot = undefined;
  });

  it('creates the directories expected by audit, memory, reports, and MCP lookup', async () => {
    runtimeRoot = await mkdtemp(join(tmpdir(), 'argus-runtime-scaffold-'));
    process.env.ARGUS_RUNTIME_ROOT = runtimeRoot;

    await ensureRuntimeScaffold();

    expect(reportsDir()).toContain(runtimeRoot);
    expect(existsSync(reportsDir())).toBe(true);
    expect(existsSync(memoryDir())).toBe(true);
    expect(existsSync(blackboardsDir())).toBe(true);
    expect(existsSync(manualRunDir())).toBe(true);
    expect(vulnerableReposDir()).not.toContain(runtimeRoot);
    expect(vulnerableReposDir()).toMatch(/\/test\/vulnerable-repos$/u);
  });

  it('derives only the first acquisition-group boundary while preserving child targets', () => {
    const root = vulnerableReposDir();
    expect(acquisitionGroupRootFor(join(root, 'Arc'), root)).toBe(join(root, 'Arc'));
    expect(acquisitionGroupRootFor(join(root, 'Arc', 'arc-node'), root)).toBe(join(root, 'Arc'));
    expect(acquisitionGroupRootFor(root, root)).toBeUndefined();
    expect(acquisitionGroupRootFor(join(root, '..', 'outside'), root)).toBeUndefined();
  });
});
