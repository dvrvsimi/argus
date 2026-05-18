import { mkdtemp, rm } from 'fs/promises';
import { existsSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { afterEach, describe, expect, it } from 'vitest';

import {
  blackboardsDir,
  ensureRuntimeScaffold,
  manualRunDir,
  memoryDir,
  reportsDir,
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
  });
});
