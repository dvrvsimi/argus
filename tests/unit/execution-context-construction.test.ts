import { readdir } from 'node:fs/promises';
import { tmpdir } from 'node:os';

import { afterEach, describe, expect, it, vi } from 'vitest';

// Fault injection for the L4 partial-construction cleanup: fail chmod/mkdir
// after mkdtemp and assert the would-be context root is removed.
let failNextChmod = false;

vi.mock('node:fs/promises', async (importActual) => {
  const actual = await importActual<typeof import('node:fs/promises')>();
  return {
    ...actual,
    chmod: async (...args: Parameters<typeof actual.chmod>) => {
      if (failNextChmod) {
        failNextChmod = false;
        throw new Error('injected chmod failure');
      }
      return actual.chmod(...args);
    },
  };
});

const { createTargetExecutionContext } = await import('../../src/utils/execution-context.js');

afterEach(() => {
  failNextChmod = false;
});

describe('createTargetExecutionContext partial construction (review L4)', () => {
  it('removes the mkdtemp root when construction fails partway', async () => {
    const before = new Set(await readdir(tmpdir()));
    failNextChmod = true;

    await expect(createTargetExecutionContext({ PATH: '/bin' }))
      .rejects.toThrow('injected chmod failure');

    const leaked = (await readdir(tmpdir()))
      .filter((name) => name.startsWith('argus-exec-') && !before.has(name));
    expect(leaked).toEqual([]);
  });
});
