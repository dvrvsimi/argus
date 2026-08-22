import { stat } from 'node:fs/promises';

import { afterEach, describe, expect, it, vi } from 'vitest';

// Fault injection for the L4 partial-construction cleanup: fail chmod/mkdir
// after mkdtemp and assert the would-be context root is removed.
let failNextChmod = false;
let lastMkdtempRoot: string | null = null;

vi.mock('node:fs/promises', async (importActual) => {
  const actual = await importActual<typeof import('node:fs/promises')>();
  return {
    ...actual,
    mkdtemp: async (...args: Parameters<typeof actual.mkdtemp>) => {
      const root = await actual.mkdtemp(...args);
      lastMkdtempRoot = root;
      return root;
    },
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
  lastMkdtempRoot = null;
});

describe('createTargetExecutionContext partial construction (review L4)', () => {
  it('removes the mkdtemp root when construction fails partway', async () => {
    failNextChmod = true;

    await expect(createTargetExecutionContext({ PATH: '/bin' }))
      .rejects.toThrow('injected chmod failure');

    expect(lastMkdtempRoot).toMatch(/argus-exec-/u);
    await expect(stat(lastMkdtempRoot!)).rejects.toMatchObject({ code: 'ENOENT' });
  });
});
