import { afterEach, describe, expect, it, vi } from 'vitest';

import { fetchImmunefiKnownIssues } from '../../src/context/scope-detector.js';

describe('acquisition cancellation', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('does not convert an aborted known-issues request into empty exclusions', async () => {
    const controller = new AbortController();
    controller.abort();
    vi.stubGlobal('fetch', vi.fn(async (_url: string, init?: RequestInit) => {
      if (init?.signal?.aborted) throw init.signal.reason;
      throw new Error('expected an aborted signal');
    }));

    await expect(fetchImmunefiKnownIssues(
      'https://immunefi.com/bug-bounty/synthetic/scope/',
      controller.signal,
    )).rejects.toMatchObject({ code: 'ARGUS_AUDIT_CANCELLED' });
  });
});
