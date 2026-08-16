import { afterEach, describe, expect, it } from 'vitest';

import { getRouter, resetRouter } from '../../src/providers/router.js';

afterEach(() => resetRouter());

describe('provider router defaults', () => {
  it('reuses the router for semantically identical repeated configuration', () => {
    const first = getRouter({ defaultProvider: 'auto' });
    const second = getRouter({ defaultProvider: 'auto' });
    expect(second).toBe(first);
  });

  it('rebuilds the router when provider configuration changes', () => {
    const first = getRouter({ defaultProvider: 'auto' });
    const second = getRouter({ defaultProvider: 'openai' });
    expect(second).not.toBe(first);
  });
});
