import { afterEach, describe, expect, it, vi } from 'vitest';

import { getRouter, resetRouter } from '../../src/providers/router.js';

afterEach(() => {
  resetRouter();
  vi.unstubAllEnvs();
});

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

  it('registers Kimi as an explicit opt-in provider', () => {
    const router = getRouter({ defaultProvider: 'kimi' });
    expect(router.getProviderForRole('hunter').name).toBe('kimi');
    expect(router.getProvider('kimi')).toBeDefined();
  });

  it('loads fallback and physical-attempt policy from audit-scoped configuration', () => {
    const router = getRouter({
      defaultProvider: 'kimi',
      refusalFallback: true,
      providerFallback: false,
      maxAttemptsPerProvider: 2,
      retryBaseDelayMs: 25,
      retryMaxDelayMs: 500,
    });
    expect(router.getConfig()).toMatchObject({
      defaultProvider: 'kimi',
      refusalFallback: true,
      providerFallback: false,
      maxAttemptsPerProvider: 2,
      retryBaseDelayMs: 25,
      retryMaxDelayMs: 500,
    });
  });

  it('fails local preflight when an explicitly selected provider has no credential', () => {
    vi.stubEnv('KIMI_CODE_API_KEY', '');
    vi.stubEnv('MOONSHOT_API_KEY', '');
    const router = getRouter({ defaultProvider: 'kimi' });
    expect(() => router.preflightRole('hunter', 'k3')).toThrow(/missing credentials/u);
  });

  it('preflights the membership model and rejects an open-platform model on that surface', () => {
    vi.stubEnv('KIMI_CODE_API_KEY', 'membership-secret');
    vi.stubEnv('MOONSHOT_API_KEY', '');
    const router = getRouter({ defaultProvider: 'kimi' });
    expect(router.preflightRole('hunter', 'k3').name).toBe('kimi');
    expect(() => router.preflightRole('hunter', 'kimi-k3')).toThrow(/not available.*kimi-code/u);
  });
});
