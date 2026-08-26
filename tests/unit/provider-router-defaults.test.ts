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

  it('preserves existing role overrides when updating another role', () => {
    const router = getRouter({
      defaultProvider: 'anthropic',
      providerOverrides: { recon: 'kimi' },
    });
    router.updateConfig({ providerOverrides: { falsifier: 'codex' } });
    expect(router.getConfig().providerOverrides).toEqual({
      recon: 'kimi',
      falsifier: 'codex',
    });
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
      refusalFallbackProvider: 'codex',
      providerFallback: false,
      maxAttemptsPerProvider: 2,
      retryBaseDelayMs: 25,
      retryMaxDelayMs: 500,
    });
    expect(router.getConfig()).toMatchObject({
      defaultProvider: 'kimi',
      refusalFallback: true,
      refusalFallbackProvider: 'codex',
      providerFallback: false,
      maxAttemptsPerProvider: 2,
      retryBaseDelayMs: 25,
      retryMaxDelayMs: 500,
    });
  });

  it('makes a pinned refusal provider an enabled, non-contradictory policy', () => {
    expect(getRouter({
      defaultProvider: 'anthropic',
      refusalFallbackProvider: 'codex',
    }).getConfig()).toMatchObject({
      refusalFallback: true,
      refusalFallbackProvider: 'codex',
    });
    expect(() => getRouter({
      defaultProvider: 'anthropic',
      refusalFallback: false,
      refusalFallbackProvider: 'codex',
    })).toThrow('cannot be combined');
  });

  it('makes a pinned general fallback enabled and rejects contradictory policy', () => {
    const pinned = getRouter({
      defaultProvider: 'codex',
      providerFallbackProvider: 'kimi',
    });
    expect(pinned.getConfig()).toMatchObject({
      providerFallback: true,
      providerFallbackProvider: 'kimi',
    });
    expect(getRouter({
      defaultProvider: 'codex',
      providerFallback: true,
      providerFallbackProvider: 'kimi',
    })).toBe(pinned);
    expect(() => getRouter({
      defaultProvider: 'codex',
      providerFallback: false,
      providerFallbackProvider: 'kimi',
    })).toThrow('cannot be combined');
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

  it('preflights an exact fallback provider independently of role routing', () => {
    vi.stubEnv('KIMI_CODE_API_KEY', 'membership-secret');
    vi.stubEnv('MOONSHOT_API_KEY', '');
    const router = getRouter({ defaultProvider: 'anthropic' });
    expect(router.preflightProvider('kimi', 'falsifier', 'k3').name).toBe('kimi');
    expect(() => router.preflightProvider('kimi', 'falsifier', 'kimi-k3'))
      .toThrow(/not available.*kimi-code/u);
  });

  it('rejects a provider that cannot satisfy declared call capabilities', () => {
    vi.stubEnv('KIMI_CODE_API_KEY', 'membership-secret');
    vi.stubEnv('MOONSHOT_API_KEY', '');
    const router = getRouter({ defaultProvider: 'kimi' });
    expect(() => router.preflightRole('hunter', 'k3', {
      structuredOutput: true,
      nativeFileInspection: true,
    })).toThrow(/native file inspection/u);
  });
});
