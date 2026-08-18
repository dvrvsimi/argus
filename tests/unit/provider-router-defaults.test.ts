import { afterEach, describe, expect, it } from 'vitest';

import { getRouter, loadConfigFromEnv, resetRouter } from '../../src/providers/router.js';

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

  it('registers Kimi as an explicit opt-in provider', () => {
    const router = getRouter({ defaultProvider: 'kimi' });
    expect(router.getProviderForRole('hunter').name).toBe('kimi');
    expect(router.getProvider('kimi')).toBeDefined();
  });

  it('loads explicit fallback and physical-attempt policy from the environment', () => {
    const previous = {
      refusal: process.env.ARGUS_REFUSAL_FALLBACK,
      provider: process.env.ARGUS_PROVIDER_FALLBACK,
      attempts: process.env.ARGUS_PROVIDER_MAX_ATTEMPTS,
      retryBase: process.env.ARGUS_PROVIDER_RETRY_BASE_MS,
      retryMax: process.env.ARGUS_PROVIDER_RETRY_MAX_MS,
    };
    try {
      process.env.ARGUS_REFUSAL_FALLBACK = 'true';
      process.env.ARGUS_PROVIDER_FALLBACK = 'false';
      process.env.ARGUS_PROVIDER_MAX_ATTEMPTS = '2';
      process.env.ARGUS_PROVIDER_RETRY_BASE_MS = '25';
      process.env.ARGUS_PROVIDER_RETRY_MAX_MS = '500';
      expect(loadConfigFromEnv()).toMatchObject({
        refusalFallback: true,
        providerFallback: false,
        maxAttemptsPerProvider: 2,
        retryBaseDelayMs: 25,
        retryMaxDelayMs: 500,
      });
      process.env.ARGUS_PROVIDER_MAX_ATTEMPTS = '0';
      expect(() => loadConfigFromEnv()).toThrow('positive integer');
    } finally {
      if (previous.refusal === undefined) delete process.env.ARGUS_REFUSAL_FALLBACK;
      else process.env.ARGUS_REFUSAL_FALLBACK = previous.refusal;
      if (previous.provider === undefined) delete process.env.ARGUS_PROVIDER_FALLBACK;
      else process.env.ARGUS_PROVIDER_FALLBACK = previous.provider;
      if (previous.attempts === undefined) delete process.env.ARGUS_PROVIDER_MAX_ATTEMPTS;
      else process.env.ARGUS_PROVIDER_MAX_ATTEMPTS = previous.attempts;
      if (previous.retryBase === undefined) delete process.env.ARGUS_PROVIDER_RETRY_BASE_MS;
      else process.env.ARGUS_PROVIDER_RETRY_BASE_MS = previous.retryBase;
      if (previous.retryMax === undefined) delete process.env.ARGUS_PROVIDER_RETRY_MAX_MS;
      else process.env.ARGUS_PROVIDER_RETRY_MAX_MS = previous.retryMax;
    }
  });
});
