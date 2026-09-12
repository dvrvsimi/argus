import { resolve } from 'path';
import { describe, expect, it } from 'vitest';

import { buildAuditOptions } from '../../src/cli-options.js';

describe('cli audit options', () => {
  it('normalizes include and exclude globs into audit options', () => {
    const options = buildAuditOptions({
      include: ['src/**/*.sol', 'contracts/**/*.vy'],
      exclude: ['test/**', 'mocks/**'],
      effort: 'thorough',
    });

    expect(options.scope).toEqual(['src/**/*.sol', 'contracts/**/*.vy']);
    expect(options.exclude).toEqual(['test/**', 'mocks/**']);
    expect(options.effortProfile).toBe('thorough');
  });

  it('rejects multiple authoritative scope sources', () => {
    expect(() => buildAuditOptions({ scope: 'scope.txt', include: ['src/**/*.sol'] }))
      .toThrow('exactly one authoritative scope source');
    expect(() => buildAuditOptions({ scope: 'scope.txt', immunefi: 'https://immunefi.com/bug-bounty/example/scope/' }))
      .toThrow('exactly one authoritative scope source');
  });

  it('rejects non-canonical Immunefi scope origins before audit execution', () => {
    expect(() => buildAuditOptions({ immunefi: 'http://immunefi.com/bug-bounty/example/' }))
      .toThrow(/HTTPS/u);
    expect(() => buildAuditOptions({ immunefi: 'https://example.test/bug-bounty/example/' }))
      .toThrow(/immunefi\.com/u);
  });

  it('rejects legacy PoC runtime options before audit execution', () => {
    expect(() => buildAuditOptions({
      rpcUrl: 'http://127.0.0.1:8545',
      chainId: '1',
    })).toThrow('PoC execution is unavailable');
  });

  it('rejects complete PoC runtime options instead of exposing an unsandboxed path', () => {
    expect(() => buildAuditOptions({
      rpcUrl: 'http://127.0.0.1:8545',
      forkBlock: '123',
      chainId: '1',
      pocWorkDir: 'tmp/poc',
    })).toThrow('PoC execution is unavailable');
  });

  it('rejects PoC options before interpreting legacy identity values', () => {
    expect(() => buildAuditOptions({ rpcUrl: 'https://rpc.example', forkBlock: '1.5', chainId: '1' }))
      .toThrow('PoC execution is unavailable');
    expect(() => buildAuditOptions({ rpcUrl: 'https://rpc.example', forkBlock: '1', chainId: '0' }))
      .toThrow('PoC execution is unavailable');
  });

  it('maps --no-memory to clean-room audit mode', () => {
    expect(buildAuditOptions({ memory: false }).memoryMode).toBe('off');
  });

  it('keeps protocol context routing audit-scoped and rejects unknown modes', () => {
    expect(buildAuditOptions({ protocolContextMode: 'projected' }).protocolContextMode)
      .toBe('projected');
    expect(buildAuditOptions({ protocolContextMode: 'legacy-full' }).protocolContextMode)
      .toBe('legacy-full');
    expect(() => buildAuditOptions({ protocolContextMode: 'automatic' }))
      .toThrow('--protocol-context-mode must be one of');
  });

  it('maps explicit recon and slot-graph controls', () => {
    expect(buildAuditOptions({
      reconNarrow: true,
      slotGraphRefresh: true,
      executeTarget: true,
      executionManifest: 'tmp/execution.json',
      verdictStore: 'tmp/verdicts.json',
    })).toMatchObject({
      reconNarrow: true,
      slotGraphRefresh: true,
      allowTargetExecution: true,
      targetExecutionManifestPath: resolve('tmp/execution.json'),
      verdictStorePath: resolve('tmp/verdicts.json'),
    });
  });

  it('requires the execution opt-in and sealed manifest together', () => {
    expect(() => buildAuditOptions({ executeTarget: true })).toThrow('--execution-manifest is required');
    expect(() => buildAuditOptions({ executionManifest: 'execution.json' })).toThrow('requires --execute-target');
  });

  it('normalizes explicit provider fallback and physical-attempt controls', () => {
    expect(buildAuditOptions({
      refusalFallback: true,
      providerFallback: true,
      providerAttempts: '3',
      fallbackAttempts: '2',
    }).providerRouting).toEqual({
      refusalFallback: true,
      providerFallback: true,
      maxAttemptsPerProvider: 3,
      maxFallbackAttempts: 2,
    });
    expect(() => buildAuditOptions({ providerAttempts: '0' }))
      .toThrow('--provider-attempts');
    expect(() => buildAuditOptions({ fallbackAttempts: '0' }))
      .toThrow('--fallback-attempts');
  });

  it('normalizes audit-scoped provider concurrency limits', () => {
    expect(buildAuditOptions({
      providerConcurrency: ['codex=8', 'kimi=4'],
    }).providerRouting).toEqual({
      maxConcurrentAttemptsByProvider: { codex: 8, kimi: 4 },
    });
    expect(() => buildAuditOptions({ providerConcurrency: ['kimi=0'] }))
      .toThrow('--provider-concurrency kimi');
    expect(() => buildAuditOptions({ providerConcurrency: ['auto=4'] }))
      .toThrow('--provider-concurrency provider must be one of');
    expect(() => buildAuditOptions({ providerConcurrency: ['kimi=4', 'kimi=3'] }))
      .toThrow("specifies 'kimi' more than once");
  });

  it('pins refusal fallback to one concrete audit-scoped provider', () => {
    expect(buildAuditOptions({
      refusalFallbackProvider: 'kimi',
    }).providerRouting).toEqual({
      refusalFallback: true,
      refusalFallbackProvider: 'kimi',
    });
    expect(() => buildAuditOptions({ refusalFallbackProvider: 'auto' }))
      .toThrow('--refusal-fallback-provider must be one of');
  });

  it('pins general failure fallback without enabling unbound provider selection', () => {
    expect(buildAuditOptions({
      providerFallbackProvider: 'kimi',
    }).providerRouting).toEqual({
      providerFallback: true,
      providerFallbackProvider: 'kimi',
    });
    expect(() => buildAuditOptions({ providerFallbackProvider: 'auto' }))
      .toThrow('--provider-fallback-provider must be one of');
  });

  it('normalizes deprecated validator options onto the live falsifier lane', () => {
    expect(buildAuditOptions({
      validatorProvider: 'codex',
      validatorModel: 'gpt-5.6-sol',
    })).toMatchObject({
      providerRouting: { providerOverrides: { falsifier: 'codex' } },
      modelOverrides: { falsifier: 'gpt-5.6-sol' },
    });
    expect(() => buildAuditOptions({
      falsifierProvider: 'codex',
      validatorProvider: 'kimi',
    })).toThrow('deprecated alias');
    expect(() => buildAuditOptions({
      falsifierModel: 'gpt-5.6-sol',
      validatorModel: 'k3',
    })).toThrow('deprecated alias');
  });

  it('rejects invalid provider and effort values instead of silently falling back', () => {
    expect(() => buildAuditOptions({ provider: 'not-a-provider' })).toThrow('--provider must be one of');
    expect(() => buildAuditOptions({ effort: 'extreme' })).toThrow('--effort must be one of');
  });

  it('preserves the CLI provider choice as audit-scoped configuration', () => {
    // Commander supplies `auto` when the flag is omitted. The option builder
    // must carry that explicit per-audit choice without consulting ambient env.
    expect(buildAuditOptions({}).provider).toBeUndefined();
    expect(buildAuditOptions({ effort: 'balanced', provider: 'auto' }).provider).toBe('auto');
    expect(buildAuditOptions({ provider: 'auto' }).provider).toBe('auto');
    expect(buildAuditOptions({ provider: 'kimi' }).provider).toBe('kimi');
  });

  it('keeps provider and model choices scoped to task roles', () => {
    expect(buildAuditOptions({
      provider: 'kimi',
      effort: 'thorough',
      metaHunterProvider: 'codex',
      falsifierProvider: 'codex',
      model: 'shared-model',
      metaHunterModel: 'gpt-5.6-sol',
      falsifierModel: 'gpt-5.6-sol',
    })).toMatchObject({
      provider: 'kimi',
      effortProfile: 'thorough',
      providerRouting: {
        providerOverrides: {
          meta_hunter: 'codex',
          falsifier: 'codex',
        },
      },
      modelOverrides: {
        recon: 'shared-model',
        hunter: 'shared-model',
        hunter_adversarial: 'shared-model',
        meta_hunter: 'gpt-5.6-sol',
        falsifier: 'gpt-5.6-sol',
      },
    });
  });
});
