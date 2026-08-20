import { resolve } from 'path';
import { describe, expect, it } from 'vitest';

import { buildAuditOptions } from '../../src/cli-options.js';

describe('cli audit options', () => {
  it('normalizes include and exclude globs into audit options', () => {
    const options = buildAuditOptions({
      scope: 'scope.txt',
      include: ['src/**/*.sol', 'contracts/**/*.vy'],
      exclude: ['test/**', 'mocks/**'],
      effort: 'thorough',
    });

    expect(options.scopeFile).toBe(resolve('scope.txt'));
    expect(options.scope).toEqual(['src/**/*.sol', 'contracts/**/*.vy']);
    expect(options.exclude).toEqual(['test/**', 'mocks/**']);
    expect(options.effortProfile).toBe('thorough');
  });

  it('rejects incomplete PoC runtime options before audit execution', () => {
    expect(() => buildAuditOptions({
      rpcUrl: 'http://127.0.0.1:8545',
      chainId: '1',
    })).toThrow('--rpc-url, --fork-block, and --chain-id are required together');
  });

  it('normalizes complete PoC runtime options', () => {
    const options = buildAuditOptions({
      rpcUrl: 'http://127.0.0.1:8545',
      forkBlock: '123',
      chainId: '1',
      pocWorkDir: 'tmp/poc',
    });

    expect(options.poc).toEqual({
      rpcUrl: 'http://127.0.0.1:8545',
      blockNumber: 123,
      chainId: 1,
      addresses: {},
      workDir: resolve('tmp/poc'),
    });
  });

  it('rejects fractional or non-positive PoC identity values', () => {
    expect(() => buildAuditOptions({ rpcUrl: 'https://rpc.example', forkBlock: '1.5', chainId: '1' }))
      .toThrow('safe integer');
    expect(() => buildAuditOptions({ rpcUrl: 'https://rpc.example', forkBlock: '1', chainId: '0' }))
      .toThrow('greater than or equal to 1');
  });

  it('maps --no-memory to clean-room audit mode', () => {
    expect(buildAuditOptions({ memory: false }).memoryMode).toBe('off');
  });

  it('maps explicit recon and slot-graph controls', () => {
    expect(buildAuditOptions({
      reconNarrow: true,
      slotGraphRefresh: true,
      executeTarget: true,
      verdictStore: 'tmp/verdicts.json',
    })).toMatchObject({
      reconNarrow: true,
      slotGraphRefresh: true,
      allowTargetExecution: true,
      verdictStorePath: resolve('tmp/verdicts.json'),
    });
  });

  it('normalizes explicit provider fallback and physical-attempt controls', () => {
    expect(buildAuditOptions({
      refusalFallback: true,
      providerFallback: true,
      providerAttempts: '3',
    }).providerRouting).toEqual({
      refusalFallback: true,
      providerFallback: true,
      maxAttemptsPerProvider: 3,
    });
    expect(() => buildAuditOptions({ providerAttempts: '0' }))
      .toThrow('--provider-attempts');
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
        validator: 'shared-model',
      },
    });
  });
});
