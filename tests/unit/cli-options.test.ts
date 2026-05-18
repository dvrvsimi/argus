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
});
