import { resolve } from 'path';
import { describe, expect, it } from 'vitest';

import { mapMcpAuditArgsToOptions } from '../../src/mcp/tools/audit.js';

describe('MCP audit option mapping', () => {
  it('exposes scope acquisition and executable PoC controls', () => {
    expect(mapMcpAuditArgsToOptions({
      scope_file: 'scope.txt',
      immunefi_url: 'https://immunefi.com/bug-bounty/example/scope/',
      rpc_url: 'https://rpc.example',
      fork_block: 123,
      chain_id: 1,
      poc_work_dir: 'tmp/poc',
      poc_addresses: { VAULT: '0x1234' },
      execute_target: true,
    })).toMatchObject({
      scopeFile: resolve('scope.txt'),
      immunefiUrl: 'https://immunefi.com/bug-bounty/example/scope/',
      poc: {
        rpcUrl: 'https://rpc.example',
        blockNumber: 123,
        chainId: 1,
        workDir: resolve('tmp/poc'),
        addresses: { VAULT: '0x1234' },
      },
      allowTargetExecution: true,
    });
  });

  it('rejects partial executable PoC configuration', () => {
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example' }))
      .toThrow('rpc_url, fork_block, and chain_id are required together');
  });

  it('rejects invalid numeric PoC identity values outside schema callers', () => {
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example', fork_block: 1.5, chain_id: 1 }))
      .toThrow('non-negative safe integer');
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example', fork_block: 1, chain_id: 0 }))
      .toThrow('positive safe integer');
  });

  it('maps per-task provider and model choices into audit-scoped options', () => {
    expect(mapMcpAuditArgsToOptions({
      provider: 'kimi',
      meta_hunter_provider: 'codex',
      falsifier_provider: 'codex',
      meta_hunter_model: 'gpt-5.6-sol',
      falsifier_model: 'gpt-5.6-sol',
    })).toMatchObject({
      provider: 'kimi',
      providerRouting: {
        providerOverrides: { meta_hunter: 'codex', falsifier: 'codex' },
      },
      modelOverrides: {
        meta_hunter: 'gpt-5.6-sol',
        falsifier: 'gpt-5.6-sol',
      },
    });
  });
});
