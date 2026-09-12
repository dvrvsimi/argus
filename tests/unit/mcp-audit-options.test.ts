import { readFileSync } from 'fs';
import { describe, expect, it } from 'vitest';

import { mapMcpAuditArgsToOptions } from '../../src/mcp/tools/audit.js';

describe('MCP audit option mapping', () => {
  it('registers every provider, model, fallback, and attempt option on the live MCP server', () => {
    const source = readFileSync(new URL('../../src/mcp/server.ts', import.meta.url), 'utf8');
    for (const field of [
      'recon_provider', 'hunter_provider', 'meta_hunter_provider',
      'falsifier_provider', 'validator_provider', 'refusal_fallback',
      'refusal_fallback_provider',
      'provider_fallback', 'provider_fallback_provider', 'max_attempts_per_provider', 'provider_concurrency', 'model', 'recon_model',
      'hunter_model', 'hunter_adversarial_model', 'meta_hunter_model',
      'falsifier_model', 'validator_model', 'execution_manifest',
    ]) {
      expect(source).toContain(`${field}:`);
    }
  });
  it('keeps scope acquisition available while rejecting legacy PoC controls', () => {
    expect(() => mapMcpAuditArgsToOptions({
      scope_file: 'scope.txt',
      immunefi_url: 'https://immunefi.com/bug-bounty/example/scope/',
      rpc_url: 'https://rpc.example',
      fork_block: 123,
      chain_id: 1,
      poc_work_dir: 'tmp/poc',
      poc_addresses: { VAULT: '0x1234' },
      execute_target: true,
      execution_manifest: 'tmp/execution.json',
    })).toThrow('PoC execution is unavailable');
  });

  it('requires the MCP execution opt-in and sealed manifest together', () => {
    expect(() => mapMcpAuditArgsToOptions({ execute_target: true }))
      .toThrow('execution_manifest is required');
    expect(() => mapMcpAuditArgsToOptions({ execution_manifest: 'execution.json' }))
      .toThrow('requires execute_target=true');
  });

  it('rejects partial PoC configuration', () => {
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example' }))
      .toThrow('PoC execution is unavailable');
  });

  it('rejects PoC identity values while the sandboxed runner is unavailable', () => {
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example', fork_block: 1.5, chain_id: 1 }))
      .toThrow('PoC execution is unavailable');
    expect(() => mapMcpAuditArgsToOptions({ rpc_url: 'https://rpc.example', fork_block: 1, chain_id: 0 }))
      .toThrow('PoC execution is unavailable');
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

  it('maps fallback and attempt policy into the audit-scoped router', () => {
    expect(mapMcpAuditArgsToOptions({
      refusal_fallback: false,
      provider_fallback: true,
      max_attempts_per_provider: 4,
      max_fallback_attempts: 2,
    }).providerRouting).toEqual({
      refusalFallback: false,
      providerFallback: true,
      maxAttemptsPerProvider: 4,
      maxFallbackAttempts: 2,
    });
    expect(() => mapMcpAuditArgsToOptions({ max_attempts_per_provider: 0 }))
      .toThrow('positive safe integer');
    expect(() => mapMcpAuditArgsToOptions({ max_fallback_attempts: 0 }))
      .toThrow('positive safe integer');
  });

  it('maps and validates provider concurrency independently per audit', () => {
    expect(mapMcpAuditArgsToOptions({
      provider_concurrency: { codex: 8, kimi: 4 },
    }).providerRouting).toEqual({
      maxConcurrentAttemptsByProvider: { codex: 8, kimi: 4 },
    });
    expect(() => mapMcpAuditArgsToOptions({
      provider_concurrency: { kimi: 0 },
    })).toThrow('provider_concurrency.kimi');
  });

  it('pins refusal fallback and aliases validator options to falsification', () => {
    expect(mapMcpAuditArgsToOptions({
      refusal_fallback_provider: 'codex',
      validator_provider: 'kimi',
      validator_model: 'k3',
    })).toMatchObject({
      providerRouting: {
        refusalFallback: true,
        refusalFallbackProvider: 'codex',
        providerOverrides: { falsifier: 'kimi' },
      },
      modelOverrides: { falsifier: 'k3' },
    });
    expect(() => mapMcpAuditArgsToOptions({
      falsifier_provider: 'codex',
      validator_provider: 'kimi',
    })).toThrow('deprecated alias');
    expect(() => mapMcpAuditArgsToOptions({
      refusal_fallback: false,
      refusal_fallback_provider: 'codex',
    })).toThrow('cannot be combined');
  });

  it('pins the general failure fallback independently of refusal fallback', () => {
    expect(mapMcpAuditArgsToOptions({
      provider_fallback_provider: 'kimi',
    }).providerRouting).toEqual({
      providerFallback: true,
      providerFallbackProvider: 'kimi',
    });
    expect(() => mapMcpAuditArgsToOptions({
      provider_fallback: false,
      provider_fallback_provider: 'kimi',
    })).toThrow('cannot be combined');
  });
});
