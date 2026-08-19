import { describe, expect, it } from 'vitest';

import {
  providerRoleForCall,
  sideEffectClassForCall,
} from '../../src/engine/sdk-client.js';
import type { ToolDefinition } from '../../src/providers/types.js';

function tool(effect?: ToolDefinition['effect']): ToolDefinition {
  return {
    name: 'inspect',
    description: 'test tool',
    inputSchema: { type: 'object' },
    ...(effect ? { effect } : {}),
    handler: async () => ({ content: [{ type: 'text', text: 'ok' }] }),
  };
}

describe('SDK client routing intent', () => {
  it('uses the explicit provider role for protocol synthesis', () => {
    expect(providerRoleForCall({
      callName: 'protocol-context-generation',
      providerRole: 'recon',
    })).toBe('recon');
  });

  it('also classifies synthesis calls as recon for compatibility callers', () => {
    expect(providerRoleForCall({ callName: 'protocol-synthesis' })).toBe('recon');
  });

  it('routes meta-hunter calls through their independent provider role', () => {
    expect(providerRoleForCall({ callName: 'hunter_chain-hunter_meta_b0' })).toBe('meta_hunter');
    expect(providerRoleForCall({
      callName: 'hunter_adversarial_meta_b0',
      providerRole: 'meta_hunter',
    })).toBe('meta_hunter');
  });

  it('treats missing custom-tool effect metadata as non-idempotent', () => {
    expect(sideEffectClassForCall({ customTools: [tool()] })).toBe('non-idempotent');
  });

  it('allows only explicitly replay-safe custom tools into the idempotent class', () => {
    expect(sideEffectClassForCall({
      customTools: [tool('read-only'), tool('idempotent')],
    })).toBe('idempotent');
  });

  it('treats opaque MCP tools as non-idempotent', () => {
    expect(sideEffectClassForCall({
      mcpServers: { reporter: {} as never },
    })).toBe('non-idempotent');
  });
});
