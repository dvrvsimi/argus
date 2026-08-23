import { createHash } from 'node:crypto';

import { describe, expect, it } from 'vitest';

import { buildManualPromptPacket, type ManualPromptComponent } from '../../src/manual/manual-prompt-injection.js';

const auditId = 'synthetic-audit';
const sourceBundleIdentity = 'a'.repeat(64);

function component(overrides: Partial<ManualPromptComponent> = {}): ManualPromptComponent {
  const content = overrides.content ?? 'SYNTHETIC_CURRENT_RUN_SOURCE';
  return {
    auditId,
    origin: 'current-run',
    kind: 'source-bundle',
    name: 'source_bundle',
    bindingId: sourceBundleIdentity,
    content,
    contentSha256: createHash('sha256').update(content).digest('hex'),
    bytes: Buffer.byteLength(content),
    ...overrides,
  };
}

describe('manual prompt injection', () => {
  it('loads the exact hunter prompt and emits a content-free manual-only manifest', async () => {
    const packet = await buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'hunter', chain: 'evm', hunter: 'access-control' },
      components: [component()],
    });
    expect(packet.laneName).toBe('manual_prompt_access-control');
    expect(packet.providerCallName).toBeNull();
    expect(packet.providerRepairEligible).toBe(false);
    expect(packet.promptPath).toMatch(/src\/prompts\/hunters\/evm\/access-control\.md$/u);
    expect(packet.systemPrompt).toContain('Access Control Hunter');
    expect(JSON.stringify(packet.promptManifest)).not.toContain('SYNTHETIC_CURRENT_RUN_SOURCE');
    expect(packet.promptManifest.components['declared:role_prompt']).toBeDefined();
  });

  it('rejects cross-audit, prior-run, and mismatched component bindings', async () => {
    await expect(buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      components: [component({ auditId: 'different-audit' })],
    })).rejects.toThrow(/active audit/u);
    await expect(buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      components: [component({ name: 'prior_run_report' })],
    })).rejects.toThrow(/unsafe/u);
    await expect(buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      components: [component({ bindingId: 'b'.repeat(64) })],
    })).rejects.toThrow(/different source bundle/u);
  });

  it('requires explicit, non-core, two-kind activation for the Arc downstream overlay', async () => {
    const base = {
      auditId,
      sourceBundleIdentity,
      role: { kind: 'hunter' as const, chain: 'evm' as const, hunter: 'access-control' as const },
      components: [component()],
      overlay: {
        id: 'arc-downstream-integration',
        activation: {
          explicitOptIn: true,
          primaryProfileId: 'downstream-product',
          evidence: [
            { kind: 'import' as const, value: 'ICallFrom' },
            { kind: 'symbol' as const, value: 'Multicall3From' },
          ],
        },
      },
    };
    const packet = await buildManualPromptPacket(base);
    expect(packet.overlayId).toBe('arc-downstream-integration');
    expect(packet.userPrompt).toContain('ARC-DOWN-001');
    expect(packet.userPrompt).not.toContain('ARC-DOWN-011');

    await expect(buildManualPromptPacket({
      ...base,
      overlay: { ...base.overlay, activation: { ...base.overlay.activation, primaryProfileId: 'arc' } },
    })).rejects.toThrow(/forbidden-primary-profile/u);
    await expect(buildManualPromptPacket({
      ...base,
      overlay: {
        ...base.overlay,
        activation: { ...base.overlay.activation, evidence: [{ kind: 'import', value: 'ICallFrom' }] },
      },
    })).rejects.toThrow(/insufficient-evidence/u);
  });

  it('loads the exact validator prompt under a distinct manual lane', async () => {
    const packet = await buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      components: [component()],
    });
    expect(packet.laneName).toBe('manual_prompt_validator');
    expect(packet.promptPath).toMatch(/src\/prompts\/validator\.md$/u);
    expect(packet.promptManifest.components['declared:research_context']).toBeDefined();
  });
});

