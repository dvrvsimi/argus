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

  it('accepts the active protocol profile only as a current-run bound component', async () => {
    const profileContent = '{"id":"synthetic-profile","specificChecks":["SYNTHETIC_CHECK"]}';
    const packet = await buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'hunter' as const, chain: 'evm' as const, hunter: 'access-control' as const },
      components: [
        component(),
        component({
          kind: 'protocol-profile',
          name: 'protocol_profile',
          content: profileContent,
          contentSha256: createHash('sha256').update(profileContent).digest('hex'),
          bytes: Buffer.byteLength(profileContent),
        }),
      ],
    });
    expect(packet.userPrompt).toContain('SYNTHETIC_CHECK');
    expect(packet.promptManifest.components['declared:current_run:protocol_profile']).toBeDefined();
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

  it('keeps source/profile context in the stable prefix and checkpoint state in the variable tail', async () => {
    const profile = component({
      kind: 'protocol-profile',
      name: 'protocol_profile',
      bindingId: 'b'.repeat(64),
      content: 'SYNTHETIC_PROFILE',
      contentSha256: createHash('sha256').update('SYNTHETIC_PROFILE').digest('hex'),
      bytes: Buffer.byteLength('SYNTHETIC_PROFILE'),
    });
    const checkpoint = component({
      kind: 'review-checkpoint',
      name: 'review_checkpoint',
      bindingId: 'c'.repeat(64),
      content: 'SYNTHETIC_CHECKPOINT',
      contentSha256: createHash('sha256').update('SYNTHETIC_CHECKPOINT').digest('hex'),
      bytes: Buffer.byteLength('SYNTHETIC_CHECKPOINT'),
    });
    const packet = await buildManualPromptPacket({
      auditId,
      sourceBundleIdentity,
      role: { kind: 'validator' },
      components: [checkpoint, component(), profile],
    });
    expect(packet.cacheableUserPrefix).toContain('SYNTHETIC_PROFILE');
    expect(packet.cacheableUserPrefix).toContain('SYNTHETIC_CURRENT_RUN_SOURCE');
    expect(packet.cacheableUserPrefix).not.toContain('SYNTHETIC_CHECKPOINT');
    expect(packet.variableTail).toContain('SYNTHETIC_CHECKPOINT');
    expect(packet.variableTail).not.toContain('SYNTHETIC_CURRENT_RUN_SOURCE');
    expect(packet.cacheableUserPrefix.indexOf('SYNTHETIC_PROFILE'))
      .toBeLessThan(packet.cacheableUserPrefix.indexOf('SYNTHETIC_CURRENT_RUN_SOURCE'));
  });
});
