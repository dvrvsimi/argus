import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { ProtocolOverlaySchema } from '../../src/context/protocol-overlay-schema.js';

const root = join(dirname(fileURLToPath(import.meta.url)), '../..');

describe('protocol integration overlay schema', () => {
  it('validates the Arc downstream overlay and keeps it off the Arc core profile', () => {
    const raw = JSON.parse(readFileSync(join(root, 'src/knowledge/overlays/arc-downstream.json'), 'utf8'));
    const parsed = ProtocolOverlaySchema.parse(raw);
    expect(parsed.activation.explicitOptInRequired).toBe(true);
    expect(parsed.activation.forbiddenPrimaryProfileIds).toContain(parsed.platformProfileId);
    expect(parsed.activation.minimumDistinctEvidenceKinds).toBeGreaterThanOrEqual(2);
    expect(parsed.integrationChecks).toHaveLength(12);
    expect(new Set(parsed.integrationChecks.map((check) => check.id)).size).toBe(12);
  });

  it('rejects hunter assignments that reference an unknown check', () => {
    const raw = JSON.parse(readFileSync(join(root, 'src/knowledge/overlays/arc-downstream.json'), 'utf8'));
    raw.hunterAssignments[0].checkIds.push('ARC-DOWN-UNKNOWN');
    expect(ProtocolOverlaySchema.safeParse(raw).success).toBe(false);
  });

  it('rejects an overlay that could apply to its own core profile', () => {
    const raw = JSON.parse(readFileSync(join(root, 'src/knowledge/overlays/arc-downstream.json'), 'utf8'));
    raw.activation.forbiddenPrimaryProfileIds = [];
    expect(ProtocolOverlaySchema.safeParse(raw).success).toBe(false);
  });
});
