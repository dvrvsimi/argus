import { describe, expect, it } from 'vitest';

import { auditEffortDefaults } from '../../src/config/audit-effort.js';

describe('audit effort defaults', () => {
  it('makes thorough materially broader and clean-room by default', () => {
    const balanced = auditEffortDefaults('balanced');
    const thorough = auditEffortDefaults('thorough');

    expect(thorough.reconEffort).toBe('medium');
    expect(thorough.narrowAutoScope).toBe(false);
    expect(thorough.targetedDiscovery.maxTasks).toBeGreaterThan(balanced.targetedDiscovery.maxTasks);
    expect(thorough.graphBaseTokens).toBeGreaterThan(balanced.graphBaseTokens);
    expect(thorough.slotGraphHypotheses).toBeGreaterThan(balanced.slotGraphHypotheses);
    expect(thorough.refreshSlotGraph).toBe(true);
    expect(thorough.useHistoricalMemory).toBe(false);
  });

  it('returns isolated defaults that callers cannot mutate globally', () => {
    const first = auditEffortDefaults('balanced');
    first.targetedDiscovery.maxTasks = 999;
    first.graphBaseTokens = 1;

    const second = auditEffortDefaults('balanced');
    expect(second.targetedDiscovery.maxTasks).toBe(8);
    expect(second.graphBaseTokens).toBe(4096);
  });
});
